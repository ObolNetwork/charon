// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/testutil"
)

var (
	pqSilverVC = flag.String("pq-silver-vc", "", "Path to a silver-vc binary: run one real `silver-vc --distributed` "+
		"per node of the PQ DV readiness test in place of the mock VC")
	pqSilverNodes = flag.Int("pq-silver-nodes", pqOperators, "With -pq-silver-vc: how many nodes run silver-vc, the "+
		"first ones; the others run the mock VC. Each silver-vc maps about 40 MiB of /dev/shm")
	pqSilverLogs = flag.String("pq-silver-logs", "", "With -pq-silver-vc: a directory to copy silver-vc's logs to "+
		"after the run; empty keeps them only in the test's temp dir, which is deleted")
	pqSilverRoot = flag.String("pq-silver-signing-root", "", "With -pq-silver-vc: path to the silver-signing-root "+
		"tool, to check before the run that charon and Silver compute the same attestation signing root")
)

const (
	pqGloasForkVersion = "0x07000000"
	pqIzarForkVersion  = "0x09000000"
)

// pqForks are the forks of the readiness test's chain before Gloas, as the beaconmock's static spec has them, all at
// genesis.
var pqForks = []struct{ name, version string }{
	{"GENESIS", "0x10000910"},
	{"ALTAIR", "0x20000910"},
	{"BELLATRIX", "0x30000910"},
	{"CAPELLA", "0x40000910"},
	{"DENEB", "0x50000910"},
	{"ELECTRA", "0x60000910"},
	{"FULU", "0x70000910"},
}

// pqForkSchedule returns the beacon API fork schedule of the readiness test's chain: every fork to Gloas at genesis,
// Izar at the anchor epoch, as the spec overrides set them.
func pqForkSchedule(anchor uint64) string {
	type fork struct {
		Previous string `json:"previous_version"`
		Current  string `json:"current_version"`
		Epoch    string `json:"epoch"`
	}

	var forks []fork

	previous := pqForks[0].version
	for _, f := range pqForks {
		forks = append(forks, fork{Previous: previous, Current: f.version, Epoch: "0"})
		previous = f.version
	}

	forks = append(forks,
		fork{Previous: previous, Current: pqGloasForkVersion, Epoch: "0"},
		fork{Previous: pqGloasForkVersion, Current: pqIzarForkVersion, Epoch: strconv.FormatUint(anchor, 10)},
	)

	b, err := json.Marshal(struct {
		Data []fork `json:"data"`
	}{forks})
	if err != nil {
		panic(err)
	}

	return string(b)
}

// serve serves node i's validator API. With silver-vc each node keeps one address across restarts, since a VC's
// beacon node URL is fixed; the mock VC follows the node to a new address.
func (h *pqHarness) serve(t *testing.T, i int, router http.Handler) *httptest.Server {
	t.Helper()

	if h.silver == nil {
		return httptest.NewServer(router)
	}

	ln, err := net.Listen("tcp", h.silver.addrs[i])
	require.NoError(t, err)

	srv := httptest.NewUnstartedServer(router)
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()

	return srv
}

// pqSilver runs one real silver-vc per node against its node's validator API.
type pqSilver struct {
	h       *pqHarness
	bin     string
	dir     string   // The devnet metadata directory (--network): config.yaml and genesis.ssz.
	addrs   []string // Each node's validator API address, kept across restarts.
	logs    []string // Each silver-vc's stdout and stderr.
	dataDir []string // Each silver-vc's --data-dir, XDG_DATA_HOME (its spine's shared memory) and LOG_PATH.
	nodes   int      // Nodes 0..nodes-1 run silver-vc.
	// dvtees are the remote signers of keyless silver-vcs (-pq-silver-remote-signer), nil when each holds its share.
	dvtees *pqDVTEEs
}

// newPQSilver writes the devnet metadata silver-vc reads for the harness's chain, and checks that Silver and charon
// compute the same attestation signing root on it. With -pq-silver-remote-signer it starts each silver-vc node's DVTEE,
// whose restart fence must lie before firstEpoch, the first measured epoch.
func newPQSilver(t *testing.T, h *pqHarness, firstEpoch uint64) *pqSilver {
	t.Helper()

	bin, err := filepath.Abs(*pqSilverVC)
	require.NoError(t, err)
	_, err = os.Stat(bin)
	require.NoError(t, err, "-pq-silver-vc")

	root := t.TempDir()
	s := &pqSilver{h: h, bin: bin, dir: filepath.Join(root, "network"), nodes: *pqSilverNodes}
	require.True(t, s.nodes >= 1 && s.nodes <= pqOperators, "-pq-silver-nodes")
	require.NoError(t, os.MkdirAll(s.dir, 0o700))

	genesis, err := h.bmock.Genesis(h.ctx, &eth2api.GenesisOpts{})
	require.NoError(t, err)
	require.Equal(t, pqForks[0].version, fmt.Sprintf("%#x", genesis.Data.GenesisForkVersion[:]))

	// config.yaml: Silver's chain spec, the same forks and slot time as the beaconmock's. Izar at genesis, which
	// silver-vc --distributed requires.
	var cfg strings.Builder

	fmt.Fprintf(&cfg, "PRESET_BASE: mainnet\nCONFIG_NAME: charon-pq-readiness\nSECONDS_PER_SLOT: %d\n", int(h.slotDuration.Seconds()))

	for _, f := range pqForks {
		fmt.Fprintf(&cfg, "%s_FORK_VERSION: %q\n", f.name, f.version)

		if f.name != "GENESIS" {
			fmt.Fprintf(&cfg, "%s_FORK_EPOCH: 0\n", f.name)
		}
	}

	fmt.Fprintf(&cfg, "GLOAS_FORK_VERSION: %q\nGLOAS_FORK_EPOCH: 0\nIZAR_FORK_VERSION: %q\nIZAR_FORK_EPOCH: 0\n",
		pqGloasForkVersion, pqIzarForkVersion)
	// The keystores name their chain, which silver-vc and DVTEE check against DEPOSIT_CHAIN_ID.
	fmt.Fprintf(&cfg, "DEPOSIT_CHAIN_ID: %d\n", pqKeystoreChainID(t, h.vals[0].files[0].keystore))
	require.NoError(t, os.WriteFile(filepath.Join(s.dir, "config.yaml"), []byte(cfg.String()), 0o600))

	// genesis.ssz: Silver reads only a state's first two fields, genesis_time and genesis_validators_root.
	state := binary.LittleEndian.AppendUint64(nil, uint64(genesis.Data.GenesisTime.Unix()))
	state = append(state, genesis.Data.GenesisValidatorsRoot[:]...)
	require.NoError(t, os.WriteFile(filepath.Join(s.dir, "genesis.ssz"), state, 0o600))

	for i := range pqOperators {
		s.addrs = append(s.addrs, testutil.AvailableAddr(t).String())
		s.logs = append(s.logs, filepath.Join(root, fmt.Sprintf("silver-vc-%d.log", i)))
		s.dataDir = append(s.dataDir, filepath.Join(root, fmt.Sprintf("vc%d", i)))
		h.urls[i].Store("http://" + s.addrs[i])
	}

	t.Cleanup(func() { s.report(t) })

	s.checkSigningRoot(t)

	if *pqSilverSigner != "" {
		s.dvtees = startPQDVTEEs(t, s, cfg.String(), firstEpoch)
	}

	return s
}

// pqKeystoreChainID returns the chain_id a threshold keystore names.
func pqKeystoreChainID(t *testing.T, path string) uint64 {
	t.Helper()

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	var ks struct {
		ChainID uint64 `json:"chain_id"`
	}
	require.NoError(t, json.Unmarshal(b, &ks))
	require.NotZero(t, ks.ChainID, "keystore %s names no chain_id", path)

	return ks.ChainID
}

// checkSigningRoot compares charon's signing root of one attestation with silver-vc's, as the silver-signing-root
// tool computes it with Silver's own chain-spec loading and domain functions. Without the tool, silver-vc refuses a
// mismatched root at run time ("Eth-DV-Selections names another signing root"), which report surfaces.
func (s *pqSilver) checkSigningRoot(t *testing.T) {
	t.Helper()

	if *pqSilverRoot == "" {
		t.Log("silver-vc: no -pq-silver-signing-root, so no signing root check before the run")
		return
	}

	slot := uint64(pqSlotsPerEpoch + 5)
	data := eth2p0.AttestationData{
		Slot:            eth2p0.Slot(slot),
		BeaconBlockRoot: eth2p0.Root{0x11},
		Source:          &eth2p0.Checkpoint{Epoch: 0, Root: eth2p0.Root{0x22}},
		Target:          &eth2p0.Checkpoint{Epoch: 1, Root: eth2p0.Root{0x33}},
	}

	object, err := data.HashTreeRoot()
	require.NoError(t, err)

	want, err := s.h.signingRoot(s.h.ctx, data)
	require.NoError(t, err)

	out, err := exec.CommandContext(s.h.ctx, *pqSilverRoot, s.dir, strconv.FormatUint(slot, 10), "0x"+hex.EncodeToString(object[:])).CombinedOutput()
	require.NoError(t, err, "silver-signing-root: %s", out)

	got := strings.TrimSpace(string(out))
	require.Equal(t, "0x"+hex.EncodeToString(want[:]), got, "charon and Silver sign attestations under different domains")
	t.Logf("silver-vc: charon and Silver agree on the attestation signing root (%s)", got)
}

// runs returns whether node i runs silver-vc rather than the mock VC.
func (s *pqSilver) runs(i int) bool { return i < s.nodes }

// start runs node i's silver-vc: its key shares from the node's PQ ceremony output, opened without the cache, and
// its leaf records created on this first start; or, keyless, no share and node i's DVTEE as its signer. Each silver-vc has its own XDG_DATA_HOME: its spine's shared memory
// is named under it, so two clients with one would share queues, and see each other's keys (the same group keys).
func (s *pqSilver) start(t *testing.T, i int) {
	t.Helper()

	dataHome := filepath.Join(s.dataDir[i], "xdg")

	args := []string{
		"--network", s.dir,
		"--beacon-node", "http://" + s.addrs[i],
		"--distributed",
		"--dv-attester-rounds", strconv.Itoa(pqRounds),
		"--data-dir", s.dataDir[i],
	}
	if s.dvtees != nil {
		args = append(args, "--remote-signer-url", s.dvtees.urls[i], "--dv-share-index", strconv.Itoa(i))
	} else {
		args = append(args, "--keystores-dir", filepath.Dir(s.h.vals[0].files[i].keystore), "--init-leaf-records")
	}

	logFile, err := os.Create(s.logs[i])
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(s.h.ctx)
	cmd := exec.CommandContext(ctx, s.bin, args...)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dataHome, "LOG_PATH="+filepath.Join(s.dataDir[i], "logs"), "RUST_LOG=info")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	require.NoError(t, cmd.Start())

	done := make(chan struct{})

	go func() {
		err := cmd.Wait()
		_ = logFile.Close()

		// A silver-vc that exits before the test ends leaves its node without a VC: fail loudly rather than let
		// the scenario run on the other nodes' VCs.
		if ctx.Err() == nil {
			tail, _ := os.ReadFile(s.logs[i])
			if len(tail) > 2048 {
				tail = tail[len(tail)-2048:]
			}

			t.Errorf("silver-vc of node %d exited early: %v\n%s", i, err, tail)
		}

		unlinkShmem(dataHome)
		close(done)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// checkEvents checks that the beacon node's event stream reaches a VC through node 0's validator API promptly: a
// proxy that buffers it would starve silver-vc of head events.
func (s *pqSilver) checkEvents(t *testing.T) {
	t.Helper()

	ctx, cancel := context.WithTimeout(s.h.ctx, 3*s.h.slotDuration)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+s.addrs[0]+"/eth/v1/events?topics=head&topics=execution_payload_available", nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	var event string

	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := sc.Text()

		switch {
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:") && event == "head":
			received := time.Now()

			var head struct {
				Slot string `json:"slot"`
			}
			require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, "data:")), &head))

			slot, err := strconv.ParseUint(head.Slot, 10, 64)
			require.NoError(t, err)

			// The beaconmock sends a slot's head 1/pqBlockDelay of the slot in.
			sent := s.h.slotStart(slot).Add(s.h.slotDuration / pqBlockDelay)
			require.Less(t, received.Sub(sent), 500*time.Millisecond, "head event of slot %d reached the VC %s after the beacon node sent it", slot, received.Sub(sent))
			t.Logf("silver-vc: head event of slot %d through charon's validator API %s after the beacon node sent it", slot, received.Sub(sent).Round(time.Millisecond))

			return
		}
	}

	t.Fatalf("no head event through charon's validator API: %v", sc.Err())
}

// unlinkShmem removes the shared memory of a killed silver-vc, which would otherwise stay in /dev/shm: each file under
// its XDG_DATA_HOME names a shared memory object (flux's flink files).
func unlinkShmem(dataHome string) {
	_ = filepath.WalkDir(dataHome, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil //nolint:nilerr // Best effort: skip what can't be read.
		}

		b, err := os.ReadFile(path)
		if err != nil {
			return nil //nolint:nilerr // Best effort.
		}

		if id := strings.TrimPrefix(strings.TrimSpace(string(b)), "/"); strings.HasPrefix(id, "shmem_") && !strings.Contains(id, "/") {
			_ = os.Remove(filepath.Join("/dev/shm", id))
		}

		return nil
	})
}

// report logs where silver-vc's logs are and, if the test failed, the first warnings and errors of each.
func (s *pqSilver) report(t *testing.T) {
	t.Helper()

	for i := range s.nodes {
		logs, _ := filepath.Glob(filepath.Join(s.dataDir[i], "logs", "*"))
		logs = append([]string{s.logs[i]}, logs...)

		if s.dvtees != nil {
			logs = append(logs, s.dvtees.logs[i])
		}

		for _, path := range logs {
			s.reportLog(t, i, path)
		}
	}
}

// reportLog logs a log file's path, copies it to -pq-silver-logs and, if the test failed, logs its first warnings and
// errors.
func (s *pqSilver) reportLog(t *testing.T, i int, path string) {
	t.Helper()

	if *pqSilverLogs != "" {
		dst := filepath.Join(*pqSilverLogs, fmt.Sprintf("vc%d-%s", i, filepath.Base(path)))
		if b, err := os.ReadFile(path); err == nil && os.MkdirAll(*pqSilverLogs, 0o755) == nil && os.WriteFile(dst, b, 0o644) == nil {
			path = dst
		}
	}

	t.Logf("silver-vc %d log: %s", i, path)

	if !t.Failed() {
		return
	}

	b, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var shown int

	for line := range bytes.Lines(b) {
		if shown == 20 {
			break
		}

		if l := bytes.ToLower(line); bytes.Contains(l, []byte("error")) || bytes.Contains(l, []byte("warn")) || bytes.Contains(l, []byte("panic")) {
			t.Logf("silver-vc %d: %s", i, bytes.TrimSpace(line))

			shown++
		}
	}
}
