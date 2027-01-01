// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package integration_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/testutil"
)

var pqSilverSigner = flag.String("pq-silver-remote-signer", "", "With -pq-silver-vc: path to a dvtee binary built "+
	"with --features insecure-dev. Each silver-vc then holds no share and signs through its own DVTEE, which holds its "+
	"node's key shares and leaf records. DVTEE needs the public Roughtime and NTS servers")

// pqDVTEEFence is how many epochs past its boot epoch a DVTEE first signs an attestation: each start is a restore, so
// it opens targets from C + 3 and sources from C + 1, with C the epoch of its trusted clock's upper bound at boot.
const pqDVTEEFence = 3

// pqHezeForkVersion is the Heze fork version of DVTEE's chain config only: DVTEE requires Izar at or after a scheduled
// Heze. Heze at genesis changes no Izar signing domain, and Silver and charon don't need it.
const pqHezeForkVersion = "0x08000000"

// pqDVTEEGenesisValidatorsRoot is the readiness chain's genesis validators root with DVTEEs: no public network's, so
// DVTEE takes the chain for a devnet and its genesis time from the flag.
var pqDVTEEGenesisValidatorsRoot = [32]byte{0xd7, 0x7e, 0xe0}

// pqDVTEEs runs one DVTEE (insecure-dev platform) per silver-vc node, each holding its node's key shares, behind a
// proxy that counts the threshold requests it answers.
type pqDVTEEs struct {
	urls []string // The proxies silver-vc calls.
	logs []string
	done []chan struct{} // Closed when a DVTEE exits.

	mu    sync.Mutex
	calls map[pqDVTEECall]int
}

// pqDVTEECall is a node's threshold request type and its DVTEE's HTTP status.
type pqDVTEECall struct {
	node   int
	typ    string
	status int
}

// startPQDVTEEs starts node i's DVTEE for every silver-vc node i, with the chain config silver-vc reads plus a Heze
// fork, and waits until each serves its threshold keys. It refuses to start one whose boot epoch would fence the
// measured epochs.
func startPQDVTEEs(t *testing.T, s *pqSilver, silverConfig string, firstEpoch uint64) *pqDVTEEs {
	t.Helper()

	bin, err := filepath.Abs(*pqSilverSigner)
	require.NoError(t, err)
	_, err = os.Stat(bin)
	require.NoError(t, err, "-pq-silver-remote-signer")

	genesis, err := s.h.bmock.Genesis(s.h.ctx, &eth2api.GenesisOpts{})
	require.NoError(t, err)

	root := t.TempDir()
	config := filepath.Join(root, "config.yaml")
	cfg := silverConfig + fmt.Sprintf("HEZE_FORK_VERSION: %q\nHEZE_FORK_EPOCH: 0\n", pqHezeForkVersion)
	require.NoError(t, os.WriteFile(config, []byte(cfg), 0o600))

	d := &pqDVTEEs{calls: make(map[pqDVTEECall]int)}

	for i := range s.nodes {
		home := filepath.Join(root, fmt.Sprintf("dvtee%d", i))
		require.NoError(t, os.MkdirAll(home, 0o700))

		addr := testutil.AvailableAddr(t).String()
		logPath := filepath.Join(home, "dvtee.log")

		logFile, err := os.Create(logPath)
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(s.h.ctx)
		cmd := exec.CommandContext(ctx, bin, "serve",
			"--platform", "insecure-dev",
			"--insecure-dev-root-key", filepath.Join(home, "root.key"),
			"--insecure-http",
			"--anti-rollback", "true",
			"--network", config,
			"--genesis-validators-root", "0x"+hex.EncodeToString(genesis.Data.GenesisValidatorsRoot[:]),
			"--genesis-time", strconv.FormatInt(genesis.Data.GenesisTime.Unix(), 10),
			"--data-dir", filepath.Join(home, "data"),
			"--keystores-dir", filepath.Dir(s.h.vals[0].files[i].keystore),
			"--listen", addr,
		)
		cmd.Stdout, cmd.Stderr = logFile, logFile
		require.NoError(t, cmd.Start())

		done := make(chan struct{})

		go func() {
			err := cmd.Wait()
			_ = logFile.Close()

			if ctx.Err() == nil {
				t.Errorf("DVTEE of node %d exited early: %v\n%s", i, err, pqTail(logPath))
			}

			close(done)
		}()

		t.Cleanup(func() {
			cancel()
			<-done
		})

		d.urls = append(d.urls, d.proxy(t, i, "http://"+addr))
		d.logs = append(d.logs, logPath)
		d.done = append(d.done, done)
	}

	for i, url := range d.urls {
		d.waitKeys(t, s, i, url)
	}

	// The measured epochs must be past every DVTEE's restart fence, with margin for the time servers' radius.
	booted := s.h.currentSlot() + uint64((20*time.Second+s.h.slotDuration-1)/s.h.slotDuration)
	require.Less(t, booted/pqSlotsPerEpoch+pqDVTEEFence, firstEpoch+1,
		"DVTEEs booted too late (slot %d): their restart fence covers the measured epoch %d", booted, firstEpoch)
	t.Logf("silver-vc: %d keyless nodes, each signing through its own DVTEE; measured epochs from %d, past the DVTEEs' fence", s.nodes, firstEpoch)

	return d
}

// proxy serves node i's DVTEE at target through a reverse proxy that counts each threshold request by type and status.
func (d *pqDVTEEs) proxy(t *testing.T, i int, target string) string {
	t.Helper()

	u, err := url.Parse(target)
	require.NoError(t, err)

	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ModifyResponse = func(resp *http.Response) error {
		if typ, ok := resp.Request.Context().Value(pqDVTEETypeKey{}).(string); ok {
			d.mu.Lock()
			d.calls[pqDVTEECall{node: i, typ: typ, status: resp.StatusCode}]++
			d.mu.Unlock()
		}

		return nil
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.Body != nil {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			r.Body = io.NopCloser(bytes.NewReader(body))

			var req struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(body, &req) == nil && req.Type != "" {
				r = r.WithContext(context.WithValue(r.Context(), pqDVTEETypeKey{}, req.Type))
			}
		}

		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	return srv.URL
}

// pqDVTEETypeKey is the request context key of a threshold request's type.
type pqDVTEETypeKey struct{}

// report logs each keyless node's threshold requests by type and status, and requires that each DVTEE signed.
func (d *pqDVTEEs) report(t *testing.T) {
	t.Helper()

	d.mu.Lock()
	defer d.mu.Unlock()

	for i := range d.urls {
		var (
			line  []string
			signs int
		)

		for c, n := range d.calls {
			if c.node != i {
				continue
			}

			line = append(line, fmt.Sprintf("%s %d: %d", c.typ, c.status, n))

			if c.typ == "PQ_THRESHOLD_SIGN" && c.status == http.StatusOK {
				signs += n
			}
		}

		sort.Strings(line)
		t.Logf("DVTEE of node %d answered %s", i, strings.Join(line, ", "))
		require.Positive(t, signs, "DVTEE of node %d signed nothing: the keyless silver-vc took no part", i)
	}
}

// waitKeys waits until a DVTEE lists every key of its node as a threshold leanXMSS key.
func (d *pqDVTEEs) waitKeys(t *testing.T, s *pqSilver, i int, url string) {
	t.Helper()

	deadline := time.Now().Add(2 * time.Minute)

	for time.Now().Before(deadline) {
		if pqDVTEEKeyCount(s.h.ctx, url) == pqValidators {
			return
		}

		select {
		case <-d.done[i]:
			t.Fatalf("DVTEE of node %d exited before serving its keys", i)
		case <-time.After(200 * time.Millisecond):
		}
	}

	t.Fatalf("DVTEE of node %d never served its %d keys:\n%s", i, pqValidators, pqTail(d.logs[i]))
}

// pqDVTEEKeyCount returns how many group keys a DVTEE lists for the threshold leanXMSS scheme, 0 if it can't say yet.
func pqDVTEEKeyCount(ctx context.Context, url string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/api/v1/eth2/publicKeys?scheme=leanxmss-threshold-prawns-v0", nil)
	if err != nil {
		return 0
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	var keys []string
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&keys) != nil {
		return 0
	}

	return len(keys)
}

// pqTail returns the last 2 KiB of a log file.
func pqTail(path string) string {
	b, _ := os.ReadFile(path)
	if len(b) > 2048 {
		b = b[len(b)-2048:]
	}

	return string(b)
}
