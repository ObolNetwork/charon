// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// TestOneOffRequestChecks checks a registration request against the lock, entry by entry, without tlxmss.
func TestOneOffRequestChecks(t *testing.T) {
	f := newFakeBatch(t, 1)
	lock := f.lock(t)
	cfg := f.config(t, 0)

	req, err := f.requestOf(t, cfg, lock, []int{0})
	require.NoError(t, err)
	require.Len(t, req.Entries, 1)
	require.Equal(t, dvlayout.PoPLeaf, req.Entries[0].Leaf)
	require.Equal(t, f.bls[0], req.Entries[0].BLSPubkey)
	require.Equal(t, lock.Validators[0].VRFRoot, req.Entries[0].VRFRoot)
	require.Len(t, req.Entries[0].Quorums, 4) // C(4, 3).

	items, err := checkOneOffRequest(req, lock, false)
	require.NoError(t, err)
	require.Equal(t, req, encodeOneOffRequest(req, items))

	_, err = checkOneOffRequest(req, lock, true)
	require.ErrorContains(t, err, "without the leaf's round-1 value")

	for name, tc := range map[string]struct {
		edit func(*oneOffRequest)
		err  string
	}{
		"another lock":    {func(r *oneOffRequest) { r.LockHash = "0x" + "00" + r.LockHash[4:] }, "another lock"},
		"another chain":   {func(r *oneOffRequest) { r.ForkVersion = "0x00000000" }, "another chain"},
		"chain id":        {func(r *oneOffRequest) { r.ChainID = 1 }, "chain id"},
		"other leaf":      {func(r *oneOffRequest) { r.Entries[0].Leaf = 1 }, "leaf 0 only"},
		"signing root":    {func(r *oneOffRequest) { r.Entries[0].BLSPubkey = "0x" + strings.Repeat("ab", 48) }, "signing root differs"},
		"sweep":           {func(r *oneOffRequest) { s := uint64(7); r.Entries[0].SweepThreshold = &s }, "sweep threshold"},
		"no sweep":        {func(r *oneOffRequest) { r.Entries[0].SweepThreshold = nil }, "without sweep_threshold"},
		"quorum size":     {func(r *oneOffRequest) { r.Entries[0].Quorums = [][]int{{0, 1}} }, "threshold"},
		"quorum order":    {func(r *oneOffRequest) { r.Entries[0].Quorums = [][]int{{1, 0, 2}} }, "ascending"},
		"quorum operator": {func(r *oneOffRequest) { r.Entries[0].Quorums = [][]int{{0, 1, 4}} }, "of the key"},
		"quorum repeats":  {func(r *oneOffRequest) { r.Entries[0].Quorums = [][]int{{0, 1, 2}, {0, 1, 2}} }, "repeats"},
		"no quorums":      {func(r *oneOffRequest) { r.Entries[0].Quorums = nil }, "without quorums"},
		"unknown key":     {func(r *oneOffRequest) { r.Entries[0].XMSSPubkey = "0x" + zeros(80) }, "not in the PQ lock"},
		"vrf root":        {func(r *oneOffRequest) { r.Entries[0].VRFRoot = "0x" + zeros(80) }, "VRF root"},
		"twice":           {func(r *oneOffRequest) { r.Entries = append(r.Entries, r.Entries[0]) }, "twice"},
		"message type":    {func(r *oneOffRequest) { r.Entries[0].MessageType = "exit" }, "unknown message_type"},
		"deposit leaf":    {func(r *oneOffRequest) { r.Entries[0].MessageType = regKindDeposit }, "leaf 1 only"},
		"version":         {func(r *oneOffRequest) { r.Version = "v1" }, "version"},
		"no entries":      {func(r *oneOffRequest) { r.Entries = nil }, "without entries"},
	} {
		t.Run(name, func(t *testing.T) {
			r := req
			r.Entries = append([]oneOffEntry(nil), req.Entries...)
			tc.edit(&r)

			_, err := checkOneOffRequest(r, lock, false)
			require.ErrorContains(t, err, tc.err)
		})
	}

	cfg.SweepETH = 7
	_, err = f.requestOf(t, cfg, lock, []int{0})
	require.ErrorContains(t, err, "sweep threshold")

	// A deposit request binds the lock's withdrawal address and checks the maximum effective balance; the cold path
	// refuses it, since only charon create deposit (local shares) signs deposits.
	dcfg := f.config(t, 0)
	dcfg.Message, dcfg.MaxEBETH = regKindDeposit, 8192

	dreq, err := oneOffRequestFromFlags(dcfg, lock, []int{0})
	require.NoError(t, err)
	require.EqualValues(t, 1, dreq.Entries[0].Leaf)

	exec, err := lockExecutionAddress(lock, 0)
	require.NoError(t, err)
	require.Equal(t, hx(exec[:]), dreq.Entries[0].ExecutionAddress)

	other := dreq
	other.Entries = []oneOffEntry{dreq.Entries[0]}
	other.Entries[0].ExecutionAddress = "0x" + strings.Repeat("11", 20)
	_, err = checkOneOffRequest(other, lock, false)
	require.ErrorContains(t, err, "withdrawal address")

	for _, gwei := range []uint64{31 * 1e9, 8193 * 1e9, 32*1e9 + 1} {
		other.Entries[0] = dreq.Entries[0]
		other.Entries[0].MaxEffectiveBalance = &gwei
		_, err = checkOneOffRequest(other, lock, false)
		require.ErrorContains(t, err, "max effective balance")
	}

	dcfg.RequestFile = filepath.Join(t.TempDir(), "request.json")
	b, err := json.Marshal(dreq)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dcfg.RequestFile, b, 0o600))

	_, _, _, err = loadOneOffRequest(dcfg)
	require.ErrorContains(t, err, "local shares only")

	// Only the pinned leanXMSS format signs.
	cfg = f.config(t, 0)
	cfg.Format = "leanvm-0.24"
	_, err = loadOneOffLock(cfg)
	require.ErrorContains(t, err, "no longer supported")
}

// TestBLSLockPairing pairs the BLS lock's validators with the leanXMSS lock's by order: it needs as many validators
// and no repeated BLS key on the same network, and nothing else of the two locks has to match.
func TestBLSLockPairing(t *testing.T) {
	f := newFakeBatch(t, 3)
	lock := f.lock(t)
	cfg := f.config(t, 0)

	bls, err := blsLockPubkeys(cfg, lock)
	require.NoError(t, err)
	require.Equal(t, f.bls, bls)

	writeBLS := func(l cluster.Lock) string {
		b, err := json.Marshal(l)
		require.NoError(t, err)

		path := filepath.Join(t.TempDir(), "cluster-lock.json")
		require.NoError(t, os.WriteFile(path, b, 0o600))

		return path
	}

	// A BLS lock of another network doesn't pair.
	mainnet, _, _ := cluster.NewForT(t, 3, 2, 3, 9, rand.New(rand.NewSource(9)))
	cfg.BLSLockFile = writeBLS(mainnet)
	_, err = blsLockPubkeys(cfg, lock)
	require.ErrorContains(t, err, "different networks")

	sameNetwork := func(d *cluster.Definition) { d.ForkVersion = pq.TestNetworkForT(t, 0) }

	// Another cluster's BLS lock on the same network with as many validators pairs: the definitions need not match.
	other, _, _ := cluster.NewForT(t, 3, 2, 3, 9, rand.New(rand.NewSource(9)), sameNetwork)
	cfg.BLSLockFile = writeBLS(other)
	bls, err = blsLockPubkeys(cfg, lock)
	require.NoError(t, err)
	require.Equal(t, hx(other.Validators[2].PubKey), bls[2])

	fewer, _, _ := cluster.NewForT(t, 2, 3, 4, 9, rand.New(rand.NewSource(9)), sameNetwork)
	cfg.BLSLockFile = writeBLS(fewer)
	_, err = blsLockPubkeys(cfg, lock)
	require.ErrorContains(t, err, "different numbers of validators")
	require.Equal(t, exitUsage, ExitCode(err))

	repeated := other
	repeated.Validators = append([]cluster.DistValidator(nil), other.Validators...)
	repeated.Validators[2] = repeated.Validators[0]
	repeated, err = repeated.SetLockHash()
	require.NoError(t, err)

	cfg.BLSLockFile = writeBLS(repeated)
	_, err = blsLockPubkeys(cfg, lock)
	require.ErrorContains(t, err, "invalid or repeated")

	cfg.BLSLockFile = filepath.Join(t.TempDir(), "missing.json")
	_, err = blsLockPubkeys(cfg, lock)
	require.ErrorContains(t, err, "--bls-lock-file")
}

// TestCreateRegistrationConsolidations writes the consolidation entries of charon create registration without any key
// share, and refuses a source outside the cluster.
func TestCreateRegistrationConsolidations(t *testing.T) {
	f := newFakeBatch(t, 1)

	_, err := parseConsolidations([]string{f.bls[0] + "=" + f.bls[0]})
	require.ErrorContains(t, err, "itself")

	_, err = parseConsolidations([]string{"0x01=0x02"})
	require.ErrorContains(t, err, "<source BLS key>=<target BLS key>")

	target := "0x" + strings.Repeat("ab", 48)

	cons, err := parseConsolidations([]string{f.bls[0] + "=" + target})
	require.NoError(t, err)

	cfg := f.config(t, 0)
	cfg.Consolidations = cons
	require.NoError(t, runCreateRegistration(t.Context(), cfg))

	files, err := filepath.Glob(filepath.Join(cfg.OutputDir, "pq_registrations", "*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)

	b, err := os.ReadFile(files[0])
	require.NoError(t, err)

	var entries []regEntry
	require.NoError(t, json.Unmarshal(b, &entries))
	require.Len(t, entries, 1)
	require.Equal(t, target, entries[0].TargetPubkey)
	require.Empty(t, entries[0].Signature)
	require.Equal(t, f.lock(t).ChainID, entries[0].ChainID)

	cfg.OutputDir = t.TempDir()
	cfg.Consolidations, err = parseConsolidations([]string{"0x" + strings.Repeat("cd", 48) + "=" + target})
	require.NoError(t, err)
	require.ErrorContains(t, runCreateRegistration(t.Context(), cfg), "not a validator of the cluster")
}

// TestOneOffLockNetwork reads the lock's chain from its network, and a custom test network from the testnet flags.
func TestOneOffLockNetwork(t *testing.T) {
	f := newFakeBatch(t, 1)

	lock := f.lock(t)
	id, err := eth2util.ForkVersionToChainID(lock.Definition.ForkVersion)
	require.NoError(t, err)
	require.Equal(t, id, lock.ChainID)
	require.NotEmpty(t, lock.NetworkName)

	// The testnet flags register a network that charon does not know, as the lock on it needs.
	testnet := eth2util.Network{
		ChainID: 0x1b9d0001, Name: "oneoff-custom", GenesisForkVersionHex: "0x9b9d0001",
		GenesisTimestamp: 1_700_000_000, SlotDuration: 12,
	}

	_, err = eth2util.ForkVersionToChainID([]byte{0x9b, 0x9d, 0x00, 0x01})
	require.Error(t, err)

	path := filepath.Join(t.TempDir(), "cluster-lock.json")
	cfg := pqDepositConfig{LockFile: path, Testnet: testnet}
	_, err = loadOneOffLock(cfg)
	require.ErrorContains(t, err, "--lock-file") // Registered, but no lock yet.

	v1, keys, _ := cluster.NewForT(t, 1, 3, 4, 7, rand.New(rand.NewSource(7)))
	def := pq.V2DefinitionForT(t, v1.Definition, 4, false)
	def.ForkVersion = []byte{0x9b, 0x9d, 0x00, 0x01}
	def, err = def.SetDefinitionHashes()
	require.NoError(t, err)
	pq.WriteLockForT(t, path, pq.NewLockForT(t, def, keys, testLockValidators()))

	got, err := loadOneOffLock(cfg)
	require.NoError(t, err)
	require.Equal(t, testnet.ChainID, got.ChainID)
	require.Equal(t, testnet.Name, got.NetworkName)

	cfg = f.config(t, 0)
	cfg.LockFile = filepath.Join(t.TempDir(), "missing.json")
	_, err = loadOneOffLock(cfg)
	require.ErrorContains(t, err, "--lock-file")
}

func testLockValidators() []pq.LockValidator {
	return []pq.LockValidator{{
		XMSSPubKey:  "0x" + strings.Repeat("a0", 40),
		VRFRoot:     "0x" + strings.Repeat("50", 40),
		CacheSHA256: "0x" + strings.Repeat("01", 32),
		CacheRoot:   "0x" + strings.Repeat("02", 32),
		CacheSize:   5,
	}}
}

func zeros(n int) string {
	return strings.Repeat("0", n)
}
