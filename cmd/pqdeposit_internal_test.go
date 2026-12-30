// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// pqDepVectorDir holds the 3-of-4 tlxmss ERC vector key (see testdata/pqregistration/README.md).
const pqDepVectorDir = "testdata/pqregistration"

// pqDepFixture is the vector key laid out as charon alpha pq dkg writes it, at each of the four operators:
// <root>/op<i>/pq/cluster-lock.json and <root>/op<i>/pq/validator_0/{keystore.json,keystore.txt,cache.ssz}.
type pqDepFixture struct {
	root string
}

// pqDepChainID is the chain id of ethstaker-deposit-cli's tests, on a fork version charon does not know.
const pqDepChainID = 31337

var pqDepForkVersion = []byte{0x10, 0x00, 0x00, 0x38}

// pqDepWithdrawal is the lock's withdrawal address of the vector validator, and pqDepContract a stand-in EIP-8394
// contract address.
const (
	pqDepWithdrawal = "0x000000000000000000000000000000000000dEaD"
	pqDepContract   = "0x0000000000000000000000000000000000008394"
)

func newPQDepFixture(t *testing.T) pqDepFixture {
	t.Helper()

	v1, keys, _ := cluster.NewForT(t, 1, 3, 4, 7, rand.New(rand.NewSource(7)))
	def := v1.Definition
	def.ForkVersion = pqDepForkVersion
	def.ValidatorAddresses[0].WithdrawalAddress = pqDepWithdrawal

	var ks struct {
		Pubkey    string           `json:"pubkey"`
		Threshold int              `json:"threshold"`
		Operators int              `json:"operators"`
		Leaves    []dvlayout.Range `json:"leaves"`
		VRF       struct {
			Root  string `json:"root"`
			Slots struct {
				Last uint32 `json:"last"`
			} `json:"slots"`
		} `json:"vrf"`
		Cache struct {
			SHA256       string `json:"sha256"`
			HashTreeRoot string `json:"hash_tree_root"`
		} `json:"cache"`
	}

	b, err := os.ReadFile(filepath.Join(pqDepVectorDir, "keystore-0-pbkdf2.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &ks))

	lock := pq.NewLockForT(t, def, keys, []pq.LockValidator{{
		Scheme:      "leanxmss-threshold-prawns-v0",
		Threshold:   ks.Threshold,
		Operators:   ks.Operators,
		XMSSPubKey:  "0x" + ks.Pubkey,
		VRFRoot:     "0x" + ks.VRF.Root,
		VRFSlots:    ks.VRF.Slots.Last + 1,
		Leaves:      ks.Leaves,
		CacheSHA256: "0x" + ks.Cache.SHA256,
		CacheRoot:   "0x" + ks.Cache.HashTreeRoot,
	}})

	f := pqDepFixture{root: t.TempDir()}

	pass, err := os.ReadFile(filepath.Join(pqDepVectorDir, "password.txt"))
	require.NoError(t, err)

	cache, err := os.ReadFile(filepath.Join(pqDepVectorDir, "cache.ssz"))
	require.NoError(t, err)

	for op := range 4 {
		dir := f.valDir(op)
		require.NoError(t, os.MkdirAll(dir, 0o700))
		pq.WriteLockForT(t, f.lockPath(op), lock)

		ksb, err := os.ReadFile(filepath.Join(pqDepVectorDir, "keystore-"+strconv.Itoa(op)+"-pbkdf2.json"))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "keystore.json"), ksb, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "keystore.txt"), pass, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cache.ssz"), cache, 0o600))
	}

	return f
}

func (f pqDepFixture) lockPath(op int) string {
	return filepath.Join(f.root, "op"+strconv.Itoa(op), "pq", "cluster-lock.json")
}

func (f pqDepFixture) valDir(op int) string {
	return filepath.Join(f.root, "op"+strconv.Itoa(op), "pq", "validator_0")
}

func (f pqDepFixture) keystore(op int) string {
	return filepath.Join(f.valDir(op), "keystore.json")
}

func (f pqDepFixture) records(op int) string {
	return filepath.Join(f.valDir(op), oneOffRecordsDir, strconv.Itoa(op))
}

// config returns a config at operator op's files for a deposit binding to the lock's withdrawal address.
func (f pqDepFixture) config(t *testing.T, op int) pqDepositConfig {
	t.Helper()

	return pqDepositConfig{
		LockFile:        f.lockPath(op),
		Keystores:       []string{f.keystore(op)},
		Message:         regKindDeposit,
		EnableDormant:   true,
		CredsPrefix:     "0x02",
		DepositContract: pqDepContract,
		AmountETH:       32,
		SweepETH:        2048,
		ChainID:         pqDepChainID,
		NetworkName:     "devnet",
		OutputDir:       t.TempDir(),
		PartialsDir:     t.TempDir(),
		now:             func() time.Time { return time.Unix(1_765_000_000, 0) },
	}
}

func (f pqDepFixture) lock(t *testing.T) oneOffLock {
	t.Helper()

	lock, err := loadOneOffLock(f.config(t, 0))
	require.NoError(t, err)

	return lock
}

// TestOneOffRequestChecks checks a request against the lock, entry by entry, without tlxmss.
func TestOneOffRequestChecks(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)
	lock := f.lock(t)
	cfg := f.config(t, 0)

	req, err := oneOffRequestFromFlags(cfg, lock, []int{0})
	require.NoError(t, err)
	require.Len(t, req.Entries, 1)
	require.Equal(t, dvlayout.DepositBindingLeaf, req.Entries[0].Leaf)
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
		"another lock":  {func(r *oneOffRequest) { r.LockHash = "0x" + "00" + r.LockHash[4:] }, "another lock"},
		"another chain": {func(r *oneOffRequest) { r.ForkVersion = "0x00000000" }, "another chain"},
		"chain id":      {func(r *oneOffRequest) { r.ChainID = 1 }, "chain id"},
		"re-bind leaf":  {func(r *oneOffRequest) { r.Entries[0].Leaf = dvlayout.FirstSpareLeaf }, "re-bind is not supported"},
		"exit leaf":     {func(r *oneOffRequest) { r.Entries[0].Leaf = dvlayout.ExitLeaf }, "leaf 1 only"},
		"signing root":  {func(r *oneOffRequest) { r.Entries[0].DepositContract = "0x" + zeros(38) + "01" }, "signing root differs"},
		"no contract":   {func(r *oneOffRequest) { r.Entries[0].DepositContract = "0x" + zeros(40) }, "contract address"},
		"sweep":         {func(r *oneOffRequest) { s := uint64(7); r.Entries[0].SweepThreshold = &s }, "sweep threshold"},
		"no amount":     {func(r *oneOffRequest) { r.Entries[0].AmountGwei = 0 }, "amount_gwei"},
		"zero address":  {func(r *oneOffRequest) { r.Entries[0].WithdrawalCredentials = "0x02" + zeros(62) }, "zero address"},
		"other address": {func(r *oneOffRequest) {
			r.Entries[0].WithdrawalCredentials = "0x02" + zeros(22) + "000000000000000000000000000000000000beef"
		}, "unsafe-change-withdrawal-credentials"},
		"credentials": {func(r *oneOffRequest) {
			r.Entries[0].WithdrawalCredentials = "0x00" + r.Entries[0].WithdrawalCredentials[4:]
		}, "prefix"},
		"quorum size":     {func(r *oneOffRequest) { r.Entries[0].Quorums = [][]int{{0, 1}} }, "threshold"},
		"quorum order":    {func(r *oneOffRequest) { r.Entries[0].Quorums = [][]int{{1, 0, 2}} }, "ascending"},
		"quorum operator": {func(r *oneOffRequest) { r.Entries[0].Quorums = [][]int{{0, 1, 4}} }, "of the key"},
		"quorum repeats":  {func(r *oneOffRequest) { r.Entries[0].Quorums = [][]int{{0, 1, 2}, {0, 1, 2}} }, "repeats"},
		"no quorums":      {func(r *oneOffRequest) { r.Entries[0].Quorums = nil }, "without quorums"},
		"unknown key":     {func(r *oneOffRequest) { r.Entries[0].XMSSPubkey = "0x" + zeros(80) }, "not in the PQ lock"},
		"vrf root":        {func(r *oneOffRequest) { r.Entries[0].VRFRoot = "0x" + zeros(80) }, "VRF root"},
		"twice":           {func(r *oneOffRequest) { r.Entries = append(r.Entries, r.Entries[0]) }, "twice"},
		"message type":    {func(r *oneOffRequest) { r.Entries[0].MessageType = "exit" }, "unknown message_type"},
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

	// A registration signs at leaf 0 and needs the BLS keys.
	cfg.Message = regKindRegistration
	_, err = oneOffRequestFromFlags(cfg, lock, []int{0})
	require.ErrorContains(t, err, "needs the BLS keys")

	cfg.BLSPubkeys = []string{regVectorBLSHex}
	req, err = oneOffRequestFromFlags(cfg, lock, []int{0})
	require.NoError(t, err)
	require.Equal(t, dvlayout.PoPLeaf, req.Entries[0].Leaf)

	cfg.SweepETH = 7
	_, err = oneOffRequestFromFlags(cfg, lock, []int{0})
	require.ErrorContains(t, err, "sweep threshold")

	// Never a placeholder binding.
	cfg = f.config(t, 0)
	cfg.WithdrawalAddrs = []string{"0x0000000000000000000000000000000000000000"}
	cfg.ChangeCreds = true
	lock, err = loadOneOffLock(cfg)
	require.NoError(t, err)
	_, err = oneOffRequestFromFlags(cfg, lock, []int{0})
	require.ErrorContains(t, err, "zero address")

	// The credentials come from the lock; another address needs the override, at every signer.
	cfg = f.config(t, 0)
	cfg.WithdrawalAddrs = []string{"0x000000000000000000000000000000000000bEEF"}
	lock = f.lock(t)
	_, err = oneOffRequestFromFlags(cfg, lock, []int{0})
	require.ErrorContains(t, err, "--unsafe-change-withdrawal-credentials")

	cfg.ChangeCreds = true
	changed, err := loadOneOffLock(cfg)
	require.NoError(t, err)
	req, err = oneOffRequestFromFlags(cfg, changed, []int{0})
	require.NoError(t, err)
	_, err = checkOneOffRequest(req, lock, false)
	require.ErrorContains(t, err, "--unsafe-change-withdrawal-credentials", "a signer without the override refuses it")

	cfg = f.config(t, 0)
	cfg.DepositContract = ""
	_, err = oneOffRequestFromFlags(cfg, lock, []int{0})
	require.ErrorContains(t, err, "--deposit-contract")

	// Only the pinned leanXMSS format signs.
	cfg = f.config(t, 0)
	cfg.Format = "leanvm-0.24"
	_, err = loadOneOffLock(cfg)
	require.ErrorContains(t, err, "no longer supported")
}

// TestCreateRegistrationConsolidations writes the consolidation entries of charon create registration without any key
// share, and refuses a source outside the cluster.
func TestCreateRegistrationConsolidations(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)

	_, err := parseConsolidations([]string{regVectorBLSHex + "=" + regVectorBLSHex})
	require.ErrorContains(t, err, "itself")

	_, err = parseConsolidations([]string{"0x01=0x02"})
	require.ErrorContains(t, err, "<source BLS key>=<target BLS key>")

	target := "0x" + strings.Repeat("ab", 48)

	cons, err := parseConsolidations([]string{regVectorBLSHex + "=" + target})
	require.NoError(t, err)

	cfg := f.config(t, 0)
	cfg.BLSPubkeys = []string{regVectorBLSHex}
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
	require.Equal(t, uint64(pqDepChainID), entries[0].ChainID)

	cfg.OutputDir = t.TempDir()
	cfg.Consolidations, err = parseConsolidations([]string{"0x" + strings.Repeat("cd", 48) + "=" + target})
	require.NoError(t, err)
	require.ErrorContains(t, runCreateRegistration(t.Context(), cfg), "not a validator of the cluster")
}

// TestOneOffLockChain needs the chain of a lock charon does not know from the flags.
func TestOneOffLockChain(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)

	cfg := f.config(t, 0)
	cfg.ChainID = 0
	_, err := loadOneOffLock(cfg)
	require.ErrorContains(t, err, "--chain-id and --network-name")

	cfg = f.config(t, 0)
	cfg.LockFile = filepath.Join(t.TempDir(), "missing.json")
	_, err = loadOneOffLock(cfg)
	require.Error(t, err)
}

// TestOneOffSignNeedsMode refuses a sign without a request outside the all-local mode, and the ceremony is a stub.
func TestOneOffSignNeedsMode(t *testing.T) {
	err := runPQDepositSign(t.Context(), pqDepositConfig{})
	require.ErrorContains(t, err, "sign needs --request")

	err = runPQDepositSign(t.Context(), pqDepositConfig{Ceremony: true})
	require.ErrorContains(t, err, "not implemented yet")
}

const regVectorBLSHex = "0x739e40c752e9f0dcf5771f5725dc63db87b606c4de2a37459c06555419eef17720e5722c178002f0ae7b22a8afe8389f"

func zeros(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = '0'
	}

	return string(b)
}

// TestOneOffDormant refuses a deposit binding (leaf 1, dormant at consensus-specs v1.7.3) without
// --enable-dormant-one-offs, before anything is signed or written.
func TestOneOffDormant(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)

	cfg := f.config(t, 0)
	cfg.Offline = true
	cfg.EnableDormant = false
	cfg.Keystores = []string{f.keystore(0), f.keystore(1), f.keystore(2)}

	err := runPQDepositSign(t.Context(), cfg.withResult())
	require.ErrorIs(t, err, dvlayout.ErrDormantOneOff)
	require.ErrorContains(t, err, "--enable-dormant-one-offs")
	require.Equal(t, exitUsage, ExitCode(err))
	require.NoDirExists(t, f.records(0))

	cfg.RequestFile = filepath.Join(t.TempDir(), "request.json")
	err = runPQDepositPrepare(t.Context(), cfg.withResult())
	require.ErrorIs(t, err, dvlayout.ErrDormantOneOff)
	require.NoFileExists(t, cfg.RequestFile)
}
