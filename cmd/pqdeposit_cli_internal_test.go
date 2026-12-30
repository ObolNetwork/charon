// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// The batch, --json, exit code and file-flow tests of the one-off commands run through the CLI, without tlxmss: a fake
// backend stands in for the threshold signer and combiner. The combiner verifies every share it combines, so a
// partial of another message, quorum or operator fails as tlxmss would.

// fakeShare is the fake round-2 share of an operator.
func fakeShare(xmss [pqdv.PublicKeySize]byte, op int, msg [pqdv.RootSize]byte, quorum []int) []byte {
	sum := sha256.Sum256(fmt.Appendf(nil, "r2/%x/%d/%x/%v", xmss, op, msg, quorum))
	return sum[:]
}

type fakeSigner struct{ s oneOffShare }

func (f fakeSigner) Round1(leaf uint32, _ []int, ctxt [32]byte) ([pqdv.ShareSize]byte, error) {
	sum := sha256.Sum256(fmt.Appendf(nil, "r1/%x/%d/%d", ctxt, f.s.Index, leaf))
	return [pqdv.ShareSize]byte(sum[:pqdv.ShareSize]), nil
}

func (f fakeSigner) Round2(_ uint32, msg [pqdv.RootSize]byte, quorum []int, _ [pqdv.ShareSize]byte, _ []byte) ([]byte, error) {
	return fakeShare(f.s.XMSS, f.s.Index, msg, quorum), nil
}

func (fakeSigner) Close() {}

type fakeCombiner struct{ pin pqdv.Pin }

func (fakeCombiner) Proof(uint32) ([]byte, error) { return []byte{0xc0, 0xff, 0xee}, nil }

func (fakeCombiner) CheckRho(uint32, [pqdv.ShareSize]byte) error { return nil }

func (fakeCombiner) CombineRound1(_ uint32, _ []int, shares [][pqdv.ShareSize]byte) ([pqdv.ShareSize]byte, error) {
	var rho [pqdv.ShareSize]byte
	for _, s := range shares {
		for i := range rho {
			rho[i] ^= s[i]
		}
	}

	return rho, nil
}

func (f fakeCombiner) CombineRound2(leaf uint32, msg [pqdv.RootSize]byte, quorum []int, _ [pqdv.ShareSize]byte, shares [][]byte) ([]byte, error) {
	for i, op := range quorum {
		if string(shares[i]) != string(fakeShare(f.pin.PublicKey, op, msg, quorum)) {
			return nil, errors.New("fake signature does not verify", z.Int("operator", op))
		}
	}

	sig := make([]byte, pqreg.SignatureSize)
	binary.BigEndian.PutUint32(sig, leaf)
	copy(sig[4:], msg[:])

	return sig, nil
}

func (fakeCombiner) Close() {}

// fakeOneOffBackend opens fake signers; a provisioning open writes the header of a tlxmss one-off record.
var fakeOneOffBackend = oneOffBackend{
	openSigner: func(s oneOffShare, provision bool) (oneOffSigner, error) {
		if provision {
			rec := make([]byte, guardRecordSize)
			copy(rec, guardMagic)
			copy(rec[guardPubkeyAt:], s.XMSS[:])
			binary.LittleEndian.PutUint32(rec[guardOperatorAt:], uint32(s.Index))

			if err := os.MkdirAll(s.Records, 0o700); err != nil {
				return nil, errors.Wrap(err, "make records dir")
			}

			if err := os.WriteFile(filepath.Join(s.Records, oneOffRecordFile), rec, 0o600); err != nil {
				return nil, errors.Wrap(err, "write record")
			}
		}

		return fakeSigner{s: s}, nil
	},
	openCombiner: func(pin pqdv.Pin, _ string) (oneOffCombiner, error) { return fakeCombiner{pin: pin}, nil },
	recordsHeld:  func(string) (bool, error) { return false, nil },
}

// useFakeOneOffBackend swaps the build's backend for the fake one for the test. Tests using it are not parallel.
func useFakeOneOffBackend(t *testing.T) {
	t.Helper()

	prev := defaultOneOffBackend
	defaultOneOffBackend = fakeOneOffBackend

	t.Cleanup(func() { defaultOneOffBackend = prev })
}

// fakeBatch is a 3-of-4 cluster of n fake keys laid out as charon alpha pq dkg writes it, at each operator:
// <root>/op<i>/pq/cluster-lock.json and <root>/op<i>/pq/validator_<v>/{keystore.json,keystore.txt,cache.ssz}.
type fakeBatch struct {
	root string
	n    int
	keys []string
}

func newFakeBatch(t *testing.T, n int) fakeBatch {
	t.Helper()

	return newFakeBatchAddr(t, n, pqDepWithdrawal)
}

// newFakeBatchAddr is newFakeBatch with the lock's withdrawal address of every validator.
func newFakeBatchAddr(t *testing.T, n int, withdrawal string) fakeBatch {
	t.Helper()

	v1, keys, _ := cluster.NewForT(t, n, 3, 4, 7, rand.New(rand.NewSource(7)))
	def := v1.Definition
	def.ForkVersion = pqDepForkVersion

	f := fakeBatch{root: t.TempDir(), n: n}

	var vals []pq.LockValidator

	for v := range n {
		def.ValidatorAddresses[v].WithdrawalAddress = withdrawal

		key := "0x" + strings.Repeat(fmt.Sprintf("%02x", 0xa0+v), pqdv.PublicKeySize)
		f.keys = append(f.keys, key)

		vals = append(vals, pq.LockValidator{
			Scheme:      "leanxmss-threshold-prawns-v0",
			Threshold:   3,
			Operators:   4,
			XMSSPubKey:  key,
			VRFRoot:     "0x" + strings.Repeat("5"+strconv.Itoa(v), pqreg.VRFRootSize),
			VRFSlots:    16,
			Leaves:      []dvlayout.Range{{First: 0, Last: 1023}},
			CacheSHA256: "0x" + strings.Repeat("01", 32),
			CacheRoot:   "0x" + strings.Repeat("02", 32),
		})
	}

	lock := pq.NewLockForT(t, def, keys, vals)

	for op := range 4 {
		require.NoError(t, os.MkdirAll(filepath.Dir(f.lockPath(op)), 0o700))
		pq.WriteLockForT(t, f.lockPath(op), lock)

		for v := range n {
			dir := f.valDir(op, v)
			require.NoError(t, os.MkdirAll(dir, 0o700))

			ks, err := json.Marshal(map[string]any{"pubkey": strings.TrimPrefix(f.keys[v], "0x"), "index": op})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "keystore.json"), ks, 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "keystore.txt"), []byte("pass\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "cache.ssz"), []byte("cache"), 0o600))
		}
	}

	return f
}

func (f fakeBatch) lockPath(op int) string {
	return filepath.Join(f.root, "op"+strconv.Itoa(op), "pq", "cluster-lock.json")
}

func (f fakeBatch) valDir(op, v int) string {
	return filepath.Join(f.root, "op"+strconv.Itoa(op), "pq", "validator_"+strconv.Itoa(v))
}

func (f fakeBatch) keystore(op, v int) string { return filepath.Join(f.valDir(op, v), "keystore.json") }

// keystores returns the keystores of operator op for every validator.
func (f fakeBatch) keystores(op int) string {
	var out []string
	for v := range f.n {
		out = append(out, f.keystore(op, v))
	}

	return strings.Join(out, ",")
}

// rhoFile writes a --rho-file with a value for the deposit leaf of every validator (the fake combiner accepts any).
func (f fakeBatch) rhoFile(t *testing.T) string {
	t.Helper()

	rhos := make(map[string]map[string]string)
	for _, k := range f.keys {
		rhos[k] = map[string]string{strconv.Itoa(int(dvlayout.DepositBindingLeaf)): "0x" + strings.Repeat("33", pqdv.ShareSize)}
	}

	b, err := json.Marshal(rhos)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "one_off_rho.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))

	return path
}

// depositArgs are the common flags of operator op's deposit commands.
func (f fakeBatch) depositArgs(op int, cmd string, extra ...string) []string {
	args := []string{
		"alpha", "pq", "deposit", cmd, "--json", "--lock-file", f.lockPath(op),
		"--chain-id", strconv.Itoa(pqDepChainID), "--network-name", "devnet", "--enable-dormant-one-offs",
	}

	return append(args, extra...)
}

func (fakeBatch) messageArgs() []string {
	return []string{"--deposit-contract", pqDepContract, "--sweep-threshold", "2048", "--withdrawal-credentials-prefix", "0x02"}
}

func readDepositEntries(t *testing.T, res cliResult) []depositEntry {
	t.Helper()

	var path string

	for _, f := range res.Files {
		if f.Kind == "deposit_data" {
			require.Empty(t, path, "one output file per run")
			path = f.Path
		}
	}

	require.NotEmpty(t, path)

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	var entries []depositEntry
	require.NoError(t, json.Unmarshal(b, &entries))

	return entries
}

// TestOneOffBatchLocalCLI signs a batch with all shares on one machine: a key with too few local shares fails alone
// (exit 3), the others land in one file.
func TestOneOffBatchLocalCLI(t *testing.T) {
	skipOneOffV2(t)

	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 3)
	out := t.TempDir()

	// Validator 2 has two local shares only.
	keys := []string{f.keystores(0), f.keystores(1), f.keystore(2, 0), f.keystore(2, 1)}
	args := append(f.depositArgs(0, "sign", "--offline", "--unsafe-risk-key-leakage", "--output-dir", out,
		"--validator-private-keys", strings.Join(keys, ",")), f.messageArgs()...)

	stdout, code, err := runCLI(t, args...)
	require.Error(t, err)
	require.Equal(t, exitPartial, code)

	res := decodeCLIResult(t, stdout)
	require.Equal(t, "partial", res.Status)
	require.Equal(t, "charon alpha pq deposit sign", res.Command)
	require.Equal(t, uint64(pqDepChainID), res.ChainID)
	require.NotEmpty(t, res.LockHash)
	require.Len(t, res.Entries, 3)

	for v, e := range res.Entries {
		require.Equal(t, v, *e.Index, "lock order")
		require.Equal(t, f.keys[v], e.XMSSPubkey)
		require.Equal(t, regKindDeposit, e.MessageType)
	}

	require.Equal(t, entryOK, res.Entries[0].Status)
	require.Equal(t, entryOK, res.Entries[1].Status)
	require.Equal(t, entryFailed, res.Entries[2].Status)
	require.Equal(t, codeInsufficientShares, res.Entries[2].Error.Code)
	require.Contains(t, res.Entries[2].Error.Message, "--validator-private-keys")

	entries := readDepositEntries(t, res)
	require.Len(t, entries, 2)
	require.Equal(t, f.keys[0], entries[0].Pubkey)
	require.Equal(t, f.keys[1], entries[1].Pubkey)

	// --validator-indices selects; the records made above now let the same binding sign again without the override.
	args = append(f.depositArgs(0, "sign", "--offline", "--output-dir", t.TempDir(), "--validator-indices", "1,0",
		"--validator-private-keys", strings.Join(keys, ",")), f.messageArgs()...)

	stdout, code, err = runCLI(t, args...)
	require.NoError(t, err)
	require.Equal(t, exitOK, code)

	res = decodeCLIResult(t, stdout)
	require.Equal(t, "ok", res.Status)
	require.Len(t, res.Entries, 2)
	require.Len(t, readDepositEntries(t, res), 2)

	// Another binding for validator 0 is a safety refusal: exit 2, nothing signed or written.
	sidecar := filepath.Join(f.valDir(0, 0), oneOffRecordsDir, "0", oneOffSidecarFile)
	before, err := os.ReadFile(sidecar)
	require.NoError(t, err)

	refusedOut := t.TempDir()
	args = append(f.depositArgs(0, "sign", "--offline", "--output-dir", refusedOut, "--validator-indices", "0,1",
		"--validator-private-keys", strings.Join(keys, ",")), "--deposit-contract", "0x0000000000000000000000000000000000008395",
		"--sweep-threshold", "2048", "--withdrawal-credentials-prefix", "0x02")

	stdout, code, err = runCLI(t, args...)
	require.Error(t, err)
	require.Equal(t, exitSafety, code)

	res = decodeCLIResult(t, stdout)
	require.Equal(t, "failed", res.Status)
	require.Equal(t, codeBindingConflict, res.Error.Code)
	require.Empty(t, res.Files)
	requireNoOutput(t, refusedOut)

	after, err := os.ReadFile(sidecar)
	require.NoError(t, err)
	require.Equal(t, before, after)

	// Validator 1's records are untouched too: the refusal came before any share signed.
	sc1, ok, err := readOneOffSidecar(filepath.Join(f.valDir(1, 1), oneOffRecordsDir, "1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Len(t, sc1.Signed, 1)
}

// TestOneOffBundlesCLI runs the file flow for a batch of three validators: one request bundle, one partial bundle per
// cold machine, combined in any order once 3 of 4 operators signed, with the missing operators reported before.
func TestOneOffBundlesCLI(t *testing.T) {
	skipOneOffV2(t)

	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 3)
	exchange := t.TempDir()
	request := filepath.Join(exchange, "request.json")

	stdout, code, err := runCLI(t, append(f.depositArgs(0, "prepare", "--request", request, "--rho-file", f.rhoFile(t)), f.messageArgs()...)...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res := decodeCLIResult(t, stdout)
	require.Len(t, res.Entries, 3)
	require.Equal(t, []cliFile{{Kind: "request", Path: request}}, res.Files)
	require.NotEmpty(t, res.RequestHash)

	var req oneOffRequest

	b, err := os.ReadFile(request)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &req))
	require.Equal(t, oneOffRequestVersion, req.Version)
	require.Equal(t, uint64(pqDepChainID), req.ChainID)
	require.Equal(t, res.LockHash, req.LockHash)
	require.Len(t, req.Entries, 3)

	// A rerun refuses to overwrite the request, naming the flag.
	stdout, code, _ = runCLI(t, append(f.depositArgs(0, "prepare", "--request", request, "--rho-file", f.rhoFile(t)), f.messageArgs()...)...)
	require.Equal(t, exitUsage, code)
	require.Equal(t, codeExists, decodeCLIResult(t, stdout).Error.Code)
	require.Contains(t, decodeCLIResult(t, stdout).Error.Message, "--request")

	// Without --enable-dormant-one-offs a signer refuses the deposit bindings of the request (leaf 1, dormant), and
	// writes nothing.
	noDormant := slices.DeleteFunc(f.depositArgs(3, "sign", "--offline", "--unsafe-risk-key-leakage", "--request", request,
		"--partials-dir", exchange, "--validator-private-keys", f.keystores(3)), func(a string) bool { return a == "--enable-dormant-one-offs" })
	stdout, code, err = runCLI(t, noDormant...)
	require.ErrorContains(t, err, "--enable-dormant-one-offs", stdout)
	require.Equal(t, exitUsage, code)

	written, err := os.ReadDir(exchange)
	require.NoError(t, err)
	require.Len(t, written, 1, "only the request")

	// Each cold machine signs every validator in one run and writes one bundle. Operator 1 never signs.
	partials := make(map[int]string)

	for _, op := range []int{3, 0, 2} {
		stdout, code, err := runCLI(t, f.depositArgs(op, "sign", "--offline", "--unsafe-risk-key-leakage", "--request", request,
			"--partials-dir", exchange, "--validator-private-keys", f.keystores(op))...)
		require.NoError(t, err, stdout)
		require.Equal(t, exitOK, code)

		res := decodeCLIResult(t, stdout)
		require.Len(t, res.Files, 1)
		require.Equal(t, "partial", res.Files[0].Kind)
		require.Len(t, res.Entries, 3)
		require.Equal(t, []int{op}, res.Entries[0].OperatorsSigned)

		var p oneOffPartial

		b, err := os.ReadFile(res.Files[0].Path)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, &p))
		require.Equal(t, oneOffPartialVersion, p.Version)
		require.Equal(t, req.LockHash, p.LockHash)
		require.Equal(t, uint64(pqDepChainID), p.ChainID)
		require.Equal(t, []int{op}, p.Operators)
		require.Len(t, p.Entries, 3)

		partials[op] = res.Files[0].Path
	}

	combineArgs := func(out string, ops ...int) []string {
		var paths []string
		for _, op := range ops {
			paths = append(paths, partials[op])
		}

		return f.depositArgs(1, "combine", "--request", request, "--output-dir", out, "--partials", strings.Join(paths, ","))
	}

	// Two bundles: every entry reports the operators that signed and those missing; nothing is written.
	out := t.TempDir()
	stdout, code, err = runCLI(t, combineArgs(out, 2, 0)...)
	require.Error(t, err)
	require.Equal(t, exitPartial, code)

	res = decodeCLIResult(t, stdout)
	require.Len(t, res.Entries, 3)

	for _, e := range res.Entries {
		require.Equal(t, entryFailed, e.Status)
		require.Equal(t, codeMissingOperators, e.Error.Code)
		require.Equal(t, []int{0, 2}, e.OperatorsSigned)
		require.Equal(t, []int{1, 3}, e.OperatorsMissing)
	}

	requireNoOutput(t, out)

	// Three bundles in any order give the same file.
	var first []byte

	for _, order := range [][]int{{3, 0, 2}, {2, 3, 0}, {0, 2, 3}} {
		out := t.TempDir()
		stdout, code, err := runCLI(t, combineArgs(out, order...)...)
		require.NoError(t, err, stdout)
		require.Equal(t, exitOK, code)

		res := decodeCLIResult(t, stdout)
		require.Len(t, res.Entries, 3)

		for _, e := range res.Entries {
			require.Equal(t, entryOK, e.Status)
			require.Equal(t, []int{0, 2, 3}, e.OperatorsSigned)
		}

		require.Len(t, readDepositEntries(t, res), 3)

		b, err := os.ReadFile(res.Files[0].Path)
		require.NoError(t, err)

		if first == nil {
			first = b
		}

		require.Equal(t, first, b)
	}

	// A bundle of another request is rejected and reported; the rest still combines.
	var p oneOffPartial

	b, err = os.ReadFile(partials[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &p))
	p.RequestHash = "0x" + strings.Repeat("00", 32)
	b, err = json.Marshal(p)
	require.NoError(t, err)

	stale := filepath.Join(t.TempDir(), "partial-stale.json")
	require.NoError(t, os.WriteFile(stale, b, 0o600))

	stdout, code, err = runCLI(t, f.depositArgs(1, "combine", "--request", request, "--output-dir", t.TempDir(),
		"--partials", strings.Join([]string{stale, partials[0], partials[2], partials[3]}, ","))...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res = decodeCLIResult(t, stdout)
	require.Len(t, res.Rejected, 1)
	require.Equal(t, stale, res.Rejected[0].Path)
	require.Equal(t, codeRequestMismatch, res.Rejected[0].Error.Code)

	// A tampered bundle (another operator's shares) fails that entry's combine only.
	require.NoError(t, json.Unmarshal(b, &p))
	b, err = os.ReadFile(partials[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &p))

	for i := range p.Entries[1].Blocks {
		p.Entries[1].Blocks[i].Shares = p.Entries[0].Blocks[i].Shares
	}

	b, err = json.Marshal(p)
	require.NoError(t, err)

	tampered := filepath.Join(t.TempDir(), "partial-0.json")
	require.NoError(t, os.WriteFile(tampered, b, 0o600))

	stdout, code, _ = runCLI(t, f.depositArgs(1, "combine", "--request", request, "--output-dir", t.TempDir(),
		"--partials", strings.Join([]string{tampered, partials[2], partials[3]}, ","))...)
	require.Equal(t, exitPartial, code)

	res = decodeCLIResult(t, stdout)
	require.Equal(t, entryOK, res.Entries[0].Status)
	require.Equal(t, codeCombineFailed, res.Entries[1].Error.Code)
	require.Equal(t, entryOK, res.Entries[2].Status)
	require.Len(t, readDepositEntries(t, res), 2)

	// A signer refuses to overwrite its bundle, before signing.
	stdout, code, _ = runCLI(t, f.depositArgs(3, "sign", "--offline", "--request", request, "--partials-dir", exchange,
		"--validator-private-keys", f.keystores(3))...)
	require.Equal(t, exitUsage, code)
	require.Contains(t, decodeCLIResult(t, stdout).Error.Message, "--partials-dir")
}

// TestOneOffNoPromptsCLI checks that missing inputs fail at once with an error naming the flag, and never read stdin.
func TestOneOffNoPromptsCLI(t *testing.T) {
	skipOneOffV2(t)

	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 1)
	require.NoError(t, os.Remove(filepath.Join(f.valDir(0, 0), "keystore.txt")))

	for _, tc := range []struct {
		args []string
		flag string
	}{
		{append(f.depositArgs(0, "sign", "--offline", "--validator-private-keys", f.keystore(0, 0)), f.messageArgs()...), "--keystore-password-file"},
		{f.depositArgs(0, "sign", "--offline", "--validator-private-keys", f.keystore(1, 0)), "--deposit-contract"},
		{append(f.depositArgs(0, "sign", "--offline", "--publish-address", "https://example.com"), f.messageArgs()...), "--publish-address"},
		{append(f.depositArgs(0, "sign", "--offline", "--ceremony"), f.messageArgs()...), "--ceremony"},
		{append(f.depositArgs(0, "sign"), f.messageArgs()...), "--request"},
		{f.depositArgs(0, "combine", "--request", filepath.Join(t.TempDir(), "missing.json")), "--request"},
		{append(f.depositArgs(0, "prepare", "--validator-indices", "5"), f.messageArgs()...), "--validator-indices"},
		{[]string{"alpha", "pq", "deposit", "sign", "--enable-dormant-one-offs", "--offline", "--json", "--lock-file", filepath.Join(t.TempDir(), "none.json")}, "--lock-file"},
	} {
		done := make(chan struct{})

		var (
			stdout string
			code   int
		)

		go func() {
			defer close(done)

			stdout, code, _ = runCLI(t, tc.args...)
		}()

		select {
		case <-done:
		case <-time.After(30 * time.Second):
			require.Fail(t, "the command hangs", tc.args)
		}

		require.Equal(t, exitUsage, code, tc.args)

		res := decodeCLIResult(t, stdout)
		require.Equal(t, "failed", res.Status)
		require.Contains(t, res.Error.Message, tc.flag, tc.args)
	}
}

// fakeOneOffAPI stores posted partials by lock and request hash.
type fakeOneOffAPI struct {
	mu       sync.Mutex
	partials map[string][]oneOffPartial
}

func (a *fakeOneOffAPI) PostOneOffPartial(_ context.Context, lockHash string, p oneOffPartial) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.partials == nil {
		a.partials = make(map[string][]oneOffPartial)
	}

	a.partials[lockHash+p.RequestHash] = append(a.partials[lockHash+p.RequestHash], p)

	return nil
}

func (a *fakeOneOffAPI) GetOneOffPartials(_ context.Context, lockHash, requestHash string) ([]oneOffPartial, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.partials[lockHash+requestHash], nil
}

func requireNoOutput(t *testing.T, dir string) {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(dir, "*", "*"))
	require.NoError(t, err)
	require.Empty(t, files)
}

// blockingOneOffAPI blocks until its context ends.
type blockingOneOffAPI struct{}

func (blockingOneOffAPI) PostOneOffPartial(ctx context.Context, _ string, _ oneOffPartial) error {
	<-ctx.Done()
	return ctx.Err()
}

func (blockingOneOffAPI) GetOneOffPartials(ctx context.Context, _, _ string) ([]oneOffPartial, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestOneOffAPIErrors exits 4 on an API error or timeout, and the API transport round trip works through the fake.
func TestOneOffAPIErrors(t *testing.T) {
	skipOneOffV2(t)

	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 2)
	request := filepath.Join(t.TempDir(), "request.json")

	_, code, err := runCLI(t, append(f.depositArgs(0, "prepare", "--request", request, "--rho-file", f.rhoFile(t)), f.messageArgs()...)...)
	require.NoError(t, err)
	require.Equal(t, exitOK, code)

	cfg := func(op int) pqDepositConfig {
		return pqDepositConfig{
			LockFile: f.lockPath(op), ChainID: pqDepChainID, NetworkName: "devnet", RequestFile: request,
			Keystores: strings.Split(f.keystores(op), ","), Unsafe: true, OutputDir: t.TempDir(),
			PublishTimeout: 50 * time.Millisecond, EnableDormant: true,
		}
	}

	// A timeout: the call returns after --publish-timeout with exit 4.
	fetch := cfg(0)
	fetch.newAPI = func(string, time.Duration) (pqOneOffAPI, error) { return blockingOneOffAPI{}, nil }

	start := time.Now()
	err = runPQDepositFetch(t.Context(), fetch)
	require.Equal(t, exitNetwork, ExitCode(err))
	require.Less(t, time.Since(start), 10*time.Second)

	sign := cfg(1)
	sign.newAPI = fetch.newAPI
	require.Equal(t, exitNetwork, ExitCode(runPQDepositSign(t.Context(), sign)))

	// The Obol API has no PQ endpoints yet: exit 4.
	fetch.newAPI = nil
	require.Equal(t, exitNetwork, ExitCode(runPQDepositFetch(t.Context(), fetch)))

	// Through the fake API: 3 of 4 operators post, anyone fetches.
	api := new(fakeOneOffAPI)

	for _, op := range []int{2, 0, 3} {
		c := cfg(op)
		c.newAPI = func(string, time.Duration) (pqOneOffAPI, error) { return api, nil }
		require.NoError(t, runPQDepositSign(t.Context(), c))
	}

	fetch = cfg(1)
	fetch.newAPI = func(string, time.Duration) (pqOneOffAPI, error) { return api, nil }
	fetch.result = newCLIResult("")
	require.NoError(t, runPQDepositFetch(t.Context(), fetch))
	require.Len(t, fetch.result.Entries, 2)
	require.Len(t, fetch.result.Files, 1)
}

// TestCreateRegistrationBatchCLI registers the selected validators in one run and one file.
func TestCreateRegistrationBatchCLI(t *testing.T) {
	skipOneOffV2(t)

	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 3)

	var bls []string
	for v := range 3 {
		bls = append(bls, "0x"+strings.Repeat(fmt.Sprintf("%02x", 0xb0+v), pqreg.BLSPubkeySize))
	}

	keys := []string{f.keystores(0), f.keystores(1), f.keystores(2)}

	stdout, code, err := runCLI(t, "create", "registration", "--json", "--lock-file", f.lockPath(0), "--chain-id", strconv.Itoa(pqDepChainID),
		"--network-name", "devnet", "--bls-public-keys", strings.Join(bls, ","), "--validator-indices", "2,0",
		"--validator-private-keys", strings.Join(keys, ","), "--unsafe-risk-key-leakage", "--output-dir", t.TempDir())
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res := decodeCLIResult(t, stdout)
	require.Equal(t, "charon create registration", res.Command)
	require.Len(t, res.Entries, 2)
	require.Equal(t, 0, *res.Entries[0].Index)
	require.Equal(t, bls[0], res.Entries[0].BLSPubkey)
	require.Equal(t, 2, *res.Entries[1].Index)
	require.Equal(t, bls[2], res.Entries[1].BLSPubkey)
	require.Len(t, res.Files, 1)
	require.Equal(t, "pq_registration_data", res.Files[0].Kind)

	var entries []regEntry

	b, err := os.ReadFile(res.Files[0].Path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &entries))
	require.Len(t, entries, 2)
}

// TestOneOffWithdrawalAddressesCLI binds the keys of a lock without withdrawal addresses ("blank keys") to addresses
// given later: one per selected validator in lock order, the same through the local and the file flow, and a signer
// can sign a subset of a request.
func TestOneOffWithdrawalAddressesCLI(t *testing.T) {
	skipOneOffV2(t)

	useFakeOneOffBackend(t)

	const (
		addrA = "0x00000000000000000000000000000000000000a1"
		addrB = "0x00000000000000000000000000000000000000b2"
	)

	creds := func(addr string) string { return "0x02" + zeros(22) + strings.TrimPrefix(addr, "0x") }

	f := newFakeBatchAddr(t, 3, "0x0000000000000000000000000000000000000000")
	msg := []string{
		"--deposit-contract", pqDepContract, "--sweep-threshold", "2048", "--withdrawal-credentials-prefix", "0x02",
		"--withdrawal-addresses", addrA + "," + addrB, "--validator-indices", "2,0",
	}

	// The lock has no address: none given is a usage error naming the flag.
	stdout, code, _ := runCLI(t, append(f.depositArgs(0, "sign", "--offline", "--unsafe-risk-key-leakage", "--output-dir", t.TempDir(),
		"--validator-private-keys", strings.Join([]string{f.keystores(0), f.keystores(1), f.keystores(2)}, ",")), f.messageArgs()...)...)
	require.Equal(t, exitUsage, code)
	require.Contains(t, decodeCLIResult(t, stdout).Error.Message, "--withdrawal-addresses")

	// Local: validator 0 gets A and validator 2 gets B, whatever the order of --validator-indices.
	stdout, code, err := runCLI(t, append(f.depositArgs(0, "sign", "--offline", "--unsafe-risk-key-leakage", "--output-dir", t.TempDir(),
		"--validator-private-keys", strings.Join([]string{f.keystores(0), f.keystores(1), f.keystores(2)}, ",")), msg...)...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	byKey := make(map[string]string)
	for _, e := range readDepositEntries(t, decodeCLIResult(t, stdout)) {
		byKey[e.Pubkey] = e.WithdrawalCredentials
	}

	require.Equal(t, map[string]string{f.keys[0]: creds(addrA), f.keys[2]: creds(addrB)}, byKey)

	// Files: the request maps the addresses the same way.
	request := filepath.Join(t.TempDir(), "request.json")
	stdout, code, err = runCLI(t, append(f.depositArgs(0, "prepare", "--request", request, "--rho-file", f.rhoFile(t)), msg...)...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	var req oneOffRequest

	b, err := os.ReadFile(request)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &req))
	require.Len(t, req.Entries, 2)
	require.Equal(t, f.keys[0], req.Entries[0].XMSSPubkey)
	require.Equal(t, creds(addrA), req.Entries[0].WithdrawalCredentials)
	require.Equal(t, f.keys[2], req.Entries[1].XMSSPubkey)
	require.Equal(t, creds(addrB), req.Entries[1].WithdrawalCredentials)

	// A signer may sign a subset of the request: --validator-indices 2 signs that entry only.
	partials := t.TempDir()
	stdout, code, err = runCLI(t, f.depositArgs(1, "sign", "--offline", "--unsafe-risk-key-leakage", "--request", request,
		"--partials-dir", partials, "--validator-indices", "2", "--validator-private-keys", f.keystores(1))...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res := decodeCLIResult(t, stdout)
	require.Len(t, res.Entries, 1)
	require.Equal(t, 2, *res.Entries[0].Index)

	var p oneOffPartial

	b, err = os.ReadFile(res.Files[0].Path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &p))
	require.Len(t, p.Entries, 1)
	require.Equal(t, f.keys[2], p.Entries[0].XMSSPubkey)
}
