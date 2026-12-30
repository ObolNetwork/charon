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

func readRegEntries(t *testing.T, res cliResult) []regEntry {
	t.Helper()

	var path string

	for _, f := range res.Files {
		if f.Kind == "pq_registration_data" {
			require.Empty(t, path, "one output file per run")
			path = f.Path
		}
	}

	require.NotEmpty(t, path)

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	var entries []regEntry
	require.NoError(t, json.Unmarshal(b, &entries))

	return entries
}

// TestOneOffBatchLocalCLI registers a batch with all shares on one machine: a key with too few local shares fails
// alone (exit 3), the others land in one file.
func TestOneOffBatchLocalCLI(t *testing.T) {
	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 3)
	out := t.TempDir()

	// Validator 2 has two local shares only.
	keys := []string{f.keystores(0), f.keystores(1), f.keystore(2, 0), f.keystore(2, 1)}

	stdout, code, err := runCLI(t, f.regArgs("--unsafe-risk-key-leakage", "--output-dir", out,
		"--validator-private-keys", strings.Join(keys, ","))...)
	require.Error(t, err)
	require.Equal(t, exitPartial, code)

	res := decodeCLIResult(t, stdout)
	require.Equal(t, "partial", res.Status)
	require.Equal(t, "charon create registration", res.Command)
	require.Equal(t, f.lock(t).ChainID, res.ChainID)
	require.NotEmpty(t, res.LockHash)
	require.Len(t, res.Entries, 3)

	for v, e := range res.Entries {
		require.Equal(t, v, *e.Index, "lock order")
		require.Equal(t, f.keys[v], e.XMSSPubkey)
		require.Equal(t, regKindRegistration, e.MessageType)
	}

	require.Equal(t, entryOK, res.Entries[0].Status)
	require.Equal(t, entryOK, res.Entries[1].Status)
	require.Equal(t, entryFailed, res.Entries[2].Status)
	require.Equal(t, codeInsufficientShares, res.Entries[2].Error.Code)
	require.Contains(t, res.Entries[2].Error.Message, "--validator-private-keys")

	entries := readRegEntries(t, res)
	require.Len(t, entries, 2)

	for v, e := range entries {
		require.Equal(t, f.keys[v], e.XMSSPubkey)
		require.Equal(t, f.bls[v], e.BLSPubkey, "paired by order")
		require.Equal(t, e.XMSSPubkey+strings.TrimPrefix(e.VRFRoot, "0x"), e.PQData)
	}

	// --validator-indices selects; the records made above now let the same registration sign again without the
	// override.
	stdout, code, err = runCLI(t, f.regArgs("--output-dir", t.TempDir(), "--validator-indices", "1,0",
		"--validator-private-keys", strings.Join(keys, ","))...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res = decodeCLIResult(t, stdout)
	require.Equal(t, "ok", res.Status)
	require.Len(t, res.Entries, 2)
	require.Len(t, readRegEntries(t, res), 2)

	// Another BLS lock pairs other BLS keys: another message at leaf 0, a safety refusal (exit 2), nothing signed or
	// written.
	sidecar := filepath.Join(f.records(0, 0), oneOffSidecarFile)
	before, err := os.ReadFile(sidecar)
	require.NoError(t, err)

	other, _, _ := cluster.NewForT(t, 3, 3, 4, 9, rand.New(rand.NewSource(9)), func(d *cluster.Definition) { d.ForkVersion = pq.TestNetworkForT(t, 0) })
	b, err := json.Marshal(other)
	require.NoError(t, err)

	otherLock := filepath.Join(t.TempDir(), "cluster-lock.json")
	require.NoError(t, os.WriteFile(otherLock, b, 0o600))

	refusedOut := t.TempDir()
	stdout, code, err = runCLI(t, f.regArgs("--output-dir", refusedOut, "--validator-indices", "0,1", "--bls-lock-file", otherLock,
		"--validator-private-keys", strings.Join(keys, ","))...)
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
	sc1, ok, err := readOneOffSidecar(f.records(1, 1))
	require.NoError(t, err)
	require.True(t, ok)
	require.Len(t, sc1.Signed, 1)
}

// TestOneOffBundlesCLI runs the file flow for a batch of three validators: one request bundle, one partial bundle per
// cold machine, combined in any order once 3 of 4 operators signed, with the missing operators reported before.
func TestOneOffBundlesCLI(t *testing.T) {
	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 3)
	exchange := t.TempDir()
	request := filepath.Join(exchange, "request.json")

	stdout, code, err := runCLI(t, f.regArgs("--prepare", request, "--rho-file", f.rhoFile(t))...)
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
	require.Equal(t, f.lock(t).ChainID, req.ChainID)
	require.Equal(t, res.LockHash, req.LockHash)
	require.Len(t, req.Entries, 3)

	// A rerun refuses to overwrite the request, naming the flag.
	stdout, code, _ = runCLI(t, f.regArgs("--prepare", request, "--rho-file", f.rhoFile(t))...)
	require.Equal(t, exitUsage, code)
	require.Equal(t, codeExists, decodeCLIResult(t, stdout).Error.Code)
	require.Contains(t, decodeCLIResult(t, stdout).Error.Message, "--request")

	// Each cold machine signs every validator in one run and writes one bundle. Operator 1 never signs.
	partials := make(map[int]string)

	for _, op := range []int{3, 0, 2} {
		stdout, code, err := runCLI(t, f.subArgs(op, "sign", "--offline", "--unsafe-risk-key-leakage", "--request", request,
			"--partials-dir", exchange, "--validator-private-keys", f.keystores(op))...)
		require.NoError(t, err, stdout)
		require.Equal(t, exitOK, code)

		res := decodeCLIResult(t, stdout)
		require.Equal(t, "charon create registration sign", res.Command)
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
		require.Equal(t, req.ChainID, p.ChainID)
		require.Equal(t, []int{op}, p.Operators)
		require.Len(t, p.Entries, 3)

		partials[op] = res.Files[0].Path
	}

	combineArgs := func(out string, ops ...int) []string {
		var paths []string
		for _, op := range ops {
			paths = append(paths, partials[op])
		}

		return f.subArgs(1, "combine", "--request", request, "--output-dir", out, "--partials", strings.Join(paths, ","))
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

		entries := readRegEntries(t, res)
		require.Len(t, entries, 3)
		require.Equal(t, f.bls[2], entries[2].BLSPubkey)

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

	stdout, code, err = runCLI(t, f.subArgs(1, "combine", "--request", request, "--output-dir", t.TempDir(),
		"--partials", strings.Join([]string{stale, partials[0], partials[2], partials[3]}, ","))...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res = decodeCLIResult(t, stdout)
	require.Len(t, res.Rejected, 1)
	require.Equal(t, stale, res.Rejected[0].Path)
	require.Equal(t, codeRequestMismatch, res.Rejected[0].Error.Code)

	// A tampered bundle (another validator's shares) fails that entry's combine only.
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

	stdout, code, _ = runCLI(t, f.subArgs(1, "combine", "--request", request, "--output-dir", t.TempDir(),
		"--partials", strings.Join([]string{tampered, partials[2], partials[3]}, ","))...)
	require.Equal(t, exitPartial, code)

	res = decodeCLIResult(t, stdout)
	require.Equal(t, entryOK, res.Entries[0].Status)
	require.Equal(t, codeCombineFailed, res.Entries[1].Error.Code)
	require.Equal(t, entryOK, res.Entries[2].Status)
	require.Len(t, readRegEntries(t, res), 2)

	// A signer refuses to overwrite its bundle, before signing.
	stdout, code, _ = runCLI(t, f.subArgs(3, "sign", "--offline", "--request", request, "--partials-dir", exchange,
		"--validator-private-keys", f.keystores(3))...)
	require.Equal(t, exitUsage, code)
	require.Contains(t, decodeCLIResult(t, stdout).Error.Message, "--partials-dir")

	// A signer may sign a subset of the request: --validator-indices 2 signs that entry only.
	stdout, code, err = runCLI(t, f.subArgs(1, "sign", "--offline", "--unsafe-risk-key-leakage", "--request", request,
		"--partials-dir", t.TempDir(), "--validator-indices", "2", "--validator-private-keys", f.keystores(1))...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res = decodeCLIResult(t, stdout)
	require.Len(t, res.Entries, 1)
	require.Equal(t, 2, *res.Entries[0].Index)
}

// TestOneOffNoPromptsCLI checks that missing inputs fail at once with an error naming the flag, and never read stdin.
func TestOneOffNoPromptsCLI(t *testing.T) {
	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 1)
	_, password := pq.KeystoreFiles(filepath.Join(f.dataDir(0), pq.ValidatorKeysDirName), 0)
	require.NoError(t, os.Remove(password))

	for _, tc := range []struct {
		args []string
		flag string
	}{
		{f.regArgs("--validator-private-keys", f.keystore(0, 0)), "--keystore-password-file"},
		{f.regArgs("--bls-lock-file", filepath.Join(t.TempDir(), "none.json")), "--bls-lock-file"},
		{f.subArgs(0, "sign", "--offline", "--publish-address", "https://example.com"), "--publish-address"},
		{f.subArgs(0, "sign", "--request", filepath.Join(t.TempDir(), "missing.json")), "--request"},
		{f.subArgs(0, "combine", "--request", filepath.Join(t.TempDir(), "missing.json")), "--request"},
		{f.regArgs("--prepare", filepath.Join(t.TempDir(), "request.json"), "--validator-indices", "5"), "--validator-indices"},
		{[]string{"create", "registration", "sign", "--offline", "--json", "--lock-file", filepath.Join(t.TempDir(), "none.json")}, "--lock-file"},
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
	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 2)
	request := filepath.Join(t.TempDir(), "request.json")

	_, code, err := runCLI(t, f.regArgs("--prepare", request, "--rho-file", f.rhoFile(t))...)
	require.NoError(t, err)
	require.Equal(t, exitOK, code)

	cfg := func(op int) pqDepositConfig {
		c := f.config(t, op)
		c.RequestFile, c.Unsafe, c.PublishTimeout = request, true, 50*time.Millisecond

		return c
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

	// The Obol API has no one-off endpoints yet: exit 4.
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

// TestCreateRegistrationBatchCLI registers the selected validators in one run and one file, each with the BLS key of
// its place in the BLS lock.
func TestCreateRegistrationBatchCLI(t *testing.T) {
	useFakeOneOffBackend(t)

	f := newFakeBatch(t, 3)
	keys := []string{f.keystores(0), f.keystores(1), f.keystores(2)}

	stdout, code, err := runCLI(t, f.regArgs("--validator-indices", "2,0", "--validator-private-keys", strings.Join(keys, ","),
		"--unsafe-risk-key-leakage", "--output-dir", t.TempDir())...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res := decodeCLIResult(t, stdout)
	require.Equal(t, "charon create registration", res.Command)
	require.Len(t, res.Entries, 2)
	require.Equal(t, 0, *res.Entries[0].Index)
	require.Equal(t, f.bls[0], res.Entries[0].BLSPubkey)
	require.Equal(t, 2, *res.Entries[1].Index)
	require.Equal(t, f.bls[2], res.Entries[1].BLSPubkey)
	require.Len(t, res.Files, 1)
	require.Equal(t, "pq_registration_data", res.Files[0].Kind)
	require.Len(t, readRegEntries(t, res), 2)
}
