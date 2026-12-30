// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package cmd

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	"github.com/obolnetwork/charon/testutil"
)

// readOneOffOutput returns the only output file under dir/sub.
func readOneOffOutput(t *testing.T, dir, sub string) []byte {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(dir, sub, "*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)

	b, err := os.ReadFile(files[0])
	require.NoError(t, err)

	return b
}

// localConfig is the all-shares-on-one-machine config with operators ops.
func (f pqDepFixture) localConfig(t *testing.T, ops ...int) pqDepositConfig {
	t.Helper()

	cfg := f.config(t, 0)
	cfg.Offline = true
	cfg.Keystores = nil

	for _, op := range ops {
		cfg.Keystores = append(cfg.Keystores, f.keystore(op))
	}

	return cfg
}

// rhoFile computes the round-1 value of the vector key at leaf from the shares of operators 0, 1 and 2 with scratch
// records, as the key ceremony is to precompute it, and writes it as a --rho-file.
func (f pqDepFixture) rhoFile(t *testing.T, kind string, leaf uint32) string {
	t.Helper()

	lock := f.lock(t)

	shares, err := loadOneOffShares(f.localConfig(t, 0, 1, 2), lock)
	require.NoError(t, err)

	quorum := []int{0, 1, 2}
	ctxt := pqdv.Round1Context(shares[0].XMSS, oneOffDutyCode(kind), uint64(leaf), 0)

	var round1 [][pqdv.ShareSize]byte

	for _, s := range shares {
		s.Records = filepath.Join(t.TempDir(), "r")
		signer, err := openOneOffSigner(s, true)
		require.NoError(t, err)

		share, err := signer.Round1(leaf, quorum, ctxt)
		require.NoError(t, err)
		signer.Close()

		round1 = append(round1, share)
	}

	comb, err := openOneOffCombiner(shares[0].Pin, shares[0].Cache)
	require.NoError(t, err)

	defer comb.Close()

	rho, err := comb.CombineRound1(leaf, quorum, round1)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "one_off_rho.json")
	b, err := json.Marshal(map[string]map[string]string{hx(shares[0].XMSS[:]): {strconv.FormatUint(uint64(leaf), 10): hx(rho[:])}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o600))

	return path
}

// prepare writes the request of cfg's message with the precomputed round-1 value into dir.
func (f pqDepFixture) prepare(t *testing.T, cfg pqDepositConfig, dir string) string {
	t.Helper()

	leaf := dvlayout.DepositBindingLeaf
	if cfg.Message == regKindRegistration {
		leaf = dvlayout.PoPLeaf
	}

	cfg.RequestFile = filepath.Join(dir, "request.json")
	cfg.RhoFile = f.rhoFile(t, cfg.Message, leaf)

	if cfg.Message == regKindRegistration {
		require.NoError(t, runCreateRegistration(t.Context(), cfg)) // charon create registration --prepare.
	} else {
		require.NoError(t, runPQDepositPrepare(t.Context(), cfg))
	}

	return cfg.RequestFile
}

// signRequest signs the request with operator op's share, its records fresh on first use.
func (f pqDepFixture) signRequest(t *testing.T, op int, request, partials string, api pqOneOffAPI) error {
	t.Helper()

	cfg := f.config(t, op)
	cfg.RequestFile = request
	cfg.PartialsDir = partials
	cfg.Offline = api == nil
	cfg.Unsafe = !dirExists(f.records(op)) // A share that never signed has no records yet: see the PR's open questions.
	cfg.newAPI = func(string, time.Duration) (pqOneOffAPI, error) { return api, nil }

	return runPQDepositSign(t.Context(), cfg)
}

func dirExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// TestOneOffLocalRegistrationVector signs the EIP-8483 proof of possession of the vector key with three shares on one
// machine. The output is the committed vector that ethstaker-deposit-cli and the sys-asm#62 contract accept, so the
// one-off round-1 context changes nothing in the signature. A second sign from the records is identical; another BLS
// key is another message at leaf 0 and is refused.
func TestOneOffLocalRegistrationVector(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)

	cfg := f.localConfig(t, 0, 1, 2)
	cfg.BLSPubkeys, cfg.SweepETH = []string{regVectorBLSHex}, 0 // The vector's sweep threshold.
	cfg.Unsafe = true                                           // A key that never signed: no records yet.
	require.NoError(t, runCreateRegistration(t.Context(), cfg))

	first := readOneOffOutput(t, cfg.OutputDir, "pq_registrations")

	var entries []regEntry
	require.NoError(t, json.Unmarshal(first, &entries))
	require.Len(t, entries, 1)

	entries[0].CharonVersion = ""
	testutil.RequireGoldenJSON(t, entries, testutil.WithFilename("pqregistration/vector.json"))

	for op := range 3 {
		require.FileExists(t, filepath.Join(f.records(op), oneOffRecordFile))
		require.FileExists(t, filepath.Join(f.records(op), oneOffSidecarFile))
	}

	// From the records, without the override: the same file.
	cfg.Unsafe = false
	cfg.OutputDir = t.TempDir()
	require.NoError(t, runCreateRegistration(t.Context(), cfg))
	require.Equal(t, first, readOneOffOutput(t, cfg.OutputDir, "pq_registrations"))

	// All four shares: every share signs and records, the output is the same.
	all := f.localConfig(t, 0, 1, 2, 3)
	all.BLSPubkeys, all.SweepETH, all.Unsafe = cfg.BLSPubkeys, 0, true // Operator 3 has no records yet.
	require.NoError(t, runCreateRegistration(t.Context(), all))
	require.Equal(t, first, readOneOffOutput(t, all.OutputDir, "pq_registrations"))

	sc, ok, err := readOneOffSidecar(f.records(3))
	require.NoError(t, err)
	require.True(t, ok)
	require.Contains(t, sc.Signed, "0")

	// Another BLS key: another message at leaf 0.
	cfg.OutputDir = t.TempDir()
	cfg.BLSPubkeys = []string{"0x" + "8" + regVectorBLSHex[3:]}
	require.ErrorContains(t, runCreateRegistration(t.Context(), cfg), "already signed another message at this one-off leaf")
	requireNoOutput(t, cfg.OutputDir)
}

// TestOneOffLevelsByteIdentical signs the same EIP-8394 deposit binding three ways, on separate copies of the key: all shares
// on one machine (operators 0, 1, 2); files between cold machines (operators 1, 2, 3, signer-only without the cache,
// so another quorum); and through the Obol API (operators 0, 1, 2). The output files are byte for byte the same.
func TestOneOffLevelsByteIdentical(t *testing.T) {
	skipOneOffV2(t)

	// Level 1: all shares on one machine.
	fa := newPQDepFixture(t)
	cfgA := fa.localConfig(t, 0, 1, 2)
	cfgA.Unsafe = true
	require.NoError(t, runPQDepositSign(t.Context(), cfgA))

	local := readOneOffOutput(t, cfgA.OutputDir, "deposits")

	var entries []depositEntry
	require.NoError(t, json.Unmarshal(local, &entries))
	require.Len(t, entries, 1)
	require.Equal(t, "0x02"+zeros(22)+"000000000000000000000000000000000000dead", entries[0].WithdrawalCredentials, "the lock's address")
	require.Equal(t, uint64(32_000_000_000), entries[0].Amount)
	require.Equal(t, uint64(2048_000_000_000), entries[0].SweepThreshold)

	// charon alpha test registration accepts the file: the signature verifies over the EIP-8394 message and the
	// three calls decode to the binding.
	files, err := filepath.Glob(filepath.Join(cfgA.OutputDir, "deposits", "*.json"))
	require.NoError(t, err)

	checkCfg := testRegistrationConfig{
		Quiet: true, Timeout: time.Minute, Request: regKindDeposit, CheckFile: files[0],
		TestCases: []string{"KeyMaterial", "ChainID", "Signature", "SignatureVerify", "Calldata", "RegistrationFile"},
	}
	res, err := runTestRegistration(t.Context(), io.Discard, checkCfg)
	require.NoError(t, err)

	for _, name := range checkCfg.TestCases {
		r := findResult(t, res, name)
		require.Equal(t, testVerdictOk, r.Verdict, "%s: %v", name, r.Error)
	}

	// Level 3, files.
	fb := newPQDepFixture(t)
	exchange := t.TempDir()
	request := fb.prepare(t, fb.config(t, 0), exchange)

	var req oneOffRequest

	b, err := os.ReadFile(request)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &req))
	require.NotEmpty(t, req.Entries[0].Rho)
	require.NotEmpty(t, req.Entries[0].CommitmentProof)

	for op := 1; op <= 3; op++ {
		require.NoError(t, os.Remove(filepath.Join(fb.valDir(op), "cache.ssz"))) // Cold machines without the cache.
		require.NoError(t, fb.signRequest(t, op, request, exchange, nil))
		require.FileExists(t, filepath.Join(exchange, "partial-"+strconv.Itoa(op)+".json"))
	}

	combine := fb.config(t, 0)
	combine.RequestFile = request
	require.NoError(t, runPQDepositCombine(t.Context(), combine))
	require.Equal(t, local, readOneOffOutput(t, combine.OutputDir, "deposits"))

	// A re-sign of the same request from the records is allowed, without the override.
	require.NoError(t, fb.signRequest(t, 1, request, t.TempDir(), nil))

	// The registration through files, signer-only, gives the committed vector too.
	fd := newPQDepFixture(t)
	reg := fd.config(t, 0)
	reg.Message, reg.BLSPubkeys, reg.SweepETH = regKindRegistration, []string{regVectorBLSHex}, 0
	regExchange := t.TempDir()
	regRequest := fd.prepare(t, reg, regExchange)

	for op := 1; op <= 3; op++ {
		require.NoError(t, os.Remove(filepath.Join(fd.valDir(op), "cache.ssz")))
		require.NoError(t, fd.signRequest(t, op, regRequest, regExchange, nil))
	}

	regCombine := fd.config(t, 0)
	regCombine.RequestFile = regRequest
	require.NoError(t, runPQDepositCombine(t.Context(), regCombine))

	var regEntries []regEntry
	require.NoError(t, json.Unmarshal(readOneOffOutput(t, regCombine.OutputDir, "pq_registrations"), &regEntries))
	regEntries[0].CharonVersion = ""
	testutil.RequireGoldenJSON(t, regEntries, testutil.WithFilename("pqregistration/vector.json"))

	// Level 3, Obol API.
	fc := newPQDepFixture(t)
	api := new(fakeOneOffAPI)
	request = fc.prepare(t, fc.config(t, 0), t.TempDir())

	for op := range 3 {
		require.NoError(t, fc.signRequest(t, op, request, "", api))
	}

	fetch := fc.config(t, 3)
	fetch.RequestFile = request
	fetch.newAPI = func(string, time.Duration) (pqOneOffAPI, error) { return api, nil }
	require.NoError(t, runPQDepositFetch(t.Context(), fetch))
	require.Equal(t, local, readOneOffOutput(t, fetch.OutputDir, "deposits"))
}

// TestOneOffRecordRefusals refuses to sign without a one-off record, with one bound to another chain, with records
// held by a running signer, and a second preregistration binding; none writes output.
func TestOneOffRecordRefusals(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)
	cfg := f.localConfig(t, 0, 1, 2)

	// No records: refused without the override.
	err := runPQDepositSign(t.Context(), cfg)
	require.ErrorContains(t, err, "no one-off record next to the key share")
	require.Equal(t, exitSafety, ExitCode(err))
	require.Equal(t, codeNoRecord, errorCode(err))
	require.NoDirExists(t, f.records(0))
	requireNoOutput(t, cfg.OutputDir)

	cfg.Unsafe = true
	require.NoError(t, runPQDepositSign(t.Context(), cfg))

	cfg.Unsafe = false

	// A sidecar bound to another chain.
	sidecar := filepath.Join(f.records(1), oneOffSidecarFile)
	orig, err := os.ReadFile(sidecar)
	require.NoError(t, err)

	var sc oneOffSidecar
	require.NoError(t, json.Unmarshal(orig, &sc))
	sc.ForkVersion = "0x00000000"
	b, err := json.Marshal(sc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(sidecar, b, 0o600))

	cfg.OutputDir = t.TempDir()
	err = runPQDepositSign(t.Context(), cfg)
	require.ErrorContains(t, err, "bound to another key, operator or chain")
	require.Equal(t, exitSafety, ExitCode(err))
	requireNoOutput(t, cfg.OutputDir)
	require.NoError(t, os.WriteFile(sidecar, orig, 0o600))

	// A record of another operator in the share's place.
	rec0 := filepath.Join(f.records(0), oneOffRecordFile)
	rec0Orig, err := os.ReadFile(rec0)
	require.NoError(t, err)
	rec1, err := os.ReadFile(filepath.Join(f.records(1), oneOffRecordFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rec0, rec1, 0o600))
	require.ErrorContains(t, runPQDepositSign(t.Context(), cfg), "one-off record is of another operator")
	require.NoError(t, os.WriteFile(rec0, rec0Orig, 0o600))

	// Records held by a running signer: not even the override lifts it.
	shares, err := loadOneOffShares(f.localConfig(t, 0), f.lock(t))
	require.NoError(t, err)

	running, err := openOneOffSigner(shares[0], false)
	require.NoError(t, err)

	held := cfg
	held.Unsafe = true
	held.OutputDir = t.TempDir()
	err = runPQDepositSign(t.Context(), held)
	require.ErrorContains(t, err, "a running signer holds")
	require.Equal(t, codeRecordsHeld, errorCode(err))
	requireNoOutput(t, held.OutputDir)
	running.Close()

	// Another binding at leaf 1: refused by the lock's withdrawal address, then by the sidecar, and by the tlxmss leaf
	// records under the override.
	cfg.OutputDir = t.TempDir()
	cfg.WithdrawalAddrs = []string{"0x000000000000000000000000000000000000bEEF"}
	err = runPQDepositSign(t.Context(), cfg)
	require.ErrorContains(t, err, "--unsafe-change-withdrawal-credentials")
	require.Equal(t, codeCredsMismatch, errorCode(err))
	require.Equal(t, exitSafety, ExitCode(err))

	cfg.ChangeCreds = true
	err = runPQDepositSign(t.Context(), cfg)
	require.ErrorContains(t, err, "re-bind is not supported")
	require.Equal(t, codeBindingConflict, errorCode(err))

	// Another contract address is another message too.
	cfg.ChangeCreds, cfg.WithdrawalAddrs = false, nil
	cfg.DepositContract = "0x0000000000000000000000000000000000008395"
	require.ErrorContains(t, runPQDepositSign(t.Context(), cfg), "re-bind is not supported")

	for op := range 3 {
		require.NoError(t, os.Remove(filepath.Join(f.records(op), oneOffSidecarFile)))
	}

	cfg.Unsafe = true
	err = runPQDepositSign(t.Context(), cfg)
	require.ErrorIs(t, err, pqdv.ErrRefused)
	require.Equal(t, exitSafety, ExitCode(err))
	requireNoOutput(t, cfg.OutputDir)
}

// TestOneOffTamperedRequest refuses a request with a wrong round-1 value or commitment proof before anything is signed
// or recorded, and combine refuses partials of another request and an incomplete quorum.
func TestOneOffTamperedRequest(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)
	exchange := t.TempDir()
	request := f.prepare(t, f.config(t, 0), exchange)

	b, err := os.ReadFile(request)
	require.NoError(t, err)

	var req oneOffRequest
	require.NoError(t, json.Unmarshal(b, &req))

	write := func(edit func(*oneOffRequest)) string {
		r := req
		r.Entries = append([]oneOffEntry(nil), req.Entries...)
		edit(&r)

		b, err := json.Marshal(r)
		require.NoError(t, err)

		path := filepath.Join(t.TempDir(), "request.json")
		require.NoError(t, os.WriteFile(path, b, 0o600))

		return path
	}

	flip := func(s string) string { // Flips the last hex digit.
		last := s[len(s)-1]
		if last == '0' {
			return s[:len(s)-1] + "1"
		}

		return s[:len(s)-1] + "0"
	}

	// A wrong rho, with the cache (operator 1) and signer-only (operator 2).
	require.NoError(t, os.Remove(filepath.Join(f.valDir(2), "cache.ssz")))

	badRho := write(func(r *oneOffRequest) { r.Entries[0].Rho = flip(r.Entries[0].Rho) })
	badProof := write(func(r *oneOffRequest) { r.Entries[0].CommitmentProof = flip(r.Entries[0].CommitmentProof) })

	for _, op := range []int{1, 2} {
		partials := t.TempDir()
		require.ErrorContains(t, f.signRequest(t, op, badRho, partials, nil), "does not match its commitment")
		require.NoFileExists(t, filepath.Join(partials, "partial-"+strconv.Itoa(op)+".json"))
		sc, ok, err := readOneOffSidecar(f.records(op))
		require.NoError(t, err)
		require.True(t, ok)
		require.Empty(t, sc.Signed) // Bound at provisioning; nothing signed.
	}

	// The records are provisioned now: a second wrong rho leaves the one-off record byte for byte as it was.
	rec := filepath.Join(f.records(1), oneOffRecordFile)
	before, err := os.ReadFile(rec)
	require.NoError(t, err)
	require.ErrorContains(t, f.signRequest(t, 1, badRho, t.TempDir(), nil), "does not match its commitment")

	after, err := os.ReadFile(rec)
	require.NoError(t, err)
	require.Equal(t, before, after)

	partials := t.TempDir()
	require.ErrorContains(t, f.signRequest(t, 2, badProof, partials, nil), "does not give the cache root")
	require.NoFileExists(t, filepath.Join(partials, "partial-2.json"))

	// The genuine request still signs.
	for op := range 2 {
		require.NoError(t, f.signRequest(t, op, request, exchange, nil))
	}

	combine := f.config(t, 0)
	combine.RequestFile = request
	combine.result = newCLIResult("")
	err = runPQDepositCombine(t.Context(), combine)
	require.Equal(t, exitPartial, ExitCode(err))
	require.Len(t, combine.result.Entries, 1)
	require.Equal(t, codeMissingOperators, combine.result.Entries[0].Error.Code)
	require.Equal(t, []int{0, 1}, combine.result.Entries[0].OperatorsSigned)
	require.Equal(t, []int{2, 3}, combine.result.Entries[0].OperatorsMissing)
	requireNoOutput(t, combine.OutputDir)

	require.NoError(t, f.signRequest(t, 2, request, exchange, nil))

	// A partial of another request.
	p1 := filepath.Join(exchange, "partial-1.json")
	pb, err := os.ReadFile(p1)
	require.NoError(t, err)

	var p oneOffPartial
	require.NoError(t, json.Unmarshal(pb, &p))
	p.RequestHash = flip(p.RequestHash)
	other, err := json.Marshal(p)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(p1, other, 0o600))

	combine.result = newCLIResult("")
	err = runPQDepositCombine(t.Context(), combine)
	require.Equal(t, exitPartial, ExitCode(err), "the stale bundle is skipped, so operator 1 is missing")
	require.Len(t, combine.result.Rejected, 1)
	require.Equal(t, p1, combine.result.Rejected[0].Path)
	require.Contains(t, combine.result.Rejected[0].Error.Message, "another request")
	require.Equal(t, []int{1, 3}, combine.result.Entries[0].OperatorsMissing)
	requireNoOutput(t, combine.OutputDir)

	require.NoError(t, os.WriteFile(p1, pb, 0o600))
	require.NoError(t, runPQDepositCombine(t.Context(), combine))
}

// TestOneOffBundlesAnyOrderPQ signs the request on three of four cold machines in another order than the operators',
// combines the bundles through the CLI in yet another order, and checks the output with charon alpha test registration.
func TestOneOffBundlesAnyOrderPQ(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)
	exchange := t.TempDir()
	request := f.prepare(t, f.config(t, 0), exchange)

	for _, op := range []int{3, 1, 0} {
		require.NoError(t, os.Remove(filepath.Join(f.valDir(op), "cache.ssz"))) // Cold machines without the cache.
		require.NoError(t, f.signRequest(t, op, request, exchange, nil))
	}

	out := t.TempDir()
	partial := func(op int) string { return filepath.Join(exchange, "partial-"+strconv.Itoa(op)+".json") }

	stdout, code, err := runCLI(t, "alpha", "pq", "deposit", "combine", "--enable-dormant-one-offs", "--json", "--lock-file", f.lockPath(2),
		"--chain-id", strconv.Itoa(pqDepChainID), "--network-name", "devnet", "--request", request, "--output-dir", out,
		"--partials", partial(1)+","+partial(3)+","+partial(0))
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res := decodeCLIResult(t, stdout)
	require.Len(t, res.Entries, 1)
	require.Equal(t, []int{0, 1, 3}, res.Entries[0].OperatorsSigned)
	require.Len(t, res.Files, 1)

	stdout, code, err = runCLI(t, "alpha", "test", "registration", "--json", "--request", "deposit",
		"--registration-file", res.Files[0].Path, "--test-cases", "KeyMaterial,ChainID,Signature,SignatureVerify,Calldata,RegistrationFile")
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	check := decodeCLIResult(t, stdout)
	require.Len(t, check.Entries, 1)

	for _, c := range check.Entries[0].Checks {
		require.Equal(t, string(testVerdictOk), c.Verdict, c.Name)
	}
}
