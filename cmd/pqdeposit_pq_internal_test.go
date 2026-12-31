// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package cmd

import (
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// newDealtFixture deals one 3-of-4 leanXMSS key with its VRF tree as charon create cluster --dealer does: every
// operator's data dir has the v2 lock, the cache, the keystore and its one-off record and round-1 value of leaf 0.
func newDealtFixture(t *testing.T) oneOffFixture {
	t.Helper()

	f := oneOffFixture{root: t.TempDir(), n: 1, dealer: true}

	v1, keys, bls, blsLock := newOneOffV1(t, f.root, 1)
	f.bls, f.blsLock = bls, blsLock

	def := pq.V2DefinitionForT(t, v1.Definition, 4, true)

	var dirs []string
	for op := range 4 {
		dirs = append(dirs, f.dataDir(op))
	}

	conf := pq.Config{Log: log.DefaultConfig(), TestConfig: pq.TestConfig{FastKDF: true}}

	lock, err := pq.Deal(t.Context(), conf, def, dirs, keys)
	require.NoError(t, err)

	for _, v := range lock.Validators {
		require.NotEmpty(t, v.VRFRoot)
		f.keys = append(f.keys, v.XMSSPubKey)
	}

	return f
}

// clone copies the fixture's files, for another machine with the same key.
func (f oneOffFixture) clone(t *testing.T) oneOffFixture {
	t.Helper()

	c := f
	c.root = t.TempDir()
	require.NoError(t, os.CopyFS(c.root, os.DirFS(f.root)))
	c.blsLock = filepath.Join(c.root, filepath.Base(f.blsLock))

	return c
}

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
func (f oneOffFixture) localConfig(t *testing.T, ops ...int) pqDepositConfig {
	t.Helper()

	cfg := f.config(t, 0)
	cfg.Keystores = nil

	for _, op := range ops {
		cfg.Keystores = append(cfg.Keystores, f.keystore(op, 0))
	}

	return cfg
}

// prepare writes the registration request into dir with the dealer's round-1 values, as charon create registration
// --prepare does.
func (f oneOffFixture) prepare(t *testing.T, dir string) string {
	t.Helper()

	cfg := f.config(t, 0)
	cfg.RequestFile = filepath.Join(dir, "request.json")
	require.NoError(t, runCreateRegistration(t.Context(), cfg))

	return cfg.RequestFile
}

// signRequest signs the request with operator op's share.
func (f oneOffFixture) signRequest(t *testing.T, op int, request, partials string, api pqOneOffAPI) error {
	t.Helper()

	cfg := f.config(t, op)
	cfg.RequestFile = request
	cfg.PartialsDir = partials
	cfg.Offline = api == nil
	cfg.newAPI = func(string, time.Duration) (pqOneOffAPI, error) { return api, nil }

	return runPQDepositSign(t.Context(), cfg)
}

// checkRegistrationFile runs charon alpha test registration's offline checks on a registrations file: the signature
// verifies over the proof of possession and the calldata is the registration's.
func checkRegistrationFile(t *testing.T, path string) {
	t.Helper()

	checkCfg := testRegistrationConfig{
		Quiet: true, Timeout: time.Minute, Request: regKindRegistration, CheckFile: path,
		TestCases: []string{"KeyMaterial", "ChainID", "Signature", "SignatureVerify", "Calldata", "RegistrationFile"},
	}
	res, err := runTestRegistration(t.Context(), io.Discard, checkCfg)
	require.NoError(t, err)

	for _, name := range checkCfg.TestCases {
		r := findResult(t, res, name)
		require.Equal(t, testVerdictOk, r.Verdict, "%s: %v", name, r.Error)
	}
}

// writeOtherBLSLock writes the BLS lock of another cluster of one validator: another BLS key at leaf 0.
func writeOtherBLSLock(t *testing.T) string {
	t.Helper()

	other, _, _ := cluster.NewForT(t, 1, 3, 4, 9, rand.New(rand.NewSource(9)), func(d *cluster.Definition) { d.ForkVersion = pq.TestNetworkForT(t, 0) })
	b, err := json.Marshal(other)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "cluster-lock.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))

	return path
}

// TestOneOffLocalRegistration signs the EIP-8483 proof of possession of a dealt key with three shares on one machine,
// from the dealer's one-off records. The signature verifies, pq_data is the key and its VRF root, and a second sign is
// identical. Another BLS key is another message at leaf 0 and is refused.
func TestOneOffLocalRegistration(t *testing.T) {
	f := newDealtFixture(t)

	cfg := f.localConfig(t, 0, 1, 2)
	require.NoError(t, runCreateRegistration(t.Context(), cfg))

	first := readOneOffOutput(t, cfg.OutputDir, "pq_registrations")

	var entries []regEntry
	require.NoError(t, json.Unmarshal(first, &entries))
	require.Len(t, entries, 1)
	require.Equal(t, f.bls[0], entries[0].BLSPubkey)
	require.Equal(t, f.keys[0], entries[0].XMSSPubkey)
	require.Equal(t, f.lock(t).Validators[0].VRFRoot, entries[0].VRFRoot)
	require.Equal(t, entries[0].XMSSPubkey+strings.TrimPrefix(entries[0].VRFRoot, "0x"), entries[0].PQData)

	files, err := filepath.Glob(filepath.Join(cfg.OutputDir, "pq_registrations", "*.json"))
	require.NoError(t, err)
	checkRegistrationFile(t, files[0])

	for op := range 3 {
		require.FileExists(t, filepath.Join(f.records(op, 0), oneOffRecordFile))
		require.FileExists(t, filepath.Join(f.records(op, 0), oneOffSidecarFile))
	}

	// From the records again: the same file.
	cfg.OutputDir = t.TempDir()
	require.NoError(t, runCreateRegistration(t.Context(), cfg))
	require.Equal(t, first, readOneOffOutput(t, cfg.OutputDir, "pq_registrations"))

	// All four shares: every share signs and records, the output is the same.
	all := f.localConfig(t, 0, 1, 2, 3)
	require.NoError(t, runCreateRegistration(t.Context(), all))
	require.Equal(t, first, readOneOffOutput(t, all.OutputDir, "pq_registrations"))

	sc, ok, err := readOneOffSidecar(f.records(3, 0))
	require.NoError(t, err)
	require.True(t, ok)
	require.Contains(t, sc.Signed, "0")

	// Another BLS key: another message at leaf 0.
	cfg.OutputDir = t.TempDir()
	cfg.BLSLockFile = writeOtherBLSLock(t)
	err = runCreateRegistration(t.Context(), cfg)
	require.ErrorContains(t, err, "already signed another message at this one-off leaf")
	require.Equal(t, codeBindingConflict, errorCode(err))
	requireNoOutput(t, cfg.OutputDir)
}

// TestOneOffLevelsByteIdentical signs the same registration three ways, on separate copies of the key: all shares on
// one machine (operators 0, 1, 2); files between cold machines (operators 1, 2, 3, signer-only without the cache, so
// another quorum); and through the Obol API (operators 0, 1, 2). The output files are byte for byte the same.
func TestOneOffLevelsByteIdentical(t *testing.T) {
	dealt := newDealtFixture(t)

	// Level 1: all shares on one machine.
	fa := dealt.clone(t)
	cfgA := fa.localConfig(t, 0, 1, 2)
	require.NoError(t, runCreateRegistration(t.Context(), cfgA))

	local := readOneOffOutput(t, cfgA.OutputDir, "pq_registrations")

	files, err := filepath.Glob(filepath.Join(cfgA.OutputDir, "pq_registrations", "*.json"))
	require.NoError(t, err)
	checkRegistrationFile(t, files[0])

	// Level 3, files.
	fb := dealt.clone(t)
	exchange := t.TempDir()
	request := fb.prepare(t, exchange)

	var req oneOffRequest

	b, err := os.ReadFile(request)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &req))
	require.NotEmpty(t, req.Entries[0].Rho)
	require.NotEmpty(t, req.Entries[0].CommitmentProof)

	for op := 1; op <= 3; op++ {
		require.NoError(t, os.Remove(fb.cache(op, 0))) // Cold machines without the cache.
		require.NoError(t, fb.signRequest(t, op, request, exchange, nil))
		require.FileExists(t, filepath.Join(exchange, "partial-"+strconv.Itoa(op)+".json"))
	}

	combine := fb.config(t, 0)
	combine.RequestFile = request
	require.NoError(t, runPQDepositCombine(t.Context(), combine))
	require.Equal(t, local, readOneOffOutput(t, combine.OutputDir, "pq_registrations"))

	// A re-sign of the same request from the records is allowed.
	require.NoError(t, fb.signRequest(t, 1, request, t.TempDir(), nil))

	// Level 3, Obol API.
	fc := dealt.clone(t)
	api := new(fakeOneOffAPI)
	request = fc.prepare(t, t.TempDir())

	for op := range 3 {
		require.NoError(t, fc.signRequest(t, op, request, "", api))
	}

	fetch := fc.config(t, 3)
	fetch.RequestFile = request
	fetch.newAPI = func(string, time.Duration) (pqOneOffAPI, error) { return api, nil }
	require.NoError(t, runPQDepositFetch(t.Context(), fetch))
	require.Equal(t, local, readOneOffOutput(t, fetch.OutputDir, "pq_registrations"))
}

// TestOneOffRecordRefusals refuses to sign without a one-off record, with one bound to another chain, with records
// held by a running signer, and another message at leaf 0; none writes output.
func TestOneOffRecordRefusals(t *testing.T) {
	f := newDealtFixture(t)
	cfg := f.localConfig(t, 0, 1, 2)

	// No records: refused without the override.
	for op := range 3 {
		require.NoError(t, os.RemoveAll(f.records(op, 0)))
	}

	err := runCreateRegistration(t.Context(), cfg)
	require.ErrorContains(t, err, "no one-off record next to the key share")
	require.Equal(t, exitSafety, ExitCode(err))
	require.Equal(t, codeNoRecord, errorCode(err))
	require.NoDirExists(t, f.records(0, 0))
	requireNoOutput(t, cfg.OutputDir)

	cfg.Unsafe = true
	require.NoError(t, runCreateRegistration(t.Context(), cfg))

	cfg.Unsafe = false

	// A sidecar bound to another chain.
	sidecar := filepath.Join(f.records(1, 0), oneOffSidecarFile)
	orig, err := os.ReadFile(sidecar)
	require.NoError(t, err)

	var sc oneOffSidecar
	require.NoError(t, json.Unmarshal(orig, &sc))
	sc.ForkVersion = "0x00000000"
	b, err := json.Marshal(sc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(sidecar, b, 0o600))

	cfg.OutputDir = t.TempDir()
	err = runCreateRegistration(t.Context(), cfg)
	require.ErrorContains(t, err, "bound to another key, operator or chain")
	require.Equal(t, exitSafety, ExitCode(err))
	requireNoOutput(t, cfg.OutputDir)
	require.NoError(t, os.WriteFile(sidecar, orig, 0o600))

	// A record of another operator in the share's place.
	rec0 := filepath.Join(f.records(0, 0), oneOffRecordFile)
	rec0Orig, err := os.ReadFile(rec0)
	require.NoError(t, err)
	rec1, err := os.ReadFile(filepath.Join(f.records(1, 0), oneOffRecordFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rec0, rec1, 0o600))
	require.ErrorContains(t, runCreateRegistration(t.Context(), cfg), "one-off record is of another operator")
	require.NoError(t, os.WriteFile(rec0, rec0Orig, 0o600))

	// Records held by a running signer: not even the override lifts it.
	shares, err := loadOneOffShares(f.localConfig(t, 0), f.lock(t))
	require.NoError(t, err)

	running, err := openOneOffSigner(shares[0], false)
	require.NoError(t, err)

	held := cfg
	held.Unsafe = true
	held.OutputDir = t.TempDir()
	err = runCreateRegistration(t.Context(), held)
	require.ErrorContains(t, err, "a running signer holds")
	require.Equal(t, codeRecordsHeld, errorCode(err))
	requireNoOutput(t, held.OutputDir)
	running.Close()

	// Another BLS key at leaf 0: refused by the sidecar, and by the tlxmss leaf records under the override.
	cfg.OutputDir = t.TempDir()
	cfg.BLSLockFile = writeOtherBLSLock(t)
	err = runCreateRegistration(t.Context(), cfg)
	require.ErrorContains(t, err, "already signed another message at this one-off leaf")
	require.Equal(t, codeBindingConflict, errorCode(err))
	require.Equal(t, exitSafety, ExitCode(err))

	for op := range 3 {
		require.NoError(t, os.Remove(filepath.Join(f.records(op, 0), oneOffSidecarFile)))
	}

	cfg.Unsafe = true
	err = runCreateRegistration(t.Context(), cfg)
	require.ErrorIs(t, err, pqdv.ErrRefused)
	require.Equal(t, exitSafety, ExitCode(err))
	requireNoOutput(t, cfg.OutputDir)
}

// TestOneOffTamperedRequest refuses a request with a wrong round-1 value or commitment proof before anything is signed
// or recorded, and combine refuses partials of another request and an incomplete quorum.
func TestOneOffTamperedRequest(t *testing.T) {
	f := newDealtFixture(t)
	exchange := t.TempDir()
	request := f.prepare(t, exchange)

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
	require.NoError(t, os.Remove(f.cache(2, 0)))

	badRho := write(func(r *oneOffRequest) { r.Entries[0].Rho = flip(r.Entries[0].Rho) })
	badProof := write(func(r *oneOffRequest) { r.Entries[0].CommitmentProof = flip(r.Entries[0].CommitmentProof) })

	for _, op := range []int{1, 2} {
		partials := t.TempDir()
		require.ErrorContains(t, f.signRequest(t, op, badRho, partials, nil), "does not match its commitment")
		require.NoFileExists(t, filepath.Join(partials, "partial-"+strconv.Itoa(op)+".json"))
		sc, ok, err := readOneOffSidecar(f.records(op, 0))
		require.NoError(t, err)
		require.True(t, ok)
		require.Empty(t, sc.Signed) // Bound by the dealer; nothing signed.
	}

	// A second wrong rho leaves the one-off record byte for byte as it was.
	rec := filepath.Join(f.records(1, 0), oneOffRecordFile)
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
	f := newDealtFixture(t)
	exchange := t.TempDir()
	request := f.prepare(t, exchange)

	for _, op := range []int{3, 1, 0} {
		require.NoError(t, os.Remove(f.cache(op, 0))) // Cold machines without the cache.
		require.NoError(t, f.signRequest(t, op, request, exchange, nil))
	}

	out := t.TempDir()
	partial := func(op int) string { return filepath.Join(exchange, "partial-"+strconv.Itoa(op)+".json") }

	stdout, code, err := runCLI(t, f.subArgs(2, "combine", "--request", request, "--output-dir", out,
		"--partials", partial(1)+","+partial(3)+","+partial(0))...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res := decodeCLIResult(t, stdout)
	require.Len(t, res.Entries, 1)
	require.Equal(t, []int{0, 1, 3}, res.Entries[0].OperatorsSigned)
	require.Len(t, res.Files, 1)

	stdout, code, err = runCLI(t, "alpha", "test", "registration", "--json", "--request", "registration",
		"--registration-file", res.Files[0].Path, "--test-cases", "KeyMaterial,ChainID,Signature,SignatureVerify,Calldata,RegistrationFile")
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	check := decodeCLIResult(t, stdout)
	require.Len(t, check.Entries, 1)

	for _, c := range check.Entries[0].Checks {
		require.Equal(t, string(testVerdictOk), c.Verdict, c.Name)
	}
}

// TestCreateDepositLocal signs the EIP-8394 deposit proof at leaf 1 with local shares: it verifies over the deposit
// message of the lock's binding, signing the same binding again gives the same file, another binding is refused, and
// the registration at leaf 0 still signs.
func TestCreateDepositLocal(t *testing.T) {
	f := newDealtFixture(t)
	lock := f.lock(t)

	deposit := func(maxEB uint64) (pqDepositConfig, error) {
		cfg := f.localConfig(t, 0, 1, 2)
		cfg.Message, cfg.MaxEBETH = regKindDeposit, maxEB

		return cfg, runOneOffLocal(t.Context(), cfg)
	}

	cfg, err := deposit(2048)
	require.NoError(t, err)

	first := readOneOffOutput(t, cfg.OutputDir, "deposits")

	var entries []depositEntry
	require.NoError(t, json.Unmarshal(first, &entries))
	require.Len(t, entries, 1)

	e := entries[0]
	require.Equal(t, f.keys[0], e.XMSSPubkey)
	require.Equal(t, lock.Validators[0].VRFRoot, e.VRFRoot)
	require.EqualValues(t, 1, e.Leaf)
	require.Equal(t, lock.ChainID, e.ChainID)
	require.Equal(t, uint64(2048*pqreg.GweiPerETH), e.MaxEffectiveBalance)

	exec, err := lockExecutionAddress(lock, 0)
	require.NoError(t, err)
	require.Equal(t, hx(exec[:]), e.ExecutionAddress)

	var conf pqreg.DepositConfig
	require.NoError(t, setHex(conf.XMSSPubkey[:], e.XMSSPubkey))
	require.NoError(t, setHex(conf.VRFRoot[:], e.VRFRoot))
	conf.ExecutionAddress, conf.MaxEffectiveBalance = exec, e.MaxEffectiveBalance

	msg, err := pqreg.DepositMessage(lock.ChainID, conf)
	require.NoError(t, err)
	require.Equal(t, hx(msg[:]), e.Message)

	sig, err := decodeHex(e.Signature)
	require.NoError(t, err)
	require.Len(t, sig, pqreg.SignatureSize)

	leaf, err := pqreg.LeafIndex(sig)
	require.NoError(t, err)
	require.EqualValues(t, pqreg.DepositLeaf, leaf)
	require.True(t, pqdv.Verify(conf.XMSSPubkey, msg, sig))

	// The same binding again: the same proof.
	again, err := deposit(2048)
	require.NoError(t, err)
	require.Equal(t, first, readOneOffOutput(t, again.OutputDir, "deposits"))

	// Another binding at leaf 1 is refused before anything signs.
	other, err := deposit(32)
	require.ErrorContains(t, err, "already signed another message at this one-off leaf")
	require.Equal(t, codeBindingConflict, errorCode(err))
	requireNoOutput(t, other.OutputDir)

	// The registration at leaf 0 is unaffected.
	reg := f.localConfig(t, 0, 1, 2)
	require.NoError(t, runCreateRegistration(t.Context(), reg))

	files, err := filepath.Glob(filepath.Join(reg.OutputDir, "pq_registrations", "*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	checkRegistrationFile(t, files[0])

	// A maximum effective balance outside 32 to 8192 ETH never builds a request.
	_, err = deposit(16384)
	require.ErrorContains(t, err, "max effective balance")
}
