// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// regTestDir holds the committed vectors (see testdata/pqregistration/README.md).
const regTestDir = "testdata/pqregistration"

// findResult returns the only result of the named test case.
func findResult(t *testing.T, res testCategoryResult, name string) testResult {
	t.Helper()

	var found []testResult

	for _, results := range res.Targets {
		for _, r := range results {
			if r.Name == name {
				found = append(found, r)
			}
		}
	}

	require.Len(t, found, 1, name)

	return found[0]
}

func loadRegVector(t *testing.T) regEntry {
	t.Helper()

	var entries []regEntry

	b, err := os.ReadFile(filepath.Join(regTestDir, "vector.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &entries))
	require.Len(t, entries, 1)

	return entries[0]
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := decodeHex(s)
	require.NoError(t, err)

	return b
}

// TestRegistrationEthstakerVector checks charon's encodings byte for byte against ethstaker-deposit-cli's, run on the
// tlxmss-signed vector (gen_ethstaker_vector.py).
func TestRegistrationEthstakerVector(t *testing.T) {
	e := loadRegVector(t)

	var es struct {
		ChainID       int64  `json:"chain_id"`
		Verifies      bool   `json:"ethstaker_verifies_vector"`
		PoPDomain     string `json:"pop_domain"`
		PoPMessage    string `json:"pop_message"`
		Registrations []struct {
			SweepThreshold uint64 `json:"sweep_threshold"`
			PQData         string `json:"pq_data"`
			Calldata       string `json:"calldata"`
		} `json:"registrations"`
		Consolidation struct {
			BLSPubkey    string `json:"bls_pubkey"`
			TargetPubkey string `json:"target_pubkey"`
			Calldata     string `json:"calldata"`
		} `json:"consolidation"`
	}

	b, err := os.ReadFile(filepath.Join(regTestDir, "ethstaker_vector.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &es))

	require.Equal(t, mustHex(t, es.PoPDomain), pqreg.PoPDomain[:])
	require.True(t, es.Verifies, "ethstaker-deposit-cli's verify_pq_registration_entry accepts charon's entry")

	bls := [48]byte(mustHex(t, e.BLSPubkey))
	xmss := [40]byte(mustHex(t, e.XMSSPubkey))
	vrf := [40]byte(mustHex(t, e.VRFRoot))
	sig := mustHex(t, e.Signature)

	msg, err := pqreg.PoPMessage(big.NewInt(es.ChainID), bls, xmss)
	require.NoError(t, err)
	require.Equal(t, mustHex(t, es.PoPMessage), msg[:])

	pqData := pqreg.PQData(xmss, vrf)

	require.Len(t, es.Registrations, 4)

	for _, r := range es.Registrations {
		require.Equal(t, mustHex(t, r.PQData), pqData[:])

		cd, err := pqreg.RegistrationCalldata(bls, pqData, r.SweepThreshold, sig)
		require.NoError(t, err)
		require.Equal(t, mustHex(t, r.Calldata), cd, "sweep %d", r.SweepThreshold)

		if r.SweepThreshold == 0 {
			require.Equal(t, mustHex(t, e.Calldata), cd, "charon's written vector")
		}
	}

	cd, err := pqreg.ConsolidationCalldata([48]byte(mustHex(t, es.Consolidation.BLSPubkey)), [48]byte(mustHex(t, es.Consolidation.TargetPubkey)))
	require.NoError(t, err)
	require.Equal(t, mustHex(t, es.Consolidation.Calldata), cd)
}

// TestRegistrationFileCheck checks the committed vector file entry by entry, without key inputs, and fails a tampered
// copy.
func TestRegistrationFileCheck(t *testing.T) {
	cfg := testRegistrationConfig{
		Quiet: true, Timeout: time.Minute,
		Request:   regKindRegistration,
		CheckFile: filepath.Join(regTestDir, "vector.json"),
	}

	res, err := runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)

	for _, name := range []string{"KeyMaterial", "ChainID", "Signature", "Calldata", "RegistrationFile"} {
		require.Equal(t, testVerdictOk, findResult(t, res, name).Verdict, name)
	}

	verify := findResult(t, res, "SignatureVerify")
	if pqdv.Supported {
		require.Equal(t, testVerdictOk, verify.Verdict)
	} else {
		require.Equal(t, testVerdictSkipped, verify.Verdict, "no tlxmss: skipped, not failed")
	}

	// A calldata that does not match the entry's fields.
	e := loadRegVector(t)
	cd := mustHex(t, e.Calldata)
	cd[128] = 32 // A sweep threshold the entry does not have.
	e.Calldata = "0x" + hex.EncodeToString(cd)

	b, err := json.Marshal([]regEntry{e})
	require.NoError(t, err)

	cfg.CheckFile = filepath.Join(t.TempDir(), "tampered.json")
	require.NoError(t, os.WriteFile(cfg.CheckFile, b, 0o600))

	res, err = runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Equal(t, testVerdictFail, findResult(t, res, "Calldata").Verdict)
}

// regEL is a JSON-RPC mock of an execution node with the registration contract and verifier deployed.
type regEL struct {
	chainID      int64
	senderCode   string
	balance      *big.Int
	noPredeploy  bool
	revert       string
	fee          *big.Int
	verifierSays string
	calls        atomic.Int32
}

const (
	regTestContract = "0x00000000000000000000000000000000000000aa"
	regTestSender   = "0x00000000000000000000000000000000000000bb"
)

func (m *regEL) handler(t *testing.T) http.HandlerFunc {
	t.Helper()

	return func(w http.ResponseWriter, r *http.Request) {
		m.calls.Add(1)

		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		result := func(v any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": v})
		}
		rpcErr := func(msg string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": 3, "message": msg}})
		}

		switch req.Method {
		case "eth_chainId":
			result("0x" + big.NewInt(m.chainID).Text(16))
		case "eth_getCode":
			var addr string
			require.NoError(t, json.Unmarshal(req.Params[0], &addr))

			switch {
			case strings.EqualFold(addr, regTestSender):
				result(m.senderCode)
			case m.noPredeploy:
				result("0x")
			default:
				result("0x60006000")
			}
		case "eth_getBalance":
			result("0x" + m.balance.Text(16))
		case "eth_call", "eth_estimateGas":
			var tx map[string]string
			require.NoError(t, json.Unmarshal(req.Params[0], &tx))

			switch {
			case strings.EqualFold(tx["to"], pqreg.VerifierAddress):
				result(m.verifierSays)
			case tx["data"] == "0x":
				w := make([]byte, 32)
				m.fee.FillBytes(w)
				result("0x" + hex.EncodeToString(w))
			case m.revert != "":
				rpcErr(m.revert)
			case req.Method == "eth_call":
				result("0x")
			default:
				result("0x1d4c0")
			}
		default:
			rpcErr("method not found")
		}
	}
}

func regELConfig(t *testing.T, el *regEL) testRegistrationConfig {
	t.Helper()

	srv := httptest.NewServer(el.handler(t))
	t.Cleanup(srv.Close)

	return testRegistrationConfig{
		Quiet: true, Timeout: time.Minute,
		Request:              regKindRegistration,
		CheckFile:            filepath.Join(regTestDir, "vector.json"),
		WithdrawalHex:        regTestSender,
		ExecutionEndpoint:    srv.URL,
		RegistrationContract: regTestContract,
		Verifier:             pqreg.VerifierAddress,
	}
}

func newRegEL() *regEL {
	return &regEL{
		chainID:      31337,
		senderCode:   "0x",
		balance:      big.NewInt(1e18),
		fee:          pqreg.FeeWei,
		verifierSays: "0x" + strings.Repeat("0", 63) + "1",
	}
}

func TestRegistrationEL(t *testing.T) {
	t.Run("happy", func(t *testing.T) {
		res, err := runTestRegistration(t.Context(), io.Discard, regELConfig(t, newRegEL()))
		require.NoError(t, err)

		for _, name := range []string{"ChainID", "ELContract", "ELFee", "ELSender", "ELVerifierCall", "ELSimulate"} {
			r := findResult(t, res, name)
			require.Equal(t, testVerdictOk, r.Verdict, "%s: %v", name, r.Error)
		}

		require.Equal(t, "120000 gas", findResult(t, res, "ELSimulate").Measurement)
		require.Equal(t, "0.0005 ETH", findResult(t, res, "ELFee").Measurement)
	})

	cases := []struct {
		name   string
		mutate func(*regEL)
		fails  string
	}{
		{"wrong chain", func(m *regEL) { m.chainID = 1 }, "ChainID"},
		{"no predeploy", func(m *regEL) { m.noPredeploy = true }, "ELContract"},
		{"other fee", func(m *regEL) { m.fee = big.NewInt(1) }, "ELFee"},
		{"contract sender", func(m *regEL) { m.senderCode = "0x6080604052" }, "ELSender"},
		{"poor sender", func(m *regEL) { m.balance = big.NewInt(1) }, "ELSender"},
		{"verifier rejects", func(m *regEL) { m.verifierSays = "0x" + strings.Repeat("0", 64) }, "ELVerifierCall"},
		{"revert", func(m *regEL) { m.revert = "execution reverted" }, "ELSimulate"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			el := newRegEL()
			tc.mutate(el)

			res, err := runTestRegistration(t.Context(), io.Discard, regELConfig(t, el))
			require.NoError(t, err)
			require.Equal(t, testVerdictFail, findResult(t, res, tc.fails).Verdict)
		})
	}

	t.Run("7702 delegated EOA", func(t *testing.T) {
		el := newRegEL()
		el.senderCode = "0xef0100" + strings.Repeat("11", 20)

		res, err := runTestRegistration(t.Context(), io.Discard, regELConfig(t, el))
		require.NoError(t, err)
		require.Equal(t, testVerdictOk, findResult(t, res, "ELSender").Verdict)
	})

	t.Run("one test case alone", func(t *testing.T) {
		cfg := regELConfig(t, newRegEL())
		cfg.TestCases = []string{"ELSimulate"}

		res, err := runTestRegistration(t.Context(), io.Discard, cfg)
		require.NoError(t, err)
		require.Equal(t, testVerdictOk, findResult(t, res, "ELSimulate").Verdict)
	})

	t.Run("no endpoint", func(t *testing.T) {
		cfg := regELConfig(t, newRegEL())
		cfg.ExecutionEndpoint = ""

		res, err := runTestRegistration(t.Context(), io.Discard, cfg)
		require.NoError(t, err)

		for _, name := range []string{"ELContract", "ELFee", "ELSender", "ELVerifierCall", "ELSimulate"} {
			require.Equal(t, testVerdictSkipped, findResult(t, res, name).Verdict, name)
		}
	})
}

// regCL is a beacon API mock: the validator, the head state's registrations and the finality.
type regCL struct {
	known          bool
	creds          string
	exitEpoch      string
	registrations  []map[string]string
	noRegistration bool
	finalizedEpoch int
}

func (m *regCL) handler(t *testing.T, bls string) http.HandlerFunc {
	t.Helper()

	return func(w http.ResponseWriter, r *http.Request) {
		write := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }

		switch {
		case strings.HasPrefix(r.URL.Path, "/eth/v1/beacon/states/head/validators/"):
			if !m.known {
				w.WriteHeader(http.StatusNotFound)
				return
			}

			write(map[string]any{"index": "7", "status": "active_ongoing", "validator": map[string]string{
				"pubkey": bls, "withdrawal_credentials": m.creds, "exit_epoch": m.exitEpoch,
			}})
		case r.URL.Path == "/eth/v2/debug/beacon/states/head":
			vals := make([]map[string]string, 8)
			for i := range vals {
				vals[i] = map[string]string{"pubkey": "0x" + strings.Repeat("00", 48)}
			}

			vals[7]["pubkey"] = bls
			st := map[string]any{"slot": "1000", "validators": vals, "pending_deposits": []any{}}

			if !m.noRegistration {
				st["validator_pq_registrations"] = m.registrations
			}

			write(st)
		case r.URL.Path == "/eth/v1/beacon/states/head/finality_checkpoints":
			write(map[string]any{"finalized": map[string]string{"epoch": big.NewInt(int64(m.finalizedEpoch)).String()}})
		case r.URL.Path == "/eth/v1/config/spec":
			write(map[string]string{"SLOTS_PER_EPOCH": "32"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func TestRegistrationCL(t *testing.T) {
	e := loadRegVector(t)
	creds := "0x020000000000000000000000" + strings.TrimPrefix(regTestSender, "0x")

	newCL := func() *regCL {
		return &regCL{known: true, creds: creds, exitEpoch: "18446744073709551615", finalizedEpoch: 100, registrations: []map[string]string{}}
	}

	run := func(t *testing.T, cl *regCL) testCategoryResult {
		t.Helper()

		srv := httptest.NewServer(cl.handler(t, e.BLSPubkey))
		t.Cleanup(srv.Close)

		res, err := runTestRegistration(t.Context(), io.Discard, testRegistrationConfig{
			Quiet: true, Timeout: time.Minute, TestCases: []string{"CLValidator", "CLRegistrationState"},
			Request:        regKindRegistration,
			CheckFile:      filepath.Join(regTestDir, "vector.json"),
			WithdrawalHex:  regTestSender,
			BeaconEndpoint: srv.URL,
		})
		require.NoError(t, err)

		return res
	}

	t.Run("not registered", func(t *testing.T) {
		res := run(t, newCL())
		require.Equal(t, testVerdictOk, findResult(t, res, "CLValidator").Verdict)
		require.Equal(t, "not registered", findResult(t, res, "CLRegistrationState").Measurement)
	})

	t.Run("registered and finalized", func(t *testing.T) {
		cl := newCL()
		cl.registrations = []map[string]string{{"validator_index": "7", "pq_data": e.PQData, "slot": "3200"}}

		r := findResult(t, run(t, cl), "CLRegistrationState")
		require.Equal(t, testVerdictOk, r.Verdict)
		require.Equal(t, "registered, finalized", r.Measurement)
		require.Contains(t, r.Suggestion, "do not resend")
	})

	t.Run("registered not finalized", func(t *testing.T) {
		cl := newCL()
		cl.registrations = []map[string]string{{"validator_index": "7", "pq_data": e.PQData, "slot": "3201"}}

		r := findResult(t, run(t, cl), "CLRegistrationState")
		require.Equal(t, testVerdictAvg, r.Verdict)
		require.Contains(t, r.Suggestion, "wait for finality")
	})

	t.Run("key held by another validator", func(t *testing.T) {
		cl := newCL()
		cl.registrations = []map[string]string{{"validator_index": "3", "pq_data": e.PQData, "slot": "1"}}

		require.Equal(t, testVerdictFail, findResult(t, run(t, cl), "CLRegistrationState").Verdict)
	})

	t.Run("not heze", func(t *testing.T) {
		cl := newCL()
		cl.noRegistration = true

		require.Equal(t, testVerdictSkipped, findResult(t, run(t, cl), "CLRegistrationState").Verdict)
	})

	for name, mutate := range map[string]func(*regCL){
		"unknown validator": func(c *regCL) { c.known = false },
		"exiting":           func(c *regCL) { c.exitEpoch = "500" },
		"0x00 credentials":  func(c *regCL) { c.creds = "0x00" + strings.Repeat("11", 31) },
		"other withdrawal":  func(c *regCL) { c.creds = "0x01" + strings.Repeat("00", 11) + strings.Repeat("cc", 20) },
	} {
		t.Run(name, func(t *testing.T) {
			cl := newCL()
			mutate(cl)

			require.Equal(t, testVerdictFail, findResult(t, run(t, cl), "CLValidator").Verdict)
		})
	}
}

func TestRegistrationConsolidationAndWrite(t *testing.T) {
	e := loadRegVector(t)
	dir := t.TempDir()

	res, err := runTestRegistration(t.Context(), io.Discard, testRegistrationConfig{
		Quiet: true, Timeout: time.Minute,
		Request:      regKindConsolidation,
		BLSPubkey:    "0x" + strings.Repeat("bb", 48),
		TargetPubkey: e.BLSPubkey,
		ChainID:      31337,
		Network:      "devnet",
		WriteDir:     dir,
	})
	require.NoError(t, err)
	require.Equal(t, testVerdictOk, findResult(t, res, "Calldata").Verdict)
	require.Equal(t, "128 B", findResult(t, res, "Calldata").Measurement)
	require.Equal(t, testVerdictSkipped, findResult(t, res, "Signature").Verdict)

	files, err := filepath.Glob(filepath.Join(dir, "pq_registrations", "pq_registration_data-*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)

	b, err := os.ReadFile(files[0])
	require.NoError(t, err)

	var entries []map[string]any
	require.NoError(t, json.Unmarshal(b, &entries))
	require.Len(t, entries, 1)
	require.Equal(t, e.BLSPubkey, entries[0]["target_pubkey"])
	require.Equal(t, "devnet", entries[0]["network_name"])
	require.NotContains(t, entries[0], "signature")
	require.Contains(t, entries[0], "charon_version")
}

func TestRegistrationPreregistration(t *testing.T) {
	e := loadRegVector(t)

	res, err := runTestRegistration(t.Context(), io.Discard, testRegistrationConfig{
		Quiet: true, Timeout: time.Minute,
		Request:               regKindPreregistration,
		XMSSPubkey:            e.XMSSPubkey,
		VRFRoot:               e.VRFRoot,
		WithdrawalHex:         regTestSender,
		CredsPrefix:           "0x02",
		GenesisForkVersion:    "0x10000910",
		GenesisValidatorsRoot: "0x" + strings.Repeat("21", 32),
	})
	require.NoError(t, err)
	require.Equal(t, testVerdictOk, findResult(t, res, "KeyMaterial").Verdict)
	require.Equal(t, "provisional format", findResult(t, res, "KeyMaterial").Measurement)
	// No signature: the message is computed, nothing is signed.
	require.Equal(t, testVerdictSkipped, findResult(t, res, "Signature").Verdict)

	// --sign-pop never signs a preregistration.
	_, err = runTestRegistration(t.Context(), io.Discard, testRegistrationConfig{
		Quiet: true, Timeout: time.Minute,
		Request:    regKindPreregistration,
		SignPoP:    true,
		RecordsDir: t.TempDir(),
	})
	require.ErrorContains(t, err, "never signed here")
}

func TestRegistrationBench(t *testing.T) {
	var got pq.LocalBenchConfig

	res, err := runTestRegistration(t.Context(), io.Discard, testRegistrationConfig{
		Quiet: true, Timeout: time.Minute, TestCases: []string{"KeyMaterial"},
		Request:        regKindRegistration,
		Bench:          true,
		BenchLayout:    "orbit-v0",
		BenchRole:      "core",
		LifetimeEpochs: 246544,
		BenchLeaves:    256,
		BenchThreshold: 3,
		BenchNodes:     4,
		BenchVals:      2,
		benchRunner: func(_ context.Context, c pq.LocalBenchConfig) (pq.LocalBenchResult, error) {
			got = c
			return pq.LocalBenchResult{Operators: 4, Threshold: 3, Leaves: 256, Elapsed: 2560 * time.Millisecond, BytesSent: []uint64{256 * 1_423_845}}, nil
		},
	})
	require.NoError(t, err)
	require.Equal(t, pq.LocalBenchConfig{Operators: 4, Threshold: 3, Leaves: 256}, got)

	bench := res.Targets["dkg bench (local)"]
	require.Len(t, bench, 4)
	require.Equal(t, testVerdictOk, bench[0].Verdict)

	// orbit-v0 core, 3 years: 312,096 leaves; 10 ms per leaf on the host for 4 operators is 2.5 ms per operator.
	require.Equal(t, "0.43 h per operator", bench[1].Measurement)
	require.Equal(t, "888.8 GB sent per operator", bench[2].Measurement)
	require.Equal(t, testVerdictSkipped, bench[3].Verdict)

	leaves, err := benchKeyLeaves("gasper-v0", "core", 12600)
	require.NoError(t, err)
	require.EqualValues(t, 16952, leaves, "the devnet gasper-v0 key of dkg/pq/README.md")
}

// TestRegistrationPublishAndOutput writes the JSON result and publishes it to a mock Obol API under its own key.
func TestRegistrationPublishAndOutput(t *testing.T) {
	var body bytes.Buffer

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(&body, r.Body)

		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	out := filepath.Join(t.TempDir(), "out.json")

	_, err := runTestRegistration(t.Context(), io.Discard, testRegistrationConfig{
		OutputJSON: out, Quiet: true, Timeout: time.Minute, Publish: true, PublishAddr: srv.URL,
		PublishPrivateKeyFile: filepath.Join(t.TempDir(), "missing-key"),
		Request:               regKindRegistration,
		CheckFile:             filepath.Join(regTestDir, "vector.json"),
	})
	require.NoError(t, err)

	var file allCategoriesResult

	b, err := os.ReadFile(out)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &file))
	require.Equal(t, registrationCategory, file.Registration.CategoryName)

	var posted obolAPIResult
	require.NoError(t, json.Unmarshal(body.Bytes(), &posted))
	require.Equal(t, registrationCategory, posted.Data.Registration.CategoryName)
	require.Empty(t, posted.Data.Infra.CategoryName)
}

func TestRegistrationPreregistrationState(t *testing.T) {
	e := loadRegVector(t)

	r := &regRequest{Kind: regKindPreregistration, XMSSPubkey: [40]byte(mustHex(t, e.XMSSPubkey)), VRFRoot: [40]byte(mustHex(t, e.VRFRoot))}
	r.Credentials[0] = 0x02

	type prereg = struct {
		Pubkey                string `json:"pubkey"`
		WithdrawalCredentials string `json:"withdrawal_credentials"`
		VRFRoot               string `json:"vrf_root"`
		ExpiryEpoch           string `json:"expiry_epoch"`
	}

	hx := func(b []byte) string { return "0x" + hex.EncodeToString(b) }
	base := testResult{Name: "CLRegistrationState"}

	empty := []prereg{}

	require.Equal(t, testVerdictSkipped, regPreregistrationState(base, regState{}, r).Verdict, "not pq-orbit")
	require.Equal(t, "not preregistered", regPreregistrationState(base, regState{Preregistrations: &empty}, r).Measurement)

	same := []prereg{{Pubkey: e.XMSSPubkey, WithdrawalCredentials: hx(r.Credentials[:]), VRFRoot: e.VRFRoot, ExpiryEpoch: "9000"}}
	got := regPreregistrationState(base, regState{Preregistrations: &same}, r)
	require.Equal(t, testVerdictOk, got.Verdict)
	require.Contains(t, got.Suggestion, "do not resend")

	other := []prereg{{Pubkey: e.XMSSPubkey, WithdrawalCredentials: hx(make([]byte, 32)), VRFRoot: e.VRFRoot, ExpiryEpoch: "9000"}}
	require.Equal(t, testVerdictFail, regPreregistrationState(base, regState{Preregistrations: &other}, r).Verdict)

	st := regState{Preregistrations: &empty}
	st.PendingDeposits = append(st.PendingDeposits, struct {
		Pubkey                string `json:"pubkey"`
		WithdrawalCredentials string `json:"withdrawal_credentials"`
	}{Pubkey: "0x0000000000000000" + strings.TrimPrefix(e.XMSSPubkey, "0x")})
	require.Equal(t, testVerdictFail, regPreregistrationState(base, st, r).Verdict, "pending deposit")
}

// TestRegistrationFromLocks takes the BLS key and withdrawal address from a v1 lock and the leanXMSS key and VRF root
// from a PQ lock, checked against the keystore.
func TestRegistrationFromLocks(t *testing.T) {
	e := loadRegVector(t)
	dir := t.TempDir()

	lock, _, _ := cluster.NewForT(t, 1, 3, 4, 1, rand.New(rand.NewSource(1)))
	b, err := json.Marshal(lock)
	require.NoError(t, err)

	lockFile := filepath.Join(dir, "cluster-lock.json")
	require.NoError(t, os.WriteFile(lockFile, b, 0o600))

	ks, err := os.ReadFile(filepath.Join(regTestDir, "keystore-0-pbkdf2.json"))
	require.NoError(t, err)

	var keystore struct {
		Leaves []map[string]uint32 `json:"leaves"`
		Cache  struct {
			SHA256       string `json:"sha256"`
			HashTreeRoot string `json:"hash_tree_root"`
		} `json:"cache"`
	}
	require.NoError(t, json.Unmarshal(ks, &keystore))

	pqLock := map[string]any{"distributed_validators": []map[string]any{{
		"scheme": "leanxmss-threshold-prawns-v0", "t": 3, "n": 4, "xmss_pubkey": e.XMSSPubkey, "vrf_root": e.VRFRoot,
		"vrf_slots": 16, "leaves": keystore.Leaves, "cache_sha256": keystore.Cache.SHA256, "cache_root": keystore.Cache.HashTreeRoot,
	}}}
	b, err = json.Marshal(pqLock)
	require.NoError(t, err)

	pqLockFile := filepath.Join(dir, "pq-cluster-lock.json")
	require.NoError(t, os.WriteFile(pqLockFile, b, 0o600))

	cfg := testRegistrationConfig{
		Quiet: true, Timeout: time.Minute, TestCases: []string{"KeyMaterial"},
		Request:    regKindRegistration,
		LockFile:   lockFile,
		PQLockFile: pqLockFile,
		Keystores:  []string{filepath.Join(regTestDir, "keystore-0-pbkdf2.json")},
		ChainID:    31337,
	}

	require.NoError(t, loadRegistrationRequests(t.Context(), &cfg))
	require.Len(t, cfg.requests, 1)

	r := cfg.requests[0]
	require.NoError(t, r.loadErr)
	require.Equal(t, lock.Validators[0].PubKey, r.BLSPubkey[:])
	require.Equal(t, lock.WithdrawalAddresses()[0], "0x"+hex.EncodeToString(r.Withdrawal[:]))
	require.Equal(t, mustHex(t, e.XMSSPubkey), r.XMSSPubkey[:])
	require.Equal(t, mustHex(t, e.VRFRoot), r.VRFRoot[:])
	require.Equal(t, "0", r.LockIdx)

	// A keystore of another key than the PQ lock's is refused.
	pqLock["distributed_validators"].([]map[string]any)[0]["xmss_pubkey"] = "0x" + strings.Repeat("11", 40)
	b, err = json.Marshal(pqLock)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(pqLockFile, b, 0o600))

	cfg.requests = nil
	require.NoError(t, loadRegistrationRequests(t.Context(), &cfg))
	require.ErrorContains(t, cfg.requests[0].loadErr, "keystore public key differs")
}
