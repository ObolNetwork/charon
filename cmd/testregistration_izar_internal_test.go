// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// izarCL is a beacon node with at most one validator and some pending deposits for the test key.
type izarCL struct {
	key       string // 40-byte key, hex without 0x.
	validator string // Execution address of the key's validator; empty for none.
	// byShortKey serves the validator only under the 40-byte key, as a client that does not pad it would.
	byShortKey bool
	// final serves the validator in the finalized state too.
	final     bool
	pending   []string // Execution addresses of the pending deposits, in queue order.
	pendingAt string
	finalized string
}

func (m *izarCL) handler(t *testing.T) http.HandlerFunc {
	t.Helper()

	padded := strings.Repeat("00", 8) + m.key

	return func(w http.ResponseWriter, r *http.Request) {
		write := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }

		switch {
		case strings.HasPrefix(r.URL.Path, "/eth/v1/beacon/states/head/validators/0x"),
			m.final && strings.HasPrefix(r.URL.Path, "/eth/v1/beacon/states/finalized/validators/0x"):
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/0x")+3:]

			want := padded
			if m.byShortKey {
				want = m.key
			}

			if m.validator == "" || id != want {
				w.WriteHeader(http.StatusNotFound)
				return
			}

			write(map[string]any{"index": "7", "status": "active_ongoing", "validator": map[string]any{
				"pubkey": "0x" + id, "execution_address": m.validator, "exit_epoch": "18446744073709551615",
			}})
		case r.URL.Path == "/eth/v1/beacon/states/head/pending_deposits":
			var out []map[string]string
			for _, addr := range m.pending {
				out = append(out, map[string]string{
					"pubkey": "0x" + padded, "withdrawal_credentials": "0x02" + strings.Repeat("00", 11) + strings.TrimPrefix(addr, "0x"),
					"amount": "1000000000", "slot": m.pendingAt,
				})
			}

			write(out)
		case r.URL.Path == "/eth/v1/beacon/states/head/finality_checkpoints":
			write(map[string]any{"finalized": map[string]string{"epoch": m.finalized}})
		case r.URL.Path == "/eth/v1/config/spec":
			write(map[string]string{"SLOTS_PER_EPOCH": "32"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func TestRegistrationIzarDeposit(t *testing.T) {
	e := loadRegVector(t)
	key := strings.TrimPrefix(e.XMSSPubkey, "0x")
	other := "0x00000000000000000000000000000000000000cc"

	el := newRegEL()
	el.chainID = 560048 // hoodi
	elSrv := httptest.NewServer(el.handler(t))
	t.Cleanup(elSrv.Close)

	base := testRegistrationConfig{
		Quiet: true, Timeout: time.Minute,
		Request:           regKindIzarDeposit,
		XMSSPubkey:        e.XMSSPubkey,
		VRFRoot:           e.VRFRoot,
		WithdrawalHex:     regTestSender,
		CredsPrefix:       "0x02",
		AmountETH:         1,
		SweepETH:          4096,
		Network:           "hoodi",
		DepositContract:   regTestContract,
		ExecutionEndpoint: elSrv.URL,
	}

	withCL := func(cl *izarCL) testRegistrationConfig {
		srv := httptest.NewServer(cl.handler(t))
		t.Cleanup(srv.Close)

		c := base
		c.BeaconEndpoint = srv.URL

		return c
	}

	// An unknown key: every check passes, the signature checks skip (unsigned), and --write writes the deposit.
	dir := t.TempDir()
	cfg := withCL(&izarCL{key: key})
	cfg.WriteDir = dir
	res, err := runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)

	for name, want := range map[string]testVerdict{
		"KeyMaterial":         testVerdictOk,
		"ChainID":             testVerdictOk,
		"Signature":           testVerdictSkipped,
		"Calldata":            testVerdictOk,
		"ELContract":          testVerdictOk,
		"ELSimulate":          testVerdictOk,
		"CLValidator":         testVerdictOk,
		"CLRegistrationState": testVerdictOk,
	} {
		require.Equal(t, want, findResult(t, res, name).Verdict, name)
	}

	files, err := filepath.Glob(filepath.Join(dir, "deposits", "deposit_data-*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)

	b, err := os.ReadFile(files[0])
	require.NoError(t, err)

	var entries []izarDepositEntry
	require.NoError(t, json.Unmarshal(b, &entries))
	require.Len(t, entries, 1)
	require.Equal(t, strings.Repeat("00", 8)+key, entries[0].Pubkey)
	require.Equal(t, strings.TrimPrefix(e.VRFRoot, "0x")+strings.Repeat("00", 56), entries[0].Signature)
	require.EqualValues(t, 4096, entries[0].SweepThreshold)
	require.EqualValues(t, pqreg.GweiPerETH, entries[0].Amount)
	require.Equal(t, "10000910", entries[0].ForkVersion) // hoodi
	require.True(t, strings.HasPrefix(entries[0].WithdrawalCredentials, "020010"), entries[0].WithdrawalCredentials)

	// The written file checks entry by entry, and a tampered entry fails.
	fileCfg := testRegistrationConfig{Quiet: true, Timeout: time.Minute, Request: regKindIzarDeposit, CheckFile: files[0], CredsPrefix: "0x02"}
	res, err = runTestRegistration(t.Context(), io.Discard, fileCfg)
	require.NoError(t, err)
	require.Equal(t, testVerdictOk, findResult(t, res, "RegistrationFile").Verdict)

	entries[0].Calldata = "0x" + hex.EncodeToString([]byte("tampered"))
	b, err = json.Marshal(entries)
	require.NoError(t, err)

	tampered := filepath.Join(t.TempDir(), "deposit_data-1.json")
	require.NoError(t, os.WriteFile(tampered, b, 0o600))

	fileCfg.CheckFile = tampered
	res, err = runTestRegistration(t.Context(), io.Discard, fileCfg)
	require.NoError(t, err)
	require.Equal(t, testVerdictFail, findResult(t, res, "RegistrationFile").Verdict)

	// Our own finalized validator, found by the 40-byte key: a top-up.
	res, err = runTestRegistration(t.Context(), io.Discard, withCL(&izarCL{key: key, validator: regTestSender, byShortKey: true, final: true}))
	require.NoError(t, err)
	require.Equal(t, testVerdictOk, findResult(t, res, "CLValidator").Verdict)

	// Our own validator in the head state only: wait for finality before topping it up.
	res, err = runTestRegistration(t.Context(), io.Discard, withCL(&izarCL{key: key, validator: regTestSender}))
	require.NoError(t, err)
	require.Equal(t, testVerdictAvg, findResult(t, res, "CLValidator").Verdict)

	// Someone else's validator: never deposit.
	res, err = runTestRegistration(t.Context(), io.Discard, withCL(&izarCL{key: key, validator: other}))
	require.NoError(t, err)
	require.Equal(t, testVerdictFail, findResult(t, res, "CLValidator").Verdict)

	// A front-run pending deposit ahead of ours: never deposit.
	res, err = runTestRegistration(t.Context(), io.Discard, withCL(&izarCL{key: key, pending: []string{other, regTestSender}, pendingAt: "100", finalized: "10"}))
	require.NoError(t, err)
	require.Equal(t, testVerdictFail, findResult(t, res, "CLRegistrationState").Verdict)

	// Our first deposit pending and not finalized: wait.
	res, err = runTestRegistration(t.Context(), io.Discard, withCL(&izarCL{key: key, pending: []string{regTestSender}, pendingAt: "400", finalized: "10"}))
	require.NoError(t, err)
	require.Equal(t, testVerdictAvg, findResult(t, res, "CLRegistrationState").Verdict)

	// Finalized: fine.
	res, err = runTestRegistration(t.Context(), io.Discard, withCL(&izarCL{key: key, pending: []string{regTestSender}, pendingAt: "100", finalized: "10"}))
	require.NoError(t, err)
	require.Equal(t, testVerdictOk, findResult(t, res, "CLRegistrationState").Verdict)

	// A sweep threshold out of the Izar range is refused before anything runs.
	bad := base
	bad.SweepETH = 9000
	_, err = runTestRegistration(t.Context(), io.Discard, bad)
	require.ErrorContains(t, err, "8192")
}
