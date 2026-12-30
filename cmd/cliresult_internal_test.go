// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/cluster"
)

// noStdin fails the test on any read: the commands never prompt.
type noStdin struct{ t *testing.T }

func (r noStdin) Read([]byte) (int, error) {
	r.t.Error("the command read stdin: it must never prompt")
	return 0, io.EOF
}

// runCLI runs charon with args, like the binary, and returns its stdout, its error and the process exit code.
func runCLI(t *testing.T, args ...string) (string, int, error) {
	t.Helper()

	var stdout bytes.Buffer

	root := New()
	root.SetArgs(args)
	root.SetOut(&stdout)
	root.SetErr(io.Discard)
	root.SetIn(noStdin{t: t})

	err := root.ExecuteContext(t.Context())

	return stdout.String(), ExitCode(err), err
}

// decodeCLIResult decodes stdout as exactly one result object with no unknown fields.
func decodeCLIResult(t *testing.T, stdout string) cliResult {
	t.Helper()

	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()

	var res cliResult
	require.NoError(t, dec.Decode(&res), stdout)
	require.False(t, dec.More(), "stdout holds one object only")
	require.Equal(t, cliResultVersion, res.Version)
	require.NotNil(t, res.Entries)
	require.NotNil(t, res.Files)

	return res
}

func TestExitCodes(t *testing.T) {
	plain := errors.New("plain")

	require.Equal(t, 0, ExitCode(nil))
	require.Equal(t, 1, ExitCode(plain))
	require.Equal(t, 1, ExitCode(usageErr(plain)))
	require.Equal(t, 2, ExitCode(safetyErr(codeNoRecord, plain)))
	require.Equal(t, 3, ExitCode(partialErr(1, 2)))
	require.Equal(t, 4, ExitCode(networkErr(plain)))
	require.NoError(t, partialErr(0, 2))

	// Wrapping keeps the code; a coded error keeps its first code.
	wrapped := errors.Wrap(safetyErr(codeBindingConflict, plain), "outer")
	require.Equal(t, 2, ExitCode(wrapped))
	require.Equal(t, codeBindingConflict, errorCode(wrapped))
	require.Equal(t, codeBindingConflict, errorCode(networkErr(wrapped)))
	require.Equal(t, codeInternal, errorCode(plain))

	res := newCLIResult("x")
	res.finish(partialErr(1, 2))
	require.Equal(t, "partial", res.Status)
	require.Equal(t, codePartial, res.Error.Code)

	res = newCLIResult("x")
	res.finish(nil)
	require.Equal(t, "ok", res.Status)
	require.Nil(t, res.Error)
}

func TestSelectValidators(t *testing.T) {
	keys := []string{"0xaa", "0xbb", "0xcc"}
	at := func(i int) string { return keys[i] }

	all, err := selectValidators(3, at, nil, nil)
	require.NoError(t, err)
	require.Equal(t, []int{0, 1, 2}, all)

	got, err := selectValidators(3, at, []int{2, 0}, nil)
	require.NoError(t, err)
	require.Equal(t, []int{0, 2}, got, "always in lock order")

	got, err = selectValidators(3, at, nil, []string{"0xCC", "aa"})
	require.NoError(t, err)
	require.Equal(t, []int{0, 2}, got)

	for _, tc := range []struct {
		idxs []int
		pks  []string
		err  string
	}{
		{[]int{3}, nil, "not in the lock"},
		{[]int{1, 1}, nil, "selected twice"},
		{nil, []string{"0xdd"}, "not in the lock"},
		{nil, []string{"0xaa", "0xAA"}, "selected twice"},
		{[]int{0}, []string{"0xaa"}, "not both"},
	} {
		_, err := selectValidators(3, at, tc.idxs, tc.pks)
		require.ErrorContains(t, err, tc.err)
		require.Equal(t, exitUsage, ExitCode(err))
	}
}

// TestRegistrationJSONAndExitCodes checks a batch file through the CLI: one JSON object on stdout, an entry per
// request, exit 0 when all pass and 3 when an entry fails a check.
func TestRegistrationJSONAndExitCodes(t *testing.T) {
	checks := "--test-cases=KeyMaterial,ChainID,Signature,Calldata,RegistrationFile"

	stdout, code, err := runCLI(t, "alpha", "test", "registration", "--json", checks,
		"--registration-file", filepath.Join(regTestDir, "vector.json"))
	require.NoError(t, err)
	require.Equal(t, 0, code)

	res := decodeCLIResult(t, stdout)
	require.Equal(t, "ok", res.Status)
	require.Len(t, res.Entries, 1)
	require.Equal(t, entryOK, res.Entries[0].Status)
	require.Len(t, res.Entries[0].Checks, 5)
	require.Equal(t, uint64(31337), res.ChainID)

	// Two entries, one with a tampered calldata: the batch runs on and exits 3.
	good := loadRegVector(t)
	bad := good
	cd := mustHex(t, bad.Calldata)
	cd[128] = 32
	bad.Calldata = "0x" + hex.EncodeToString(cd)

	b, err := json.Marshal([]regEntry{good, bad})
	require.NoError(t, err)

	file := filepath.Join(t.TempDir(), "batch.json")
	require.NoError(t, os.WriteFile(file, b, 0o600))

	stdout, code, err = runCLI(t, "alpha", "test", "registration", "--json", checks, "--registration-file", file)
	require.Error(t, err)
	require.Equal(t, exitPartial, code)

	res = decodeCLIResult(t, stdout)
	require.Equal(t, "partial", res.Status)
	require.Equal(t, exitPartial, res.ExitCode)
	require.Equal(t, codePartial, res.Error.Code)
	require.Len(t, res.Entries, 2)
	require.Equal(t, entryOK, res.Entries[0].Status)
	require.Equal(t, entryFailed, res.Entries[1].Status)
	require.Equal(t, codeCheckFailed, res.Entries[1].Error.Code)
	require.Contains(t, res.Entries[1].Error.Message, "Calldata")

	// Without --json the exit code is the same and stdout holds the table.
	stdout, code, _ = runCLI(t, "alpha", "test", "registration", checks, "--registration-file", file)
	require.Equal(t, exitPartial, code)
	require.NotContains(t, stdout, cliResultVersion)

	// An input error: exit 1 and still one JSON object.
	stdout, code, err = runCLI(t, "alpha", "test", "registration", "--json", "--request", "nope")
	require.Error(t, err)
	require.Equal(t, exitUsage, code)
	res = decodeCLIResult(t, stdout)
	require.Equal(t, "failed", res.Status)
	require.Contains(t, res.Error.Message, "unknown --request")
}

// TestRegistrationBatchFromLocks makes one request per lock validator by default, or per --validator-indices.
func TestRegistrationBatchFromLocks(t *testing.T) {
	skipOneOffV2(t)

	e := loadRegVector(t)
	dir := t.TempDir()

	lock, _, _ := cluster.NewForT(t, 3, 3, 4, 1, rand.New(rand.NewSource(1)))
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

	var vals []map[string]any
	for _, x := range []string{e.XMSSPubkey, "0x" + strings.Repeat("11", 40), "0x" + strings.Repeat("22", 40)} {
		vals = append(vals, map[string]any{
			"scheme": "leanxmss-threshold-prawns-v0", "t": 3, "n": 4, "xmss_pubkey": x, "vrf_root": e.VRFRoot,
			"leaves": keystore.Leaves, "cache_sha256": keystore.Cache.SHA256, "cache_root": keystore.Cache.HashTreeRoot,
		})
	}

	b, err = json.Marshal(map[string]any{"distributed_validators": vals})
	require.NoError(t, err)

	pqLockFile := filepath.Join(dir, "pq-cluster-lock.json")
	require.NoError(t, os.WriteFile(pqLockFile, b, 0o600))

	cfg := testRegistrationConfig{Request: regKindRegistration, LockFile: lockFile, PQLockFile: pqLockFile, ChainID: 31337}
	require.NoError(t, loadRegistrationRequests(t.Context(), &cfg))
	require.Len(t, cfg.requests, 3)

	for i, r := range cfg.requests {
		require.NoError(t, r.loadErr)
		require.Equal(t, lock.Validators[i].PubKey, r.BLSPubkey[:])
		require.Equal(t, mustHex(t, vals[i]["xmss_pubkey"].(string)), r.XMSSPubkey[:])
	}

	cfg = testRegistrationConfig{Request: regKindRegistration, LockFile: lockFile, PQLockFile: pqLockFile, ChainID: 31337, ValidatorIdxs: []int{2, 0}}
	require.NoError(t, loadRegistrationRequests(t.Context(), &cfg))
	require.Len(t, cfg.requests, 2)
	require.Equal(t, "0", cfg.requests[0].LockIdx, "in lock order")
	require.Equal(t, "2", cfg.requests[1].LockIdx)

	// A single-key input names one validator.
	cfg.Signature = "0x00"
	require.ErrorContains(t, loadRegistrationRequests(t.Context(), &cfg), "single-key input")
}
