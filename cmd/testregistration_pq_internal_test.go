// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package cmd

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/testutil"
)

// regVectorDir holds the 3-of-4 tlxmss ERC vector key (dealt from fixed seeds, with a VRF root).
const regVectorDir = "testdata/pqregistration"

// The BLS key of ethstaker-deposit-cli's pq_registration tests, and chain 31337.
const (
	regVectorBLS   = "0x739e40c752e9f0dcf5771f5725dc63db87b606c4de2a37459c06555419eef17720e5722c178002f0ae7b22a8afe8389f"
	regVectorChain = 31337
)

// regVectorShares copies the vector keystores of the given operators to a temp dir, as the sign path finds a cache
// next to them, and returns their paths.
func regVectorShares(t *testing.T, ops ...int) []string {
	t.Helper()

	dir := t.TempDir()

	var paths []string

	for _, op := range ops {
		name := "keystore-" + string(rune('0'+op)) + "-pbkdf2.json"

		b, err := os.ReadFile(filepath.Join(regVectorDir, name))
		require.NoError(t, err)

		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))

		paths = append(paths, p)
	}

	return paths
}

func regSignConfig(t *testing.T, records string, keystores []string) testRegistrationConfig {
	t.Helper()

	return testRegistrationConfig{
		Quiet: true, Timeout: time.Minute,
		Request:      regKindRegistration,
		BLSPubkey:    regVectorBLS,
		Keystores:    keystores,
		PasswordFile: filepath.Join(regVectorDir, "password.txt"),
		CacheFile:    filepath.Join(regVectorDir, "cache.ssz"),
		SignPoP:      true,
		RecordsDir:   records,
		ChainID:      regVectorChain,
		Network:      "devnet",
	}
}

// TestRegistrationSignPoP signs the proof of possession of the vector key with three local shares, verifies it with
// tlxmss, writes the ethstaker-compatible file and checks it against the committed vector. Resigning the same message
// from the same records is idempotent; a message for another chain at leaf 0 is refused by the records.
func TestRegistrationSignPoP(t *testing.T) {
	require.True(t, pqdv.Supported)

	records := t.TempDir()
	out := t.TempDir()

	cfg := regSignConfig(t, records, regVectorShares(t, 0, 1, 2))
	cfg.WriteDir = out
	cfg.ProvisionRecords = true // A key that has never signed.

	res, err := runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)

	results := res.Targets["registration 0x739e40c752e9f0dc"]
	require.NotEmpty(t, results)

	verdicts := map[string]testVerdict{}
	for _, r := range results {
		verdicts[r.Name] = r.Verdict
		require.NotEqual(t, testVerdictFail, r.Verdict, "%s: %v", r.Name, r.Error)
	}

	for _, name := range []string{"KeyMaterial", "ChainID", "Signature", "SignatureVerify", "Calldata"} {
		require.Equal(t, testVerdictOk, verdicts[name], name)
	}

	files, err := filepath.Glob(filepath.Join(out, "pq_registrations", "pq_registration_data-*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)

	b, err := os.ReadFile(files[0])
	require.NoError(t, err)

	var entries []regEntry
	require.NoError(t, json.Unmarshal(b, &entries))
	require.Len(t, entries, 1)

	entries[0].CharonVersion = "" // Varies by build.
	testutil.RequireGoldenJSON(t, entries, testutil.WithFilename("pqregistration/vector.json"))

	// The file checks, entry by entry, without key inputs.
	check := testRegistrationConfig{Quiet: true, Timeout: time.Minute, Request: regKindRegistration, CheckFile: files[0]}
	res, err = runTestRegistration(t.Context(), io.Discard, check)
	require.NoError(t, err)

	for _, results := range res.Targets {
		for _, r := range results {
			require.NotEqual(t, testVerdictFail, r.Verdict, "%s: %v", r.Name, r.Error)
		}
	}

	// The same message from the same records: the same signature.
	again, err := runTestRegistration(t.Context(), io.Discard, regSignConfig(t, records, regVectorShares(t, 0, 1, 2)))
	require.NoError(t, err)
	require.Equal(t, testVerdictOk, findResult(t, again, "Signature").Verdict)

	// Another chain is another message at leaf 0: the leaf records refuse it.
	other := regSignConfig(t, records, regVectorShares(t, 0, 1, 2))
	other.ChainID = regVectorChain + 1
	refused, err := runTestRegistration(t.Context(), io.Discard, other)
	require.NoError(t, err)
	require.Equal(t, testVerdictFail, findResult(t, refused, "Signature").Verdict)
}

// TestRegistrationSignNeedsRecords refuses to sign from shares without leaf records unless --provision-records is
// given, and writes nothing.
func TestRegistrationSignNeedsRecords(t *testing.T) {
	out := t.TempDir()

	cfg := regSignConfig(t, t.TempDir(), regVectorShares(t, 0, 1, 2))
	cfg.WriteDir = out

	_, err := runTestRegistration(t.Context(), io.Discard, cfg)
	require.ErrorContains(t, err, "no complete request to write")

	cfg.WriteDir = ""
	res, err := runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)

	sig := findResult(t, res, "Signature")
	require.Equal(t, testVerdictFail, sig.Verdict)
	require.ErrorContains(t, sig.Error, "no leaf records")

	files, err := filepath.Glob(filepath.Join(out, "*", "*"))
	require.NoError(t, err)
	require.Empty(t, files)
}

// TestRegistrationTamperedSignature fails the local verification of a proof of possession for another key.
func TestRegistrationTamperedSignature(t *testing.T) {
	var entries []regEntry

	b, err := os.ReadFile(filepath.Join(regVectorDir, "vector.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &entries))

	cfg := testRegistrationConfig{
		Quiet: true, Timeout: time.Minute,
		Request:    regKindRegistration,
		BLSPubkey:  regVectorBLS,
		XMSSPubkey: entries[0].XMSSPubkey,
		VRFRoot:    entries[0].VRFRoot,
		Signature:  entries[0].Signature,
		ChainID:    regVectorChain + 1, // Another chain: another message.
	}

	res, err := runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Equal(t, testVerdictFail, findResult(t, res, "SignatureVerify").Verdict)

	cfg.ChainID = regVectorChain
	res, err = runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Equal(t, testVerdictOk, findResult(t, res, "SignatureVerify").Verdict)
}

// TestRegistrationKeygenPQCLI runs the keygen group's dry run through the command as one JSON object.
func TestRegistrationKeygenPQCLI(t *testing.T) {
	stdout, code, err := runCLI(t, "alpha", "test", "registration", "--groups", "keygen", "--operators", "4",
		"--duration", "1ms", "--test-cases", "CeremonySpeed", "--json")
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res := decodeCLIResult(t, stdout)
	require.Len(t, res.Entries, 1)

	e := res.Entries[0]
	require.Equal(t, registrationGroupKeygen, e.MessageType)
	require.Equal(t, "4 operator ceremony", e.Label)
	require.Equal(t, entryOK, e.Status)
	require.Len(t, e.Checks, 2)
	require.Equal(t, "CeremonySpeed", e.Checks[0].Name)
	require.Equal(t, registrationKeyTime, e.Checks[1].Name)
}
