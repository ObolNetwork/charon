// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
)

// TestPublishOutput covers the move of a finished working dir: the caches, the lock and a fresh participation mark for
// charon, the keystores, passwords and one-off files to the VC's tree in one rename; nothing else survives, nothing secret is in
// charon's files, and a second run refuses to overwrite the output.
func TestPublishOutput(t *testing.T) {
	cl, keys, _ := cluster.NewForT(t, 1, 2, 3, 1, rand.New(rand.NewSource(1)))
	lock := signedLock(t, V2DefinitionForT(t, cl.Definition, 4, false), keys, testLockVals(1))

	data := t.TempDir()
	vdir := filepath.Join(data, workDirName, "validator_0")

	require.NoError(t, os.MkdirAll(filepath.Join(vdir, OneOffRecordsDir, "0"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, keystoreName), []byte(`{"crypto":{"kdf":{}},"pubkey":"ab","index":0}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, passwordName), []byte("pass"), 0o400))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, cacheName), []byte("cache"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, OneOffRecordsDir, "0", "leafguard-0"), []byte("r"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, OneOffRhoFile), []byte("{}"), 0o600))

	require.ErrorContains(t, CheckNoSecrets(data), "share secret")
	require.NoError(t, publishOutput(data, lock))

	require.NoDirExists(t, filepath.Join(data, workDirName))
	require.NoDirExists(t, filepath.Join(data, validatorKeysStaging))
	require.FileExists(t, filepath.Join(data, lockFileName))
	require.FileExists(t, filepath.Join(data, "participation.json"))

	cache, err := os.ReadFile(CacheFile(data, lock.Validators[0].XMSSPubKey))
	require.NoError(t, err)
	require.Equal(t, "cache", string(cache))

	keysDir := filepath.Join(data, ValidatorKeysDirName)
	keystore, password := KeystoreFiles(keysDir, 0)
	require.FileExists(t, keystore)
	require.FileExists(t, password)
	require.Equal(t, password, PasswordFileOfKeystore(keystore))
	require.Equal(t, CacheFile(data, "0xab"), CacheFileOfKeystore(keystore, "0xab"))

	// The share's one-off records and precomputed round 1 move to its one-off dir in the VC's tree.
	require.FileExists(t, filepath.Join(OneOffRecords(OneOffDir(keystore), 0), "leafguard-0"))
	require.FileExists(t, filepath.Join(OneOffDir(keystore), OneOffRhoFile))

	// charon's files hold no secret; the VC's tree does, so charon refuses a data dir that still holds it.
	require.NoError(t, CheckNoSecrets(filepath.Join(data, CachesDirName)))
	require.ErrorContains(t, CheckNoSecrets(data), "share secret")
	require.NoError(t, os.RemoveAll(keysDir))
	require.NoError(t, CheckNoSecrets(data))

	// A second run refuses the existing output, before any ceremony: each part alone.
	require.ErrorContains(t, checkOutputDirs(data), "earlier key generation")

	for _, name := range []string{lockFileName, CachesDirName, pqdv.ParticipationFile, ValidatorKeysDirName} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o600))
		require.ErrorContains(t, checkOutputDirs(dir), "earlier key generation", name)
	}
}

// TestCheckNoSecretsMissingDir is fine with a missing dir.
func TestCheckNoSecretsMissingDir(t *testing.T) {
	require.NoError(t, CheckNoSecrets(filepath.Join(t.TempDir(), "missing")))
}
