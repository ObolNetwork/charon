// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPublishValidatorKeys covers the split of a finished pq dir: the public keystore and the cache stay in charon's
// tree, the secret files move to the VC's tree in one rename, with the lock hash; nothing secret is left in charon's
// tree, and a second run refuses to overwrite either tree.
func TestPublishValidatorKeys(t *testing.T) {
	data := t.TempDir()
	pqDir := filepath.Join(data, pqDirName)
	vdir := filepath.Join(pqDir, "validator_0")

	require.NoError(t, os.MkdirAll(filepath.Join(vdir, OneOffRecordsDir, "0"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, keystoreName), []byte(`{"crypto":{"kdf":{}},"pubkey":"ab","index":0}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, passwordName), []byte("pass"), 0o400))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, cacheName), []byte("cache"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, OneOffRhoFile), []byte("{}"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(vdir, OneOffRecordsDir, "0", "leafguard-0"), []byte("r"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(pqDir, lockFileName), []byte("{}"), 0o600))

	require.ErrorContains(t, CheckNoSecrets(pqDir), "share secret")
	require.NoError(t, publishValidatorKeys(pqDir, "0xabcd", 1))

	require.NoError(t, CheckNoSecrets(pqDir))
	require.FileExists(t, filepath.Join(vdir, cacheName))
	require.FileExists(t, filepath.Join(pqDir, lockFileName))

	public, err := os.ReadFile(filepath.Join(vdir, PublicKeystoreName))
	require.NoError(t, err)
	require.JSONEq(t, `{"pubkey":"ab","index":0}`, string(public))

	keys := ValidatorKeysDir(pqDir)
	require.Equal(t, filepath.Join(data, ValidatorKeysDirName), keys)

	for _, f := range []string{keystoreName, passwordName, OneOffRhoFile, filepath.Join(OneOffRecordsDir, "0", "leafguard-0")} {
		require.FileExists(t, filepath.Join(keys, "validator_0", f))
	}

	lockHash, err := os.ReadFile(filepath.Join(keys, LockHashFile))
	require.NoError(t, err)
	require.Equal(t, "0xabcd\n", string(lockHash))
	require.NoDirExists(t, filepath.Join(data, validatorKeysStaging))

	// The cache of a keystore in the VC's tree is in charon's tree.
	require.Equal(t, filepath.Join(vdir, cacheName), CachePath(filepath.Join(keys, "validator_0", keystoreName)))

	// A second run refuses the existing trees.
	require.Error(t, checkOutputDirs(pqDir))
	require.NoError(t, os.RemoveAll(pqDir))
	require.ErrorContains(t, checkOutputDirs(pqDir), "validator keys dir exists")
}

// TestCheckNoSecretsMissingDir is fine with a missing pq dir.
func TestCheckNoSecretsMissingDir(t *testing.T) {
	require.NoError(t, CheckNoSecrets(filepath.Join(t.TempDir(), "pq")))
}
