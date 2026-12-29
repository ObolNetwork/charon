// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// The two output trees of a PQ key ceremony or a trusted dealer, siblings in the data directory:
//
//   - <data-dir>/pq is charon's: the lock, and per validator its public keystore (the keystore without its crypto
//     section) and public cache. It holds no secret once the ceremony is done.
//   - <data-dir>/pq-validator-keys is the validator client's: per validator the encrypted share (keystore.json), its
//     password (keystore.txt, when generated), the one-off records and one_off_rho.json, plus the lock hash as a
//     deployment identifier. It appears in one rename, only after every operator signed the same lock, so a failed
//     ceremony leaves nothing a VC can activate. Mount it into the VC only, as validator_keys is for BLS.
const (
	// ValidatorKeysDirName is the VC's tree, a sibling of the pq dir.
	ValidatorKeysDirName = "pq-validator-keys"
	// PublicKeystoreName is a validator's keystore without its crypto section, in charon's tree.
	PublicKeystoreName = "keystore-public.json"
	// LockHashFile holds the lock hash in the VC's tree, a deployment identifier an operator can compare with its
	// configuration.
	LockHashFile = "lock_hash"

	validatorKeysStaging = ".pq-validator-keys.staging"
)

// vcFiles are the per-validator files that move to the VC's tree.
var vcFiles = []string{keystoreName, passwordName, OneOffRecordsDir, OneOffRhoFile}

// ValidatorKeysDir returns the VC's tree next to a pq dir.
func ValidatorKeysDir(pqDir string) string {
	return filepath.Join(filepath.Dir(pqDir), ValidatorKeysDirName)
}

// CachePath returns the public cache of the keystore at path: next to it if present, else in charon's tree, the
// validator directory of the same name under the pq dir next to the VC's tree.
func CachePath(keystorePath string) string {
	dir := filepath.Dir(keystorePath)
	if _, err := os.Stat(filepath.Join(dir, cacheName)); err == nil {
		return filepath.Join(dir, cacheName)
	}

	return filepath.Join(filepath.Dir(filepath.Dir(dir)), pqDirName, filepath.Base(dir), cacheName)
}

// checkOutputDirs fails unless the pq dir is empty or missing, and neither the VC's tree nor its staging dir exists.
func checkOutputDirs(pqDir string) error {
	if err := checkPQDir(pqDir); err != nil {
		return err
	}

	for _, dir := range []string{ValidatorKeysDir(pqDir), filepath.Join(filepath.Dir(pqDir), validatorKeysStaging)} {
		if _, err := os.Stat(dir); err == nil {
			return errors.New("PQ validator keys dir exists, move it away to make PQ keys again", z.Str("dir", dir))
		} else if !os.IsNotExist(err) {
			return errors.Wrap(err, "stat PQ validator keys dir", z.Str("dir", dir))
		}
	}

	return nil
}

// publishValidatorKeys splits a finished pq dir: each validator's public keystore stays in charon's tree, its secret
// files move to a staging dir, and the staging dir becomes the VC's tree in one rename. Call it only after the lock is
// written; numVals is the lock's validator count.
func publishValidatorKeys(pqDir string, lockHash string, numVals int) error {
	staging := filepath.Join(filepath.Dir(pqDir), validatorKeysStaging)
	if err := os.Mkdir(staging, 0o700); err != nil {
		return errors.Wrap(err, "create PQ validator keys staging dir")
	}

	for v := range numVals {
		name := fmt.Sprintf("validator_%d", v)
		src, dst := filepath.Join(pqDir, name), filepath.Join(staging, name)

		if err := writePublicKeystore(filepath.Join(src, keystoreName), filepath.Join(src, PublicKeystoreName)); err != nil {
			return err
		}

		if err := os.Mkdir(dst, 0o700); err != nil {
			return errors.Wrap(err, "create PQ validator keys dir")
		}

		for _, f := range vcFiles {
			if err := os.Rename(filepath.Join(src, f), filepath.Join(dst, f)); err != nil && !os.IsNotExist(err) {
				return errors.Wrap(err, "move to PQ validator keys", z.Str("file", f))
			}
		}

		if err := syncDir(dst); err != nil {
			return err
		}

		if err := syncDir(src); err != nil {
			return err
		}
	}

	if err := os.WriteFile(filepath.Join(staging, LockHashFile), []byte(lockHash+"\n"), 0o400); err != nil {
		return errors.Wrap(err, "write lock hash")
	}

	if err := syncDir(staging); err != nil {
		return err
	}

	if err := os.Rename(staging, ValidatorKeysDir(pqDir)); err != nil {
		return errors.Wrap(err, "publish PQ validator keys")
	}

	return syncDir(filepath.Dir(pqDir))
}

// writePublicKeystore writes the keystore at path without its crypto section.
func writePublicKeystore(path, out string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return errors.Wrap(err, "read keystore")
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return errors.Wrap(err, "parse keystore")
	}

	delete(fields, "crypto")

	b, err = json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return errors.Wrap(err, "marshal public keystore")
	}

	if err := os.WriteFile(out, b, 0o600); err != nil {
		return errors.Wrap(err, "write public keystore")
	}

	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return errors.Wrap(err, "open dir", z.Str("dir", dir))
	}
	defer d.Close()

	if err := d.Sync(); err != nil {
		return errors.Wrap(err, "sync dir", z.Str("dir", dir))
	}

	return nil
}

// CheckNoSecrets fails if charon's pq dir holds a share keystore or its password, as a pq dir of a failed ceremony
// does, or one a VC tree was copied into. charon reads only public files there.
func CheckNoSecrets(pqDir string) error {
	err := filepath.WalkDir(pqDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == pqDir {
				return nil
			}

			return errors.Wrap(err, "walk pq dir")
		}

		if d.IsDir() {
			return nil
		}

		if name := d.Name(); name == keystoreName || name == passwordName || strings.HasPrefix(name, "leafguard") {
			return errors.New("a share secret or signer record in charon's pq dir: keep it in the validator client's "+
				ValidatorKeysDirName+" only", z.Str("file", path))
		}

		return nil
	})
	if err != nil {
		return errors.Wrap(err, "check pq dir")
	}

	return nil
}
