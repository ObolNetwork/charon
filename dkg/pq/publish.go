// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core/pqdv"
)

// The output of a leanXMSS key ceremony or a trusted dealer, in the data directory:
//
//   - charon's files: cluster-lock.json (the v2 lock), caches/<0xpubkey>.ssz (each validator's public cache) and
//     participation.json (a fresh restart-barrier mark). None of them is secret.
//   - validator_keys/ is the validator client's: keystore-<i>.json (the encrypted share of validator i) and
//     keystore-<i>.txt (its password), as for BLS, and one_off/keystore-<i>/ (the share's one-off records and the
//     precomputed round 1 of leaf 0's proof of possession). It appears in one rename, only after every operator signed the same
//     lock, so a failed ceremony leaves nothing a VC can activate. Mount it into the VC only.
const (
	// ValidatorKeysDirName is the VC's tree.
	ValidatorKeysDirName = "validator_keys"
	// CachesDirName holds the public caches, charon's.
	CachesDirName = "caches"

	validatorKeysStaging = ".validator_keys.staging"
)

// KeystoreFiles returns the keystore and password files of validator v in the VC's tree.
func KeystoreFiles(keysDir string, v int) (keystore, password string) {
	return filepath.Join(keysDir, fmt.Sprintf("keystore-%d.json", v)), filepath.Join(keysDir, fmt.Sprintf("keystore-%d.txt", v))
}

// CacheFile returns the public cache of the validator key (0x-prefixed hex) in charon's data dir.
func CacheFile(dataDir, pubkey string) string {
	return filepath.Join(dataDir, CachesDirName, pubkey+".ssz")
}

// CacheFileOfKeystore returns the public cache of the key (0x-prefixed hex) of a keystore in a data dir's VC tree:
// the caches dir of the same data dir.
func CacheFileOfKeystore(keystorePath, pubkey string) string {
	return CacheFile(filepath.Dir(filepath.Dir(keystorePath)), pubkey)
}

// PasswordFileOfKeystore returns the password file next to keystore-<i>.json: keystore-<i>.txt.
func PasswordFileOfKeystore(keystorePath string) string {
	return strings.TrimSuffix(keystorePath, filepath.Ext(keystorePath)) + ".txt"
}

// checkOutputDirs fails unless the working dir is empty or missing, and no lock, caches or VC tree of an earlier run
// exists in the data dir.
func checkOutputDirs(dataDir string) error {
	if err := checkPQDir(filepath.Join(dataDir, workDirName)); err != nil {
		return err
	}

	for _, name := range []string{lockFileName, CachesDirName, pqdv.ParticipationFile, ValidatorKeysDirName, validatorKeysStaging} {
		path := filepath.Join(dataDir, name)
		if _, err := os.Stat(path); err == nil {
			return errors.New("the data dir holds the output of an earlier key generation; move it away to make keys again", z.Str("path", path))
		} else if !os.IsNotExist(err) {
			return errors.Wrap(err, "stat output", z.Str("path", path))
		}
	}

	return nil
}

// publishOutput moves a finished ceremony's files from the working dir to their places: the caches, the lock and a
// fresh participation mark for charon, then the keystores and passwords to the VC's tree in one rename. Call it only
// once every operator signed the lock.
func publishOutput(dataDir string, lock Lock) error {
	workDir := filepath.Join(dataDir, workDirName)

	if err := os.MkdirAll(filepath.Join(dataDir, CachesDirName), 0o755); err != nil {
		return errors.Wrap(err, "create caches dir")
	}

	for v, val := range lock.Validators {
		src := filepath.Join(workDir, fmt.Sprintf("validator_%d", v), cacheName)
		if err := os.Rename(src, CacheFile(dataDir, val.XMSSPubKey)); err != nil {
			return errors.Wrap(err, "move public cache", z.Int("validator", v))
		}
	}

	if err := syncDir(filepath.Join(dataDir, CachesDirName)); err != nil {
		return err
	}

	if err := writeLock(filepath.Join(dataDir, lockFileName), lock); err != nil {
		return err
	}

	if err := pqdv.ProvisionFence(filepath.Join(dataDir, pqdv.ParticipationFile)); err != nil {
		return err
	}

	staging := filepath.Join(dataDir, validatorKeysStaging)
	if err := os.Mkdir(staging, 0o700); err != nil {
		return errors.Wrap(err, "create validator keys staging dir")
	}

	for v := range lock.Validators {
		src := filepath.Join(workDir, fmt.Sprintf("validator_%d", v))
		keystore, password := KeystoreFiles(staging, v)

		if err := os.Rename(filepath.Join(src, keystoreName), keystore); err != nil {
			return errors.Wrap(err, "move keystore", z.Int("validator", v))
		}

		if err := os.Rename(filepath.Join(src, passwordName), password); err != nil {
			return errors.Wrap(err, "move keystore password", z.Int("validator", v))
		}

		if err := moveOneOffs(src, OneOffDir(keystore)); err != nil {
			return errors.Wrap(err, "move one-off files", z.Int("validator", v))
		}
	}

	if err := syncDir(staging); err != nil {
		return err
	}

	if err := os.Rename(staging, filepath.Join(dataDir, ValidatorKeysDirName)); err != nil {
		return errors.Wrap(err, "publish validator keys")
	}

	if err := syncDir(dataDir); err != nil {
		return err
	}

	// The working dir holds nothing anyone needs now.
	if err := os.RemoveAll(workDir); err != nil {
		return errors.Wrap(err, "remove key generation working dir")
	}

	return nil
}

// moveOneOffs moves a share's one-off records and precomputed round 1 from its working dir to its one-off dir in the
// VC's tree, if it has any.
func moveOneOffs(src, dst string) error {
	records := filepath.Join(src, OneOffRecordsDir)
	if _, err := os.Stat(records); os.IsNotExist(err) {
		return nil
	}

	if err := os.MkdirAll(dst, 0o700); err != nil {
		return errors.Wrap(err, "create one-off dir")
	}

	if err := os.Rename(records, filepath.Join(dst, OneOffRecordsDir)); err != nil {
		return errors.Wrap(err, "move one-off records")
	}

	if err := os.Rename(filepath.Join(src, OneOffRhoFile), filepath.Join(dst, OneOffRhoFile)); err != nil {
		return errors.Wrap(err, "move one-off rho")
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

var secretFile = regexp.MustCompile(`^(keystore.*\.(json|txt)|leafguard.*)$`)

// CheckNoSecrets fails if a share keystore, its password or a signer record is readable under charon's data dir:
// charon reads only public files, and the VC's validator_keys belongs in the VC's mount only.
func CheckNoSecrets(dataDir string) error {
	err := filepath.WalkDir(dataDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == dataDir {
				return nil
			}

			if os.IsPermission(err) && d != nil && d.IsDir() {
				return filepath.SkipDir // A directory charon can't read holds nothing it can read.
			}

			return errors.Wrap(err, "walk data dir")
		}

		if d.IsDir() || !secretFile.MatchString(d.Name()) {
			return nil
		}

		// Only a file charon can read is a leak: keystores owned by the validator client's user stay allowed. The open
		// only probes readability, so a symlink swapped in between is harmless.
		f, err := os.Open(path) //nolint:gosec // G122: a readability probe, nothing is read or written.
		if err != nil {
			return nil //nolint:nilerr // Unreadable by charon is the safe case.
		}

		_ = f.Close()

		return errors.New("a share secret or signer record is readable in charon's data dir: mount "+
			ValidatorKeysDirName+" into the validator client only", z.Str("file", path))
	})
	if err != nil {
		return errors.Wrap(err, "check data dir")
	}

	return nil
}

// publicKeystoreJSON returns the clear fields of a keystore of the lock validator, as tlxmss's combiner reads them:
// charon derives them from the lock and its key plan, so there is no public keystore file to keep in step.
func publicKeystoreJSON(val LockValidator) ([]byte, error) {
	type leafRange struct {
		First uint32 `json:"first"`
		Last  uint32 `json:"last"`
	}

	type cacheField struct {
		SHA256       string `json:"sha256"`
		Size         uint64 `json:"size"`
		HashTreeRoot string `json:"hash_tree_root"`
	}

	leaves := make([]leafRange, 0, len(val.Leaves))
	for _, r := range val.Leaves {
		leaves = append(leaves, leafRange{First: r.First, Last: r.Last})
	}

	pubkey := strings.TrimPrefix(val.XMSSPubKey, "0x")

	ks := struct {
		Description string      `json:"description"`
		Scheme      string      `json:"scheme"`
		Pubkey      string      `json:"pubkey"`
		Path        string      `json:"path"`
		UUID        string      `json:"uuid"`
		Version     int         `json:"version"`
		Threshold   int         `json:"threshold"`
		Operators   int         `json:"operators"`
		Index       int         `json:"index"`
		Leaves      []leafRange `json:"leaves"`
		Layout      string      `json:"layout,omitempty"`
		Cache       cacheField  `json:"cache"`
		Origin      string      `json:"origin,omitempty"`
	}{
		Description: "public fields of a threshold leanXMSS key, derived from the cluster lock",
		Scheme:      scheme,
		Pubkey:      pubkey,
		UUID:        fmt.Sprintf("%s-%s-%s-%s-%s", pubkey[0:8], pubkey[8:12], pubkey[12:16], pubkey[16:20], pubkey[20:32]),
		Version:     5,
		Threshold:   val.Threshold,
		Operators:   val.Operators,
		Leaves:      leaves,
		Layout:      val.Layout,
		Cache: cacheField{
			SHA256:       strings.TrimPrefix(val.CacheSHA256, "0x"),
			Size:         val.CacheSize,
			HashTreeRoot: strings.TrimPrefix(val.CacheRoot, "0x"),
		},
		Origin: val.Origin,
	}

	b, err := json.Marshal(ks)
	if err != nil {
		return nil, errors.Wrap(err, "marshal public keystore")
	}

	return b, nil
}

// OpenCombiner opens charon's combiner of the lock validator from its public cache, pinned to the lock.
func OpenCombiner(val LockValidator, cache string) (*pqdv.Combiner, error) {
	pin, err := val.Pin()
	if err != nil {
		return nil, err
	}

	b, err := publicKeystoreJSON(val)
	if err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp("", "charon-combiner")
	if err != nil {
		return nil, errors.Wrap(err, "create temp dir")
	}
	defer os.RemoveAll(dir)

	public := filepath.Join(dir, "public.json")
	if err := os.WriteFile(public, b, 0o600); err != nil {
		return nil, errors.Wrap(err, "write public keystore")
	}

	c, err := pqdv.OpenCombiner(public, cache, pin)
	if err != nil {
		return nil, errors.Wrap(err, "open the public cache against the lock: its leaves, key or digests differ from the lock and its network's key plan", z.Str("cache", cache))
	}

	return c, nil
}
