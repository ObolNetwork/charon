// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
)

// defaultStagingBase is where a run stages its unencrypted key shares by default: /dev/shm, a tmpfs on Linux.
const defaultStagingBase = "/dev/shm"

// ReportStaging is the disposition of the staging directory of a run, which held unencrypted key shares.
type ReportStaging struct {
	Dir string `json:"dir"`
	// RAMBacked is true if the directory was on tmpfs or ramfs.
	RAMBacked bool `json:"ram_backed"`
	// Wiped is true once the directory was overwritten and removed at the end of the run, successful or not.
	Wiped bool   `json:"wiped"`
	Error string `json:"error,omitempty"`
}

// stagingBase returns the configured staging base directory, or the default: /dev/shm if present, else the system
// temporary directory.
func stagingBase(configured string) string {
	if configured != "" {
		return configured
	}

	if st, err := os.Stat(defaultStagingBase); err == nil && st.IsDir() {
		return defaultStagingBase
	}

	return os.TempDir()
}

// newStaging creates the private staging directory of a run under base. The ceremonies write the unencrypted key
// shares (signing material and VRF seed) there, never to the output tree; the export encrypts them into the output.
// It refuses a base inside the data dir, which holds the output and gets backed up, and warns unless the base is
// RAM-backed. The ceremony is not resumable: the staging directory holds no state that outlives the run.
func newStaging(ctx context.Context, configured, dataDir string) (ReportStaging, error) {
	base := stagingBase(configured)

	resolved, err := resolvePath(base)
	if err != nil {
		return ReportStaging{}, errors.Wrap(err, "resolve staging dir", z.Str("dir", base))
	}

	data, err := resolvePath(dataDir)
	if err != nil {
		return ReportStaging{}, errors.Wrap(err, "resolve data dir", z.Str("dir", dataDir))
	}

	if within(resolved, data) {
		return ReportStaging{}, errors.New("--pq-staging-dir must be outside the data dir and the PQ output: it holds unencrypted key shares",
			z.Str("staging_dir", resolved), z.Str("data_dir", data))
	}

	dir, err := os.MkdirTemp(resolved, "charon-pq-dkg-")
	if err != nil {
		return ReportStaging{}, errors.Wrap(err, "create staging dir", z.Str("dir", resolved))
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return ReportStaging{}, errors.Wrap(err, "chmod staging dir")
	}

	staging := ReportStaging{Dir: dir, RAMBacked: ramBacked(dir)}

	if staging.RAMBacked {
		log.Info(ctx, "Staging unencrypted key shares in RAM-backed storage", z.Str("staging_dir", dir))
	} else {
		log.Warn(ctx, "PQ DKG staging dir is not on tmpfs: unless the file system is encrypted, unencrypted key shares "+
			"may survive their removal on disk or in snapshots; set --pq-staging-dir to a tmpfs", nil, z.Str("staging_dir", dir))
	}

	return staging, nil
}

// stagingHeadroom is the space the preflight keeps free beyond the staged tree: the key share, the VRF seed and the
// MPC keys (a few kilobytes) and file system rounding.
const stagingHeadroom = 1 << 20

// outputHeadroom is the space the preflight keeps free per validator beyond its cache: the keystore and its password.
const outputHeadroom = 64 << 10

// preflightSpace checks, before any ceremony starts, that the staging dir holds the largest staged tree (validators are
// staged one after another and each staging dir is wiped after its export) and that the output dir holds every
// validator's cache. An unknown free space only logs.
func preflightSpace(ctx context.Context, stagingDir, outputDir string, sizes ceremonySizes, validators int) error {
	check := func(dir, what string, need uint64) error {
		free, ok := freeBytes(dir)
		if !ok {
			log.Warn(ctx, "Free space unknown, not checked before the PQ DKG", nil, z.Str("dir", dir), z.U64("need_bytes", need))
			return nil
		}

		if free < need {
			return errors.New("not enough free space for the PQ DKG "+what+"; free some or use a larger directory",
				z.Str("dir", dir), z.U64("free_bytes", free), z.U64("need_bytes", need))
		}

		log.Info(ctx, "PQ DKG "+what+" space checked", z.Str("dir", dir), z.U64("free_bytes", free), z.U64("need_bytes", need))

		return nil
	}

	if err := check(stagingDir, "staging", sizes.StagedTreeBytes+stagingHeadroom); err != nil {
		return err
	}

	return check(outputDir, "output", uint64(validators)*(sizes.CacheBytes+outputHeadroom))
}

// finishStaging wipes the staging directory and logs the outcome, which it also records in staging.
func finishStaging(ctx context.Context, staging *ReportStaging) {
	if staging.Dir == "" {
		return
	}

	if err := wipeDir(staging.Dir); err != nil {
		staging.Error = err.Error()

		log.Error(ctx, "Failed to wipe the PQ DKG staging dir: it may hold unencrypted key shares, delete it by hand", err,
			z.Str("staging_dir", staging.Dir))

		return
	}

	staging.Wiped = true

	log.Info(ctx, "PQ DKG staging dir wiped", z.Str("staging_dir", staging.Dir))
}

// wipeDir overwrites the regular files under dir with zeros, syncs them and removes dir. Overwriting is best effort
// (copy-on-write file systems and snapshots may keep old blocks); a failed overwrite or removal is returned.
func wipeDir(dir string) error {
	var errs []error

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}

			errs = append(errs, err)

			return nil
		}

		if d.Type().IsRegular() {
			if err := zeroFile(path); err != nil {
				errs = append(errs, errors.Wrap(err, "overwrite", z.Str("path", path)))
			}
		}

		return nil
	})
	if err != nil {
		errs = append(errs, err)
	}

	if err := os.RemoveAll(dir); err != nil {
		errs = append(errs, errors.Wrap(err, "remove"))
	}

	if len(errs) > 0 {
		return errors.Wrap(errs[0], "wipe dir", z.Str("dir", dir), z.Int("errors", len(errs)))
	}

	return nil
}

// zeroFile overwrites a file with zeros and syncs it; a read-only file is made writable first.
func zeroFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if errors.Is(err, fs.ErrPermission) {
		if cerr := os.Chmod(path, 0o600); cerr == nil {
			f, err = os.OpenFile(path, os.O_WRONLY, 0)
		}
	}

	if err != nil {
		return errors.Wrap(err, "open")
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return errors.Wrap(err, "stat")
	}

	zeros := make([]byte, 1<<16)

	for left := st.Size(); left > 0; {
		n, err := f.Write(zeros[:min(left, int64(len(zeros)))])
		if err != nil {
			return errors.Wrap(err, "write")
		}

		left -= int64(n)
	}

	if err := f.Sync(); err != nil {
		return errors.Wrap(err, "sync")
	}

	return nil
}

// resolvePath returns the absolute path with symlinks resolved; a missing path resolves as far as it exists.
func resolvePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", errors.Wrap(err, "abs path")
	}

	resolved, err := filepath.EvalSymlinks(abs)
	if err == nil {
		return resolved, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", errors.Wrap(err, "eval symlinks")
	}

	parent := filepath.Dir(abs)
	if parent == abs {
		return abs, nil
	}

	resolvedParent, err := resolvePath(parent)
	if err != nil {
		return "", err
	}

	return filepath.Join(resolvedParent, filepath.Base(abs)), nil
}

// within returns whether path is dir or below it; both are resolved absolute paths.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}

	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
