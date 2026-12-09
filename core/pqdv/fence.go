// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// The persisted participation fence. Before this node sends its first consensus message of any kind in a PQ duty's
// instance, it durably records the slot as its participation high-water mark (Component.Participating). A process
// that starts later reads the mark once and observes every PQ instance at or below it (Component.Observer): it may
// have voted there before a restart, and a second vote could equivocate. This does not rest on a timing assumption
// about when an instance can first send, which Propose and Participate do not bound (they start QBFT at once). The
// clock-derived fence (Component.restarted) stays as a second layer for instances already running at boot.
//
// A missing file is a fresh mark (no slot): the first start of a node, and also a wiped or replaced data directory,
// which the clock-derived fence alone then covers. A file that does not parse refuses the start.

// fenceVersion is the version of the fence file format.
const fenceVersion = 1

// fenceFile is the JSON content of the fence file.
type fenceFile struct {
	Version int    `json:"version"`
	Slot    string `json:"participated_slot"`
}

// readFence returns the participation mark of the fence file, and false if the file does not exist.
func readFence(path string) (uint64, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	} else if err != nil {
		return 0, false, errors.Wrap(err, "read pq participation fence", z.Str("path", path))
	}

	var f fenceFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, false, errors.Wrap(err, "parse pq participation fence", z.Str("path", path))
	}

	if f.Version != fenceVersion {
		return 0, false, errors.New("unsupported pq participation fence version", z.Int("version", f.Version), z.Str("path", path))
	}

	slot, err := strconv.ParseUint(f.Slot, 10, 64)
	if err != nil {
		return 0, false, errors.Wrap(err, "parse pq participation fence slot", z.Str("path", path))
	}

	return slot, true, nil
}

// writeFence durably replaces the fence file with the mark: a synced temporary file renamed over it, then a synced
// directory, so a crash leaves the old or the new mark, never a torn one.
func writeFence(path string, slot uint64) error {
	b, err := json.Marshal(fenceFile{Version: fenceVersion, Slot: strconv.FormatUint(slot, 10)})
	if err != nil {
		return errors.Wrap(err, "marshal pq participation fence")
	}

	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return errors.Wrap(err, "create pq participation fence", z.Str("dir", dir))
	}

	defer func() { _ = os.Remove(tmp.Name()) }()

	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return errors.Wrap(err, "write pq participation fence")
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return errors.Wrap(err, "sync pq participation fence")
	}

	if err := tmp.Close(); err != nil {
		return errors.Wrap(err, "close pq participation fence")
	}

	if err := os.Rename(tmp.Name(), path); err != nil {
		return errors.Wrap(err, "rename pq participation fence")
	}

	d, err := os.Open(dir)
	if err != nil {
		return errors.Wrap(err, "open pq participation fence dir")
	}

	defer d.Close()

	if err := d.Sync(); err != nil {
		return errors.Wrap(err, "sync pq participation fence dir")
	}

	return nil
}
