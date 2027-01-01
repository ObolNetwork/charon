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
// The file exists from the first start on: the key ceremony (or dealer) writes it with no slot (ProvisionFence). The
// default mode (FenceAuto) needs no operator input: a readable file resumes; a missing or unreadable file is never
// taken as a first start, because a wiped, replaced or rolled-back data directory looks the same, so it recovers:
// the mark rises to the last slot before BootFenceEpoch of the current epoch, durably, before the component runs, and
// this node takes part in no PQ instance before that earliest participation time (C + 3 epochs). A fresh file (no
// slot) found once the cluster's first possible duty slot has begun may be a data directory restored to the
// ceremony's state: the mark rises to the last slot of the current epoch, durably, so the node observes for the rest
// of the epoch, once. A new cluster started before its first duties pays nothing. The explicit modes
// remain for the key ceremony and tests: FenceProvision makes the file and refuses an existing one, FenceResume needs
// the file, FenceRecover always recovers.

// FenceMode is how the component opens its participation fence file. The zero value, FenceAuto, is the default.
type FenceMode int

const (
	// FenceAuto resumes from a readable fence file and recovers from a missing or unreadable one.
	FenceAuto FenceMode = iota
	// FenceProvision is the first start of a node: it writes a fresh fence file and refuses an existing one.
	FenceProvision
	// FenceResume is every later start: the fence file must exist.
	FenceResume
	// FenceRecover is a start after a wipe, a restore or a rollback of the data directory: the mark becomes at least
	// recoverMark of the current slot (written before New returns), and the node observes every PQ instance up to it.
	FenceRecover
)

// recoverMark returns the participation mark of FenceRecover at the current slot: the last slot before
// BootFenceEpoch of the current epoch C, so the node first takes part in the first slot of C + 3, the first target
// the signer's boot fence permits. The earlier process knew duties up to C + 1 at most.
func recoverMark(currentSlot, slotsPerEpoch uint64) uint64 {
	return BootFenceEpoch(currentSlot/slotsPerEpoch)*slotsPerEpoch - 1
}

// fenceVersion is the version of the fence file format.
const fenceVersion = 1

// fenceFile is the JSON content of the fence file. Slot is empty in a fresh file.
type fenceFile struct {
	Version int    `json:"version"`
	Slot    string `json:"participated_slot"`
}

// readFence returns the participation mark of the fence file, whether it has one, and whether the file exists.
func readFence(path string) (uint64, bool, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, false, nil
	} else if err != nil {
		return 0, false, false, errors.Wrap(err, "read pq participation fence", z.Str("path", path))
	}

	var f fenceFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, false, false, errors.Wrap(err, "parse pq participation fence", z.Str("path", path))
	}

	if f.Version != fenceVersion {
		return 0, false, false, errors.New("unsupported pq participation fence version", z.Int("version", f.Version), z.Str("path", path))
	}

	if f.Slot == "" {
		return 0, false, true, nil
	}

	slot, err := strconv.ParseUint(f.Slot, 10, 64)
	if err != nil {
		return 0, false, false, errors.Wrap(err, "parse pq participation fence slot", z.Str("path", path))
	}

	return slot, true, true, nil
}

// fenceOpen is how a fence file was opened: the boot mark, whether there is one, and why it recovered, if it did.
type fenceOpen struct {
	mark      uint64
	hasMark   bool
	recovered string
}

// openFence opens the fence file in mode and returns the boot mark and whether there is one.
func openFence(path string, mode FenceMode, currentSlot func() uint64, slotsPerEpoch uint64) (uint64, bool, error) {
	o, err := openFenceAs(path, mode, currentSlot, slotsPerEpoch, 0, false)

	return o.mark, o.hasMark, err
}

// openFenceAs opens the fence file in mode. FenceAuto resumes from a readable file, and recovers, saying why, from a
// missing or unreadable one: never a first start. It also holds back a fresh file found from firstDutySlot on, the
// cluster's first possible duty slot, for the rest of the current epoch; a node started before genesis is before it.
func openFenceAs(path string, mode FenceMode, currentSlot func() uint64, slotsPerEpoch, firstDutySlot uint64, beforeGenesis bool) (fenceOpen, error) {
	mark, hasMark, exists, err := readFence(path)

	if mode == FenceAuto {
		var reason string

		switch {
		case err != nil:
			reason = "unreadable participation fence: " + err.Error()
		case !exists:
			reason = "missing participation fence"
		case hasMark || currentSlot == nil || slotsPerEpoch == 0:
			return fenceOpen{mark: mark, hasMark: hasMark}, nil
		default:
			now := currentSlot()
			if beforeGenesis || now < firstDutySlot {
				return fenceOpen{}, nil // A new cluster before its first duties.
			}

			end := (now/slotsPerEpoch+1)*slotsPerEpoch - 1
			if err := writeFence(path, end); err != nil {
				return fenceOpen{}, err
			}

			return fenceOpen{mark: end, hasMark: true, recovered: "fresh participation fence after the cluster's first possible duty"}, nil
		}

		mark, hasMark, err := recoverFence(path, currentSlot, slotsPerEpoch, false, 0)

		return fenceOpen{mark: mark, hasMark: hasMark, recovered: reason}, err
	}

	if err != nil {
		return fenceOpen{}, err
	}

	m, h, err := openFenceMode(path, mode, mark, hasMark, exists, currentSlot, slotsPerEpoch)

	return fenceOpen{mark: m, hasMark: h}, err
}

// openFenceMode opens the fence file in an explicit mode, given what it holds.
func openFenceMode(path string, mode FenceMode, mark uint64, hasMark, exists bool, currentSlot func() uint64, slotsPerEpoch uint64) (uint64, bool, error) {
	switch mode {
	case FenceProvision:
		if exists {
			return 0, false, errors.New("pq participation fence exists; provision is for the first start only (resume, or recover after a restore)", z.Str("path", path))
		}

		return 0, false, writeFenceFile(path, fenceFile{Version: fenceVersion})
	case FenceResume:
		if !exists {
			return 0, false, errors.New("pq participation fence missing: a first start provisions it, a wiped or restored data directory recovers it", z.Str("path", path))
		}

		return mark, hasMark, nil
	case FenceRecover:
		return recoverFence(path, currentSlot, slotsPerEpoch, hasMark, mark)
	default:
		return 0, false, errors.New("pq participation fence needs an explicit mode", z.Int("mode", int(mode)))
	}
}

// recoverFence raises the mark to recoverMark of the current slot, durably, keeping a higher existing mark.
func recoverFence(path string, currentSlot func() uint64, slotsPerEpoch uint64, hasMark bool, mark uint64) (uint64, bool, error) {
	if currentSlot == nil || slotsPerEpoch == 0 {
		return 0, false, errors.New("pq participation fence recovery needs the current slot")
	}

	earliest := recoverMark(currentSlot(), slotsPerEpoch)
	if hasMark && mark >= earliest {
		return mark, true, nil
	}

	if err := writeFence(path, earliest); err != nil {
		return 0, false, err
	}

	return earliest, true, nil
}

// writeFence durably replaces the fence file with the mark: a synced temporary file renamed over it, then a synced
// directory, so a crash leaves the old or the new mark, never a torn one.
func writeFence(path string, slot uint64) error {
	return writeFenceFile(path, fenceFile{Version: fenceVersion, Slot: strconv.FormatUint(slot, 10)})
}

// writeFenceFile durably replaces the fence file with f.
func writeFenceFile(path string, f fenceFile) error {
	b, err := json.Marshal(f)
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

// ParticipationFile is the name of the consensus restart barrier's mark in charon's data dir.
const ParticipationFile = "participation.json"

// ProvisionFence writes a fresh participation mark, for the new identity of a node that never voted: the key ceremony
// or the dealer writes it, so a new cluster's first start needs no recovery wait. It refuses an existing file.
func ProvisionFence(path string) error {
	_, _, err := openFence(path, FenceProvision, nil, 0)

	return err
}
