// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package dvlayout is the deterministic leaf layout `dv-v1` of a post-quantum (threshold leanXMSS) distributed
// validator key: which leaf (one-time key) of the tree of height 32 signs which duty. It ports the arithmetic of the
// tlxmss `layout` module (src/layout.rs); all operators and their validator clients must use the same layout, the same
// anchor epoch and the same inputs, so that each duty is signed at the same leaf and no leaf ever signs two messages.
//
//	leaf 0                        proof of possession (EIP-8483)
//	leaves 1 .. 2^8 - 1           reserved one-offs: preregistration, exits
//	leaves 2^24 .. 2^30 - 1       attestations: epoch e at 2^24 + (e - anchor_epoch)
//	leaves 2^30 + k·2^16 ..       rare-duty class k (0 proposer, 1 PTC, 2 aggregate), a counter region of 2^16 leaves
package dvlayout

import (
	"math/bits"
	"slices"
	"strconv"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

const (
	// DVV1 is the id of this layout.
	DVV1 = "dv-v1"
	// PoPLeaf is the leaf of the proof of possession.
	PoPLeaf uint32 = 0
	// ReservedEnd is the end of the reserved one-off leaves, 0..ReservedEnd-1.
	ReservedEnd uint32 = 1 << 8
	// AttestationBase is the leaf of the attestation of the anchor epoch.
	AttestationBase uint32 = 1 << 24
	// RareBase is the first rare-duty leaf and the end of the attestation region.
	RareBase uint32 = 1 << 30
	// ClassRegion is the size of the region of each rare-duty class.
	ClassRegion uint32 = 1 << 16
	// DefaultClassLeaves is the default count of leaves of each rare-duty class that a key covers.
	DefaultClassLeaves uint32 = 1 << 14
	// MaxRanges is the most leaf ranges a tlxmss key covers.
	MaxRanges = 16
)

// RareClass is a class of rare duties, each with a counter region of its own.
type RareClass uint32

const (
	// ClassProposer covers block proposals, payload envelopes and proposer preferences.
	ClassProposer RareClass = 0
	// ClassPTC covers payload timeliness committee attestations.
	ClassPTC RareClass = 1
	// ClassAggregate covers aggregates and proofs.
	ClassAggregate RareClass = 2
)

// classes are the rare-duty classes in order.
var classes = []RareClass{ClassProposer, ClassPTC, ClassAggregate}

// Base returns the first leaf of the region of the class.
func (c RareClass) Base() uint32 {
	return RareBase + uint32(c)*ClassRegion
}

// Range is an inclusive range of leaves.
type Range struct {
	First uint32 `json:"first"`
	Last  uint32 `json:"last"`
}

// Count returns the number of leaves of the range.
func (r Range) Count() uint64 {
	return uint64(r.Last) - uint64(r.First) + 1
}

// Layout is the `dv-v1` layout of a network: its anchor epoch (the PQ fork epoch) and the count of leaves of each
// rare-duty class that a key covers.
type Layout struct {
	AnchorEpoch uint64
	ClassLeaves uint32
}

// New returns the `dv-v1` layout with anchor epoch and class leaves (a power of two up to ClassRegion; 0 is the
// default).
func New(anchorEpoch uint64, classLeaves uint32) (Layout, error) {
	if classLeaves == 0 {
		classLeaves = DefaultClassLeaves
	}

	if bits.OnesCount32(classLeaves) != 1 || classLeaves > ClassRegion {
		return Layout{}, errors.New("the leaves of a class are a power of two up to 2^16", z.U64("class_leaves", uint64(classLeaves)))
	}

	return Layout{AnchorEpoch: anchorEpoch, ClassLeaves: classLeaves}, nil
}

// ID returns the id of the layout.
func (Layout) ID() string {
	return DVV1
}

// AttestationLeaf returns the leaf of the attestation of an epoch.
func (l Layout) AttestationLeaf(epoch uint64) (uint32, error) {
	if epoch < l.AnchorEpoch {
		return 0, errors.New("epoch is before the anchor epoch", z.U64("epoch", epoch), z.U64("anchor_epoch", l.AnchorEpoch))
	}

	since := epoch - l.AnchorEpoch
	if since >= uint64(RareBase-AttestationBase) {
		return 0, errors.New("epoch is past the attestation region", z.U64("epoch", epoch))
	}

	return AttestationBase + uint32(since), nil
}

// RareLeaf returns the leaf of the counter-th duty of a rare class.
func (l Layout) RareLeaf(class RareClass, counter uint32) (uint32, error) {
	if counter >= l.ClassLeaves {
		return 0, errors.New("the rare class has used all its leaves; rotate the key", z.U64("class", uint64(class)))
	}

	return class.Base() + counter, nil
}

// KeyRanges returns the leaves that a key of lifetime epochs from startEpoch covers: the reserved leaves, the
// attestation leaves of its epochs and the first ClassLeaves leaves of each rare-duty region, canonical (sorted and
// merged).
func (l Layout) KeyRanges(startEpoch, lifetime uint64) ([]Range, error) {
	if lifetime == 0 {
		return nil, errors.New("the lifetime is at least one epoch")
	}

	first, err := l.AttestationLeaf(startEpoch)
	if err != nil {
		return nil, err
	}

	last, err := l.AttestationLeaf(startEpoch + lifetime - 1)
	if err != nil {
		return nil, err
	}

	ranges := []Range{{PoPLeaf, ReservedEnd - 1}, {first, last}}
	for _, class := range classes {
		ranges = append(ranges, Range{class.Base(), class.Base() + l.ClassLeaves - 1})
	}

	return Canonical(ranges)
}

// Canonical returns the ranges sorted with adjacent ones merged, or an error for an empty list, an empty or
// overlapping range, or more than MaxRanges ranges, as tlxmss requires.
func Canonical(ranges []Range) ([]Range, error) {
	if len(ranges) == 0 {
		return nil, errors.New("a key covers at least one range of leaves")
	}

	sorted := slices.Clone(ranges)
	slices.SortFunc(sorted, func(a, b Range) int {
		switch {
		case a.First < b.First:
			return -1
		case a.First > b.First:
			return 1
		default:
			return 0
		}
	})

	var resp []Range

	for _, r := range sorted {
		if r.First > r.Last {
			return nil, errors.New("empty leaf range", z.U64("first", uint64(r.First)), z.U64("last", uint64(r.Last)))
		}

		if len(resp) > 0 {
			prev := &resp[len(resp)-1]
			if r.First <= prev.Last {
				return nil, errors.New("overlapping leaf ranges")
			}

			if uint64(r.First) == uint64(prev.Last)+1 {
				prev.Last = r.Last
				continue
			}
		}

		resp = append(resp, r)
	}

	if len(resp) > MaxRanges {
		return nil, errors.New("too many leaf ranges", z.Int("ranges", len(resp)), z.Int("max", MaxRanges))
	}

	return resp, nil
}

// Count returns the leaves of the ranges.
func Count(ranges []Range) uint64 {
	var resp uint64
	for _, r := range ranges {
		resp += r.Count()
	}

	return resp
}

// Contains returns true if a range contains the leaf.
func Contains(ranges []Range, leaf uint32) bool {
	for _, r := range ranges {
		if leaf >= r.First && leaf <= r.Last {
			return true
		}
	}

	return false
}

// String returns the ranges as "[a, b] [c, d]".
func String(ranges []Range) string {
	var resp string
	for i, r := range ranges {
		if i > 0 {
			resp += " "
		}

		resp += "[" + strconv.FormatUint(uint64(r.First), 10) + ", " + strconv.FormatUint(uint64(r.Last), 10) + "]"
	}

	return resp
}

// WithinRegion returns true if the range lies within one region of the layout: the reserved leaves, the attestation
// region, or the region of one rare-duty class.
func WithinRegion(r Range) bool {
	if r.First > r.Last {
		return false
	}

	switch {
	case r.Last < ReservedEnd:
		return true
	case r.First >= AttestationBase && r.Last < RareBase:
		return true
	case r.First >= RareBase:
		return (r.First-RareBase)/ClassRegion == (r.Last-RareBase)/ClassRegion
	default:
		return false
	}
}
