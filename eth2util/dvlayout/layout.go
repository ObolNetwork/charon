// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package dvlayout holds the leaf layout of a threshold leanXMSS distributed validator key: which leaf (one-time key) of
// the tree of height 32 signs which duty. It follows the `orbit-v0` layout of the tlxmss `layout` module
// (src/layout.rs) for Izar (EIP-8558 core and orbit attesters, consensus-specs v1.7.3). All operators and their
// validator clients must use the same layout, the same anchor epoch and the same inputs, so that each duty is signed at
// the same leaf and no leaf ever signs two messages.
//
//	leaf 0                        proof of possession (EIP-8483)
//	leaves 1 .. 2^4 - 1           reserved
//	leaves 2^24 .. 2^30 - 1       attestations: epoch e at 2^24 + (e - anchor_epoch), signed only when selected
//	leaves 2^30 ..                rare-duty class regions of 2^16 leaves each (proposals, PTC): not in v2.0 keys
//
// Izar has two attesting roles: a core validator attests every epoch, an orbit validator only in the epochs it is
// drawn into the orbit. Every key, of either role, has the epoch-indexed attestation window, and a validator signs an
// epoch's leaf only when it is selected to attest: promotions and demotions need nothing else.
//
// The one-off region (0 to OneOffEnd − 1) is reserved: leaf 0 is the EIP-8483 proof of possession, a canonical
// message, so a re-sign is idempotent and the leaf guard refuses another; leaf 1 is the EIP-8394 deposit proof of
// possession (pqregistration.DepositLeaf), signed once. The other one-off leaves have no signer.
//
// A leaf guard keeps one record per partition of the key's leaves (Partitions): the ranges split at the regions above,
// whatever the canonical form merges.
package dvlayout

import (
	"slices"
	"strconv"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

const (
	// OrbitV0 is the name of the layout for Izar at consensus-specs v1.7.3 (EIP-8558 core and orbit attesters, no
	// aggregation), first written for the `pq-orbit` branch that Izar superseded.
	OrbitV0 = "orbit-v0"
	// PoPLeaf is the leaf of the EIP-8483 proof of possession, a canonical message.
	PoPLeaf uint32 = 0
	// OneOffEnd is the end of the one-off leaves, 0..OneOffEnd-1 with the proof of possession.
	OneOffEnd uint32 = 1 << 4
	// AttestationBase is the leaf of the attestation of the anchor epoch.
	AttestationBase uint32 = 1 << 24
	// RareBase is the first rare-duty leaf and the end of the attestation region.
	RareBase uint32 = 1 << 30
	// ClassRegion is the size of the region of each rare-duty class.
	ClassRegion uint32 = 1 << 16
	// NumClasses is the count of rare-duty class regions in tlxmss's layouts, past RareBase.
	NumClasses = 5
	// MainnetLifetimeEpochs is a key lifetime of about 3 years, in epochs of 6.4 minutes.
	MainnetLifetimeEpochs uint64 = 246_544
	// DevnetLifetimeEpochs is a key lifetime of about 8 weeks for devnets, in epochs of 6.4 minutes.
	DevnetLifetimeEpochs uint64 = 12_600
	// MaxRanges is the most leaf ranges a tlxmss key covers.
	MaxRanges = 16
)

// Role is the attesting role of a validator under Izar when its key is made.
type Role string

const (
	// RoleCore attests every epoch.
	RoleCore Role = "core"
	// RoleOrbit attests in the epochs of its orbit, fixed one epoch ahead (at the start of the previous epoch). Its key has
	// the same epoch window.
	RoleOrbit Role = "orbit"
)

// Layout is the orbit-v0 leaf layout of a network: the role of the validator when its key is made and the anchor
// epoch (the Izar fork epoch).
type Layout struct {
	// Name is OrbitV0.
	Name        string
	Role        Role
	AnchorEpoch uint64
}

// New returns the layout of name (OrbitV0, with a role) from the anchor epoch.
func New(name string, role Role, anchorEpoch uint64) (Layout, error) {
	if name != OrbitV0 {
		return Layout{}, errors.New("unknown leaf layout, expected orbit-v0", z.Str("layout", name))
	}

	if role != RoleCore && role != RoleOrbit {
		return Layout{}, errors.New("orbit-v0 needs the role core or orbit", z.Str("role", string(role)))
	}

	return Layout{Name: name, Role: role, AnchorEpoch: anchorEpoch}, nil
}

// AttestationLeaf returns the leaf of the attestation of an epoch, below the rare-duty regions, for every layout and
// role: under orbit-v0 a validator signs at it only in the epochs that it is selected to attest.
func (l Layout) AttestationLeaf(epoch uint64) (uint32, error) {
	return l.epochLeaf(epoch)
}

func (l Layout) epochLeaf(epoch uint64) (uint32, error) {
	if epoch < l.AnchorEpoch {
		return 0, errors.New("epoch is before the anchor epoch", z.U64("epoch", epoch), z.U64("anchor_epoch", l.AnchorEpoch))
	}

	since := epoch - l.AnchorEpoch
	if since >= uint64(RareBase-AttestationBase) {
		return 0, errors.New("epoch is past the attestation region", z.U64("epoch", epoch))
	}

	return AttestationBase + uint32(since), nil
}

// KeyRanges returns the leaves that a key of lifetime epochs from startEpoch covers: the one-off leaves and the
// attestation leaves of its epochs, canonical (sorted and merged).
func (l Layout) KeyRanges(startEpoch, lifetime uint64) ([]Range, error) {
	if lifetime == 0 {
		return nil, errors.New("the lifetime is at least one epoch")
	}

	if startEpoch+lifetime-1 < startEpoch {
		return nil, errors.New("the lifetime overflows the epochs")
	}

	first, err := l.epochLeaf(startEpoch)
	if err != nil {
		return nil, err
	}

	last, err := l.epochLeaf(startEpoch + lifetime - 1)
	if err != nil {
		return nil, err
	}

	return Canonical([]Range{{PoPLeaf, OneOffEnd - 1}, {first, last}})
}

// regionBoundaries are the boundaries of the logical regions of the layouts: the start of the attestation region, of
// each class region and the end of the last one. Below the first are the one-offs.
func regionBoundaries() []uint64 {
	resp := []uint64{uint64(AttestationBase)}
	for k := range uint64(NumClasses + 1) {
		resp = append(resp, uint64(RareBase)+k*uint64(ClassRegion))
	}

	return resp
}

// Partitions returns the leaves of the ranges partitioned by logical region: each range split at every region boundary
// inside it, so a partition never spans the one-offs, the attestation region or two classes, whatever the canonical
// form merges. Two adjacent full classes are one range of a key and two partitions. The tlxmss leaf guard keeps one
// record per partition. Ascending for canonical ranges.
func Partitions(ranges []Range) []Range {
	var resp []Range

	for _, r := range ranges {
		start := uint64(r.First)
		for _, b := range regionBoundaries() {
			if b > uint64(r.First) && b <= uint64(r.Last) {
				resp = append(resp, Range{First: uint32(start), Last: uint32(b - 1)})
				start = b
			}
		}

		resp = append(resp, Range{First: uint32(start), Last: r.Last})
	}

	return resp
}

// CheckRanges returns an error unless the leaves of the ranges fit the layout, the check before a key is generated and
// when it's loaded: every partition is the one-off prefix below OneOffEnd or lies in the attestation region. v2.0 keys
// have no rare-duty classes.
func (Layout) CheckRanges(ranges []Range) error {
	for _, p := range Partitions(ranges) {
		refuse := func(why string) error {
			return errors.New("leaf range "+why, z.U64("first", uint64(p.First)), z.U64("last", uint64(p.Last)))
		}

		switch {
		case p.First > p.Last:
			return refuse("is empty")
		case p.Last < AttestationBase:
			if p.First != PoPLeaf || p.Last >= OneOffEnd {
				return refuse("is not a prefix of the one-off leaves")
			}
		case p.First >= AttestationBase && p.Last < RareBase:
			// Any epochs of the attestation region.
		default:
			return refuse("is outside the one-off and attestation regions")
		}
	}

	return nil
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
