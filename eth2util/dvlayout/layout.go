// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package dvlayout holds the leaf layout of a threshold leanXMSS distributed validator key: which leaf (one-time key) of
// the tree of height 32 signs which duty. It follows the `orbit-v0` layout of the tlxmss `layout` module
// (src/layout.rs) for Izar (EIP-8558 core and orbit attesters, consensus-specs v1.7.5). All operators and their
// validator clients must use the same layout, the same anchor epoch and the same inputs, so that each duty is signed at
// the same leaf and no leaf ever signs two messages.
//
//	leaf 0                        proof of possession (EIP-8483)
//	leaves 1 .. 2^4 - 1           reserved
//	leaves 2^24 .. 2^30 - 1       attestations: epoch e at 2^24 + (e - anchor_epoch), signed only when selected
//	leaves 2^30 ..                class 0: block proposals and payload envelopes, a paced counter
//	leaves 2^30 + 2^16 ..         class 1: proposer preferences, a paced counter
//	leaves 2^31 ..                the PTC window: epoch e at 2^31 + (e - start_epoch)
//
// v2 keys carry the class ranges so that the same keys can later propose and vote in the PTC. Their sizes follow the
// lifetime, the network's Profile and the definition's PTC choice alone (ClassRanges): no overrides, so every operator
// derives the same ranges. The mainnet profile (pre-defined networks) sizes the counted classes from the proposal rate
// of a maximum-balance validator on a large network (MainnetCountedClassLeaves: 378 leaves each for 8 weeks); the
// devnet profile (custom networks) keeps the 8-week paces of 4,096 and 2,048, since rare duties are far more frequent
// on a small network. A validator holds at most one PTC seat per epoch, whatever PTC_SIZE (32 at v1.7.3, 64 at v1.7.5)
// and the core size (PTCWindowLeaves), so one leaf per epoch never runs out; the window has its own region from 2^31,
// so keys of any lifetime keep it, unless the cluster chose minimal keys (layout OrbitV0Minimal).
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
	// aggregation), first written for the `pq-orbit` branch that Izar superseded: attestations, proposer, proposer
	// preferences and the PTC window.
	OrbitV0 = "orbit-v0"
	// OrbitV0Minimal is OrbitV0 without the PTC window: the same regions, and keys that never vote in the payload
	// timeliness committee (charon create --minimal), about half the leaves.
	OrbitV0Minimal = "orbit-v0-minimal"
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

	// ProposerBase is the first leaf of class 0, block proposals and payload envelopes.
	ProposerBase = RareBase
	// PreferencesBase is the first leaf of class 1, proposer preferences.
	PreferencesBase = RareBase + ClassRegion
	// PTCBase is the first leaf of the PTC window, its own region past the class regions: epoch e of a key at
	// PTCBase + (e − start_epoch).
	PTCBase uint32 = 1 << 31
	// ProposerPaceLeaves is the proposer class of a key of DevnetLifetimeEpochs: 2,048 proposals in 8 weeks.
	ProposerPaceLeaves uint32 = 1 << 12
	// PreferencesPaceLeaves is the proposer preferences class of a key of DevnetLifetimeEpochs.
	PreferencesPaceLeaves uint32 = 1 << 11
	// mainnetClassLeaves is tlxmss's default class size of a key of MainnetLifetimeEpochs.
	mainnetClassLeaves uint32 = 1 << 14
	// minClassLeaves is tlxmss's least default class size.
	minClassLeaves uint32 = 1 << 8

	// MainnetTotalStakeETH is the total active stake, in ETH, that the mainnet profile sizes for. A lower total means
	// more proposals per validator: at 25M ETH the margin falls from 2 to about 1.4.
	MainnetTotalStakeETH uint64 = 35_000_000
	// MainnetSizingBalanceETH is the effective balance, in ETH, of the validator the mainnet profile sizes for: the Izar
	// maximum (a 2,048 ETH validator gets four times the margin).
	MainnetSizingBalanceETH uint64 = 8_192
	// MainnetProposerMargin is the mainnet profile's margin over the expected proposer leaves.
	MainnetProposerMargin uint64 = 2
	// MinCountedClassLeaves is the least count of leaves of a counted class, twice the paced counter's burst window.
	MinCountedClassLeaves uint32 = 16
)

// Profile is the network sizing of a key's counted classes (proposer, preferences), chosen from the network the key is
// made for (tlxmss layout::Profile).
type Profile string

const (
	// ProfileMainnet sizes the counted classes for a large network: mainnet and the pre-defined public testnets.
	ProfileMainnet Profile = "mainnet"
	// ProfileDevnet sizes them for a devnet of few validators: custom networks.
	ProfileDevnet Profile = "devnet"
)

// MainnetCountedClassLeaves is tlxmss's mainnet_counted_class_leaves: the leaves of a counted class of a mainnet-profile
// key of the lifetime, ceil(MARGIN × 2 × 32 × L × b / S) with MARGIN = MainnetProposerMargin, 2 leaves a proposal
// (block and payload envelope), 32 slots an epoch, b = MainnetSizingBalanceETH and S = MainnetTotalStakeETH (proposers
// are drawn by effective balance, EIP-8558), from MinCountedClassLeaves to ClassRegion: 378 for 8 weeks, 2,463 for a
// year, 7,387 for 3 years. The preferences class takes the same size (one leaf per proposal, twice the margin).
func MainnetCountedClassLeaves(lifetime uint64) uint32 {
	// No overflow: the numerator's factor is 2^20 and a lifetime fits the attestation region (< 2^30 epochs), capped
	// here at 2^40 epochs for an arbitrary input.
	lifetime = min(lifetime, 1<<40)
	leaves := (MainnetProposerMargin*2*32*MainnetSizingBalanceETH*lifetime + MainnetTotalStakeETH - 1) / MainnetTotalStakeETH

	switch {
	case leaves <= uint64(MinCountedClassLeaves):
		return MinCountedClassLeaves
	case leaves >= uint64(ClassRegion):
		return ClassRegion
	default:
		return uint32(leaves)
	}
}

// ProfileClassLeaves returns the leaves of the proposer and preferences classes of a key of the lifetime under the
// profile.
func ProfileClassLeaves(lifetime uint64, profile Profile) (proposer, preferences uint32) {
	if profile == ProfileMainnet {
		n := MainnetCountedClassLeaves(lifetime)
		return n, n
	}

	return OrbitClassLeaves(lifetime, ProposerPaceLeaves), OrbitClassLeaves(lifetime, PreferencesPaceLeaves)
}

// defaultClassLeaves is tlxmss's default_class_leaves: mainnetClassLeaves scaled by the lifetime, rounded up to a
// power of two, from minClassLeaves to ClassRegion (2^14 for 3 years, 1,024 for 8 weeks).
func defaultClassLeaves(lifetime uint64) uint32 {
	scaled := (lifetime*uint64(mainnetClassLeaves) + MainnetLifetimeEpochs - 1) / MainnetLifetimeEpochs
	switch {
	case scaled <= uint64(minClassLeaves):
		return minClassLeaves
	case scaled >= uint64(ClassRegion):
		return ClassRegion
	default:
		return nextPow2(uint32(scaled))
	}
}

// OrbitClassLeaves is tlxmss's orbit_class_leaves: the leaves of a counted class (proposer, preferences) of a key of
// the lifetime, from its pace over DevnetLifetimeEpochs. From 8 weeks on, the larger of the default and the pace (4,096 /
// 2,048 for 8 weeks, 2^14 each for 3 years); a shorter key keeps the 8-week key's leaves per epoch (the next power of
// two of ceil(pace × lifetime / 12,600), at least 1).
func OrbitClassLeaves(lifetime uint64, pace uint32) uint32 {
	if lifetime >= DevnetLifetimeEpochs {
		return max(defaultClassLeaves(lifetime), pace)
	}

	scaled := (lifetime*uint64(pace) + DevnetLifetimeEpochs - 1) / DevnetLifetimeEpochs
	if scaled <= 1 {
		return 1
	}

	return nextPow2(uint32(scaled))
}

// PTCWindowLeaves is tlxmss's ptc_window_leaves: one leaf per epoch of a key of the lifetime, in the PTC window's own
// region from PTCBase, so a key of any lifetime the attestation region allows has one.
//
// One leaf per epoch is exact because a validator holds at most one PTC seat per epoch whatever PTC_SIZE and the core
// size are (consensus-specs v1.7.5, specs/izar/beacon-chain.md): Izar's get_active_validator_indices returns the
// attesting set (EIP-8558), so an epoch's beacon committees partition it and each attester sits in one slot's
// committees; compute_ptc draws a slot's seats from that slot's committees only. PTC_SIZE went from 32 (v1.7.3) to 64
// (v1.7.5) and orb-devnet-2 sweeps its core size without changing this. If a later spec lets a validator sit in two
// slots' committees of an epoch, two PTC duties of one epoch map to one leaf: the signer's leaf guard refuses the
// second message (safe, a missed duty), and this window must change. TestPTCWindow pins the rule.
func PTCWindowLeaves(lifetime uint64) uint32 {
	return uint32(min(lifetime, uint64(RareBase-AttestationBase)))
}

func nextPow2(v uint32) uint32 {
	p := uint32(1)
	for p < v {
		p <<= 1
	}

	return p
}

// Role is the attesting role of a validator under Izar when its key is made.
type Role string

const (
	// RoleCore attests every epoch.
	RoleCore Role = "core"
	// RoleOrbit attests in the epochs of its orbit, fixed one epoch ahead (at the start of the previous epoch). Its key has
	// the same epoch window.
	RoleOrbit Role = "orbit"
)

// Layout is the orbit-v0 leaf layout of a network: its name (OrbitV0, or OrbitV0Minimal without the PTC window), the
// role of the validator when its key is made, the anchor epoch (the Izar fork epoch) and the network's Profile.
type Layout struct {
	// Name is OrbitV0 or OrbitV0Minimal.
	Name        string
	Role        Role
	AnchorEpoch uint64
	// Profile sizes the counted classes; ProfileDevnet if empty.
	Profile Profile
}

// WithProfile returns the layout with the profile of a key plan.
func (l Layout) WithProfile(profile Profile) Layout {
	l.Profile = profile

	return l
}

// HasPTCWindow returns true if the layout's keys have the PTC window: every layout but OrbitV0Minimal.
func (l Layout) HasPTCWindow() bool {
	return l.Name != OrbitV0Minimal
}

// PTCLeaf returns the leaf of the PTC duty of an epoch of a key that starts at startEpoch: PTCBase + (epoch − start),
// refusing a key without the PTC window, an epoch before the start and one past the key's lifetime.
func (l Layout) PTCLeaf(epoch, startEpoch, lifetime uint64) (uint32, error) {
	if !l.HasPTCWindow() {
		return 0, errors.New("the key has no PTC window (minimal keys)", z.Str("layout", l.Name))
	}

	if epoch < startEpoch {
		return 0, errors.New("epoch is before the key's start epoch", z.U64("epoch", epoch), z.U64("start_epoch", startEpoch))
	}

	since := epoch - startEpoch
	if since >= uint64(PTCWindowLeaves(lifetime)) {
		return 0, errors.New("epoch is past the key's PTC window", z.U64("epoch", epoch))
	}

	return PTCBase + uint32(since), nil
}

// New returns the layout of name (OrbitV0 or OrbitV0Minimal, with a role) from the anchor epoch.
func New(name string, role Role, anchorEpoch uint64) (Layout, error) {
	if name != OrbitV0 && name != OrbitV0Minimal {
		return Layout{}, errors.New("unknown leaf layout, expected orbit-v0 or orbit-v0-minimal", z.Str("layout", name))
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

// PTCLeaf returns the leaf of the PTC (payload timeliness committee) duty of epoch of a key that starts at startEpoch and
// lives lifetime epochs: PTCBase + (epoch - startEpoch), one leaf per epoch of the key, as tlxmss's Layout::ptc_leaf.
// A validator holds at most one PTC seat per epoch (Izar: a PTC draws from one slot's committee, and each attester is
// in one committee per epoch), so the window never needs a second leaf in an epoch; a second seat is refused by the
// caller, never signed at this leaf. It refuses an epoch before the start, one past the window, and a key without the
// window (HasPTCWindow).
func (Layout) PTCLeaf(epoch, startEpoch, lifetime uint64) (uint32, error) {
	n := PTCWindowLeaves(lifetime)
	if n == 0 {
		return 0, errors.New("the key has no PTC window", z.U64("lifetime", lifetime))
	}

	if epoch < startEpoch {
		return 0, errors.New("epoch is before the key's start epoch", z.U64("epoch", epoch), z.U64("start_epoch", startEpoch))
	}

	since := epoch - startEpoch
	if since >= uint64(n) {
		return 0, errors.New("epoch is past the PTC window of the key", z.U64("epoch", epoch), z.U64("start_epoch", startEpoch))
	}

	return PTCBase + uint32(since), nil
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

// KeyRanges returns the leaves that a key of lifetime epochs from startEpoch covers: the one-off leaves, the
// attestation leaves of its epochs, and the class ranges (ClassRanges), canonical (sorted and merged).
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

	profile := l.Profile
	if profile == "" {
		profile = ProfileDevnet
	}

	return Canonical(append([]Range{{PoPLeaf, OneOffEnd - 1}, {first, last}}, ClassRanges(lifetime, profile, l.HasPTCWindow())...))
}

// ClassRanges returns the rare-duty ranges of a key of the lifetime under the profile: the proposer and the proposer
// preferences classes (ProfileClassLeaves) and, if ptc, the PTC window of one leaf per epoch (PTCWindowLeaves). An
// 8-week key has 378 + 378 + 12,600 class leaves under the mainnet profile (25,972 in all with its one-offs and
// attestations) and 4,096 + 2,048 + 12,600 under the devnet one (31,360).
func ClassRanges(lifetime uint64, profile Profile, ptc bool) []Range {
	proposer, preferences := ProfileClassLeaves(lifetime, profile)

	resp := []Range{
		{ProposerBase, ProposerBase + proposer - 1},
		{PreferencesBase, PreferencesBase + preferences - 1},
	}
	if n := PTCWindowLeaves(lifetime); ptc && n > 0 {
		resp = append(resp, Range{PTCBase, PTCBase + n - 1})
	}

	return resp
}

// regionBoundaries are the boundaries of the logical regions of the layouts: the start of the attestation region, of
// each class region, the end of the last one and the start of the PTC window. Below the first are the one-offs.
func regionBoundaries() []uint64 {
	resp := []uint64{uint64(AttestationBase)}
	for k := range uint64(NumClasses + 1) {
		resp = append(resp, uint64(RareBase)+k*uint64(ClassRegion))
	}

	return append(resp, uint64(PTCBase))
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
// when it's loaded: every partition is the one-off prefix below OneOffEnd, lies in the attestation region, starts at
// the base of the proposer or preferences class (a class takes its leaves from its base, as tlxmss requires), or starts
// at PTCBase.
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
		case p.First >= PTCBase:
			if p.First != PTCBase {
				return refuse("does not start at the base of the PTC window")
			}
		case p.First >= RareBase:
			class := (p.First - RareBase) / ClassRegion
			if class > 1 {
				return refuse("is past the proposer and preferences classes")
			}

			if p.First != RareBase+class*ClassRegion {
				return refuse("does not start at the base of its class")
			}
		default:
			return refuse("is outside the regions of the layout")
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
