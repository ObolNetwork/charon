// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package dvlayout holds the deterministic leaf layouts of a post-quantum (threshold leanXMSS) distributed validator
// key: which leaf (one-time key) of the tree of height 32 signs which duty. It ports the tlxmss `layout` module
// (src/layout.rs): `gasper-v0` for the consensus-specs `pq` branch and `orbit-v0` for `pq-orbit`. All operators and
// their validator clients must use the same layout, the same anchor epoch and the same inputs, so that each duty is
// signed at the same leaf and no leaf ever signs two messages.
//
//	                              gasper-v0                         orbit-v0
//	leaf 0                        proof of possession (EIP-8483)    proof of possession (EIP-8483)
//	leaves 1 ..                   2^8 - 1 one-offs                  2^4 - 1 one-offs
//	leaves 2^24 .. 2^30 - 1       attestations: epoch e at          core: as gasper-v0
//	                              2^24 + (e - anchor_epoch)
//	leaves 2^30 + k·2^16 ..       rare-duty class k, a counter region of 2^16 leaves:
//	                                k = 0 proposer (block, payload envelope)    planned
//	                                k = 1 proposer preferences                  just in time
//	                                k = 2 PTC                                   planned
//	                                k = 3 aggregate                             planned, gasper-v0 only
//	                                k = 4 orbit attestation                     planned, orbit-v0 only
//
// pq-orbit has two attesting roles. A core validator attests every epoch at epoch-indexed leaves, as in gasper-v0. An
// orbit validator attests only in the epochs it is drawn into the orbit, known two epochs ahead, so its attestations are
// the planned class 4. pq-orbit has no aggregation, so orbit-v0 has no aggregate class.
//
// A rare duty takes the next leaf of its class: base + counter. Planned classes take their leaves from the canonical
// plan of the duties of a planning period (Layout.Plan); the just-in-time class (proposer preferences) takes them in
// the signing order that the operators agree on (Layout.Allocate). A counter only grows; a leaf taken and not signed is
// skipped, never reused.
package dvlayout

import (
	"math/bits"
	"slices"
	"strconv"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

const (
	// GasperV0 is the name of the layout for the consensus-specs `pq` branch (Gasper, every validator attests every
	// epoch).
	GasperV0 = "gasper-v0"
	// OrbitV0 is the name of the layout for the consensus-specs `pq-orbit` branch (core and orbit attesters, no
	// aggregation).
	OrbitV0 = "orbit-v0"
	// PoPLeaf is the leaf of the proof of possession, by convention.
	PoPLeaf uint32 = 0
	// GasperOneOffEnd is the end of the one-off leaves of gasper-v0, 0..GasperOneOffEnd-1 with the proof of possession.
	GasperOneOffEnd uint32 = 1 << 8
	// OrbitOneOffEnd is the end of the one-off leaves of orbit-v0, 0..OrbitOneOffEnd-1 with the proof of possession.
	OrbitOneOffEnd uint32 = 1 << 4
	// AttestationBase is the leaf of the attestation of the anchor epoch.
	AttestationBase uint32 = 1 << 24
	// RareBase is the first rare-duty leaf and the end of the attestation region.
	RareBase uint32 = 1 << 30
	// ClassRegion is the size of the region of each rare-duty class.
	ClassRegion uint32 = 1 << 16
	// MainnetClassLeaves is the default count of leaves of each rare-duty class of a key of MainnetLifetimeEpochs; the
	// default of other lifetimes scales from it (DefaultClassLeaves).
	MainnetClassLeaves uint32 = 1 << 14
	// MinClassLeaves is the least default count of leaves of a class, for short lifetimes.
	MinClassLeaves uint32 = 1 << 8
	// MainnetLifetimeEpochs is a key lifetime of about 3 years, in epochs of 6.4 minutes.
	MainnetLifetimeEpochs uint64 = 246_544
	// DevnetLifetimeEpochs is a key lifetime of about 8 weeks for devnets, in epochs of 6.4 minutes.
	DevnetLifetimeEpochs uint64 = 12_600
	// MaxRanges is the most leaf ranges a tlxmss key covers.
	MaxRanges = 16
)

// DefaultClassLeaves returns the default count of leaves of each rare-duty class (the orbit attestations among them) of
// a key of lifetimeEpochs: MainnetClassLeaves scaled by the lifetime, ceil(lifetime × 2^14 / 246,544), rounded up to a
// power of two, from MinClassLeaves to ClassRegion. That is 2^14 for 3 years and 1,024 for DevnetLifetimeEpochs. The
// expected rare duties of a validator are linear in the lifetime, so this keeps the same margin at the same validator
// count.
func DefaultClassLeaves(lifetimeEpochs uint64) uint32 {
	hi, lo := bits.Mul64(lifetimeEpochs, uint64(MainnetClassLeaves))
	if hi >= MainnetLifetimeEpochs {
		return ClassRegion // The quotient overflows 64 bits.
	}

	quo, rem := bits.Div64(hi, lo, MainnetLifetimeEpochs)
	if rem != 0 {
		quo++
	}

	switch {
	case quo <= uint64(MinClassLeaves):
		return MinClassLeaves
	case quo >= uint64(ClassRegion):
		return ClassRegion
	default:
		return 1 << bits.Len32(uint32(quo)-1)
	}
}

// Role is the attesting role of a validator under pq-orbit (orbit-v0); empty for gasper-v0.
type Role string

const (
	// RoleCore attests every epoch: epoch-indexed attestation leaves.
	RoleCore Role = "core"
	// RoleOrbit attests in the epochs of its orbit, known two epochs ahead: the planned attestation class.
	RoleOrbit Role = "orbit"
)

// RareClass is a class of counted duties, each with a counter region of its own.
type RareClass uint32

const (
	// ClassProposer covers block proposals and payload envelopes.
	ClassProposer RareClass = 0
	// ClassPreferences covers proposer preferences.
	ClassPreferences RareClass = 1
	// ClassPTC covers payload timeliness committee attestations.
	ClassPTC RareClass = 2
	// ClassAggregate covers aggregates and proofs (gasper-v0).
	ClassAggregate RareClass = 3
	// ClassAttestation covers the attestations of an orbit validator (orbit-v0).
	ClassAttestation RareClass = 4
	// NumClasses is the count of classes.
	NumClasses = 5
)

// AllClasses are all classes, in the order of their counters.
var AllClasses = [NumClasses]RareClass{ClassProposer, ClassPreferences, ClassPTC, ClassAggregate, ClassAttestation}

// Base returns the first leaf of the region of the class.
func (c RareClass) Base() uint32 {
	return RareBase + uint32(c)*ClassRegion
}

// Planned returns true if the duties of the class are assigned ahead by the beacon state (Layout.Plan), false if they
// take their leaves just in time, in the agreed signing order (Layout.Allocate).
func (c RareClass) Planned() bool {
	return c != ClassPreferences
}

func (c RareClass) String() string {
	switch c {
	case ClassProposer:
		return "proposer"
	case ClassPreferences:
		return "preferences"
	case ClassPTC:
		return "ptc"
	case ClassAggregate:
		return "aggregate"
	case ClassAttestation:
		return "attestation"
	default:
		return "class " + strconv.FormatUint(uint64(c), 10)
	}
}

// DutyKind is a kind of counted duty. Duties of one slot sort in this order.
type DutyKind int

const (
	DutyProposal DutyKind = iota
	DutyPayloadEnvelope
	DutyProposerPreferences
	DutyPTC
	DutyAggregate
	// DutyAttestation is the attestation of an orbit validator; its slot is the first slot of its epoch.
	DutyAttestation
)

// Class returns the class of the duty kind.
func (k DutyKind) Class() RareClass {
	switch k {
	case DutyProposal, DutyPayloadEnvelope:
		return ClassProposer
	case DutyProposerPreferences:
		return ClassPreferences
	case DutyPTC:
		return ClassPTC
	case DutyAggregate:
		return ClassAggregate
	default:
		return ClassAttestation
	}
}

// Duty is a counted duty: the slot that it is for and its kind. Duties sort by slot, then kind.
type Duty struct {
	Slot uint64
	Kind DutyKind
}

// Allocated is a duty and its leaf.
type Allocated struct {
	Duty Duty
	Leaf uint32
}

// Counters holds the counter of each class, in the order of AllClasses: the leaves of the class that earlier duties
// took.
type Counters [NumClasses]uint32

// Layout is a leaf layout of a network: its name (and role for orbit-v0), its anchor epoch (the PQ fork epoch) and
// the classes of a key, with the count of leaves of each.
type Layout struct {
	// Name is GasperV0 or OrbitV0.
	Name string
	// Role is the attesting role of the validator under orbit-v0, empty under gasper-v0.
	Role        Role
	AnchorEpoch uint64
	// ClassLeaves is the count of leaves of each class of the key but the orbit attestations.
	ClassLeaves uint32
	// OrbitAttestationLeaves is the count of leaves of the orbit attestation class that a key covers.
	OrbitAttestationLeaves uint32
	// Classes holds whether a key covers each class, in the order of AllClasses.
	Classes [NumClasses]bool
}

// New returns the layout of name (GasperV0, or OrbitV0 with a role) from the anchor epoch, with its default classes
// and, for each, the default leaves of a key of lifetimeEpochs (DefaultClassLeaves).
func New(name string, role Role, anchorEpoch, lifetimeEpochs uint64) (Layout, error) {
	switch name {
	case GasperV0:
		if role != "" {
			return Layout{}, errors.New("gasper-v0 has no role", z.Str("role", string(role)))
		}
	case OrbitV0:
		if role != RoleCore && role != RoleOrbit {
			return Layout{}, errors.New("orbit-v0 needs the role core or orbit", z.Str("role", string(role)))
		}
	default:
		return Layout{}, errors.New("unknown leaf layout, expected gasper-v0 or orbit-v0", z.Str("layout", name))
	}

	leaves := DefaultClassLeaves(lifetimeEpochs)
	l := Layout{
		Name:                   name,
		Role:                   role,
		AnchorEpoch:            anchorEpoch,
		ClassLeaves:            leaves,
		OrbitAttestationLeaves: leaves,
	}
	for _, class := range AllClasses {
		l.Classes[class] = l.defaultClass(class)
	}

	return l, nil
}

// NewGasperV0 returns the gasper-v0 layout with its four classes and the default leaves of a key of lifetimeEpochs for
// each.
func NewGasperV0(anchorEpoch, lifetimeEpochs uint64) Layout {
	l, _ := New(GasperV0, "", anchorEpoch, lifetimeEpochs)
	return l
}

// allows returns true if the layout can have the class: the aggregate class is gasper-v0's, the attestation class
// orbit-v0's.
func (l Layout) allows(class RareClass) bool {
	switch class {
	case ClassAggregate:
		return l.Name == GasperV0
	case ClassAttestation:
		return l.Name == OrbitV0
	default:
		return class < NumClasses
	}
}

// defaultClass returns true if the layout has the class by default: the attestation class only for the orbit role.
func (l Layout) defaultClass(class RareClass) bool {
	return l.allows(class) && (class != ClassAttestation || l.orbit())
}

// orbit returns true for an orbit validator of orbit-v0.
func (l Layout) orbit() bool {
	return l.Name == OrbitV0 && l.Role == RoleOrbit
}

// WithClasses returns the layout with classLeaves leaves (a power of two up to ClassRegion) for each of classes. The
// attestation class of an orbit validator is mandatory, a core validator of orbit-v0 may add it for a move to the
// orbit, and a class that the layout does not have is refused.
func (l Layout) WithClasses(classLeaves uint32, classes ...RareClass) (Layout, error) {
	if bits.OnesCount32(classLeaves) != 1 || classLeaves > ClassRegion {
		return Layout{}, errors.New("the leaves of a class are a power of two up to 2^16", z.U64("class_leaves", uint64(classLeaves)))
	}

	for _, class := range classes {
		if !l.allows(class) {
			return Layout{}, errors.New("the layout has no such class", z.Str("layout", l.Name), z.Str("class", class.String()))
		}
	}

	l.ClassLeaves = classLeaves
	for _, class := range AllClasses {
		l.Classes[class] = slices.Contains(classes, class) || (l.orbit() && class == ClassAttestation)
	}

	return l, nil
}

// WithClassLeaves returns the layout with its classes and classLeaves leaves (a power of two up to ClassRegion; 0 keeps
// the leaves of the layout, by default those of its lifetime) for each but the orbit attestations.
func (l Layout) WithClassLeaves(classLeaves uint32) (Layout, error) {
	if classLeaves == 0 {
		classLeaves = l.ClassLeaves
	}

	var classes []RareClass

	for _, class := range AllClasses {
		if l.Classes[class] {
			classes = append(classes, class)
		}
	}

	return l.WithClasses(classLeaves, classes...)
}

// WithOrbitAttestationLeaves returns the layout with leaves leaves of the orbit attestation class in a key, 1 to
// ClassRegion.
func (l Layout) WithOrbitAttestationLeaves(leaves uint32) (Layout, error) {
	if leaves == 0 || leaves > ClassRegion {
		return Layout{}, errors.New("the orbit attestation leaves are 1 to 2^16", z.U64("leaves", uint64(leaves)))
	}

	l.OrbitAttestationLeaves = leaves

	return l, nil
}

// ID returns the name of the layout.
func (l Layout) ID() string {
	return l.Name
}

// OneOffEnd returns the end of the one-off leaves, 0..end-1 with the proof of possession.
func (l Layout) OneOffEnd() uint32 {
	if l.Name == OrbitV0 {
		return OrbitOneOffEnd
	}

	return GasperOneOffEnd
}

// HasClass returns true if the key covers the class.
func (l Layout) HasClass(class RareClass) bool {
	return class < NumClasses && l.Classes[class]
}

// OneOffLeaf returns the leaf of the one-off that takes the counter value counter, after the proof of possession.
func (l Layout) OneOffLeaf(counter uint32) (uint32, error) {
	if uint64(counter)+uint64(PoPLeaf)+1 >= uint64(l.OneOffEnd()) {
		return 0, errors.New("the key has used its one-off leaves; rotate the key", z.U64("one_offs", uint64(l.OneOffEnd()-1)))
	}

	return PoPLeaf + 1 + counter, nil
}

// AttestationLeaf returns the leaf of the attestation of an epoch, below the rare-duty regions. An orbit validator has
// none: its attestations are the planned ClassAttestation.
func (l Layout) AttestationLeaf(epoch uint64) (uint32, error) {
	if l.orbit() {
		return 0, errors.New("an orbit validator attests from the planned attestation class")
	}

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

// limit returns the count of leaves of the class that a key covers.
func (l Layout) limit(class RareClass) uint32 {
	if class == ClassAttestation {
		return l.OrbitAttestationLeaves
	}

	return l.ClassLeaves
}

// RareLeaf returns the leaf of the duty of a class that takes the counter value counter, within the leaves of the
// class that a key covers.
func (l Layout) RareLeaf(class RareClass, counter uint32) (uint32, error) {
	if !l.HasClass(class) {
		return 0, errors.New("the key has no such class", z.Str("class", class.String()))
	}

	if counter >= l.limit(class) {
		return 0, errors.New("the class has used all its leaves; rotate the key", z.Str("class", class.String()))
	}

	return class.Base() + counter, nil
}

// KeyRanges returns the leaves that a key of lifetime epochs from startEpoch covers: the one-off leaves, the
// attestation leaves of its epochs (none for an orbit validator) and the first leaves of the region of each class of
// the key, canonical (sorted and merged).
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

	ranges := []Range{{PoPLeaf, l.OneOffEnd() - 1}}
	if !l.orbit() {
		ranges = append(ranges, Range{first, last})
	}

	for _, class := range AllClasses {
		if l.HasClass(class) {
			ranges = append(ranges, Range{class.Base(), class.Base() + l.limit(class) - 1})
		}
	}

	return Canonical(ranges)
}

// Plan returns the leaves of the planned duties of one planning period, from the counters before it, and the counters
// after it. The duties are sorted by slot and kind and repeats removed, so the operators get the same leaves from the
// same set; each takes the next leaf of its class. It refuses the whole set if one duty is of a just-in-time class or
// of a class that the key omits, or if a class runs out.
func (l Layout) Plan(counters Counters, duties []Duty) ([]Allocated, Counters, error) {
	sorted := slices.Clone(duties)
	slices.SortFunc(sorted, compareDuties)

	return l.take(counters, slices.Compact(sorted), true)
}

// Allocate returns the leaves of the just-in-time duties, in their agreed signing order, from the counters before
// them, and the counters after them. Each duty takes the next leaf of its class; repeating a duty gives it a second
// leaf, so the caller passes each decided duty once. It refuses the whole list if one duty is of a planned class or of
// a class that the key omits, or if a class runs out.
func (l Layout) Allocate(counters Counters, duties []Duty) ([]Allocated, Counters, error) {
	return l.take(counters, duties, false)
}

// take returns the next leaf of the class of each duty, in order, for the planned or just-in-time classes only.
func (l Layout) take(counters Counters, duties []Duty, planned bool) ([]Allocated, Counters, error) {
	resp := make([]Allocated, 0, len(duties))

	for _, duty := range duties {
		class := duty.Kind.Class()
		if class.Planned() != planned {
			return nil, Counters{}, errors.New("duty of the wrong allocation kind", z.Str("class", class.String()), z.Bool("planned", class.Planned()))
		}

		leaf, err := l.RareLeaf(class, counters[class])
		if err != nil {
			return nil, Counters{}, err
		}

		counters[class]++

		resp = append(resp, Allocated{Duty: duty, Leaf: leaf})
	}

	return resp, counters, nil
}

func compareDuties(a, b Duty) int {
	switch {
	case a.Slot != b.Slot:
		if a.Slot < b.Slot {
			return -1
		}

		return 1
	default:
		return int(a.Kind) - int(b.Kind)
	}
}

// WithinRegion returns true if the range lies within one region of the layout: the one-off leaves, the attestation
// region (not for an orbit validator), or the region of one class of the layout.
func (l Layout) WithinRegion(r Range) bool {
	if r.First > r.Last {
		return false
	}

	switch {
	case r.Last < l.OneOffEnd():
		return true
	case r.First >= AttestationBase && r.Last < RareBase:
		return !l.orbit()
	case r.First >= RareBase:
		class := RareClass((r.First - RareBase) / ClassRegion)
		return class < NumClasses && l.allows(class) && class == RareClass((r.Last-RareBase)/ClassRegion)
	default:
		return false
	}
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
