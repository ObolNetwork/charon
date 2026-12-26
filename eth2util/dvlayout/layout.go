// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package dvlayout holds the deterministic leaf layouts of a post-quantum (threshold leanXMSS) distributed validator
// key: which leaf (one-time key) of the tree of height 32 signs which duty. It ports the tlxmss `layout` module
// (src/layout.rs): `gasper-v0` for the consensus-specs `pq` branch and `orbit-v0` for Izar (EIP-8558 core and orbit
// attesters, consensus-specs v1.7.3 f6c55716; the `pq-orbit` branch it came from is folded into Izar). All operators and
// their validator clients must use the same layout, the same anchor epoch and the same inputs, so that each duty is
// signed at the same leaf and no leaf ever signs two messages.
//
//	                              gasper-v0                         orbit-v0
//	leaf 0                        proof of possession (EIP-8483)    proof of possession (EIP-8483)
//	leaf 1                        deposit binding (EIP-8394-rev),   as gasper-v0
//	                              dormant
//	leaf 2                        exit, dormant                     as gasper-v0
//	leaves 3 ..                   spare, to 2^8 - 1                 spare, to 2^4 - 1
//	leaves 2^24 .. 2^30 - 1       attestations: epoch e at          as gasper-v0, every role;
//	                              2^24 + (e - anchor_epoch)         signed only when selected
//	leaves 2^30 + k·2^16 ..       rare-duty class k, a counter region of 2^16 leaves:
//	                                k = 0 proposer (block, payload envelope)    planned
//	                                k = 1 proposer preferences                  just in time
//	                                k = 2 PTC                                   planned
//	                                k = 3 aggregate                             planned, gasper-v0 only
//	                                k = 4 orbit attestation                     planned, orbit-v0 only, off
//	                                                                            by default
//
// Izar has two attesting roles: a core validator attests every epoch, an orbit validator only in the epochs it is
// drawn into the orbit. A validator moves between them as the core changes, so the role describes it when the key is
// made. Every orbit-v0 key, of either role, has the epoch-indexed attestation window, and a validator signs an epoch's
// leaf only when it is selected to attest: promotions and demotions need nothing else. The counted attestation class 4
// stays in the layout but is off by default. PTC has its own default size (DefaultPTCLeaves), as Izar caps the
// attesters of an epoch. Izar has no aggregation, so orbit-v0 has no aggregate class.
//
// The one-off region has a fixed leaf per kind (OneOff, Layout.OneOffLeaf): the proof of possession and the exit are
// canonical messages, so a re-sign is idempotent and the leaf guard refuses another; the deposit binding is signed
// once, at leaf 1 for a key with no binding. A re-bind goes to a spare leaf (3 to RebindLastLeaf) only behind an
// explicit flag of tlxmss (Signer::one_off_shares); tlxmss refuses the spare leaves in the generic round 2 of a layout
// key.
//
// Leaves 1 and 2 are dormant (OneOffKind.Dormant): they stay reserved, and the key ceremony still precomputes their
// round 1, but nothing signs at them unless the caller enables dormant one-offs explicitly (OneOff.EnableDormant),
// since no consensus consumer reads them yet. At consensus-specs v1.7.3 Izar deposits carry no signature (the VRF root
// sits in the deposit's signature field), EIP-8205 preregistrations are gone, and a validator exits with a full-exit
// EL withdrawal request from its execution address, which needs no validator signature. Leaf 1 would serve EIP-8394
// as ethereum/EIPs#12968 revises it (an EL key registry, open and maybe outside Hegotá); leaf 2 has no consumer on the
// Izar line. The gasper-v0 line (consensus-specs `pq`) is unchanged, and leaf 0, the EIP-8483 proof of possession,
// stays live.
//
// A leaf guard keeps one record per partition of the key's leaves (Partitions): the ranges split at the regions above,
// whatever the canonical form merges, so the window or recovery fence of one class never moves another.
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
	// OrbitV0 is the name of the layout for Izar at consensus-specs v1.7.3 (EIP-8558 core and orbit attesters, no
	// aggregation), first written for the `pq-orbit` branch that Izar superseded.
	OrbitV0 = "orbit-v0"
	// PoPLeaf is the leaf of the EIP-8483 proof of possession, a canonical message.
	PoPLeaf uint32 = 0
	// DepositBindingLeaf is the leaf of the deposit binding (EIP-8394 as ethereum/EIPs#12968 revises it), signed once.
	// Dormant: no consensus consumer yet.
	DepositBindingLeaf uint32 = 1
	// ExitLeaf is the leaf of a signed exit, a canonical message. Dormant: Izar exits are EL withdrawal requests.
	ExitLeaf uint32 = 2
	// FirstSpareLeaf is the first spare one-off leaf.
	FirstSpareLeaf uint32 = 3
	// RebindLastLeaf is the last leaf that a re-bind of the deposit binding may take, in both layouts: a leaf of 64 or
	// more in gasper-v0 would slide the leaf guard's 64-leaf window past the fixed leaves.
	RebindLastLeaf uint32 = OrbitOneOffEnd - 1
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

// DefaultPTCLeaves returns the default count of leaves of the PTC class of an orbit-v0 key of lifetimeEpochs: the next
// power of two of ceil(lifetime / 8), from MinClassLeaves to ClassRegion. Izar caps the attesters of an epoch at
// 8,192 (CORE_SIZE 7,168 and ORBIT_SIZE 1,024 at consensus-specs v1.7.3), 256 a slot, and a slot's PTC takes at most 32 distinct seats from them, so an attester expects at most one PTC
// duty in 8 epochs: 2,048 leaves for DevnetLifetimeEpochs, 32,768 for 3 years. gasper-v0 keeps DefaultClassLeaves.
func DefaultPTCLeaves(lifetimeEpochs uint64) uint32 {
	expected := lifetimeEpochs/8 + min(lifetimeEpochs%8, 1)

	switch {
	case expected <= uint64(MinClassLeaves):
		return MinClassLeaves
	case expected >= uint64(ClassRegion):
		return ClassRegion
	default:
		return 1 << bits.Len32(uint32(expected)-1)
	}
}

// Role is the attesting role of a validator under Izar (orbit-v0) when its key is made; empty for gasper-v0.
type Role string

const (
	// RoleCore attests every epoch.
	RoleCore Role = "core"
	// RoleOrbit attests in the epochs of its orbit, fixed one epoch ahead (at the start of the previous epoch). Its key has
	// the same epoch window.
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
	// Role is the attesting role of the validator under orbit-v0 when the key is made, empty under gasper-v0.
	Role        Role
	AnchorEpoch uint64
	// ClassLeaves holds the count of leaves of each class that a key covers, in the order of AllClasses.
	ClassLeaves [NumClasses]uint32
	// Classes holds whether a key covers each class, in the order of AllClasses.
	Classes [NumClasses]bool
}

// New returns the layout of name (GasperV0, or OrbitV0 with a role) from the anchor epoch, with its default classes
// and, for each, the default leaves of a key of lifetimeEpochs (DefaultClassLeaves, and DefaultPTCLeaves for the PTC
// class of orbit-v0).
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

	l := Layout{
		Name:        name,
		Role:        role,
		AnchorEpoch: anchorEpoch,
	}
	for _, class := range AllClasses {
		l.ClassLeaves[class] = DefaultClassLeaves(lifetimeEpochs)
		l.Classes[class] = l.defaultClass(class)
	}

	if name == OrbitV0 {
		l.ClassLeaves[ClassPTC] = DefaultPTCLeaves(lifetimeEpochs)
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

// defaultClass returns true if the layout has the class by default: every class it allows but the counted orbit
// attestations.
func (l Layout) defaultClass(class RareClass) bool {
	return l.allows(class) && class != ClassAttestation
}

// WithClasses returns the layout with classLeaves leaves (a power of two up to ClassRegion) for each of classes, the
// orbit attestation class among them, and no other class. A class that the layout does not have is refused.
func (l Layout) WithClasses(classLeaves uint32, classes ...RareClass) (Layout, error) {
	if bits.OnesCount32(classLeaves) != 1 || classLeaves > ClassRegion {
		return Layout{}, errors.New("the leaves of a class are a power of two up to 2^16", z.U64("class_leaves", uint64(classLeaves)))
	}

	for _, class := range classes {
		if !l.allows(class) {
			return Layout{}, errors.New("the layout has no such class", z.Str("layout", l.Name), z.Str("class", class.String()))
		}
	}

	for _, class := range AllClasses {
		l.Classes[class] = slices.Contains(classes, class)
		if l.Classes[class] {
			l.ClassLeaves[class] = classLeaves
		}
	}

	return l, nil
}

// WithClassLeaves returns the layout with its classes and classLeaves leaves (a power of two up to ClassRegion)
// for every class of the key, the orbit attestation class too; 0 keeps the leaves of the layout, by default those of
// its lifetime.
func (l Layout) WithClassLeaves(classLeaves uint32) (Layout, error) {
	if classLeaves == 0 {
		return l, nil
	}

	var classes []RareClass

	for _, class := range AllClasses {
		if l.Classes[class] {
			classes = append(classes, class)
		}
	}

	return l.WithClasses(classLeaves, classes...)
}

// WithClassSize returns the layout with the class covered by leaves leaves, 1 to ClassRegion, the other classes as
// they are. A class that the layout does not have is refused.
func (l Layout) WithClassSize(class RareClass, leaves uint32) (Layout, error) {
	if leaves == 0 || leaves > ClassRegion {
		return Layout{}, errors.New("the leaves of a class are 1 to 2^16", z.U64("leaves", uint64(leaves)))
	}

	if !l.allows(class) {
		return Layout{}, errors.New("the layout has no such class", z.Str("layout", l.Name), z.Str("class", class.String()))
	}

	l.ClassLeaves[class] = leaves
	l.Classes[class] = true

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

// OneOffKind is a kind of one-off message, each at a fixed leaf of the one-off region.
type OneOffKind int

const (
	// OneOffPoP is the EIP-8483 registration proof of possession, at PoPLeaf.
	OneOffPoP OneOffKind = iota
	// OneOffDepositBinding is the deposit binding (EIP-8394-rev), at DepositBindingLeaf. Dormant.
	OneOffDepositBinding
	// OneOffExit is a signed exit, at ExitLeaf. Dormant.
	OneOffExit
	// OneOffSpare is a spare leaf, FirstSpareLeaf + OneOff.Spare.
	OneOffSpare
)

// ErrDormantOneOff is returned for a dormant one-off (OneOffKind.Dormant) that the caller did not enable.
var ErrDormantOneOff = errors.New("dormant one-off leaf: no consensus consumer yet, enable dormant one-offs explicitly to sign it")

// Dormant returns true for the one-off kinds that stay reserved but have no consensus consumer at consensus-specs
// v1.7.3: the deposit binding (leaf 1) and the exit (leaf 2). Nothing signs them unless enabled explicitly.
func (k OneOffKind) Dormant() bool {
	return k == OneOffDepositBinding || k == OneOffExit
}

// OneOff is a one-off: its kind, for a spare its index from FirstSpareLeaf, and whether a dormant kind may sign.
type OneOff struct {
	Kind  OneOffKind
	Spare uint32
	// EnableDormant lets a dormant kind (OneOffKind.Dormant) take its leaf; set only from an explicit opt-in.
	EnableDormant bool
}

// OneOffLeaf returns the fixed leaf of the one-off o, refusing a spare past the one-off region of the layout and a
// dormant kind that is not enabled (ErrDormantOneOff).
func (l Layout) OneOffLeaf(o OneOff) (uint32, error) {
	if o.Kind.Dormant() && !o.EnableDormant {
		return 0, ErrDormantOneOff
	}

	var leaf uint64

	switch o.Kind {
	case OneOffPoP:
		leaf = uint64(PoPLeaf)
	case OneOffDepositBinding:
		leaf = uint64(DepositBindingLeaf)
	case OneOffExit:
		leaf = uint64(ExitLeaf)
	case OneOffSpare:
		leaf = uint64(FirstSpareLeaf) + uint64(o.Spare)
	default:
		return 0, errors.New("unknown one-off kind", z.Int("kind", int(o.Kind)))
	}

	if leaf >= uint64(l.OneOffEnd()) {
		return 0, errors.New("one-off past the one-off leaves of the layout", z.Str("layout", l.ID()), z.U64("leaf", leaf))
	}

	return uint32(leaf), nil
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

// Limit returns the count of leaves of the class that a key covers, if it covers the class.
func (l Layout) Limit(class RareClass) uint32 {
	if class >= NumClasses {
		return 0
	}

	return l.ClassLeaves[class]
}

// RareLeaf returns the leaf of the duty of a class that takes the counter value counter, within the leaves of the
// class that a key covers.
func (l Layout) RareLeaf(class RareClass, counter uint32) (uint32, error) {
	if !l.HasClass(class) {
		return 0, errors.New("the key has no such class", z.Str("class", class.String()))
	}

	if counter >= l.Limit(class) {
		return 0, errors.New("the class has used all its leaves; rotate the key", z.Str("class", class.String()))
	}

	return class.Base() + counter, nil
}

// KeyRanges returns the leaves that a key of lifetime epochs from startEpoch covers: the one-off leaves, the
// attestation leaves of its epochs and the first leaves of the region of each class of the key, canonical (sorted and
// merged).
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

	ranges := []Range{{PoPLeaf, l.OneOffEnd() - 1}, {first, last}}

	for _, class := range AllClasses {
		if l.HasClass(class) {
			ranges = append(ranges, Range{class.Base(), class.Base() + l.Limit(class) - 1})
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

// CheckKeyRanges returns an error unless the leaves of the ranges fit the regions of the layouts, the check before a key
// is generated: every partition lies in one region, the one-offs start at the proof of possession and end below
// GasperOneOffEnd, a class partition starts at the base of its class (a counter takes leaves from the base), and no
// leaf lies between the regions or past the last class. It mirrors tlxmss layout::check_key_ranges.
func CheckKeyRanges(ranges []Range) error {
	for _, p := range Partitions(ranges) {
		refuse := func(why string) error {
			return errors.New("leaf range "+why, z.U64("first", uint64(p.First)), z.U64("last", uint64(p.Last)))
		}

		switch {
		case p.First > p.Last:
			return refuse("is empty")
		case p.Last < AttestationBase:
			if p.First != PoPLeaf || p.Last >= GasperOneOffEnd {
				return refuse("is not a prefix of the one-off leaves")
			}
		case p.First >= AttestationBase && p.Last < RareBase:
			// Any epochs of the attestation region.
		case p.First >= RareBase:
			class := (p.First - RareBase) / ClassRegion
			if class >= NumClasses {
				return refuse("is past the class regions")
			}

			if p.First != RareBase+class*ClassRegion {
				return refuse("does not start at the base of its class")
			}
		default:
			return refuse("is outside the regions of the layouts")
		}
	}

	return nil
}

// CheckRanges returns an error unless the ranges fit the regions of the layouts (CheckKeyRanges) and each partition
// lies in a region that the layout has: the one-offs below its one-off end, the attestation region, or one of its
// classes.
func (l Layout) CheckRanges(ranges []Range) error {
	if err := CheckKeyRanges(ranges); err != nil {
		return err
	}

	for _, p := range Partitions(ranges) {
		switch {
		case p.Last < AttestationBase:
			if p.Last >= l.OneOffEnd() {
				return errors.New("leaf range past the one-offs of the layout", z.Str("layout", l.ID()), z.U64("last", uint64(p.Last)))
			}
		case p.First >= RareBase:
			if class := RareClass((p.First - RareBase) / ClassRegion); !l.allows(class) {
				return errors.New("leaf range of a class the layout does not have", z.Str("layout", l.ID()), z.Str("class", class.String()))
			}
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
