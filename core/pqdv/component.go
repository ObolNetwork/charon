// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/timer"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// ValidatorKey is a DV of the cluster: its combining key and its round-1 key context. Its validator index comes from
// the beacon node, once the validator is known to it (Config.Indices, SetIndices).
type ValidatorKey struct {
	Key Key
	// Context is the key context of the round-1 mask context: the 40-byte group public key.
	Context [PublicKeySize]byte
}

// Config configures the component.
type Config struct {
	// Operators and Threshold are n and t of the cluster.
	Operators int
	Threshold int
	// Index is the 0-based operator index of this node (share index - 1).
	Index int
	// PeerNames are the operators' peer names (p2p.Peer.Name) by 0-based operator index, for metrics and logs. An
	// operator without one is named by its index.
	PeerNames []string
	// Layout is the cluster's orbit-v0 leaf layout, of either role: epoch-indexed attestations, signed only in the
	// epochs a validator is selected.
	Layout dvlayout.Layout
	// SlotsPerEpoch of the network.
	SlotsPerEpoch uint64
	// Rounds overrides K per duty type (see DefaultRounds): the VC posts round-1 shares for QBFT rounds 1..K; COMMITs
	// of rounds above K carry none.
	Rounds map[core.DutyType]int
	// Keys are the DVs by root public key.
	Keys map[core.PubKey]ValidatorKey
	// Indices are the validator indices of the DVs known at start, if any. The scheduler adds the others as the beacon
	// node learns them (SetIndices); a DV without an index has no duties.
	Indices map[core.PubKey]eth2p0.ValidatorIndex
	// SigningRoot returns the 32-byte signing root of attestation data (DOMAIN_BEACON_ATTESTER); the component pads
	// it to the 40-byte signed message (PadRoot).
	SigningRoot func(ctx context.Context, data eth2p0.AttestationData) ([32]byte, error)
	// PTCSigningRoot returns the 32-byte signing root of payload attestation data (DOMAIN_PTC_ATTESTER), padded like
	// SigningRoot. Nil disables PTC duties: their shares are refused and their instances get nothing.
	PTCSigningRoot func(ctx context.Context, data gloas.PayloadAttestationData) ([32]byte, error)
	// StartEpoch and LifetimeEpochs are the keys' first epoch and lifetime, the same for every key of a lock: they give
	// the PTC window leaf of an epoch (dvlayout.Layout.PTCLeaf). A layout without the PTC window (minimal keys) has no PTC
	// duties.
	StartEpoch     uint64
	LifetimeEpochs uint64
	// Verify checks a full leanXMSS signature.
	Verify func(pubkey [PublicKeySize]byte, msg [RootSize]byte, sig []byte) bool
	// CurrentSlot returns the wall clock slot, 0 before genesis (WallSlotFunc); nil skips the epoch check of posted
	// shares. New refuses a config with neither CurrentSlot nor EarliestStart: the restart fence and barrier fail
	// closed.
	CurrentSlot func() uint64
	// BeforeGenesis reports whether the wall clock is before genesis (WallSlotFunc). A node started then is before the
	// cluster's first possible duty, so a fresh participation mark resumes without the epoch wait. Nil is never.
	BeforeGenesis func() bool
	// RhoWait bounds the wait of the selections header for rho after the decision: for COMMITs outside the decision
	// certificate that complete a quorum (ObserveCommit). A DV still without rho after it gets no selection, and its
	// duty is missed.
	RhoWait time.Duration
	// Deadline returns the usefulness deadline of a duty (DeadlineFunc): an attestation signed later misses the slot's
	// aggregators. It is required: New refuses nil. Every time limit of a duty derives from it (see cutoff).
	Deadline func(core.Duty) time.Time
	// EarliestStart returns the earliest time a duty's QBFT instance can start: its slot start plus its offset minus
	// its round timer's lead (EarliestStartFunc). It sets the restart fence; nil falls back to whole slots from
	// timer.MaxLead and SlotDuration (then CurrentSlot is required).
	EarliestStart func(core.Duty) time.Time
	// SlotDuration of the network for the fallback fence; 0 is 12 s.
	SlotDuration time.Duration
	// Now returns the wall clock; nil is time.Now. The component reads it at construction, as its boot time, and for
	// the duty deadlines; never for the restart fence.
	Now func() time.Time
	// FencePath is the file of the persisted participation fence (see fence.go): the highest PQ duty slot this node
	// has sent a consensus message in, synced to disk before the first such message. It is required: New refuses an
	// empty path or a missing directory, so PQ signing never runs without the fence. Keep it in the node's data
	// directory, never shared between nodes or processes.
	FencePath string
	// FenceMode is how the fence file is opened (see fence.go). The default, FenceAuto, needs no operator input: a
	// readable file resumes, a missing or unreadable one recovers (no PQ vote before the first slot of C + 3). The key
	// ceremony writes a fresh file, so a new cluster resumes at once. The explicit modes are for tests.
	FenceMode FenceMode
}

// AttestationDeadline is the usefulness deadline of an attestation after its slot start at 12 s slots: the last
// aggregator's collection cutoff, AGGREGATION_CUTOFF(3) of the pinned PQ validator guide. A single attestation signed
// later has no path on chain.
const AttestationDeadline = 6600 * time.Millisecond

// SignBudget is reserved before a duty's usefulness deadline for what follows the release of rho: VC signing, the
// combine and gossip.
const SignBudget = 600 * time.Millisecond

// WallSlotFunc returns the wall clock slot from genesis, 0 before it, and whether the clock is before genesis. A
// duration before genesis is negative, so converting it to a slot directly would wrap to a huge slot and fence the
// node forever.
func WallSlotFunc(genesis time.Time, slotDuration time.Duration, now func() time.Time) (func() uint64, func() bool) {
	before := func() bool { return now().Before(genesis) }
	current := func() uint64 {
		since := now().Sub(genesis)
		if since < 0 || slotDuration <= 0 {
			return 0
		}

		return uint64(since / slotDuration)
	}

	return current, before
}

// DeadlineFunc returns Config.Deadline from the slot timing: the slot start plus AttestationDeadline for an
// attestation, scaled to the slot duration (11/20 of a slot), and plus the PTC deadline for a payload attestation (3/4
// of a slot, 9 s at 12 s slots).
func DeadlineFunc(genesis time.Time, slotDuration time.Duration) func(core.Duty) time.Time {
	return func(duty core.Duty) time.Time {
		start := genesis.Add(slotDuration * time.Duration(duty.Slot))
		if duty.Type == core.DutyPayloadAttestation {
			return start.Add(core.LeanXMSSPTCDeadline(slotDuration))
		}

		return start.Add(core.LeanXMSSAttesterDeadline(slotDuration))
	}
}

// The time limits of a duty, all from its absolute usefulness deadline D (Config.Deadline):
//
//   - The cutoff, D - SignBudget (6000 ms after the slot start for an attestation): the release of randomness ends.
//     No share post is accepted, no round-1 share rides on a COMMIT, a decision at or after it expires without a
//     selection, and the selections header lists only DVs that already have rho.
//   - The deadline D (6600 ms): partials are accepted from the VC and the peers until it, and a combined signature is
//     published only before it, never later.

// cutoff returns the release cutoff of a duty: its deadline minus SignBudget.
func (c *Component) cutoff(duty core.Duty) time.Time {
	return c.conf.Deadline(duty).Add(-SignBudget)
}

// pastCutoff returns true at or after the release cutoff of a duty.
func (c *Component) pastCutoff(duty core.Duty) bool {
	return !c.conf.Now().Before(c.cutoff(duty))
}

// pastDeadline returns true at or after the usefulness deadline of a duty.
func (c *Component) pastDeadline(duty core.Duty) bool {
	return !c.conf.Now().Before(c.conf.Deadline(duty))
}

// restartMargin widens the restart fence beyond the round timers' lead. A previous process of this node started a
// duty's instance no earlier than its earliest start on the same clock, but that clock may be stepped back after a
// restart (an NTP correction), and the scheduler's trigger may fire slightly ahead of the anchor; 1 s covers both with
// room, at the cost of fencing duties starting within 1 s more of boot.
const restartMargin = time.Second

// EarliestStartFunc returns Config.EarliestStart from the slot timing and the round timer's lead per duty
// (timer.Lead with the duty's fork and agreed proposer timer).
func EarliestStartFunc(genesis time.Time, slotDuration time.Duration, offset core.SlotOffsetFunc, lead func(core.Duty) time.Duration) func(core.Duty) time.Time {
	return func(duty core.Duty) time.Time {
		start := genesis.Add(slotDuration * time.Duration(duty.Slot))
		if offset != nil {
			start = start.Add(offset(duty))
		}

		return start.Add(-lead(duty))
	}
}

// Signed is a combined and verified leanXMSS signature of a DV, with the decided data it signs: the attestation of an
// attester duty, or the payload attestation data of a PTC duty (Payload, nil otherwise).
type Signed struct {
	Duty        core.Duty
	PubKey      core.PubKey
	Attestation core.AttestationData
	Payload     *gloas.PayloadAttestationData
	// Index is the validator index of the DV, the payload attestation message's.
	Index     eth2p0.ValidatorIndex
	Root      [32]byte
	Leaf      uint32
	Quorum    uint16
	Signature [SignatureSize]byte
}

// Selection is the per-validator signing selection of a decided attestation: its leaf, rho (nil while it hasn't formed;
// Selections returns only selections with rho) and the quorums containing this node in preference order. The VC signs every listed quorum and submits
// all of them at once, the overflow of the first partial in supplementary partials (see PartialCapacity).
type Selection struct {
	PubKey core.PubKey
	Index  eth2p0.ValidatorIndex
	Leaf   uint32
	// Root is the decided signing root of the validator's entry: the selection serves only data of this root.
	Root    [32]byte
	Rho     *[ShareSize]byte
	Quorums []uint16
	// Decided is the quorum whose shares gave rho, 0 if none.
	Decided uint16
}

type dutyKey struct {
	pubkey core.PubKey
	typ    core.DutyType
	slot   uint64
}

// instKey is a PQ duty's consensus instance: its type and slot.
type instKey struct {
	typ  core.DutyType
	slot uint64
}

type leafKey struct {
	pubkey core.PubKey
	leaf   uint32
}

// slotState is the signing state of a PQ duty of a slot (an attester or a payload attestation instance).
type slotState struct {
	// decided is set once this node holds the decision certificate (a quorum of COMMITs) of valueHash.
	decided   bool
	valueHash [32]byte
	round     int64
	// resolved is closed once rho is formed for every selection. A selection still pending waits for COMMITs
	// outside the certificate (ObserveCommit) until RhoWait expires; then it gets no selection.
	resolved   chan struct{}
	committers map[int]bool
	// commits holds the round-1 shares of every COMMIT seen for the slot (ObserveCommit), by source, round and value,
	// the first per source and round: an honest node commits once per round.
	commits map[commitKey]map[core.PubKey][]byte
	// rejected are the operators already reported for round-1 shares that failed their commitment in this slot.
	rejected   map[int]bool
	selections map[core.PubKey]Selection
	roots      map[core.PubKey][32]byte
	// atts are the decided attestation data and duties of an attester instance, and ptcs the decided payload attestation
	// data of a PTC instance, which a combined signature is published with.
	atts     map[core.PubKey]core.AttestationData
	ptcs     map[core.PubKey]gloas.PayloadAttestationData
	partials map[core.PubKey]map[int]Partial
	signed   map[core.PubKey]bool
}

// Component is the PQ attester signing path of one node.
type Component struct {
	conf Config

	// indexMu guards the validator indices of the DVs, which grow as validators become known to the beacon node.
	indexMu sync.RWMutex

	// exhaustedMu guards exhausted, the last epoch whose exhaustion error each key has logged.
	exhaustedMu sync.Mutex
	exhausted   map[core.PubKey]uint64
	indices     map[core.PubKey]eth2p0.ValidatorIndex
	byIndex     map[eth2p0.ValidatorIndex]core.PubKey
	// quorums are the quorums of each operator in canonical (ascending) order.
	quorums [][]uint16

	broadcast func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error
	subs      []func(context.Context, Signed)

	// bootSlot and bootTime are the wall clock when the component started: it never attaches round >= 1 shares to an
	// instance that may have started before then, which may have run before a restart.
	bootSlot   uint64
	bootTime   time.Time
	booted     bool
	fenceSlots uint64
	// bootMark is the participation mark read at boot (hasBootMark false without one): every PQ instance at or below it
	// is observed. It never changes, unlike fenceMark, the mark this process records as it votes.
	bootMark    uint64
	hasBootMark bool

	fenceMu   sync.Mutex
	fenceMark uint64
	fenceSet  bool

	// keysMu guards the use of the combining keys against Close: the keys' handles may be freed once Close returns.
	keysMu     sync.RWMutex
	keysClosed bool

	// proofMu guards the bounded commitment proofs by (key, leaf), oldest first in proofOrder.
	proofMu    sync.Mutex
	proofs     map[leafKey]CommitmentProof
	proofOrder []leafKey

	mu        sync.Mutex
	shares    map[dutyKey][][]byte // QBFT round r (1..K) at index r (index 0 unused): 20 bytes per quorum of this node.
	leafSlots map[leafKey]uint64
	slots     map[instKey]*slotState
}

// New returns a new component.
func New(conf Config) (*Component, error) {
	if conf.Operators < 1 || conf.Operators > maxOperators || conf.Threshold < 1 || conf.Threshold > conf.Operators {
		return nil, errors.New("unsupported pq cluster shape", z.Int("threshold", conf.Threshold), z.Int("operators", conf.Operators))
	}

	if conf.Index < 0 || conf.Index >= conf.Operators || conf.SlotsPerEpoch == 0 {
		return nil, errors.New("invalid pq config")
	}

	// The restart fence and barrier fail closed: without a clock for them, the component does not run.
	if conf.EarliestStart == nil && conf.CurrentSlot == nil {
		return nil, errors.New("pq restart fence needs EarliestStart or CurrentSlot")
	}

	// So does the persisted participation fence: without its file, the component does not run.
	if conf.FencePath == "" {
		return nil, errors.New("pq participation fence needs a file path")
	}

	if info, err := os.Stat(filepath.Dir(conf.FencePath)); err != nil || !info.IsDir() {
		return nil, errors.New("pq participation fence directory does not exist", z.Str("path", conf.FencePath))
	}

	fence, err := openFenceAs(conf.FencePath, conf.FenceMode, conf.CurrentSlot, conf.SlotsPerEpoch, conf.Layout.AnchorEpoch*conf.SlotsPerEpoch,
		conf.BeforeGenesis != nil && conf.BeforeGenesis())
	if err != nil {
		return nil, err
	}

	bootMark, hasBootMark := fence.mark, fence.hasMark

	recoveryUntil.Set(0)

	if fence.recovered != "" {
		recoveryUntil.Set(float64(bootMark + 1))
		log.Warn(context.Background(), "PQ restart barrier: observing PQ duties until the earliest safe slot", nil,
			z.Str("reason", fence.recovered), z.U64("earliest_participation_slot", bootMark+1), z.Str("path", conf.FencePath))
	}

	for typ, k := range conf.Rounds {
		if k < 1 || k > maxRounds {
			return nil, errors.New("invalid pq rounds", z.Any("duty", typ), z.Int("rounds", k))
		}
	}

	if _, err := conf.Layout.AttestationLeaf(conf.Layout.AnchorEpoch); err != nil {
		return nil, errors.Wrap(err, "pq attester signing needs epoch-indexed attestation leaves", z.Str("layout", conf.Layout.Name), z.Str("role", string(conf.Layout.Role)))
	}

	// A key pinned from the signed lock must match the cluster shape and the layout.
	for _, key := range conf.Keys {
		pinned, ok := key.Key.(interface{ Pinned() Pin })
		if !ok {
			continue
		}

		pin := pinned.Pinned()
		if pin.Threshold != conf.Threshold || pin.Operators != conf.Operators {
			return nil, errors.New("pinned key shape differs from the cluster", z.Int("threshold", pin.Threshold), z.Int("operators", pin.Operators))
		}

		if err := pin.CheckLayout(conf.Layout); err != nil {
			return nil, err
		}
	}

	if conf.SigningRoot == nil || conf.Verify == nil {
		return nil, errors.New("pq config needs signing root and verify functions")
	}

	// Without a duty deadline, nothing would bound the release of randomness or publication.
	if conf.Deadline == nil {
		return nil, errors.New("pq config needs a duty deadline")
	}

	if conf.RhoWait == 0 {
		conf.RhoWait = 300 * time.Millisecond
	}

	c := &Component{
		conf:      conf,
		indices:   make(map[core.PubKey]eth2p0.ValidatorIndex),
		byIndex:   make(map[eth2p0.ValidatorIndex]core.PubKey),
		shares:    make(map[dutyKey][][]byte),
		leafSlots: make(map[leafKey]uint64),
		slots:     make(map[instKey]*slotState),
		proofs:    make(map[leafKey]CommitmentProof),
		broadcast: func(context.Context, core.Duty, core.ParSignedDataSet) error { return nil },

		bootMark:    bootMark,
		hasBootMark: hasBootMark,
		fenceMark:   bootMark,
		fenceSet:    hasBootMark,
	}

	c.SetIndices(conf.Indices)

	for i := range conf.Operators {
		c.quorums = append(c.quorums, Quorums(conf.Operators, conf.Threshold, i))
	}

	if conf.SlotDuration == 0 {
		conf.SlotDuration = 12 * time.Second
	}

	if conf.Now == nil {
		conf.Now = time.Now
	}

	c.conf = conf
	c.bootTime = conf.Now()

	// The fallback fence covers every duty whose instance can start up to timer.MaxLead before its slot.
	c.fenceSlots = uint64((timer.MaxLead() + restartMargin + conf.SlotDuration - 1) / conf.SlotDuration)

	if conf.CurrentSlot != nil {
		c.bootSlot, c.booted = conf.CurrentSlot(), true
	}

	return c, nil
}

// errClosed is returned by a combine after Close.
var errClosed = errors.New("pq component closed")

// useKeys runs fn, which uses the combining keys, unless Close was called; it returns false then.
func (c *Component) useKeys(fn func()) bool {
	c.keysMu.RLock()
	defer c.keysMu.RUnlock()

	if c.keysClosed {
		return false
	}

	fn()

	return true
}

// SetIndices records the validator indices of the cluster's DVs that the beacon node knows, as the scheduler resolves
// them each epoch. A later index of a DV replaces its earlier one; keys outside the cluster are ignored.
func (c *Component) SetIndices(indices map[core.PubKey]eth2p0.ValidatorIndex) {
	c.indexMu.Lock()
	defer c.indexMu.Unlock()

	for pubkey, index := range indices {
		if _, ok := c.conf.Keys[pubkey]; !ok {
			continue
		}

		if old, ok := c.indices[pubkey]; ok {
			delete(c.byIndex, old)
		}

		c.indices[pubkey] = index
		c.byIndex[index] = pubkey
	}
}

// indexOf returns the DV's validator index, if known.
func (c *Component) indexOf(pubkey core.PubKey) (eth2p0.ValidatorIndex, bool) {
	c.indexMu.RLock()
	defer c.indexMu.RUnlock()

	index, ok := c.indices[pubkey]

	return index, ok
}

// pubkeyOf returns the DV with the validator index, if known.
func (c *Component) pubkeyOf(index eth2p0.ValidatorIndex) (core.PubKey, bool) {
	c.indexMu.RLock()
	defer c.indexMu.RUnlock()

	pubkey, ok := c.byIndex[index]

	return pubkey, ok
}

// Close stops every use of the combining keys and waits for the combines in flight: the caller may then close the
// keys. Peer partials and decisions that arrive later no longer combine.
func (c *Component) Close() {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()

	c.keysClosed = true
}

// rounds returns K of a duty type.
func (c *Component) rounds(typ core.DutyType) int {
	if k, ok := c.conf.Rounds[typ]; ok {
		return k
	}

	return DefaultRounds(typ)
}

// restarted returns true for an instance that may have run before this node (re)started: its earliest start, from the
// round timer's lead (Config.EarliestStart), is not after the boot time plus restartMargin; without EarliestStart, its
// slot is at most the boot slot plus the slots that timer.MaxLead and the margin span. Such an instance never gets
// round >= 1 shares from this node, and the consensus never votes in it (Observer), so a restart cannot reopen a
// decided instance with fresh randomness shares or a second vote; it may still observe the decision and combine rho
// from the decided COMMITs.
func (c *Component) restarted(duty core.Duty) bool {
	if c.conf.EarliestStart != nil {
		return !c.conf.EarliestStart(duty).After(c.bootTime.Add(restartMargin))
	}

	return c.booted && duty.Slot <= c.bootSlot+c.fenceSlots
}

// fenced returns true for a PQ instance this node must not vote in or release round >= 1 shares to: one that may have
// run before this process started, by the persisted participation mark read at boot (at or below it), or by the clock
// (restarted: already running at boot).
func (c *Component) fenced(duty core.Duty) bool {
	return (c.hasBootMark && duty.Slot <= c.bootMark) || c.restarted(duty)
}

// Participating implements the consensus CommitAttachment: the persisted participation fence. Before this node's first
// consensus message of a PQ duty at a slot above the recorded mark, it durably records the slot (one write per new
// slot). An error stops the message, so no vote is ever sent unrecorded.
func (c *Component) Participating(ctx context.Context, duty core.Duty) error {
	if !c.supported(duty.Type) {
		return nil
	}

	c.fenceMu.Lock()
	defer c.fenceMu.Unlock()

	if c.fenceSet && duty.Slot <= c.fenceMark {
		return nil
	}

	start := time.Now()
	if err := writeFence(c.conf.FencePath, duty.Slot); err != nil {
		return err
	}

	took := time.Since(start)
	fenceWrite.Observe(took.Seconds())
	log.Debug(ctx, "PQ participation fence written", z.U64("slot", duty.Slot), z.Str("took", took.String()))

	c.fenceMark, c.fenceSet = duty.Slot, true

	return nil
}

// Starting implements the consensus CommitAttachment: it records the participation fence when an instance this node
// votes in starts, before its first message, off the message path (see Participating).
func (c *Component) Starting(ctx context.Context, duty core.Duty) error {
	return c.Participating(ctx, duty)
}

// RegisterBroadcast registers the function that sends this node's partials to its peers (parsigex Broadcast).
func (c *Component) RegisterBroadcast(fn func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error) {
	c.broadcast = fn
}

// Subscribe registers a callback for combined and verified signatures: the stand-in of the broadcast to a PQ beacon
// node.
func (c *Component) Subscribe(fn func(context.Context, Signed)) {
	c.subs = append(c.subs, fn)
}

func (c *Component) epoch(slot uint64) uint64 {
	return slot / c.conf.SlotsPerEpoch
}

// supported returns true for the PQ duty types: attestations, and payload attestations (PTC votes) if the component
// has their signing root.
func (c *Component) supported(typ core.DutyType) bool {
	return typ == core.DutyAttester || (typ == core.DutyPayloadAttestation && c.conf.PTCSigningRoot != nil)
}

// leaf returns the leaf of a duty: the attestation leaf of its epoch, or the PTC window leaf of its epoch. Both are one
// leaf per epoch, so a second duty of the same type in an epoch finds its leaf bound to the first slot and is refused
// (leafSlots), never signed at the same leaf.
func (c *Component) leaf(duty core.Duty) (uint32, error) {
	switch duty.Type {
	case core.DutyAttester:
		return c.conf.Layout.AttestationLeaf(c.epoch(duty.Slot))
	case core.DutyPayloadAttestation:
		return c.conf.Layout.PTCLeaf(c.epoch(duty.Slot), c.conf.StartEpoch, c.conf.LifetimeEpochs)
	default:
		return 0, errors.New("no leanXMSS leaf for the duty type", z.Any("duty", duty))
	}
}

// slot returns the state of a duty's instance, creating it. The caller holds the lock.
func (c *Component) slot(duty core.Duty) *slotState {
	ik := instKey{typ: duty.Type, slot: duty.Slot}

	s, ok := c.slots[ik]
	if !ok {
		s = &slotState{
			resolved:   make(chan struct{}),
			committers: make(map[int]bool),
			commits:    make(map[commitKey]map[core.PubKey][]byte),
			rejected:   make(map[int]bool),
			selections: make(map[core.PubKey]Selection),
			roots:      make(map[core.PubKey][32]byte),
			atts:       make(map[core.PubKey]core.AttestationData),
			ptcs:       make(map[core.PubKey]gloas.PayloadAttestationData),
			partials:   make(map[core.PubKey]map[int]Partial),
			signed:     make(map[core.PubKey]bool),
		}
		c.slots[ik] = s
	}

	return s
}

// SharesEntry is an entry of a POST distributed_validator_selections request: the round-1 shares of a duty.
type SharesEntry struct {
	ValidatorIndex string `json:"validator_index"`
	Duty           string `json:"duty"`
	Slot           string `json:"slot"`
	LeafIndex      string `json:"leaf_index"`
	// RandomnessShares holds, for QBFT round r (1..K) at index r-1, the 20-byte shares of every quorum that contains
	// the operator, in ascending order of the quorum bitmask, under Round1Context(context, duty, slot, r). The
	// round numbers in the contexts are those of the QBFT rounds, so a post-decision round can be added back as an
	// extra round without renumbering.
	RandomnessShares []string `json:"randomness_shares"`
}

// SubmitShares stores the round-1 shares of a JSON request body and returns a result per entry, in request order,
// with the leaf's commitment and its proof against the cache root (see SharesResult). It returns a RequestError with
// the failed entries, which carries the same results as Data; the other entries are stored. A whole-request error
// (a malformed body, too many entries) has no results.
//
// A VC refetches a missing proof by posting the duty's entry again, identical: the reply carries the proof whether or
// not the shares are stored (a DUPLICATE, or LATE after the decision). Late shares are never taken. Proofs come only
// in this reply, never in a header.
func (c *Component) SubmitShares(_ context.Context, body []byte) ([]SharesResult, error) {
	var entries []SharesEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, RequestError{Message: "invalid request body"}
	}

	if len(entries) > 8192 {
		return nil, RequestError{Message: "too many entries"}
	}

	var (
		failures []Failure
		results  = make([]SharesResult, 0, len(entries))
	)

	for i, e := range entries {
		if code, msg := c.submitShares(e); code != "" && code != codeDuplicate {
			failures = append(failures, Failure{Index: i, Message: code + ": " + msg})
		}

		results = append(results, newSharesResult(e, c.entryProof(e)))
	}

	if len(failures) > 0 {
		return nil, RequestError{Message: "some entries failed", Failures: failures, Data: results}
	}

	return results, nil
}

// maxProofs bounds the commitment proofs a component keeps by (key, leaf): two epochs of 8,192 validators. A proof
// evicted is computed again from the combiner's retained tree.
const maxProofs = 2 * 8192

// logExhausted logs, at most once per epoch per key, that a key has no leaf left for a duty of the epoch: it has
// expired, so the duty is skipped (nothing is released for it).
func (c *Component) logExhausted(pubkey core.PubKey, epoch uint64, leaf uint32) {
	c.exhaustedMu.Lock()
	defer c.exhaustedMu.Unlock()

	if c.exhausted == nil {
		c.exhausted = make(map[core.PubKey]uint64)
	}

	if last, ok := c.exhausted[pubkey]; ok && last >= epoch {
		return
	}

	c.exhausted[pubkey] = epoch

	keyExhausted.Inc()

	log.Error(context.Background(), "leanXMSS key has no leaf left for its duty: the key has expired and its duties are skipped; make a new cluster and consolidate into it", nil,
		z.Any("pubkey", pubkey), z.U64("epoch", epoch), z.U64("leaf", uint64(leaf)))
}

// entryProof returns the commitment proof of an entry's leaf if the leaf is the agreed leaf of the entry's duty and in
// its key's ranges, else nil. It does not depend on what the entry's submit did, so a duplicate, late or conflicting
// entry, or a refetch, gets the proof too. Proofs are cached by (key, leaf), bounded by maxProofs.
func (c *Component) entryProof(e SharesEntry) *CommitmentProof {
	typ, ok := dutyFromJS(e.Duty)
	if !ok || !c.supported(typ) {
		return nil
	}

	vIdx, err1 := strconv.ParseUint(e.ValidatorIndex, 10, 64)
	slot, err2 := strconv.ParseUint(e.Slot, 10, 64)
	leaf, err3 := strconv.ParseUint(e.LeafIndex, 10, 32)

	if err1 != nil || err2 != nil || err3 != nil {
		return nil
	}

	pubkey, ok := c.pubkeyOf(eth2p0.ValidatorIndex(vIdx))
	if !ok {
		return nil
	}

	want, err := c.leaf(core.Duty{Slot: slot, Type: typ})
	if err != nil || uint32(leaf) != want {
		return nil
	}

	key := c.conf.Keys[pubkey].Key
	if !dvlayout.Contains(key.Ranges(), want) {
		return nil
	}

	lk := leafKey{pubkey: pubkey, leaf: want}

	c.proofMu.Lock()
	p, ok := c.proofs[lk]
	c.proofMu.Unlock()

	if ok {
		return &p
	}

	var perr error
	if !c.useKeys(func() { p, perr = key.CommitmentProof(want) }) || perr != nil {
		return nil
	}

	c.proofMu.Lock()
	defer c.proofMu.Unlock()

	if _, ok := c.proofs[lk]; !ok {
		if len(c.proofOrder) >= maxProofs {
			delete(c.proofs, c.proofOrder[0])
			c.proofOrder = c.proofOrder[1:]
		}

		c.proofs[lk] = p
		c.proofOrder = append(c.proofOrder, lk)
	}

	return &p
}

func (c *Component) submitShares(e SharesEntry) (string, string) {
	typ, ok := dutyFromJS(e.Duty)
	if !ok || !c.supported(typ) {
		return codeUnknownDuty, "only ATTESTATION and PAYLOAD_ATTESTATION are supported"
	}

	vIdx, err1 := strconv.ParseUint(e.ValidatorIndex, 10, 64)
	slot, err2 := strconv.ParseUint(e.Slot, 10, 64)
	leaf, err3 := strconv.ParseUint(e.LeafIndex, 10, 32)

	if err1 != nil || err2 != nil || err3 != nil {
		return codeBadShares, "invalid number"
	}

	pubkey, ok := c.pubkeyOf(eth2p0.ValidatorIndex(vIdx))
	if !ok {
		return codeUnknownDuty, "unknown validator"
	}

	duty := core.Duty{Slot: slot, Type: typ}

	if c.pastCutoff(duty) {
		return codeLate, "past the duty's cutoff"
	}

	if c.conf.CurrentSlot != nil {
		current := c.epoch(c.conf.CurrentSlot())
		if epoch := c.epoch(slot); epoch != current && epoch != current+1 {
			return codeWrongEpoch, "slot not in the current or next epoch"
		}
	}

	want, err := c.leaf(duty)
	if err != nil {
		if typ == core.DutyPayloadAttestation && !c.conf.Layout.HasPTCWindow() {
			return codeNoPTCRange, "the keys have no PTC range"
		}

		return codeWrongEpoch, err.Error()
	}

	if uint32(leaf) != want {
		return codeLeafMismatch, "expected=" + strconv.FormatUint(uint64(want), 10)
	}

	if !dvlayout.Contains(c.conf.Keys[pubkey].Key.Ranges(), want) {
		if typ == core.DutyPayloadAttestation {
			return codeNoPTCRange, "the key has no PTC range"
		}

		c.logExhausted(pubkey, c.epoch(slot), want)
		return codeLeafRange, "the key has no leaf " + strconv.FormatUint(uint64(want), 10)
	}

	q1 := len(c.quorums[c.conf.Index])
	k := c.rounds(typ)

	if len(e.RandomnessShares) != k {
		return codeBadShares, "expected " + strconv.Itoa(k) + " rounds (1.." + strconv.Itoa(k) + ")"
	}

	// QBFT round r at index r; index 0 stays unused.
	rounds := make([][]byte, k+1)

	for i, s := range e.RandomnessShares {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil || len(b) != ShareSize*q1 {
			return codeBadShares, "expected " + strconv.Itoa(ShareSize*q1) + " bytes per round"
		}

		rounds[i+1] = b
	}

	// Shares of an instance that may have run before this node restarted never ride on a COMMIT: nothing to store.
	if c.fenced(duty) {
		return codeLate, "the duty's instance may have started before this node restarted"
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	s, decided := c.slots[instKey{typ: typ, slot: slot}]
	decided = decided && s.decided

	if decided {
		// After the decision shares are never taken: an identical replay (a proof refetch) is a DUPLICATE, anything
		// else is LATE.
		if _, ok := s.roots[pubkey]; !ok {
			return codeUnknownDuty, "validator not in the decided duty"
		}

		stored := c.shares[dutyKey{pubkey: pubkey, typ: typ, slot: slot}]
		for r := 1; r <= k; r++ {
			if r >= len(stored) || !bytes.Equal(stored[r], rounds[r]) {
				return codeLate, "duty already decided"
			}
		}

		return codeDuplicate, ""
	}

	// A leaf signs one duty: refuse shares of another slot at a leaf bound to a slot.
	lk := leafKey{pubkey: pubkey, leaf: want}
	if bound, ok := c.leafSlots[lk]; ok && bound != slot {
		return codeLeafBound, "leaf bound to slot " + strconv.FormatUint(bound, 10)
	}

	dk := dutyKey{pubkey: pubkey, typ: typ, slot: slot}
	stored, ok := c.shares[dk]

	if ok {
		// Per round: a round present in both must be identical.
		added := false

		for r := 1; r < len(rounds); r++ {
			switch {
			case r < len(stored) && stored[r] != nil:
				if !bytes.Equal(stored[r], rounds[r]) {
					return codeConflict, "different shares stored"
				}
			default:
				for len(stored) <= r {
					stored = append(stored, nil)
				}

				stored[r] = rounds[r]
				added = true
			}
		}

		c.shares[dk] = stored

		if !added {
			return codeDuplicate, ""
		}
	} else {
		c.leafSlots[lk] = slot
		c.shares[dk] = rounds
	}

	return "", ""
}

// CommitShares implements the consensus CommitAttachment: the round-1 shares of the round for this node's COMMIT of the
// prepared value, only for the DVs whose entries the value holds and that validate (members). No round of an instance
// that may have run before a restart rides on a COMMIT.
func (c *Component) CommitShares(ctx context.Context, duty core.Duty, round int64, value proto.Message) ([]*pbv1.QBFTPQRound1, error) {
	if !c.supported(duty.Type) || round < 1 || round > int64(c.rounds(duty.Type)) || c.fenced(duty) ||
		c.pastCutoff(duty) {
		return nil, nil
	}

	members := c.memberKeys(ctx, duty, value)
	if len(members) == 0 {
		return nil, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var resp []*pbv1.QBFTPQRound1

	for dk, rounds := range c.shares {
		if dk.slot != duty.Slot || dk.typ != duty.Type || int(round) >= len(rounds) || rounds[round] == nil {
			continue
		}

		if _, ok := members[dk.pubkey]; !ok {
			continue
		}

		resp = append(resp, &pbv1.QBFTPQRound1{Pubkey: []byte(dk.pubkey), Shares: bytes.Clone(rounds[round])})
	}

	slices.SortFunc(resp, func(a, b *pbv1.QBFTPQRound1) int { return bytes.Compare(a.GetPubkey(), b.GetPubkey()) })

	return resp, nil
}

// valueSet decodes the QBFT value of a duty and returns its leaf; false for an invalid value or no leaf.
func (c *Component) valueSet(ctx context.Context, duty core.Duty, value proto.Message) (core.UnsignedDataSet, uint32, bool) {
	pb, ok := value.(*pbv1.UnsignedDataSet)
	if !ok {
		log.Warn(ctx, "PQ duty value is not an unsigned data set", nil, z.Any("duty", duty))
		return nil, 0, false
	}

	set, err := core.UnsignedDataSetFromProto(duty.Type, pb)
	if err != nil {
		log.Warn(ctx, "Invalid PQ duty value", err, z.Any("duty", duty))
		return nil, 0, false
	}

	leaf, err := c.leaf(duty)
	if err != nil {
		log.Warn(ctx, "No PQ leaf for the duty", err, z.Any("duty", duty))
		return nil, 0, false
	}

	return set, leaf, true
}

// memberKeys returns the DVs of a duty's QBFT value whose entries validate (members or ptcMembers).
func (c *Component) memberKeys(ctx context.Context, duty core.Duty, value proto.Message) map[core.PubKey]bool {
	resp := make(map[core.PubKey]bool)

	if duty.Type == core.DutyPayloadAttestation {
		for pubkey := range c.ptcMembers(ctx, duty, value) {
			resp[pubkey] = true
		}

		return resp
	}

	for pubkey := range c.members(ctx, duty, value) {
		resp[pubkey] = true
	}

	return resp
}

// ptcMembers returns the payload attestation data of the DVs of this cluster in a QBFT value of a PTC duty whose entries
// validate: data of the duty's slot, with a block seen (no vote is signed for a slot without one), for a DV with a
// known validator index, at a PTC window leaf its key holds. Other entries give no member: nothing is released for
// them. The VC posts shares only for its validators' PTC seats, so a value naming another validator releases nothing
// for it either.
func (c *Component) ptcMembers(ctx context.Context, duty core.Duty, value proto.Message) map[core.PubKey]gloas.PayloadAttestationData {
	set, leaf, ok := c.valueSet(ctx, duty, value)
	if !ok {
		return nil
	}

	resp := make(map[core.PubKey]gloas.PayloadAttestationData)

	for pubkey, data := range set {
		key, ok := c.conf.Keys[pubkey]
		if !ok {
			continue
		}

		_, known := c.indexOf(pubkey)

		if !dvlayout.Contains(key.Key.Ranges(), leaf) {
			log.Debug(ctx, "PQ key without a PTC range, no PTC vote for it", z.Any("duty", duty), z.Any("pubkey", pubkey))
			continue
		}

		ptc, ok := data.(core.VersionedPayloadAttestationData)
		if !ok || !known || ptc.NoPayload || ptc.Gloas == nil || uint64(ptc.Gloas.Slot) != duty.Slot {
			log.Warn(ctx, "Invalid PQ payload attestation value entry, nothing released for it", nil, z.Any("duty", duty), z.Any("pubkey", pubkey))
			continue
		}

		resp[pubkey] = *ptc.Gloas
	}

	return resp
}

// members returns the attestation data of the DVs of this cluster in a QBFT value of the duty whose entries validate:
// attestation data and duty of the duty's slot, with the target epoch of that slot, for the DV's validator index, at a
// leaf the DV's key holds. Other entries and an
// invalid value give no member: nothing is released for them.
func (c *Component) members(ctx context.Context, duty core.Duty, value proto.Message) map[core.PubKey]core.AttestationData {
	set, leaf, ok := c.valueSet(ctx, duty, value)
	if !ok {
		return nil
	}

	resp := make(map[core.PubKey]core.AttestationData)

	for pubkey, data := range set {
		key, ok := c.conf.Keys[pubkey]
		if !ok {
			continue
		}

		index, known := c.indexOf(pubkey)

		att, ok := data.(core.AttestationData)
		if !ok || !known || uint64(att.Data.Slot) != duty.Slot || uint64(att.Duty.Slot) != duty.Slot || att.Duty.ValidatorIndex != index ||
			att.Data.Source == nil || att.Data.Target == nil || uint64(att.Data.Target.Epoch) != c.epoch(duty.Slot) ||
			!dvlayout.Contains(key.Key.Ranges(), leaf) {
			log.Warn(ctx, "Invalid PQ duty value entry, nothing released for it", nil, z.Any("duty", duty), z.Any("pubkey", pubkey))
			continue
		}

		resp[pubkey] = att
	}

	return resp
}

// Observer implements the consensus CommitAttachment: the restart barrier. This node does not vote in a PQ duty's instance that
// a previous process may have voted in (fenced): at or below the persisted participation mark, or already running at
// boot by the clock, whatever round; a second vote could equivocate. It still learns a decision it observes from the
// peers' messages: a quorum of their COMMITs of its round, or a DECIDED. Peers end their instance once decided, so a
// node that restarts after the cluster decided learns nothing and misses the duty: safety over uptime. Recovering the
// decision certificate from peers that already stopped is out of scope.
func (c *Component) Observer(duty core.Duty) bool {
	return c.supported(duty.Type) && c.fenced(duty)
}

// Decided implements the consensus CommitAttachment. It installs the decision atomically: the value hash, and for each DV
// whose entry in the decided value validates (members), its signing root and leaf. Only those DVs get a selection and
// partial acceptance. It combines each one's rho from the round-1 shares of the decided COMMITs, plus the other COMMITs
// of the decided round and value seen so far; a DV whose rho does not form waits for later COMMITs (ObserveCommit)
// until RhoWait, then gets no selection and misses the duty. There is no post-decision exchange (design log 27).
func (c *Component) Decided(ctx context.Context, duty core.Duty, valueHash [32]byte, value proto.Message, round int64, commits map[int64][]*pbv1.QBFTPQRound1) {
	if !c.supported(duty.Type) {
		return
	}

	// The consensus cancels the instance context on the decision, before the hook runs.
	ctx = context.WithoutCancel(ctx)

	// A decision at or after the cutoff expires cleanly: no rho, no partial.
	if c.pastCutoff(duty) {
		log.Warn(ctx, "PQ duty decided past its cutoff, expired without signing", nil, z.Any("duty", duty))
		return
	}

	leaf, err := c.leaf(duty)
	if err != nil {
		log.Warn(ctx, "No PQ leaf for the duty", err, z.Any("duty", duty))
		return
	}

	roots := make(map[core.PubKey][32]byte)

	var (
		atts map[core.PubKey]core.AttestationData
		ptcs map[core.PubKey]gloas.PayloadAttestationData
	)

	if duty.Type == core.DutyPayloadAttestation {
		ptcs = c.ptcMembers(ctx, duty, value)
		for pubkey, data := range ptcs {
			root, err := c.conf.PTCSigningRoot(ctx, data)
			if err != nil {
				log.Warn(ctx, "No PQ signing root, nothing released for the validator", err, z.Any("pubkey", pubkey))
				continue
			}

			roots[pubkey] = root
		}
	} else {
		atts = c.members(ctx, duty, value)
		for pubkey, att := range atts {
			root, err := c.conf.SigningRoot(ctx, att.Data)
			if err != nil {
				log.Warn(ctx, "No PQ signing root, nothing released for the validator", err, z.Any("pubkey", pubkey))
				continue
			}

			roots[pubkey] = root
		}
	}

	// The shares of each source, by pubkey.
	bySource := make(map[int]map[core.PubKey][]byte)
	committers := make(map[int]bool)

	for source, entries := range commits {
		if source < 0 || int(source) >= c.conf.Operators {
			continue
		}

		committers[int(source)] = true
		bySource[int(source)] = make(map[core.PubKey][]byte)

		for _, e := range entries {
			bySource[int(source)][core.PubKey(e.GetPubkey())] = e.GetShares()
		}
	}

	c.mu.Lock()

	s := c.slot(duty)
	if s.decided {
		c.mu.Unlock()
		return
	}

	s.decided, s.valueHash, s.round, s.committers = true, valueHash, round, committers
	s.roots = roots

	if atts != nil {
		s.atts = atts
	}

	if ptcs != nil {
		s.ptcs = ptcs
	}

	// The certificate holds exactly a quorum of COMMITs; add the other COMMITs of the decided round and value seen so
	// far, so rho can come from a quorum without an operator whose shares fail. The certificate's are kept for the
	// retries of later COMMITs (ObserveCommit).
	for source, m := range bySource {
		s.commits[commitKey{source: source, round: round, valueHash: valueHash}] = m
	}

	mergeCommits(s, round, valueHash, bySource, committers)

	for pubkey := range roots {
		key := c.conf.Keys[pubkey]

		// A DV with no shares here or in the commits does not attest in this slot.
		if _, ok := c.shares[dutyKey{pubkey: pubkey, typ: duty.Type, slot: duty.Slot}]; !ok && !anyShares(bySource, pubkey) {
			continue
		}

		index, known := c.indexOf(pubkey)
		if !known {
			continue // Unreachable: a decided duty's DV has a known index.
		}

		sel := Selection{PubKey: pubkey, Index: index, Leaf: leaf, Root: roots[pubkey]}

		rho, set, rejected, err := c.combineRho(key.Key, leaf, pubkey, bySource)
		c.reportRejectedUnsafe(ctx, s, duty, pubkey, rejected)

		if err != nil {
			rhoOutcomes.WithLabelValues("waited").Inc()
			log.Debug(ctx, "No PQ rho from the decided commits, waiting for a later COMMIT", z.Any("pubkey", pubkey), z.I64("round", round), z.Str("reason", err.Error()))
		} else {
			rhoOutcomes.WithLabelValues("decided").Inc()
			sel.Rho, sel.Decided = &rho, set
		}

		sel.Quorums = c.preference(set, committers)
		s.selections[pubkey] = sel
	}

	// The shares stay until the slot is pruned, only to answer an identical replay (a proof refetch) as a DUPLICATE.
	if len(pendingUnsafe(s)) == 0 {
		closeOnce(s.resolved)
	}

	c.pruneUnsafe(duty.Slot)
	c.mu.Unlock()

	// Peers' partials may have arrived first.
	for pubkey := range roots {
		c.tryCombine(ctx, duty, pubkey)
	}
}

// pendingUnsafe returns the DVs of a decided slot without rho; the caller holds the lock.
func pendingUnsafe(s *slotState) []core.PubKey {
	var resp []core.PubKey

	for pubkey, sel := range s.selections {
		if sel.Rho == nil {
			resp = append(resp, pubkey)
		}
	}

	slices.Sort(resp)

	return resp
}

func closeOnce(ch chan struct{}) {
	if !isClosed(ch) {
		close(ch)
	}
}

func isClosed(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// maxQuorumShares bounds the round-1 share bytes of one DV in one COMMIT: 20 bytes for each of at most 128 quorums.
const maxQuorumShares = ShareSize * 128

// pruneUnsafe drops the state of slots more than two epochs before slot; the caller holds the lock.
func (c *Component) pruneUnsafe(slot uint64) {
	keep := 2 * c.conf.SlotsPerEpoch
	if slot < keep {
		return
	}

	for old := range c.slots {
		if old.slot < slot-keep {
			delete(c.slots, old)
		}
	}

	for dk := range c.shares {
		if dk.slot < slot-keep {
			delete(c.shares, dk)
		}
	}

	for lk, bound := range c.leafSlots {
		if bound < slot-keep {
			delete(c.leafSlots, lk)
		}
	}
}

func anyShares(bySource map[int]map[core.PubKey][]byte, pubkey core.PubKey) bool {
	for _, m := range bySource {
		if _, ok := m[pubkey]; ok {
			return true
		}
	}

	return false
}

// combineRho returns rho of a DV from the first quorum (ascending) whose members all have shares in bySource and that
// combines, checked against c_e, with the quorum.
//
// Round-1 shares are masked per quorum, so a single share can't be checked on its own: only a quorum's combination is
// checked against c_e. If a complete quorum fails, combineRho tries every complete quorum and also returns the operators
// in some failing quorum and in no combining one (rejected), as a bitmask: those whose shares fail their commitment. A
// bad share can't choose rho: c_e is a hash of rho, so every quorum that combines gives the same value, and a second,
// different value would be a hash collision, which combineRho refuses. The cost of the full pass is one XOR and one hash
// per complete quorum, at most C(10, 5) = 252 quorums at the largest cluster (maxOperators), and it runs only after a
// failure.
func (c *Component) combineRho(key Key, leaf uint32, pubkey core.PubKey, bySource map[int]map[core.PubKey][]byte) (rho [ShareSize]byte, chosen, rejected uint16, err error) {
	var (
		failed, combined uint16
		found            bool
	)

	err = errors.New("no complete quorum in the decided commits")

	for _, set := range AllQuorums(c.conf.Operators, c.conf.Threshold) {
		members := Members(set)
		shares := make([][ShareSize]byte, 0, len(members))

		for _, m := range members {
			blob, ok := bySource[m][pubkey]
			pos := slices.Index(c.quorums[m], set)

			if !ok || pos < 0 || len(blob) < (pos+1)*ShareSize {
				break
			}

			shares = append(shares, [ShareSize]byte(blob[pos*ShareSize:(pos+1)*ShareSize]))
		}

		if len(shares) != len(members) {
			continue
		}

		var (
			r    [ShareSize]byte
			cerr error
		)

		if !c.useKeys(func() { r, cerr = key.CombineRound1(leaf, members, shares) }) {
			return [ShareSize]byte{}, 0, 0, errClosed
		}

		switch {
		case cerr != nil:
			failed |= set
			err = cerr
		case !found:
			rho, chosen, found = r, set, true
			combined |= set

			if failed == 0 {
				// The common case: the first complete quorum combines, nothing to attribute.
				return rho, chosen, 0, nil
			}
		case r != rho:
			return [ShareSize]byte{}, 0, 0, errors.New("two quorums combine to different rho values")
		default:
			combined |= set
		}
	}

	if !found {
		return [ShareSize]byte{}, 0, 0, err
	}

	return rho, chosen, failed &^ combined, nil
}

// reportRejectedUnsafe logs and counts, once per slot, each operator in rejected (a bitmask) whose round-1 shares
// failed their commitment. The caller holds the lock.
func (c *Component) reportRejectedUnsafe(ctx context.Context, s *slotState, duty core.Duty, pubkey core.PubKey, rejected uint16) {
	for _, op := range Members(rejected) {
		if s.rejected[op] {
			continue
		}

		s.rejected[op] = true
		round1Rejected.WithLabelValues(c.peerName(op)).Inc()
		log.Warn(ctx, "PQ round-1 shares of an operator failed their commitment, rho formed without them", nil,
			z.Str("peer", c.peerName(op)), z.Any("duty", duty), z.Any("pubkey", pubkey))
	}
}

// peerName returns the peer name of an operator (0-based index), or its index if it has none.
func (c *Component) peerName(op int) string {
	if op < len(c.conf.PeerNames) && c.conf.PeerNames[op] != "" {
		return c.conf.PeerNames[op]
	}

	return strconv.Itoa(op)
}

// mergeCommits adds to bySource the observed COMMITs of the decided round and value whose sources it lacks, and marks
// those sources as committers. The caller holds the lock.
func mergeCommits(s *slotState, round int64, valueHash [32]byte, bySource map[int]map[core.PubKey][]byte, committers map[int]bool) {
	for k, m := range s.commits {
		if k.round != round || k.valueHash != valueHash {
			continue
		}

		if _, ok := bySource[k.source]; !ok {
			bySource[k.source] = m
		}

		committers[k.source] = true
	}
}

// commitKey identifies an observed COMMIT: its source, round and value.
type commitKey struct {
	source    int
	round     int64
	valueHash [32]byte
}

// ObserveCommit stores the round-1 shares of a COMMIT of the duty (qbft.CommitAttachment), the first per source and round, for
// the DVs of this cluster. Once the slot is decided, a COMMIT of the decided round and value retries rho for the DVs
// still without it, so a quorum without a failing operator forms rho before RhoWait ends.
func (c *Component) ObserveCommit(ctx context.Context, duty core.Duty, source int64, round int64, valueHash [32]byte, entries []*pbv1.QBFTPQRound1) {
	if !c.supported(duty.Type) || source < 0 || int(source) >= c.conf.Operators || round < 1 ||
		round > int64(c.rounds(duty.Type)) || c.pastCutoff(duty) {
		return
	}

	shares := make(map[core.PubKey][]byte)

	for _, e := range entries {
		pubkey := core.PubKey(e.GetPubkey())
		if _, ok := c.conf.Keys[pubkey]; !ok || len(e.GetShares()) == 0 || len(e.GetShares()) > maxQuorumShares {
			continue
		}

		shares[pubkey] = bytes.Clone(e.GetShares())
	}

	if len(shares) == 0 {
		return
	}

	c.mu.Lock()

	s := c.slot(duty)

	for k := range s.commits {
		if k.source == int(source) && k.round == round {
			c.mu.Unlock()
			return // An honest node commits once per round: keep the first.
		}
	}

	s.commits[commitKey{source: int(source), round: round, valueHash: valueHash}] = shares

	retry := s.decided && s.round == round && s.valueHash == valueHash && len(pendingUnsafe(s)) > 0
	c.mu.Unlock()

	if retry {
		c.combineCommits(ctx, duty, s)
	}
}

// combineCommits retries rho of the pending DVs of a decided slot from every COMMIT of the decided round and value
// seen so far.
func (c *Component) combineCommits(ctx context.Context, duty core.Duty, s *slotState) {
	leaf, err := c.leaf(duty)
	if err != nil {
		return
	}

	c.mu.Lock()

	pending := pendingUnsafe(s)
	bySource := make(map[int]map[core.PubKey][]byte)
	committers := make(map[int]bool)
	mergeCommits(s, s.round, s.valueHash, bySource, committers)
	c.mu.Unlock()

	formed := make(map[core.PubKey]Selection)
	rejectedBy := make(map[core.PubKey]uint16)

	for _, pubkey := range pending {
		rho, set, rejected, err := c.combineRho(c.conf.Keys[pubkey].Key, leaf, pubkey, bySource)
		rejectedBy[pubkey] = rejected

		if err == nil {
			formed[pubkey] = Selection{Rho: &rho, Decided: set}
		}
	}

	c.mu.Lock()

	for pubkey, rejected := range rejectedBy {
		c.reportRejectedUnsafe(ctx, s, duty, pubkey, rejected)
	}

	for source := range committers {
		s.committers[source] = true
	}

	var withRho []core.PubKey

	for pubkey, f := range formed {
		sel := s.selections[pubkey]
		if sel.Rho != nil {
			continue
		}

		sel.Rho, sel.Decided = f.Rho, f.Decided
		sel.Quorums = c.preference(f.Decided, s.committers)
		s.selections[pubkey] = sel
		withRho = append(withRho, pubkey)

		rhoOutcomes.WithLabelValues("later").Inc()

		log.Debug(ctx, "PQ rho from a COMMIT outside the decision certificate", z.Any("pubkey", pubkey), z.U64("quorum", uint64(f.Decided)))
	}

	if len(pendingUnsafe(s)) == 0 {
		closeOnce(s.resolved)
	}

	c.mu.Unlock()

	for _, pubkey := range withRho {
		c.tryCombine(context.WithoutCancel(ctx), duty, pubkey)
	}
}

// preference returns this node's quorums: the decided quorum first, then by members that committed (descending), then
// ascending, so the first quorums are those whose members are most likely to submit.
func (c *Component) preference(decided uint16, committers map[int]bool) []uint16 {
	resp := slices.Clone(c.quorums[c.conf.Index])

	score := func(set uint16) int {
		if set == decided {
			return 1 << 8
		}

		var n int
		for _, m := range Members(set) {
			if committers[m] {
				n++
			}
		}

		return n
	}

	slices.SortStableFunc(resp, func(a, b uint16) int { return score(b) - score(a) })

	return resp
}

// selectionJSON is an entry of the Eth-DV-Selections header.
type selectionJSON struct {
	ValidatorIndex string   `json:"validator_index"`
	Leaf           string   `json:"leaf_index"`
	Rho            string   `json:"rho"`
	Quorums        []string `json:"quorums"`
}

// selectionsJSON is the Eth-DV-Selections header: the signing root of the served body, as signed (40 bytes), and the
// selections of the validators whose decided entry has that root, by ascending validator index.
type selectionsJSON struct {
	SigningRoot string          `json:"signing_root"`
	Selections  []selectionJSON `json:"selections"`
}

// SelectionHeader returns the Eth-DV-Selections header of an attestation_data response of a slot whose body is data:
// a JSON object with the signing root of data (padded to 40 bytes, as signed) and the selections of the DVs whose
// decided signing root is that root, by ascending validator index. A VC recomputes the root from the body and refuses
// the whole header if it differs. The selections
// and the body come from one decision, and a selection is attached by the actual root of the body the VC signs, never
// by slot alone: a DV whose decided entry differs from data (another head, another committee) gets no selection from
// this response, so its VC never opens its leaf for data other than the decided one. A body of another slot, or with a
// target epoch other than the slot's, gets none. An entry is about 126 bytes at 3-of-4 (a 7-digit index, an 8-digit
// leaf, 20-byte rho, three quorums), so a 4 KiB header holds 31 validators of a slot and an 8 KiB one 62. It waits up
// to RhoWait for the decision.
func (c *Component) SelectionHeader(ctx context.Context, slot uint64, data eth2p0.AttestationData) (string, error) {
	sels, err := c.Selections(ctx, core.NewAttesterDuty(slot))
	if err != nil {
		return "", err
	}

	root, err := c.conf.SigningRoot(ctx, data)
	if err != nil {
		return "", errors.Wrap(err, "signing root of attestation data")
	}

	return selectionHeader(root, c.selectionsFor(ctx, slot, data, root, sels))
}

// PTCSelectionHeader returns the Eth-DV-Selections header of a payload_attestation_data response of a slot whose body
// is data, as SelectionHeader does for attestation data: the signing root of data and the selections of the DVs whose
// decided PTC root is that root. A body of another slot gets none.
func (c *Component) PTCSelectionHeader(ctx context.Context, slot uint64, data gloas.PayloadAttestationData) (string, error) {
	if c.conf.PTCSigningRoot == nil {
		return "", errors.New("no PQ payload attestation duties")
	}

	sels, err := c.Selections(ctx, core.NewPayloadAttestationDuty(slot))
	if err != nil {
		return "", err
	}

	root, err := c.conf.PTCSigningRoot(ctx, data)
	if err != nil {
		return "", errors.Wrap(err, "signing root of payload attestation data")
	}

	var matching []Selection

	if uint64(data.Slot) == slot {
		for _, sel := range sels {
			if sel.Root == root {
				matching = append(matching, sel)
			}
		}
	} else {
		log.Warn(ctx, "PQ payload attestation data not of the requested slot, no selections", nil, z.U64("slot", slot), z.U64("data_slot", uint64(data.Slot)))
	}

	return selectionHeader(root, matching)
}

// selectionHeader returns the Eth-DV-Selections header of a served body of signing root root: the selections, by
// ascending validator index.
func selectionHeader(root [32]byte, sels []Selection) (string, error) {
	slices.SortFunc(sels, func(a, b Selection) int { return cmp.Compare(a.Index, b.Index) })

	padded := PadRoot(root)
	resp := selectionsJSON{
		SigningRoot: "0x" + hex.EncodeToString(padded[:]),
		Selections:  make([]selectionJSON, 0, len(sels)),
	}

	for _, sel := range sels {
		e := selectionJSON{
			ValidatorIndex: strconv.FormatUint(uint64(sel.Index), 10),
			Leaf:           strconv.FormatUint(uint64(sel.Leaf), 10),
			Rho:            "0x" + hex.EncodeToString(sel.Rho[:]),
		}

		for _, q := range sel.Quorums {
			e.Quorums = append(e.Quorums, strconv.FormatUint(uint64(q), 10))
		}

		resp.Selections = append(resp.Selections, e)
	}

	b, err := json.Marshal(resp)
	if err != nil {
		return "", errors.Wrap(err, "marshal selections")
	}

	return string(b), nil
}

// selectionsFor returns the selections whose decided root is root, the signing root of data, none if data is not of
// the slot or its target epoch is not the slot's epoch.
func (c *Component) selectionsFor(ctx context.Context, slot uint64, data eth2p0.AttestationData, root [32]byte, sels []Selection) []Selection {
	if uint64(data.Slot) != slot || data.Source == nil || data.Target == nil || uint64(data.Target.Epoch) != c.epoch(slot) {
		log.Warn(ctx, "PQ attestation data not of the requested slot and its epoch, no selections", nil, z.U64("slot", slot), z.U64("data_slot", uint64(data.Slot)))
		return nil
	}

	var resp []Selection

	for _, sel := range sels {
		if sel.Root == root {
			resp = append(resp, sel)
		}
	}

	return resp
}

// Selections returns the selections with rho of the DVs of a slot, sorted by validator index. It waits up to RhoWait,
// and not past the cutoff, for rho of every DV (from the decided COMMITs or later ones of the decided round and value);
// a DV still without rho then gets no selection, and its duty is missed. None if the duty has not decided.
func (c *Component) Selections(ctx context.Context, duty core.Duty) ([]Selection, error) {
	c.mu.Lock()
	resolved := c.slot(duty).resolved
	c.mu.Unlock()

	// Wait for rho no longer than RhoWait, nor past the cutoff.
	wait := min(c.conf.RhoWait, max(c.cutoff(duty).Sub(c.conf.Now()), 0))

	select {
	case <-resolved:
	case <-time.After(wait):
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	s := c.slots[instKey{typ: duty.Type, slot: duty.Slot}]
	if s == nil || !s.decided {
		return nil, nil
	}

	var resp []Selection

	for _, sel := range s.selections {
		if sel.Rho == nil {
			continue
		}

		resp = append(resp, sel)
	}

	slices.SortFunc(resp, func(a, b Selection) int { return int(a.Index) - int(b.Index) })

	return resp, nil
}

// submittedAttestation is a submitted electra+ SingleAttestation with a PQ partial in its signature field.
type submittedAttestation struct {
	CommitteeIndex string                  `json:"committee_index"`
	AttesterIndex  string                  `json:"attester_index"`
	Data           *eth2p0.AttestationData `json:"data"`
	Signature      string                  `json:"signature"`
}

// SubmitAttestations handles a POST /eth/v2/beacon/pool/attestations body of PQ partials: it checks each against the
// decided duty, exchanges it with the peers and combines. It returns a RequestError with the failed entries.
func (c *Component) SubmitAttestations(ctx context.Context, body []byte) error {
	var atts []submittedAttestation
	if err := json.Unmarshal(body, &atts); err != nil {
		return RequestError{Message: "invalid attestations body: " + err.Error()}
	}

	var failures []Failure

	for i, att := range atts {
		if code, msg := c.submitAttestation(ctx, att); code != "" && code != codeDuplicate {
			failures = append(failures, Failure{Index: i, Message: code + ": " + msg})
		}
	}

	if len(failures) > 0 {
		return RequestError{Message: "some attestations failed", Failures: failures}
	}

	return nil
}

func (c *Component) submitAttestation(ctx context.Context, att submittedAttestation) (string, string) {
	sig, err := hex.DecodeString(strings.TrimPrefix(att.Signature, "0x"))
	if err != nil || !core.IsPQPartial(sig) || att.Data == nil {
		return codeBadPartial, "not a pq partial attestation"
	}

	partial, err := DecodePartial(sig)
	if err != nil {
		return codeBadPartial, err.Error()
	}

	if partial.Operator != c.conf.Index {
		return codeBadPartial, "operator index is not this node's"
	}

	vIdx, err := strconv.ParseUint(att.AttesterIndex, 10, 64)
	if err != nil {
		return codeBadPartial, "invalid attester index"
	}

	pubkey, ok := c.pubkeyOf(eth2p0.ValidatorIndex(vIdx))
	if !ok {
		return codeUnknownDuty, "unknown validator"
	}

	root, err := c.conf.SigningRoot(ctx, *att.Data)
	if err != nil {
		return codeBadPartial, err.Error()
	}

	return c.submitPartial(ctx, core.NewAttesterDuty(uint64(att.Data.Slot)), pubkey, root, sig, partial)
}

// submitPartial checks a VC's PQ partial of a DV against the decided duty (its root, leaf and quorums), exchanges it with
// the peers and combines.
func (c *Component) submitPartial(ctx context.Context, duty core.Duty, pubkey core.PubKey, root [32]byte, sig []byte, partial Partial) (code, reason string) {
	if c.pastDeadline(duty) {
		return codeLate, "past the duty's deadline"
	}

	c.mu.Lock()

	s, ok := c.slots[instKey{typ: duty.Type, slot: duty.Slot}]
	if !ok || !s.decided {
		c.mu.Unlock()
		return codeNoSelection, "duty not decided"
	}

	sel, ok := s.selections[pubkey]
	if !ok || sel.Rho == nil {
		c.mu.Unlock()
		return codeNoSelection, "no selection with rho"
	}

	if decided, ok := s.roots[pubkey]; !ok || decided != root {
		c.mu.Unlock()
		return codeRootMismatch, "the signed data differs from the decided data"
	}

	if partial.Leaf != sel.Leaf {
		c.mu.Unlock()
		return codeBadPartial, "leaf is not the decided leaf"
	}

	for _, b := range partial.Blocks {
		if !slices.Contains(sel.Quorums, b.Quorum) {
			c.mu.Unlock()
			return codeBadPartial, "quorum not listed"
		}
	}

	// Partial blocks are keyed by (leaf, root, sender, quorum): the root is the decided one (checked above) and the leaf
	// the decided leaf. A repeat of known blocks is a duplicate, a block for a new quorum is a supplementary partial,
	// a different block for a known quorum is a conflict.
	added, err := c.mergePartialUnsafe(s, pubkey, partial)
	if err != nil {
		c.mu.Unlock()
		return codeConflict, err.Error()
	}

	if !added {
		c.mu.Unlock()
		return codeDuplicate, ""
	}

	c.mu.Unlock()

	set := core.ParSignedDataSet{pubkey: core.ParSignedData{SignedData: core.PQPartial{Root: root, Partial: sig}, ShareIdx: c.conf.Index + 1}}
	if err := c.broadcast(ctx, duty, set); err != nil {
		log.Warn(ctx, "Broadcast PQ partial", err)
	}

	c.tryCombine(ctx, duty, pubkey)

	return "", ""
}

// submittedPayloadAttestation is a submitted PayloadAttestationMessage with a PQ partial in its signature field.
type submittedPayloadAttestation struct {
	ValidatorIndex string                        `json:"validator_index"`
	Data           *gloas.PayloadAttestationData `json:"data"`
	Signature      string                        `json:"signature"`
}

// SubmitPayloadAttestations handles a POST /eth/v1/beacon/pool/payload_attestations body of PQ partials (PTC votes): it
// checks each against the decided PTC duty, exchanges it with the peers and combines. It returns a RequestError with the
// failed entries.
func (c *Component) SubmitPayloadAttestations(ctx context.Context, body []byte) error {
	if c.conf.PTCSigningRoot == nil {
		return RequestError{Message: "no PQ payload attestation duties"}
	}

	var msgs []submittedPayloadAttestation
	if err := json.Unmarshal(body, &msgs); err != nil {
		return RequestError{Message: "invalid payload attestations body: " + err.Error()}
	}

	var failures []Failure

	for i, msg := range msgs {
		if code, reason := c.submitPayloadAttestation(ctx, msg); code != "" && code != codeDuplicate {
			failures = append(failures, Failure{Index: i, Message: code + ": " + reason})
		}
	}

	if len(failures) > 0 {
		return RequestError{Message: "some payload attestations failed", Failures: failures}
	}

	return nil
}

func (c *Component) submitPayloadAttestation(ctx context.Context, msg submittedPayloadAttestation) (code, reason string) {
	sig, err := hex.DecodeString(strings.TrimPrefix(msg.Signature, "0x"))
	if err != nil || !core.IsPQPartial(sig) || msg.Data == nil {
		return codeBadPartial, "not a pq partial payload attestation"
	}

	partial, err := DecodePartial(sig)
	if err != nil {
		return codeBadPartial, err.Error()
	}

	if partial.Operator != c.conf.Index {
		return codeBadPartial, "operator index is not this node's"
	}

	vIdx, err := strconv.ParseUint(msg.ValidatorIndex, 10, 64)
	if err != nil {
		return codeBadPartial, "invalid validator index"
	}

	pubkey, ok := c.pubkeyOf(eth2p0.ValidatorIndex(vIdx))
	if !ok {
		return codeUnknownDuty, "unknown validator"
	}

	root, err := c.conf.PTCSigningRoot(ctx, *msg.Data)
	if err != nil {
		return codeBadPartial, err.Error()
	}

	return c.submitPartial(ctx, core.NewPayloadAttestationDuty(uint64(msg.Data.Slot)), pubkey, root, sig, partial)
}

// mergePartialUnsafe merges the blocks of a partial into the stored blocks of its sender, keyed by quorum. It returns
// whether a new block was added, or an error for another leaf, another chain count (another codeword) or a different
// block for a stored quorum. The caller holds the lock.
func (*Component) mergePartialUnsafe(s *slotState, pubkey core.PubKey, p Partial) (bool, error) {
	if s.partials[pubkey] == nil {
		s.partials[pubkey] = make(map[int]Partial)
	}

	prev, ok := s.partials[pubkey][p.Operator]
	if !ok {
		s.partials[pubkey][p.Operator] = p
		return true, nil
	}

	if prev.Leaf != p.Leaf || prev.Chains != p.Chains {
		return false, errors.New("partial for another leaf or codeword stored")
	}

	merged := prev
	merged.Blocks = slices.Clone(prev.Blocks)
	added := false

	for _, b := range p.Blocks {
		known, ok := prev.Block(b.Quorum)
		if !ok {
			merged.Blocks = append(merged.Blocks, b)
			added = true

			continue
		}

		if !bytes.Equal(known, b.Shares) {
			return false, errors.New("another block stored for the quorum", z.U64("quorum", uint64(b.Quorum)))
		}
	}

	s.partials[pubkey][p.Operator] = merged

	return added, nil
}

// HandlePeerPartials is a parsigex subscriber: it stores the PQ partials of a peer and combines. Other data is
// ignored.
func (c *Component) HandlePeerPartials(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
	if !c.supported(duty.Type) {
		return nil
	}

	for pubkey, data := range set {
		pq, ok := data.SignedData.(core.PQPartial)
		if !ok {
			continue
		}

		partial, err := DecodePartial(pq.Partial)
		if err != nil {
			return err
		}

		if partial.Operator != data.ShareIdx-1 {
			return errors.New("pq partial operator differs from the share index")
		}

		if c.pastDeadline(duty) {
			return errors.New("pq partial past the duty's deadline", z.Int("share_idx", data.ShareIdx))
		}

		c.mu.Lock()

		s := c.slot(duty)

		// A peer's partial signs the root its node derived from the decided value; once this node has decided, refuse
		// one for another root (the combine would fail anyway, this names the fault).
		if root, ok := s.roots[pubkey]; ok && root != pq.Root {
			c.mu.Unlock()
			return errors.New("pq partial signs another root than the decided one", z.Int("share_idx", data.ShareIdx))
		} else if !ok && s.decided {
			c.mu.Unlock()
			return errors.New("pq partial for a validator not in the decided duty", z.Int("share_idx", data.ShareIdx))
		}

		_, err = c.mergePartialUnsafe(s, pubkey, partial)

		c.mu.Unlock()

		if err != nil {
			return errors.Wrap(err, "pq partial from peer", z.Int("share_idx", data.ShareIdx))
		}

		c.tryCombine(ctx, duty, pubkey)
	}

	return nil
}

// VerifyPeerPartial checks a PQ partial from a peer: it decodes and its operator matches the claimed share index.
// It does not authenticate the sender: combine it with parsigex.VerifyPeerShareIdx, which binds the share index to
// the sending peer.
func VerifyPeerPartial(data core.ParSignedData) error {
	pq, ok := data.SignedData.(core.PQPartial)
	if !ok {
		return errors.New("not a pq partial")
	}

	partial, err := DecodePartial(pq.Partial)
	if err != nil {
		return err
	}

	if partial.Operator != data.ShareIdx-1 {
		return errors.New("pq partial operator differs from the share index")
	}

	return nil
}

// tryCombine combines the signature of a DV from the first complete quorum and verifies it.
func (c *Component) tryCombine(ctx context.Context, duty core.Duty, pubkey core.PubKey) {
	c.mu.Lock()

	s := c.slot(duty)
	sel, okSel := s.selections[pubkey]
	root, okRoot := s.roots[pubkey]
	att := s.atts[pubkey]

	var payload *gloas.PayloadAttestationData
	if data, ok := s.ptcs[pubkey]; ok {
		payload = &data
	}

	if s.signed[pubkey] || !okSel || sel.Rho == nil || !okRoot || c.pastDeadline(duty) {
		c.mu.Unlock()
		return
	}

	partials := make(map[int]Partial)
	for op, p := range s.partials[pubkey] {
		partials[op] = p
	}
	c.mu.Unlock()

	if len(partials) < c.conf.Threshold {
		return
	}

	key := c.conf.Keys[pubkey]

	for _, set := range AllQuorums(c.conf.Operators, c.conf.Threshold) {
		members := Members(set)
		shares := make([][]byte, 0, len(members))

		for _, m := range members {
			p, ok := partials[m]
			if !ok || p.Leaf != sel.Leaf {
				break
			}

			block, ok := p.Block(set)
			if !ok {
				break
			}

			shares = append(shares, block)
		}

		if len(shares) != len(members) {
			continue
		}

		var (
			sig [SignatureSize]byte
			err error
		)

		if !c.useKeys(func() { sig, err = key.Key.CombineRound2(sel.Leaf, PadRoot(root), members, *sel.Rho, shares) }) {
			return
		}
		if err != nil {
			log.Warn(ctx, "PQ combine failed, trying another quorum", err, z.U64("quorum", uint64(set)))
			continue
		}

		if !c.conf.Verify(key.Key.PublicKey(), PadRoot(root), sig[:]) {
			log.Warn(ctx, "PQ signature does not verify, trying another quorum", nil, z.U64("quorum", uint64(set)))
			continue
		}

		c.mu.Lock()
		if s.signed[pubkey] {
			c.mu.Unlock()
			return
		}

		s.signed[pubkey] = true
		c.mu.Unlock()

		// Never publish a late signature: it would miss the aggregators, and a duty past its deadline is over.
		if c.pastDeadline(duty) {
			log.Warn(ctx, "PQ signature combined past the duty's deadline, not published", nil, z.Any("pubkey", pubkey), z.Any("duty", duty))
			return
		}

		signed := Signed{
			Duty: duty, PubKey: pubkey, Attestation: att, Payload: payload, Index: sel.Index,
			Root: root, Leaf: sel.Leaf, Quorum: set, Signature: sig,
		}

		log.Debug(ctx, "PQ attestation signed", z.Any("duty", duty), z.Any("pubkey", pubkey), z.U64("leaf", uint64(sel.Leaf)), z.U64("quorum", uint64(set)))

		for _, sub := range c.subs {
			sub(ctx, signed)
		}

		return
	}
}

// IzarAttestation returns the signed Izar single attestation: the decided data, the duty's committee and validator
// index, and the combined signature.
func (s Signed) IzarAttestation() core.IzarAttestation {
	data := s.Attestation.Data

	return core.NewIzarAttestation(&izar.SingleAttestation{
		CommitteeIndex: s.Attestation.Duty.CommitteeIndex,
		AttesterIndex:  s.Attestation.Duty.ValidatorIndex,
		Data:           &data,
		Signature:      izar.XMSSSignature(s.Signature),
	})
}

// IzarPayloadAttestation returns the signed Izar payload attestation message of a PTC duty: the decided data, the
// validator index and the combined signature. It panics on a Signed of another duty.
func (s Signed) IzarPayloadAttestation() core.IzarPayloadAttestation {
	data := *s.Payload

	return core.NewIzarPayloadAttestation(&izar.PayloadAttestationMessage{
		ValidatorIndex: s.Index,
		Data:           &data,
		Signature:      izar.XMSSSignature(s.Signature),
	})
}
