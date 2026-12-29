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

// ValidatorKey is a DV of the cluster: its combining key, its validator index and its round-1 key context.
type ValidatorKey struct {
	Key   Key
	Index eth2p0.ValidatorIndex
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
	// Layout is the cluster's leaf layout: gasper-v0, or orbit-v0 of either role (epoch-indexed attestations, signed
	// only in the epochs a validator is selected). The counted orbit attestation class is not signed here.
	Layout dvlayout.Layout
	// SlotsPerEpoch of the network.
	SlotsPerEpoch uint64
	// Rounds overrides K per duty type (see DefaultRounds): the VC posts round-1 shares for rounds 0..K; COMMITs of
	// rounds above K carry none.
	Rounds map[core.DutyType]int
	// Keys are the DVs by root public key.
	Keys map[core.PubKey]ValidatorKey
	// SigningRoot returns the 32-byte signing root of attestation data (DOMAIN_BEACON_ATTESTER); the component pads
	// it to the 40-byte signed message (PadRoot).
	SigningRoot func(ctx context.Context, data eth2p0.AttestationData) ([32]byte, error)
	// Verify checks a full leanXMSS signature.
	Verify func(pubkey [PublicKeySize]byte, msg [RootSize]byte, sig []byte) bool
	// CurrentSlot returns the wall clock slot; nil skips the epoch check of posted shares. New refuses a config with
	// neither CurrentSlot nor EarliestStart: the restart fence and barrier fail closed.
	CurrentSlot func() uint64
	// RhoWait bounds the wait of the selections header for rho after the decision.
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
	// FenceMode is how the fence file is opened (see fence.go): FenceProvision on a node's first start, FenceResume on
	// every later one, FenceRecover after a wipe, restore or rollback. There is no default: a missing file is never
	// taken as a first start.
	FenceMode FenceMode
}

// AttestationDeadline is the usefulness deadline of an attestation after its slot start at 12 s slots: the last
// aggregator's collection cutoff, AGGREGATION_CUTOFF(3) of the pinned PQ validator guide. A single attestation signed
// later has no path on chain.
const AttestationDeadline = 6600 * time.Millisecond

// SignBudget is reserved before a duty's usefulness deadline for what follows the release of rho: the round-0
// fallback, VC signing, the combine and gossip.
const SignBudget = 600 * time.Millisecond

// DeadlineFunc returns Config.Deadline from the slot timing: the slot start plus AttestationDeadline, scaled to the
// slot duration (11/20 of a slot).
func DeadlineFunc(genesis time.Time, slotDuration time.Duration) func(core.Duty) time.Time {
	return func(duty core.Duty) time.Time {
		return genesis.Add(slotDuration * time.Duration(duty.Slot)).Add(slotDuration * 11 / 20)
	}
}

// The time limits of a duty, all from its absolute usefulness deadline D (Config.Deadline):
//
//   - The cutoff, D - SignBudget (6000 ms after the slot start for an attestation): the release of randomness ends.
//     No share post is accepted, no round-1 share rides on a COMMIT, no round-0 share is served or fetched (the
//     fetch's requests are bounded by it), a decision at or after it expires without a selection, and the selections
//     header lists only DVs that already have rho.
//   - The deadline D (6600 ms): partials are accepted from the VC and the peers until it, and a combined signature is
//     published only before it, never later.

// cutoff returns the release cutoff of a duty: its deadline minus SignBudget.
func (c *Component) cutoff(duty core.Duty) time.Time {
	return c.conf.Deadline(duty).Add(-SignBudget)
}

// pastCutoff returns true at or after the release cutoff of the attester duty of a slot.
func (c *Component) pastCutoff(slot uint64) bool {
	return !c.conf.Now().Before(c.cutoff(core.NewAttesterDuty(slot)))
}

// pastDeadline returns true at or after the usefulness deadline of the attester duty of a slot.
func (c *Component) pastDeadline(slot uint64) bool {
	return !c.conf.Now().Before(c.conf.Deadline(core.NewAttesterDuty(slot)))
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

// Signed is a combined and verified leanXMSS signature of a DV.
type Signed struct {
	Duty      core.Duty
	PubKey    core.PubKey
	Root      [32]byte
	Leaf      uint32
	Quorum    uint16
	Signature [SignatureSize]byte
}

// Selection is the per-validator signing selection of a decided attestation: its leaf, rho (nil if it did not
// combine) and the quorums containing this node in preference order. The VC signs every listed quorum and submits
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
	// Round0 is true when rho came from the post-decision (round-0) shares, not the decided COMMITs.
	Round0 bool
}

type dutyKey struct {
	pubkey core.PubKey
	slot   uint64
}

type leafKey struct {
	pubkey core.PubKey
	leaf   uint32
}

// slotState is the signing state of the attester duty of a slot.
type slotState struct {
	// decided is set once this node holds the decision certificate (a quorum of COMMITs) of valueHash: from then on it
	// may release its round-0 shares to a peer that decided the same value.
	decided   bool
	valueHash [32]byte
	round     int64
	// resolved is closed once rho is formed for every selection, or the round-0 fetch gave up. It is separate from
	// decided, so a node answers round-0 requests while it still waits for rho itself.
	resolved   chan struct{}
	fetching   bool
	committers map[int]bool
	// round0 holds the peers' round-0 shares by source and DV.
	round0 map[int]map[core.PubKey][]byte
	// commits holds the round-1 shares of every COMMIT seen for the slot (ObserveCommit), by source, round and value,
	// the first per source and round: an honest node commits once per round.
	commits map[commitKey]map[core.PubKey][]byte
	// rejected are the operators already reported for round-1 shares that failed their commitment in this slot.
	rejected   map[int]bool
	selections map[core.PubKey]Selection
	roots      map[core.PubKey][32]byte
	partials   map[core.PubKey]map[int]Partial
	signed     map[core.PubKey]bool
}

// Component is the PQ attester signing path of one node.
type Component struct {
	conf    Config
	byIndex map[eth2p0.ValidatorIndex]core.PubKey
	// quorums are the quorums of each operator in canonical (ascending) order.
	quorums [][]uint16

	broadcast func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error
	subs      []func(context.Context, Signed)

	// fetchRound0 asks a peer (by 0-based operator index) for its round-0 shares; nil disables the fallback.
	fetchRound0 func(ctx context.Context, peer int, req *pbv1.QBFTPQRound0Request) (*pbv1.QBFTPQRound0Response, error)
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
	shares    map[dutyKey][][]byte // Round r (0..K) at index r: 20 bytes per quorum of this node, nil if absent.
	leafSlots map[leafKey]uint64
	slots     map[uint64]*slotState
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

	bootMark, hasBootMark, err := openFence(conf.FencePath, conf.FenceMode, conf.CurrentSlot, conf.SlotsPerEpoch)
	if err != nil {
		return nil, err
	}

	for typ, k := range conf.Rounds {
		if k < 1 || k > maxRounds {
			return nil, errors.New("invalid pq rounds", z.Any("duty", typ), z.Int("rounds", k))
		}
	}

	if _, err := conf.Layout.AttestationLeaf(conf.Layout.AnchorEpoch); err != nil {
		return nil, errors.Wrap(err, "pq attester signing needs epoch-indexed attestation leaves", z.Str("layout", conf.Layout.ID()), z.Str("role", string(conf.Layout.Role)))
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
		byIndex:   make(map[eth2p0.ValidatorIndex]core.PubKey),
		shares:    make(map[dutyKey][][]byte),
		leafSlots: make(map[leafKey]uint64),
		slots:     make(map[uint64]*slotState),
		proofs:    make(map[leafKey]CommitmentProof),
		broadcast: func(context.Context, core.Duty, core.ParSignedDataSet) error { return nil },

		bootMark:    bootMark,
		hasBootMark: hasBootMark,
		fenceMark:   bootMark,
		fenceSet:    hasBootMark,
	}

	for pubkey, key := range conf.Keys {
		c.byIndex[key.Index] = pubkey
	}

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
// decided instance with fresh randomness shares or a second vote; it may still observe the decision and, once it holds
// the certificate, release and combine round 0.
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

// Participating implements the consensus PQHook: the persisted participation fence. Before this node's first
// consensus message of a PQ duty at a slot above the recorded mark, it durably records the slot (one write per new
// slot). An error stops the message, so no vote is ever sent unrecorded.
func (c *Component) Participating(_ context.Context, duty core.Duty) error {
	if duty.Type != core.DutyAttester {
		return nil
	}

	c.fenceMu.Lock()
	defer c.fenceMu.Unlock()

	if c.fenceSet && duty.Slot <= c.fenceMark {
		return nil
	}

	if err := writeFence(c.conf.FencePath, duty.Slot); err != nil {
		return err
	}

	c.fenceMark, c.fenceSet = duty.Slot, true

	return nil
}

// RegisterRound0 registers the function that fetches a peer's round-0 shares (see Round0Protocol).
func (c *Component) RegisterRound0(fn func(ctx context.Context, peer int, req *pbv1.QBFTPQRound0Request) (*pbv1.QBFTPQRound0Response, error)) {
	c.fetchRound0 = fn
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

// leaf returns the attestation leaf of a slot.
func (c *Component) leaf(slot uint64) (uint32, error) {
	return c.conf.Layout.AttestationLeaf(c.epoch(slot))
}

// slot returns the state of a slot, creating it. The caller holds the lock.
func (c *Component) slot(slot uint64) *slotState {
	s, ok := c.slots[slot]
	if !ok {
		s = &slotState{
			resolved:   make(chan struct{}),
			committers: make(map[int]bool),
			round0:     make(map[int]map[core.PubKey][]byte),
			commits:    make(map[commitKey]map[core.PubKey][]byte),
			rejected:   make(map[int]bool),
			selections: make(map[core.PubKey]Selection),
			roots:      make(map[core.PubKey][32]byte),
			partials:   make(map[core.PubKey]map[int]Partial),
			signed:     make(map[core.PubKey]bool),
		}
		c.slots[slot] = s
	}

	return s
}

// SharesEntry is an entry of a POST distributed_validator_selections request: the round-1 shares of a duty.
type SharesEntry struct {
	ValidatorIndex string `json:"validator_index"`
	Duty           string `json:"duty"`
	Slot           string `json:"slot"`
	LeafIndex      string `json:"leaf_index"`
	// RandomnessShares holds, for round r at index r (0 the post-decision round, 1..K the QBFT rounds), the 20-byte
	// shares of every quorum that contains the operator, in ascending order of the quorum bitmask, under
	// Round1Context(context, ATTESTATION, slot, r). A just-in-time entry after a selection without rho holds round 0
	// only.
	RandomnessShares []string `json:"randomness_shares"`
}

// SubmitShares stores the round-1 shares of a JSON request body and returns a result per entry, in request order,
// with the leaf's commitment and its proof against the cache root (see SharesResult). It returns a RequestError with
// the failed entries, which carries the same results as Data; the other entries are stored. A whole-request error
// (a malformed body, too many entries) has no results.
//
// A VC refetches a missing proof by re-posting the duty's round-0 entry alone: the reply carries the proof whether or
// not the share is stored (a DUPLICATE, LATE). Proofs come only in this reply, never in a header.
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

// entryProof returns the commitment proof of an entry's leaf if the leaf is the agreed leaf of the entry's duty and in
// its key's ranges, else nil. It does not depend on what the entry's submit did, so a duplicate, late or conflicting
// entry, or a refetch, gets the proof too. Proofs are cached by (key, leaf), bounded by maxProofs.
func (c *Component) entryProof(e SharesEntry) *CommitmentProof {
	if e.Duty != dutyAttestationJS {
		return nil
	}

	vIdx, err1 := strconv.ParseUint(e.ValidatorIndex, 10, 64)
	slot, err2 := strconv.ParseUint(e.Slot, 10, 64)
	leaf, err3 := strconv.ParseUint(e.LeafIndex, 10, 32)

	if err1 != nil || err2 != nil || err3 != nil {
		return nil
	}

	pubkey, ok := c.byIndex[eth2p0.ValidatorIndex(vIdx)]
	if !ok {
		return nil
	}

	want, err := c.leaf(slot)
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
	if e.Duty != dutyAttestationJS {
		return codeUnknownDuty, "only ATTESTATION is supported"
	}

	vIdx, err1 := strconv.ParseUint(e.ValidatorIndex, 10, 64)
	slot, err2 := strconv.ParseUint(e.Slot, 10, 64)
	leaf, err3 := strconv.ParseUint(e.LeafIndex, 10, 32)

	if err1 != nil || err2 != nil || err3 != nil {
		return codeBadShares, "invalid number"
	}

	pubkey, ok := c.byIndex[eth2p0.ValidatorIndex(vIdx)]
	if !ok {
		return codeUnknownDuty, "unknown validator"
	}

	if c.pastCutoff(slot) {
		return codeLate, "past the duty's cutoff"
	}

	if c.conf.CurrentSlot != nil {
		current := c.epoch(c.conf.CurrentSlot())
		if epoch := c.epoch(slot); epoch != current && epoch != current+1 {
			return codeWrongEpoch, "slot not in the current or next epoch"
		}
	}

	want, err := c.leaf(slot)
	if err != nil {
		return codeWrongEpoch, err.Error()
	}

	if uint32(leaf) != want {
		return codeLeafMismatch, "expected=" + strconv.FormatUint(uint64(want), 10)
	}

	if !dvlayout.Contains(c.conf.Keys[pubkey].Key.Ranges(), want) {
		return codeLeafRange, "the key has no leaf " + strconv.FormatUint(uint64(want), 10)
	}

	q1 := len(c.quorums[c.conf.Index])
	k := c.rounds(core.DutyAttester)

	if n := len(e.RandomnessShares); n != k+1 && n != 1 {
		return codeBadShares, "expected " + strconv.Itoa(k+1) + " rounds (0.." + strconv.Itoa(k) + "), or round 0 alone"
	}

	rounds := make([][]byte, 0, len(e.RandomnessShares))

	for _, s := range e.RandomnessShares {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil || len(b) != ShareSize*q1 {
			return codeBadShares, "expected " + strconv.Itoa(ShareSize*q1) + " bytes per round"
		}

		rounds = append(rounds, b)
	}

	// Round >= 1 shares of an instance that may have run before this node restarted are kept as round 0 only.
	if c.fenced(core.NewAttesterDuty(slot)) {
		rounds = rounds[:1]
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	s, decided := c.slots[slot]
	decided = decided && s.decided

	if decided {
		// After the decision only the decided DVs matter (their validated entries), and only round 0, while rho is
		// missing.
		if _, ok := s.roots[pubkey]; !ok {
			return codeUnknownDuty, "validator not in the decided duty"
		}

		if sel, ok := s.selections[pubkey]; ok && sel.Rho != nil {
			return codeLate, "duty already decided"
		}

		rounds = rounds[:1]
	}

	// A leaf signs one duty: refuse shares of another slot at a leaf bound to a slot.
	lk := leafKey{pubkey: pubkey, leaf: want}
	if bound, ok := c.leafSlots[lk]; ok && bound != slot {
		return codeLeafBound, "leaf bound to slot " + strconv.FormatUint(bound, 10)
	}

	dk := dutyKey{pubkey: pubkey, slot: slot}
	stored, ok := c.shares[dk]

	if ok {
		// Per round: a round present in both must be identical.
		added := false

		for r := range rounds {
			switch {
			case r < len(stored) && stored[r] != nil:
				if !bytes.Equal(stored[r], rounds[r]) {
					return codeConflict, "different shares stored"
				}
			case decided && r > 0:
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

	if decided {
		// A just-in-time round-0 post for a decided duty without rho: retry rho now.
		if _, ok := s.selections[pubkey]; !ok {
			s.selections[pubkey] = Selection{PubKey: pubkey, Index: c.conf.Keys[pubkey].Index, Leaf: want, Root: s.roots[pubkey], Quorums: c.preference(0, s.committers)}
		}

		c.startRound0Unsafe(slot, s)
	}

	return "", ""
}

// CommitShares implements the consensus PQHook: the round-1 shares of the round for this node's COMMIT of the
// prepared value, only for the DVs whose entries the value holds and that validate (members). Round 0 never rides on
// a COMMIT, nor does any round of an instance that may have run before a restart.
func (c *Component) CommitShares(ctx context.Context, duty core.Duty, round int64, value proto.Message) ([]*pbv1.QBFTPQRound1, error) {
	if duty.Type != core.DutyAttester || round < 1 || round > int64(c.rounds(duty.Type)) || c.fenced(duty) ||
		c.pastCutoff(duty.Slot) {
		return nil, nil
	}

	members := c.members(ctx, duty, value)
	if len(members) == 0 {
		return nil, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var resp []*pbv1.QBFTPQRound1

	for dk, rounds := range c.shares {
		if dk.slot != duty.Slot || int(round) >= len(rounds) || rounds[round] == nil {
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

// members returns the attestation data of the DVs of this cluster in a QBFT value of the duty whose entries validate:
// attestation data and duty of the duty's slot, with the target epoch of that slot, for the DV's validator index, at a
// leaf the DV's key holds. Other entries and an
// invalid value give no member: nothing is released for them.
func (c *Component) members(ctx context.Context, duty core.Duty, value proto.Message) map[core.PubKey]eth2p0.AttestationData {
	pb, ok := value.(*pbv1.UnsignedDataSet)
	if !ok {
		log.Warn(ctx, "PQ duty value is not an unsigned data set", nil, z.Any("duty", duty))
		return nil
	}

	set, err := core.UnsignedDataSetFromProto(duty.Type, pb)
	if err != nil {
		log.Warn(ctx, "Invalid PQ duty value", err, z.Any("duty", duty))
		return nil
	}

	leaf, err := c.leaf(duty.Slot)
	if err != nil {
		log.Warn(ctx, "No PQ attestation leaf", err, z.Any("duty", duty))
		return nil
	}

	resp := make(map[core.PubKey]eth2p0.AttestationData)

	for pubkey, data := range set {
		key, ok := c.conf.Keys[pubkey]
		if !ok {
			continue
		}

		att, ok := data.(core.AttestationData)
		if !ok || uint64(att.Data.Slot) != duty.Slot || uint64(att.Duty.Slot) != duty.Slot || att.Duty.ValidatorIndex != key.Index ||
			att.Data.Source == nil || att.Data.Target == nil || uint64(att.Data.Target.Epoch) != c.epoch(duty.Slot) ||
			!dvlayout.Contains(key.Key.Ranges(), leaf) {
			log.Warn(ctx, "Invalid PQ duty value entry, nothing released for it", nil, z.Any("duty", duty), z.Any("pubkey", pubkey))
			continue
		}

		resp[pubkey] = att.Data
	}

	return resp
}

// Observer implements the consensus PQHook: the restart barrier. This node does not vote in a PQ duty's instance that
// a previous process may have voted in (fenced): at or below the persisted participation mark, or already running at
// boot by the clock, whatever round; a second vote could equivocate. It still learns a decision it observes from the
// peers' messages: a quorum of their COMMITs of its round, or a DECIDED. Peers end their instance once decided, so a
// node that restarts after the cluster decided learns nothing and misses the duty: safety over uptime. Recovering the
// decision certificate from peers that already stopped is out of scope.
func (c *Component) Observer(duty core.Duty) bool {
	return duty.Type == core.DutyAttester && c.fenced(duty)
}

// Decided implements the consensus PQHook. It installs the decision atomically: the value hash, and for each DV
// whose entry in the decided value validates (members), its signing root and leaf. Only those DVs get a selection,
// round-0 service and partial acceptance. It combines each one's rho from the round-1 shares of the decided COMMITs,
// and falls back to the peers' round-0 shares for the DVs whose rho does not form.
func (c *Component) Decided(ctx context.Context, duty core.Duty, valueHash [32]byte, value proto.Message, round int64, commits map[int64][]*pbv1.QBFTPQRound1) {
	if duty.Type != core.DutyAttester {
		return
	}

	// The consensus cancels the instance context on the decision, before the hook runs.
	ctx = context.WithoutCancel(ctx)

	// A decision at or after the cutoff expires cleanly: no rho, no round-0 release, no partial.
	if c.pastCutoff(duty.Slot) {
		log.Warn(ctx, "PQ duty decided past its cutoff, expired without signing", nil, z.Any("duty", duty))
		return
	}

	leaf, err := c.leaf(duty.Slot)
	if err != nil {
		log.Warn(ctx, "No PQ attestation leaf", err)
		return
	}

	roots := make(map[core.PubKey][32]byte)

	for pubkey, data := range c.members(ctx, duty, value) {
		root, err := c.conf.SigningRoot(ctx, data)
		if err != nil {
			log.Warn(ctx, "No PQ signing root, nothing released for the validator", err, z.Any("pubkey", pubkey))
			continue
		}

		roots[pubkey] = root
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

	s := c.slot(duty.Slot)
	if s.decided {
		c.mu.Unlock()
		return
	}

	s.decided, s.valueHash, s.round, s.committers = true, valueHash, round, committers
	s.roots = roots

	// The certificate holds exactly a quorum of COMMITs; add the other COMMITs of the decided round and value seen so
	// far, so rho can come from a quorum without an operator whose shares fail. The certificate's are kept for the
	// retries of later COMMITs (ObserveCommit).
	for source, m := range bySource {
		s.commits[commitKey{source: source, round: round, valueHash: valueHash}] = m
	}

	mergeCommits(s, round, valueHash, bySource, committers)

	for pubkey := range roots {
		key := c.conf.Keys[pubkey]

		// A DV with no shares here or in the commits does not attest in this slot (until a just-in-time round-0 post).
		if _, ok := c.shares[dutyKey{pubkey: pubkey, slot: duty.Slot}]; !ok && !anyShares(bySource, pubkey) {
			continue
		}

		sel := Selection{PubKey: pubkey, Index: key.Index, Leaf: leaf, Root: roots[pubkey]}

		rho, set, rejected, err := c.combineRho(key.Key, leaf, pubkey, bySource)
		c.reportRejectedUnsafe(ctx, s, duty.Slot, pubkey, rejected)

		if err != nil {
			log.Debug(ctx, "No PQ rho from the decided commits, falling back to round 0", z.Any("pubkey", pubkey), z.I64("round", round), z.Str("reason", err.Error()))
		} else {
			sel.Rho, sel.Decided = &rho, set
		}

		sel.Quorums = c.preference(set, committers)
		s.selections[pubkey] = sel
	}

	// Round >= 1 shares are not needed after the decision. Round 0 stays until the slot is pruned, also once this node
	// has rho: a peer that decided the same value may still need it.
	for dk, rounds := range c.shares {
		if dk.slot == duty.Slot && len(rounds) > 1 {
			c.shares[dk] = rounds[:1]
		}
	}

	c.startRound0Unsafe(duty.Slot, s)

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

// startRound0Unsafe resolves the DVs of a decided slot without rho from round-0 shares: its own (posted by its VC) and
// its peers' (fetched while they hold a certificate for the same value). It closes resolved once every DV has rho or
// the fetch gives up. The caller holds the lock.
func (c *Component) startRound0Unsafe(slot uint64, s *slotState) {
	if len(pendingUnsafe(s)) == 0 {
		closeOnce(s.resolved)
		return
	}

	// A DV became pending after the slot resolved (a just-in-time round-0 post after the decision): start a fresh wait
	// generation, so the selections wait for its rho and the fetch does not end on the closed one.
	if isClosed(s.resolved) {
		s.resolved = make(chan struct{})
	}

	if s.fetching {
		// A just-in-time round-0 post of this node's VC: combine with the peers' shares held so far.
		go c.combineRound0(context.Background(), slot, s)
		return
	}

	s.fetching = true

	go c.fetchRound0Loop(slot, s)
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

// round0Retry is the pause before a peer is asked again for round-0 shares it did not have (not decided yet, or no
// shares of its VC yet).
const round0Retry = 100 * time.Millisecond

// fetchRound0Loop resolves the pending DVs of a decided slot from round-0 shares until every one has rho or the
// duty's cutoff passes. It asks every peer concurrently and combines on each response, so it ends at the first valid
// quorum without waiting for a slow or silent peer, whose request is then cancelled. It never holds the lock while
// fetching or combining.
func (c *Component) fetchRound0Loop(slot uint64, s *slotState) {
	ctx, cancel := context.WithDeadline(context.Background(), c.cutoff(core.NewAttesterDuty(slot)))

	// The wait generation this fetch serves; a DV that becomes pending after it closes starts a new one.
	c.mu.Lock()
	resolved := s.resolved
	c.mu.Unlock()

	var wg sync.WaitGroup

	defer func() {
		cancel()
		wg.Wait()

		c.mu.Lock()
		defer c.mu.Unlock()

		s.fetching = false
		closeOnce(resolved)

		// A newer generation opened while this fetch was ending: serve it.
		if s.resolved != resolved && !isClosed(s.resolved) && ctx.Err() != context.DeadlineExceeded {
			s.fetching = true

			go c.fetchRound0Loop(slot, s)
		}
	}()

	if c.combineRound0(ctx, slot, s) {
		return
	}

	if c.fetchRound0 != nil {
		for peer := range c.conf.Operators {
			if peer != c.conf.Index {
				wg.Go(func() { c.pollRound0(ctx, slot, s, peer, resolved) })
			}
		}
	}

	select {
	case <-resolved:
	case <-ctx.Done():
		c.mu.Lock()
		pending := len(pendingUnsafe(s))
		c.mu.Unlock()

		log.Warn(ctx, "No PQ rho from round 0 before the duty's cutoff", nil, z.U64("slot", slot), z.Int("pending", pending))
	}
}

// pollRound0 asks a peer for the round-0 shares of the pending DVs it has not given yet, combining after each answer,
// until none is pending, the slot resolves or the cutoff passes.
func (c *Component) pollRound0(ctx context.Context, slot uint64, s *slotState, peer int, resolved chan struct{}) {
	duty := core.NewAttesterDuty(slot)

	for {
		c.mu.Lock()

		pending := pendingUnsafe(s)
		req := &pbv1.QBFTPQRound0Request{Duty: &pbv1.Duty{Slot: slot, Type: int32(duty.Type)}, ValueHash: bytes.Clone(s.valueHash[:])}

		for _, pubkey := range pending {
			if _, ok := s.round0[peer][pubkey]; !ok {
				req.Pubkeys = append(req.Pubkeys, []byte(pubkey))
			}
		}

		c.mu.Unlock()

		if len(pending) == 0 {
			return
		}

		if len(req.GetPubkeys()) > 0 {
			resp, err := c.fetchRound0(ctx, peer, req)
			if err == nil && resp.GetDecided() {
				c.storeRound0(s, peer, resp.GetShares())

				if c.combineRound0(ctx, slot, s) {
					return
				}
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-resolved:
			return
		case <-time.After(round0Retry):
		}
	}
}

// storeRound0 stores a peer's round-0 shares of the DVs that are still pending.
func (c *Component) storeRound0(s *slotState, peer int, entries []*pbv1.QBFTPQRound1) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if s.round0[peer] == nil {
		s.round0[peer] = make(map[core.PubKey][]byte)
	}

	for _, e := range entries {
		pubkey := core.PubKey(e.GetPubkey())
		if _, ok := s.selections[pubkey]; !ok || len(e.GetShares()) == 0 || len(e.GetShares()) > maxQuorumShares {
			continue
		}

		s.round0[peer][pubkey] = bytes.Clone(e.GetShares())
	}
}

// maxQuorumShares bounds the round-0 share bytes of one DV from a peer: 20 bytes for each of at most 128 quorums.
const maxQuorumShares = ShareSize * 128

// combineRound0 tries to form rho of the pending DVs from the round-0 shares held; true once none is pending.
func (c *Component) combineRound0(ctx context.Context, slot uint64, s *slotState) bool {
	c.mu.Lock()

	pending := pendingUnsafe(s)
	bySource := make(map[int]map[core.PubKey][]byte)

	for peer, m := range s.round0 {
		bySource[peer] = make(map[core.PubKey][]byte)
		for pubkey, b := range m {
			bySource[peer][pubkey] = b
		}
	}

	own := make(map[core.PubKey][]byte)

	for _, pubkey := range pending {
		if rounds := c.shares[dutyKey{pubkey: pubkey, slot: slot}]; len(rounds) > 0 && rounds[0] != nil {
			own[pubkey] = rounds[0]
		}
	}

	bySource[c.conf.Index] = own
	c.mu.Unlock()

	if len(pending) == 0 {
		return true
	}

	leaf, err := c.leaf(slot)
	if err != nil {
		return false
	}

	formed := make(map[core.PubKey]Selection)

	rejectedBy := make(map[core.PubKey]uint16)

	for _, pubkey := range pending {
		rho, set, rejected, err := c.combineRho(c.conf.Keys[pubkey].Key, leaf, pubkey, bySource)
		rejectedBy[pubkey] = rejected

		if err != nil {
			continue
		}

		formed[pubkey] = Selection{Rho: &rho, Decided: set}
	}

	c.mu.Lock()

	for pubkey, rejected := range rejectedBy {
		c.reportRejectedUnsafe(ctx, s, slot, pubkey, rejected)
	}

	var withRho []core.PubKey

	for pubkey, f := range formed {
		sel := s.selections[pubkey]
		if sel.Rho != nil {
			continue
		}

		sel.Rho, sel.Decided, sel.Round0 = f.Rho, f.Decided, true
		sel.Quorums = c.preference(f.Decided, s.committers)
		s.selections[pubkey] = sel
		withRho = append(withRho, pubkey)

		log.Debug(ctx, "PQ rho from round 0", z.Any("pubkey", pubkey), z.U64("quorum", uint64(f.Decided)))
	}

	done := len(pendingUnsafe(s)) == 0
	if done {
		closeOnce(s.resolved)
	}

	c.mu.Unlock()

	// Peers' partials may have arrived before rho: the decision-time combine saw them and returned without rho.
	for _, pubkey := range withRho {
		c.tryCombine(context.WithoutCancel(ctx), core.NewAttesterDuty(slot), pubkey)
	}

	return done
}

// HandleRound0 answers a peer's round-0 request (peer is its 0-based operator index): this node's VC round-0 shares
// of the requested DVs, only if this node holds the decision certificate of the duty for the same value hash, and only
// for the DVs whose entries it validated in that decision. It never answers on the requester's word: an undecided
// instance, or one decided for another value, gets decided=false.
func (c *Component) HandleRound0(_ context.Context, peer int, req *pbv1.QBFTPQRound0Request) *pbv1.QBFTPQRound0Response {
	resp := &pbv1.QBFTPQRound0Response{}

	if peer < 0 || peer >= c.conf.Operators || peer == c.conf.Index || req.GetDuty() == nil ||
		core.DutyType(req.GetDuty().GetType()) != core.DutyAttester || len(req.GetPubkeys()) > len(c.conf.Keys) {
		return resp
	}

	slot := req.GetDuty().GetSlot()

	c.mu.Lock()
	defer c.mu.Unlock()

	s, ok := c.slots[slot]
	if !ok || !s.decided || !bytes.Equal(s.valueHash[:], req.GetValueHash()) || c.pastCutoff(slot) {
		return resp
	}

	resp.Decided = true

	for _, pk := range req.GetPubkeys() {
		pubkey := core.PubKey(pk)

		// Only for a DV whose entry this node validated in its own decision.
		if _, ok := s.roots[pubkey]; !ok {
			continue
		}

		if rounds := c.shares[dutyKey{pubkey: pubkey, slot: slot}]; len(rounds) > 0 && rounds[0] != nil {
			resp.Shares = append(resp.Shares, &pbv1.QBFTPQRound1{Pubkey: bytes.Clone(pk), Shares: bytes.Clone(rounds[0])})
		}
	}

	return resp
}

// pruneUnsafe drops the state of slots more than two epochs before slot; the caller holds the lock.
func (c *Component) pruneUnsafe(slot uint64) {
	keep := 2 * c.conf.SlotsPerEpoch
	if slot < keep {
		return
	}

	for old := range c.slots {
		if old < slot-keep {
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
func (c *Component) reportRejectedUnsafe(ctx context.Context, s *slotState, slot uint64, pubkey core.PubKey, rejected uint16) {
	for _, op := range Members(rejected) {
		if s.rejected[op] {
			continue
		}

		s.rejected[op] = true
		round1Rejected.WithLabelValues(c.peerName(op)).Inc()
		log.Warn(ctx, "PQ round-1 shares of an operator failed their commitment, rho formed without them", nil,
			z.Str("peer", c.peerName(op)), z.U64("slot", slot), z.Any("pubkey", pubkey))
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

// ObserveCommit stores the round-1 shares of a COMMIT of the duty (qbft.PQHook), the first per source and round, for
// the DVs of this cluster. Once the slot is decided, a COMMIT of the decided round and value retries rho for the DVs
// still without it, so a quorum without a failing operator forms rho on the COMMIT path rather than in round 0.
func (c *Component) ObserveCommit(ctx context.Context, duty core.Duty, source int64, round int64, valueHash [32]byte, entries []*pbv1.QBFTPQRound1) {
	if duty.Type != core.DutyAttester || source < 0 || int(source) >= c.conf.Operators || round < 1 ||
		round > int64(c.rounds(duty.Type)) || c.pastCutoff(duty.Slot) {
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

	s := c.slot(duty.Slot)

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
		c.combineCommits(ctx, duty.Slot, s)
	}
}

// combineCommits retries rho of the pending DVs of a decided slot from every COMMIT of the decided round and value
// seen so far.
func (c *Component) combineCommits(ctx context.Context, slot uint64, s *slotState) {
	leaf, err := c.leaf(slot)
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
		c.reportRejectedUnsafe(ctx, s, slot, pubkey, rejected)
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

		log.Debug(ctx, "PQ rho from a COMMIT outside the decision certificate", z.Any("pubkey", pubkey), z.U64("quorum", uint64(f.Decided)))
	}

	if len(pendingUnsafe(s)) == 0 {
		closeOnce(s.resolved)
	}

	c.mu.Unlock()

	for _, pubkey := range withRho {
		c.tryCombine(context.WithoutCancel(ctx), core.NewAttesterDuty(slot), pubkey)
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
	Rho            *string  `json:"rho"`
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
	sels, err := c.Selections(ctx, slot)
	if err != nil {
		return "", err
	}

	root, err := c.conf.SigningRoot(ctx, data)
	if err != nil {
		return "", errors.Wrap(err, "signing root of attestation data")
	}

	sels = c.selectionsFor(ctx, slot, data, root, sels)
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
		}

		if sel.Rho != nil {
			rho := "0x" + hex.EncodeToString(sel.Rho[:])
			e.Rho = &rho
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

// Selections returns the selections of the DVs of a slot, sorted by validator index. It waits up to RhoWait, and not
// past the cutoff, for rho of every DV (from the COMMITs or round 0); after that it returns the decided selections as
// they are, some without rho before the cutoff, only those with rho after it, or none if the duty has not decided.
func (c *Component) Selections(ctx context.Context, slot uint64) ([]Selection, error) {
	c.mu.Lock()
	resolved := c.slot(slot).resolved
	c.mu.Unlock()

	// Wait for rho no longer than RhoWait, nor past the cutoff.
	wait := min(c.conf.RhoWait, max(c.cutoff(core.NewAttesterDuty(slot)).Sub(c.conf.Now()), 0))

	select {
	case <-resolved:
	case <-time.After(wait):
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	expired := c.pastCutoff(slot)

	c.mu.Lock()
	defer c.mu.Unlock()

	s := c.slots[slot]
	if s == nil || !s.decided {
		return nil, nil
	}

	var resp []Selection

	for _, sel := range s.selections {
		// Past the cutoff, a DV without rho has no selection: its rho is no longer released.
		if expired && sel.Rho == nil {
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

	pubkey, ok := c.byIndex[eth2p0.ValidatorIndex(vIdx)]
	if !ok {
		return codeUnknownDuty, "unknown validator"
	}

	root, err := c.conf.SigningRoot(ctx, *att.Data)
	if err != nil {
		return codeBadPartial, err.Error()
	}

	slot := uint64(att.Data.Slot)
	duty := core.NewAttesterDuty(slot)

	if c.pastDeadline(slot) {
		return codeLate, "past the duty's deadline"
	}

	c.mu.Lock()

	s, ok := c.slots[slot]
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
		return codeRootMismatch, "attestation data differs from the decided data"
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
	if duty.Type != core.DutyAttester {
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

		if c.pastDeadline(duty.Slot) {
			return errors.New("pq partial past the duty's deadline", z.Int("share_idx", data.ShareIdx))
		}

		c.mu.Lock()

		s := c.slot(duty.Slot)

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

	s := c.slot(duty.Slot)
	sel, okSel := s.selections[pubkey]
	root, okRoot := s.roots[pubkey]

	if s.signed[pubkey] || !okSel || sel.Rho == nil || !okRoot || c.pastDeadline(duty.Slot) {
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
		if c.pastDeadline(duty.Slot) {
			log.Warn(ctx, "PQ signature combined past the duty's deadline, not published", nil, z.Any("pubkey", pubkey), z.Any("duty", duty))
			return
		}

		signed := Signed{Duty: duty, PubKey: pubkey, Root: root, Leaf: sel.Leaf, Quorum: set, Signature: sig}

		log.Debug(ctx, "PQ attestation signed", z.Any("pubkey", pubkey), z.U64("leaf", uint64(sel.Leaf)), z.U64("quorum", uint64(set)))

		for _, sub := range c.subs {
			sub(ctx, signed)
		}

		return
	}
}
