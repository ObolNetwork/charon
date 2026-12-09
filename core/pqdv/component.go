// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// ValidatorKey is a DV of the cluster: its combining key, its validator index and its round-1 key context.
type ValidatorKey struct {
	Key   Key
	Index eth2p0.ValidatorIndex
	// Context is the key context of the round-1 mask context: the keystore context, else the group public key.
	Context [32]byte
}

// Config configures the component.
type Config struct {
	// Operators and Threshold are n and t of the cluster.
	Operators int
	Threshold int
	// Index is the 0-based operator index of this node (share index - 1).
	Index int
	// Layout is the cluster's leaf layout.
	Layout dvlayout.Layout
	// SlotsPerEpoch of the network.
	SlotsPerEpoch uint64
	// MaxRound is K: the VC posts round-1 shares for QBFT rounds 1..K; COMMITs of later rounds carry none.
	MaxRound int
	// Keys are the DVs by root public key.
	Keys map[core.PubKey]ValidatorKey
	// SigningRoot returns the signing root of attestation data (DOMAIN_BEACON_ATTESTER).
	SigningRoot func(ctx context.Context, data eth2p0.AttestationData) ([32]byte, error)
	// Verify checks a full leanXMSS signature.
	Verify func(pubkey, msg [32]byte, sig []byte) bool
	// CurrentSlot returns the wall clock slot; nil skips the epoch check of posted shares.
	CurrentSlot func() uint64
	// RhoWait bounds the wait of the selections header for a decision that is not yet combined.
	RhoWait time.Duration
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
// combine) and the quorums containing this node in preference order.
type Selection struct {
	PubKey  core.PubKey
	Index   eth2p0.ValidatorIndex
	Leaf    uint32
	Rho     *[ShareSize]byte
	Quorums []uint16
	// Decided is the quorum whose COMMITs gave rho, 0 if none.
	Decided uint16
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
	decided    bool
	done       chan struct{} // Closed once decided and rho combined (or failed).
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

	mu        sync.Mutex
	shares    map[dutyKey][][]byte // Round r at index r-1: 16 bytes per quorum of this node.
	leafSlots map[leafKey]uint64
	slots     map[uint64]*slotState
}

// New returns a new component.
func New(conf Config) (*Component, error) {
	if conf.Operators < 1 || conf.Operators > maxOperators || conf.Threshold < 1 || conf.Threshold > conf.Operators {
		return nil, errors.New("unsupported pq cluster shape", z.Int("threshold", conf.Threshold), z.Int("operators", conf.Operators))
	}

	if conf.Index < 0 || conf.Index >= conf.Operators || conf.MaxRound < 1 || conf.SlotsPerEpoch == 0 {
		return nil, errors.New("invalid pq config")
	}

	if conf.SigningRoot == nil || conf.Verify == nil {
		return nil, errors.New("pq config needs signing root and verify functions")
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
		broadcast: func(context.Context, core.Duty, core.ParSignedDataSet) error { return nil },
	}

	for pubkey, key := range conf.Keys {
		c.byIndex[key.Index] = pubkey
	}

	for i := range conf.Operators {
		c.quorums = append(c.quorums, Quorums(conf.Operators, conf.Threshold, i))
	}

	return c, nil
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
			done:       make(chan struct{}),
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
	// RandomnessShares holds, for QBFT rounds 1..K at index r-1, the 16-byte shares of every quorum that contains the
	// operator, in ascending order of the quorum bitmask, under Round1Context(context, ATTESTATION, slot, r).
	RandomnessShares []string `json:"randomness_shares"`
}

// SubmitShares stores the round-1 shares of a JSON request body. It returns a RequestError with the failed entries;
// the other entries are stored.
func (c *Component) SubmitShares(_ context.Context, body []byte) error {
	var entries []SharesEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return RequestError{Message: "invalid request body"}
	}

	if len(entries) > 8192 {
		return RequestError{Message: "too many entries"}
	}

	var failures []Failure

	for i, e := range entries {
		if code, msg := c.submitShares(e); code != "" && code != codeDuplicate {
			failures = append(failures, Failure{Index: i, Message: code + ": " + msg})
		}
	}

	if len(failures) > 0 {
		return RequestError{Message: "some entries failed", Failures: failures}
	}

	return nil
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
	if len(e.RandomnessShares) != c.conf.MaxRound {
		return codeBadShares, "expected " + strconv.Itoa(c.conf.MaxRound) + " rounds"
	}

	rounds := make([][]byte, 0, len(e.RandomnessShares))

	for _, s := range e.RandomnessShares {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil || len(b) != ShareSize*q1 {
			return codeBadShares, "expected " + strconv.Itoa(ShareSize*q1) + " bytes per round"
		}

		rounds = append(rounds, b)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if s, ok := c.slots[slot]; ok && s.decided {
		return codeLate, "duty already decided"
	}

	// A leaf signs one duty: refuse shares of another slot at a leaf bound to a slot.
	lk := leafKey{pubkey: pubkey, leaf: want}
	if bound, ok := c.leafSlots[lk]; ok && bound != slot {
		return codeLeafBound, "leaf bound to slot " + strconv.FormatUint(bound, 10)
	}

	dk := dutyKey{pubkey: pubkey, slot: slot}
	if stored, ok := c.shares[dk]; ok {
		for r := range stored {
			if !bytes.Equal(stored[r], rounds[r]) {
				return codeConflict, "different shares stored"
			}
		}

		return codeDuplicate, ""
	}

	c.leafSlots[lk] = slot
	c.shares[dk] = rounds

	return "", ""
}

// CommitShares implements the consensus PQHook: the round-1 shares of the round for this node's COMMIT.
func (c *Component) CommitShares(_ context.Context, duty core.Duty, round int64) ([]*pbv1.QBFTPQRound1, error) {
	if duty.Type != core.DutyAttester || round < 1 || round > int64(c.conf.MaxRound) {
		return nil, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var resp []*pbv1.QBFTPQRound1

	for dk, rounds := range c.shares {
		if dk.slot != duty.Slot {
			continue
		}

		resp = append(resp, &pbv1.QBFTPQRound1{Pubkey: []byte(dk.pubkey), Shares: bytes.Clone(rounds[round-1])})
	}

	slices.SortFunc(resp, func(a, b *pbv1.QBFTPQRound1) int { return bytes.Compare(a.GetPubkey(), b.GetPubkey()) })

	return resp, nil
}

// Decided implements the consensus PQHook: it combines each DV's rho from the round-1 shares of the decided COMMITs.
func (c *Component) Decided(ctx context.Context, duty core.Duty, round int64, commits map[int64][]*pbv1.QBFTPQRound1) {
	if duty.Type != core.DutyAttester {
		return
	}

	leaf, err := c.leaf(duty.Slot)
	if err != nil {
		log.Warn(ctx, "No PQ attestation leaf", err)
		return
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
	defer c.mu.Unlock()

	s := c.slot(duty.Slot)
	if s.decided {
		return
	}

	for pubkey, key := range c.conf.Keys {
		// A DV with no shares here or in the commits does not attest in this slot.
		if _, ok := c.shares[dutyKey{pubkey: pubkey, slot: duty.Slot}]; !ok && !anyShares(bySource, pubkey) {
			continue
		}

		sel := Selection{PubKey: pubkey, Index: key.Index, Leaf: leaf}

		rho, set, err := c.combineRho(key.Key, leaf, pubkey, bySource)
		if err != nil {
			log.Warn(ctx, "No PQ rho from the decided commits", err, z.Any("pubkey", pubkey), z.I64("round", round))
		} else {
			sel.Rho, sel.Decided = &rho, set
		}

		sel.Quorums = c.preference(set, committers)
		s.selections[pubkey] = sel
	}

	// Round >= 1 shares are not needed after the decision.
	for dk := range c.shares {
		if dk.slot == duty.Slot {
			delete(c.shares, dk)
		}
	}

	s.decided = true
	close(s.done)

	c.pruneUnsafe(duty.Slot)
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

// combineRho returns rho of a DV from the first quorum (ascending) whose members all have shares in the decided
// COMMITs and that combines, checked against c_e.
func (c *Component) combineRho(key Key, leaf uint32, pubkey core.PubKey, bySource map[int]map[core.PubKey][]byte) ([ShareSize]byte, uint16, error) {
	err := errors.New("no complete quorum in the decided commits")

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

		rho, cerr := key.CombineRound1(leaf, members, shares)
		if cerr == nil {
			return rho, set, nil
		}

		err = cerr
	}

	return [ShareSize]byte{}, 0, err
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

// DecidedValue is a consensus subscriber: it records the signing root of each DV's decided attestation data.
func (c *Component) DecidedValue(ctx context.Context, duty core.Duty, set core.UnsignedDataSet) error {
	if duty.Type != core.DutyAttester {
		return nil
	}

	// The consensus cancels the instance context on the decision, before the subscribers run.
	ctx = context.WithoutCancel(ctx)
	roots := make(map[core.PubKey][32]byte)

	for pubkey, data := range set {
		if _, ok := c.conf.Keys[pubkey]; !ok {
			continue
		}

		att, ok := data.(core.AttestationData)
		if !ok {
			return errors.New("invalid attestation data")
		}

		root, err := c.conf.SigningRoot(ctx, att.Data)
		if err != nil {
			return err
		}

		roots[pubkey] = root
	}

	c.mu.Lock()
	s := c.slot(duty.Slot)
	for pubkey, root := range roots {
		s.roots[pubkey] = root
	}
	c.mu.Unlock()

	// Peers' partials may have arrived first.
	for pubkey := range roots {
		c.tryCombine(ctx, duty, pubkey)
	}

	return nil
}

// selectionJSON is an entry of the Eth-DV-Selections header.
type selectionJSON struct {
	ValidatorIndex string   `json:"validator_index"`
	Leaf           string   `json:"leaf_index"`
	Rho            *string  `json:"rho"`
	Quorums        []string `json:"quorums"`
}

// SelectionHeader returns the Eth-DV-Selections header of a slot: the JSON array of the selections of the DVs that
// attest in the slot. It waits up to RhoWait for the decision.
func (c *Component) SelectionHeader(ctx context.Context, slot uint64) (string, error) {
	sels, err := c.Selections(ctx, slot)
	if err != nil {
		return "", err
	}

	resp := make([]selectionJSON, 0, len(sels))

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

		resp = append(resp, e)
	}

	b, err := json.Marshal(resp)
	if err != nil {
		return "", errors.Wrap(err, "marshal selections")
	}

	return string(b), nil
}

// Selections returns the selections of the DVs of a slot, sorted by validator index, waiting up to RhoWait for the
// decision.
func (c *Component) Selections(ctx context.Context, slot uint64) ([]Selection, error) {
	c.mu.Lock()
	done := c.slot(slot).done
	c.mu.Unlock()

	select {
	case <-done:
	case <-time.After(c.conf.RhoWait):
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var resp []Selection
	for _, sel := range c.slots[slot].selections {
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

// IsPartialBody returns true if a submit attestations body carries PQ partial signatures.
func IsPartialBody(body []byte) bool {
	var atts []struct {
		Signature string `json:"signature"`
	}

	if err := json.Unmarshal(body, &atts); err != nil || len(atts) == 0 {
		return false
	}

	for _, a := range atts {
		b, err := hex.DecodeString(strings.TrimPrefix(a.Signature, "0x"))
		if err == nil && core.IsPQPartial(b) {
			return true
		}
	}

	return false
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

	if prev, ok := s.partials[pubkey][c.conf.Index]; ok {
		c.mu.Unlock()

		if prevSig, _ := EncodePartial(prev); bytes.Equal(prevSig, sig) {
			return codeDuplicate, ""
		}

		return codeConflict, "another partial stored"
	}

	c.storePartial(s, pubkey, partial)
	c.mu.Unlock()

	set := core.ParSignedDataSet{pubkey: core.ParSignedData{SignedData: core.PQPartial{Root: root, Partial: sig}, ShareIdx: c.conf.Index + 1}}
	if err := c.broadcast(ctx, duty, set); err != nil {
		log.Warn(ctx, "Broadcast PQ partial", err)
	}

	c.tryCombine(ctx, duty, pubkey)

	return "", ""
}

// storePartial stores a partial; the caller holds the lock.
func (c *Component) storePartial(s *slotState, pubkey core.PubKey, p Partial) {
	if s.partials[pubkey] == nil {
		s.partials[pubkey] = make(map[int]Partial)
	}

	s.partials[pubkey][p.Operator] = p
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

		c.mu.Lock()

		s := c.slot(duty.Slot)
		if _, ok := s.partials[pubkey][partial.Operator]; !ok {
			c.storePartial(s, pubkey, partial)
		}

		c.mu.Unlock()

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

	if s.signed[pubkey] || !okSel || sel.Rho == nil || !okRoot {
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

		sig, err := key.Key.CombineRound2(sel.Leaf, root, members, *sel.Rho, shares)
		if err != nil {
			log.Warn(ctx, "PQ combine failed, trying another quorum", err, z.U64("quorum", uint64(set)))
			continue
		}

		if !c.conf.Verify(key.Key.PublicKey(), root, sig[:]) {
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

		signed := Signed{Duty: duty, PubKey: pubkey, Root: root, Leaf: sel.Leaf, Quorum: set, Signature: sig}

		log.Debug(ctx, "PQ attestation signed", z.Any("pubkey", pubkey), z.U64("leaf", uint64(sel.Leaf)), z.U64("quorum", uint64(set)))

		for _, sub := range c.subs {
			sub(ctx, signed)
		}

		return
	}
}
