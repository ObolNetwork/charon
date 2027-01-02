// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatormock

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// PQSigner is a VC's handle on one operator's leanXMSS key share: pqdv.Signer with the `pq` build tag.
type PQSigner interface {
	Index() int
	Round1Share(leaf uint32, quorum []int, context [32]byte) ([pqdv.ShareSize]byte, error)
	Round2Shares(leaf uint32, root [pqdv.RootSize]byte, quorum []int, rho [pqdv.ShareSize]byte) ([]byte, error)
	AddProof(leaf uint32, proof pqdv.CommitmentProof) error
}

// PQKey is a DV of the VC: its validator index, its round-1 key context (the 40-byte group public key) and the share.
type PQKey struct {
	Index   eth2p0.ValidatorIndex
	Context [pqdv.PublicKeySize]byte
	Signer  PQSigner
	// NoPTCRange marks a key without a PTC range: the VC posts and signs no PTC vote for it.
	NoPTCRange bool
}

// PQAttesterConfig configures RunPQAttester.
type PQAttesterConfig struct {
	// URL returns the base URL of charon's PQ validator API; it may change when charon restarts.
	URL func() string
	// Started returns how many times charon has started, if known: a change means a restart, whose process holds
	// none of the shares posted to its predecessor, even at the same URL. Without it, a URL change is taken as one.
	Started func() uint64
	// Duties returns the attester duties of an epoch for the indices, as the VC's beacon node serves them: up to the
	// next epoch, whose attesting set is fixed from the start of the current one.
	Duties func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.AttesterDuty, error)
	// SigningRoot returns the 32-byte signing root of attestation data (DOMAIN_BEACON_ATTESTER).
	SigningRoot func(ctx context.Context, data eth2p0.AttestationData) ([32]byte, error)
	Keys        []PQKey
	Layout      dvlayout.Layout
	Operators   int
	Threshold   int
	// Rounds is K of attester duties: the VC posts shares for QBFT rounds 1..K.
	Rounds        int
	Genesis       time.Time
	SlotDuration  time.Duration
	SlotsPerEpoch uint64
	// AskOffset returns when the VC asks for attestation data after its slot start: the attestation due time
	// (ATTESTATION_DUE_BPS_GLOAS, 2500 bps from gloas, unchanged in Izar), core.SlotOffsetFunc of DutyAttester.
	AskOffset func(slot uint64) time.Duration
	// Deadline returns the duty's usefulness deadline (pqdv.DeadlineFunc): the VC gives up on a slot after it.
	Deadline func(slot uint64) time.Time
	// PostSlot is the slot of the epoch at which the VC posts the next epoch's round-1 shares; 0 is five eighths of
	// the epoch (slot 20 of 32, the devnet-1 profile's post slot), after the next epoch's attesting set is fixed.
	PostSlot uint64
	// Report receives the outcome of every duty of the VC.
	Report func(PQReport)
	// Post receives the outcome of every round-1 post.
	Post func(PQPost)
	// ConsensusVersion returns the fork name of an epoch for Eth-Consensus-Version on submits ("izar" in Izar,
	// eth2wrap.ForkForkSchedule.ConsensusVersion), as an Izar VC sends it; nil sends none, which charon accepts.
	ConsensusVersion func(epoch uint64) string

	// PTCDuties returns the PTC duties of an epoch for the indices; nil runs no PTC votes.
	PTCDuties func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.PTCDuty, error)
	// PTCSigningRoot returns the 32-byte signing root of payload attestation data (DOMAIN_PTC_ATTESTER).
	PTCSigningRoot func(ctx context.Context, data gloas.PayloadAttestationData) ([32]byte, error)
	// PTCRounds is K of PTC duties (pqdv.DefaultPayloadAttestationRounds if 0).
	PTCRounds int
	// PTCAskOffset returns when the VC asks for payload attestation data after its slot start (the payload due time),
	// and PTCDeadline the PTC vote's deadline (pqdv.DeadlineFunc of the PTC duty).
	PTCAskOffset func(slot uint64) time.Duration
	PTCDeadline  func(slot uint64) time.Time
	// StartEpoch and LifetimeEpochs are the keys' first epoch and lifetime: the PTC window leaf of an epoch is the
	// VC's own derivation (dvlayout.Layout.PTCLeaf), and it refuses a selection naming another leaf.
	StartEpoch     uint64
	LifetimeEpochs uint64
}

// PQReport is the outcome of one attestation or PTC duty of a PQ VC. The offsets are from the slot start.
type PQReport struct {
	// PTC marks a payload attestation (PTC vote) duty.
	PTC       bool
	Slot      uint64
	Validator eth2p0.ValidatorIndex
	Leaf      uint32
	// Root is the signing root the VC opened its leaf for (zero if it opened nothing).
	Root [32]byte
	// Served is when attestation_data with the Eth-DV-Selections header was served, Submitted when the partials
	// were accepted.
	Asked, Served, Submitted time.Duration
	// Quorums is the number of quorums signed.
	Quorums int
	Err     error
}

// ErrNoSelection is a PQReport's error for a validator without a selection (no rho after charon's wait): the duty is
// missed, and the VC signed and posted nothing for it.
var ErrNoSelection = errors.New("no selection, duty missed")

// PQPost is the outcome of one round-1 post of a PQ VC.
type PQPost struct {
	Epoch   uint64
	At      time.Time
	Entries int
	Proofs  int
	Err     error
	// Repost marks a post of identical entries to a restarted charon.
	Repost bool
}

// RunPQAttester runs a PQ DV validator client's attester loop until the context is cancelled:
//
//   - at start, it posts the round-1 shares of its remaining duties of the current epoch, and of the next epoch if
//     its post slot has passed;
//   - at the post slot of every epoch, it fetches the next epoch's duties and posts their round-1 shares for rounds
//     1..K to distributed_validator_selections, and gives each commitment proof of the reply to the signer;
//   - when charon restarts (its start count, or without one its URL, changes: the new process holds none of the shares
//     posted to its predecessor), it posts the identical entries of its remaining duties of every epoch it posted
//     again, as a VC does when the middleware's event stream reopens; the shares are deterministic, so this releases
//     nothing new;
//   - for every duty, at the attestation due time it fetches attestation_data with the Eth-DV-Selections header,
//     checks the header's signing root against the body, and, for a validator with a selection (none means no rho:
//     the duty is missed and nothing is signed), runs round 2 for every listed quorum (refetching a missing commitment
//     proof at most pqdv.ProofRefetchMax times by posting the identical entry again) and submits the PQ partials to
//     the attestation pool endpoint.
func RunPQAttester(ctx context.Context, conf PQAttesterConfig) {
	if conf.PostSlot == 0 {
		conf.PostSlot = conf.SlotsPerEpoch * 5 / 8
	}

	if conf.PTCRounds == 0 {
		conf.PTCRounds = pqdv.DefaultPayloadAttestationRounds
	}

	vc := &pqVC{
		conf: conf, keys: make(map[eth2p0.ValidatorIndex]PQKey), duties: make(map[uint64][]*eth2v1.AttesterDuty),
		ptcDuties: make(map[uint64][]*eth2v1.PTCDuty), posted: make(map[uint64]bool),
	}
	for _, k := range conf.Keys {
		vc.keys[k.Index] = k
	}

	slot := vc.currentSlot()
	epoch := slot / conf.SlotsPerEpoch

	vc.post(ctx, epoch, slot)

	if slot%conf.SlotsPerEpoch >= conf.PostSlot {
		vc.post(ctx, epoch+1, slot)
	}

	var wg sync.WaitGroup
	defer wg.Wait()

	url := conf.URL()

	var started uint64
	if conf.Started != nil {
		started = conf.Started()
	}

	for next := slot + 1; ; next++ {
		slot := next

		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(vc.slotStart(slot))):
		}

		if vc.restarted(&url, &started) {
			wg.Go(func() { vc.repost(ctx, slot) })
		}

		if slot%conf.SlotsPerEpoch == conf.PostSlot {
			wg.Go(func() { vc.post(ctx, slot/conf.SlotsPerEpoch+1, slot) })
		}

		wg.Go(func() { vc.attest(ctx, slot) })

		if conf.PTCDuties != nil {
			wg.Go(func() { vc.vote(ctx, slot) })
		}
	}
}

type pqVC struct {
	conf PQAttesterConfig
	keys map[eth2p0.ValidatorIndex]PQKey

	mu        sync.Mutex
	duties    map[uint64][]*eth2v1.AttesterDuty // By epoch.
	ptcDuties map[uint64][]*eth2v1.PTCDuty      // By epoch.
	posted    map[uint64]bool
}

// epochPTCDuties returns the VC's PTC duties of an epoch, fetched once; none without PTCDuties.
func (vc *pqVC) epochPTCDuties(ctx context.Context, epoch uint64) ([]*eth2v1.PTCDuty, error) {
	if vc.conf.PTCDuties == nil {
		return nil, nil
	}

	vc.mu.Lock()
	duties, ok := vc.ptcDuties[epoch]
	vc.mu.Unlock()

	if ok {
		return duties, nil
	}

	duties, err := vc.conf.PTCDuties(ctx, eth2p0.Epoch(epoch), vc.indices())
	if err != nil {
		return nil, err
	}

	vc.mu.Lock()
	defer vc.mu.Unlock()

	vc.ptcDuties[epoch] = duties
	delete(vc.ptcDuties, epoch-3)

	return duties, nil
}

// leaf returns the VC's own leaf of a duty: the attestation leaf of its epoch, or the PTC window leaf.
func (vc *pqVC) leaf(ptc bool, slot uint64) (uint32, error) {
	epoch := slot / vc.conf.SlotsPerEpoch
	if ptc {
		return vc.conf.Layout.PTCLeaf(epoch, vc.conf.StartEpoch, vc.conf.LifetimeEpochs)
	}

	return vc.conf.Layout.AttestationLeaf(epoch)
}

// entries returns the round-1 entries of the VC's attester and PTC duties of an epoch after the slot from (at or after
// it if inclusive). A key without a PTC range gets no PTC entry.
func (vc *pqVC) entries(ctx context.Context, epoch, from uint64, inclusive bool) ([]pqdv.SharesEntry, error) {
	after := func(slot uint64) bool { return slot > from || (inclusive && slot == from) }

	duties, err := vc.epochDuties(ctx, epoch)
	if err != nil {
		return nil, err
	}

	var resp []pqdv.SharesEntry

	for _, duty := range duties {
		key, ok := vc.keys[duty.ValidatorIndex]
		if !ok || !after(uint64(duty.Slot)) {
			continue
		}

		e, err := vc.entry(key, false, uint64(duty.Slot))
		if err != nil {
			return nil, err
		}

		resp = append(resp, e)
	}

	ptcs, err := vc.epochPTCDuties(ctx, epoch)
	if err != nil {
		return nil, err
	}

	for _, duty := range ptcs {
		key, ok := vc.keys[duty.ValidatorIndex]
		if !ok || key.NoPTCRange || !after(uint64(duty.Slot)) {
			continue
		}

		e, err := vc.entry(key, true, uint64(duty.Slot))
		if err != nil {
			return nil, err
		}

		resp = append(resp, e)
	}

	return resp, nil
}

func (vc *pqVC) slotStart(slot uint64) time.Time {
	return vc.conf.Genesis.Add(time.Duration(slot) * vc.conf.SlotDuration)
}

func (vc *pqVC) currentSlot() uint64 {
	if time.Now().Before(vc.conf.Genesis) {
		return 0
	}

	return uint64(time.Since(vc.conf.Genesis) / vc.conf.SlotDuration)
}

func (vc *pqVC) indices() []eth2p0.ValidatorIndex {
	var resp []eth2p0.ValidatorIndex
	for idx := range vc.keys {
		resp = append(resp, idx)
	}

	slices.Sort(resp)

	return resp
}

// epochDuties returns the VC's duties of an epoch, fetched once.
func (vc *pqVC) epochDuties(ctx context.Context, epoch uint64) ([]*eth2v1.AttesterDuty, error) {
	vc.mu.Lock()
	duties, ok := vc.duties[epoch]
	vc.mu.Unlock()

	if ok {
		return duties, nil
	}

	duties, err := vc.conf.Duties(ctx, eth2p0.Epoch(epoch), vc.indices())
	if err != nil {
		return nil, err
	}

	vc.mu.Lock()
	defer vc.mu.Unlock()

	vc.duties[epoch] = duties
	delete(vc.duties, epoch-3)

	return duties, nil
}

// entry returns the round-1 shares entry of a duty: QBFT rounds 1..K, round r at index r-1. It is deterministic, so a
// repeat is identical (the proof refetch).
func (vc *pqVC) entry(key PQKey, ptc bool, slot uint64) (pqdv.SharesEntry, error) {
	leaf, err := vc.leaf(ptc, slot)
	if err != nil {
		return pqdv.SharesEntry{}, err
	}

	duty, code, rounds := "ATTESTATION", pqdv.DutyAttestation, vc.conf.Rounds
	if ptc {
		duty, code, rounds = "PAYLOAD_ATTESTATION", pqdv.DutyPayloadAttestation, vc.conf.PTCRounds
	}

	e := pqdv.SharesEntry{
		ValidatorIndex: strconv.FormatUint(uint64(key.Index), 10),
		Duty:           duty,
		Slot:           strconv.FormatUint(slot, 10),
		LeafIndex:      strconv.FormatUint(uint64(leaf), 10),
	}

	for r := 1; r <= rounds; r++ {
		mask := pqdv.Round1Context(key.Context, code, slot, uint32(r))

		var b []byte

		for _, set := range pqdv.Quorums(vc.conf.Operators, vc.conf.Threshold, key.Signer.Index()) {
			share, err := key.Signer.Round1Share(leaf, pqdv.Members(set), mask)
			if err != nil {
				return pqdv.SharesEntry{}, err
			}

			b = append(b, share[:]...)
		}

		e.RandomnessShares = append(e.RandomnessShares, "0x"+hex.EncodeToString(b))
	}

	return e, nil
}

// post posts the round-1 shares of the VC's duties of an epoch after the slot now, once per epoch.
func (vc *pqVC) post(ctx context.Context, epoch, now uint64) {
	vc.mu.Lock()
	done := vc.posted[epoch]
	vc.posted[epoch] = true
	vc.mu.Unlock()

	if done {
		return
	}

	report := PQPost{Epoch: epoch, At: time.Now()}

	defer func() {
		if vc.conf.Post != nil {
			vc.conf.Post(report)
		}
	}()

	entries, err := vc.entries(ctx, epoch, now, false)
	if err != nil {
		report.Err = err
		return
	}

	report.Entries = len(entries)
	if len(entries) == 0 {
		return
	}

	report.Proofs, report.Err = vc.postShares(ctx, entries)
}

// restarted reports whether charon restarted since the last call: its start count changed (or, without one, its URL).
func (vc *pqVC) restarted(url *string, started *uint64) bool {
	if vc.conf.Started != nil {
		now := vc.conf.Started()
		if now == *started {
			return false
		}

		*started = now

		return true
	}

	now := vc.conf.URL()
	if now == *url {
		return false
	}

	*url = now

	return true
}

// repost posts the identical entries of the VC's remaining duties (from the slot now) of the epochs it already
// posted, the current and the next, to a restarted charon. Its outcome is a PQPost like any other; charon refuses an
// entry past its cutoff.
func (vc *pqVC) repost(ctx context.Context, now uint64) {
	current := now / vc.conf.SlotsPerEpoch

	for _, epoch := range []uint64{current, current + 1} {
		vc.mu.Lock()
		posted := vc.posted[epoch]
		vc.mu.Unlock()

		if !posted {
			continue
		}

		report := PQPost{Epoch: epoch, At: time.Now(), Repost: true}

		entries, err := vc.entries(ctx, epoch, now, true)
		if err != nil {
			report.Err = err
		} else {
			report.Entries = len(entries)
			if len(entries) > 0 {
				report.Proofs, report.Err = vc.postShares(ctx, entries)
			}
		}

		if vc.conf.Post != nil {
			vc.conf.Post(report)
		}
	}
}

// postShares posts entries and gives the signer the commitment proof of each result that matches the entry at its
// position. It returns the proofs added.
func (vc *pqVC) postShares(ctx context.Context, entries []pqdv.SharesEntry) (int, error) {
	body, err := json.Marshal(entries)
	if err != nil {
		return 0, errors.Wrap(err, "marshal entries")
	}

	status, resp, _, err := vc.do(ctx, http.MethodPost, "/eth/v1/validator/distributed_validator_selections", body)
	if err != nil {
		return 0, err
	}

	if status != http.StatusOK && status != http.StatusBadRequest {
		return 0, errors.New("selections post failed", z.Int("status", status), z.Str("body", string(resp)))
	}

	var reply struct {
		Data []pqdv.SharesResult `json:"data"`
	}

	if err := json.Unmarshal(resp, &reply); err != nil || len(reply.Data) != len(entries) {
		return 0, errors.New("malformed selections reply", z.Str("body", string(resp)))
	}

	var proofs int

	for i, res := range reply.Data {
		if res.ValidatorIndex != entries[i].ValidatorIndex || res.LeafIndex != entries[i].LeafIndex {
			continue
		}

		proof, ok, err := res.CommitmentProof()
		if err != nil || !ok {
			continue
		}

		idx, _ := strconv.ParseUint(res.ValidatorIndex, 10, 64)
		leaf, _ := strconv.ParseUint(res.LeafIndex, 10, 32)

		// A refused proof (unsolicited, or already held) is ignored; round 2 refetches a missing one.
		if err := vc.keys[eth2p0.ValidatorIndex(idx)].Signer.AddProof(uint32(leaf), proof); err == nil {
			proofs++
		}
	}

	if status == http.StatusBadRequest {
		return proofs, errors.New("some selections entries failed", z.Str("body", string(resp)))
	}

	return proofs, nil
}

// headerSelection is an entry of the Eth-DV-Selections header.
type headerSelection struct {
	ValidatorIndex string   `json:"validator_index"`
	Leaf           string   `json:"leaf_index"`
	Rho            *string  `json:"rho"`
	Quorums        []string `json:"quorums"`
}

// attestationData fetches the attestation data of a slot and its selections by validator index, after checking the
// header's signing root against the body.
func (vc *pqVC) attestationData(ctx context.Context, slot uint64) (eth2p0.AttestationData, [32]byte, map[string]headerSelection, error) {
	status, body, header, err := vc.do(ctx, http.MethodGet, fmt.Sprintf("/eth/v1/validator/attestation_data?slot=%d&committee_index=0", slot), nil)
	if err != nil {
		return eth2p0.AttestationData{}, [32]byte{}, nil, err
	}

	if status != http.StatusOK {
		return eth2p0.AttestationData{}, [32]byte{}, nil, errors.New("attestation data failed", z.Int("status", status), z.Str("body", string(body)))
	}

	var resp struct {
		Data eth2p0.AttestationData `json:"data"`
	}

	if err := json.Unmarshal(body, &resp); err != nil {
		return eth2p0.AttestationData{}, [32]byte{}, nil, errors.Wrap(err, "unmarshal attestation data")
	}

	var sels struct {
		SigningRoot string            `json:"signing_root"`
		Selections  []headerSelection `json:"selections"`
	}

	if err := json.Unmarshal([]byte(header.Get(pqdv.HeaderSelections)), &sels); err != nil {
		return eth2p0.AttestationData{}, [32]byte{}, nil, errors.Wrap(err, "unmarshal selections header")
	}

	root, err := vc.conf.SigningRoot(ctx, resp.Data)
	if err != nil {
		return eth2p0.AttestationData{}, [32]byte{}, nil, err
	}

	// The VC refuses the whole header if its signing root is not the body's.
	padded := pqdv.PadRoot(root)
	if sels.SigningRoot != "0x"+hex.EncodeToString(padded[:]) {
		return eth2p0.AttestationData{}, [32]byte{}, nil, errors.New("selections header for another signing root")
	}

	byIndex := make(map[string]headerSelection)
	for _, s := range sels.Selections {
		byIndex[s.ValidatorIndex] = s
	}

	return resp.Data, root, byIndex, nil
}

// attest runs the VC's attestations of a slot.
func (vc *pqVC) attest(ctx context.Context, slot uint64) {
	duties, err := vc.epochDuties(ctx, slot/vc.conf.SlotsPerEpoch)
	if err != nil {
		vc.report(PQReport{Slot: slot, Err: err})
		return
	}

	var mine []*eth2v1.AttesterDuty

	for _, d := range duties {
		if uint64(d.Slot) == slot {
			if _, ok := vc.keys[d.ValidatorIndex]; ok {
				mine = append(mine, d)
			}
		}
	}

	if len(mine) == 0 {
		return
	}

	start := vc.slotStart(slot)

	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Until(start.Add(vc.conf.AskOffset(slot)))):
	}

	ctx, cancel := context.WithDeadline(ctx, vc.conf.Deadline(slot))
	defer cancel()

	asked := time.Since(start)

	data, root, sels, err := vc.attestationData(ctx, slot)
	if err != nil {
		for _, d := range mine {
			vc.report(PQReport{Slot: slot, Validator: d.ValidatorIndex, Asked: asked, Err: err})
		}

		return
	}

	served := time.Since(start)

	var (
		reports []PQReport
		body    []string
	)

	for _, d := range mine {
		r := PQReport{Slot: slot, Validator: d.ValidatorIndex, Asked: asked, Served: served}

		sigs, err := vc.sign(ctx, &r, root, sels)
		if err != nil {
			r.Err = err
			vc.report(r)

			continue
		}

		dataJSON, err := json.Marshal(&data)
		if err != nil {
			r.Err = err
			vc.report(r)

			continue
		}

		for _, sig := range sigs {
			body = append(body, fmt.Sprintf(`{"committee_index":"%d","attester_index":"%d","data":%s,"signature":"0x%s"}`,
				d.CommitteeIndex, d.ValidatorIndex, dataJSON, hex.EncodeToString(sig)))
		}

		reports = append(reports, r)
	}

	if len(body) == 0 {
		return
	}

	status, resp, _, err := vc.do(ctx, http.MethodPost, "/eth/v2/beacon/pool/attestations", []byte("["+strings.Join(body, ",")+"]"))
	if err == nil && status != http.StatusOK {
		err = errors.New("submit attestations failed", z.Int("status", status), z.Str("body", string(resp)))
	}

	submitted := time.Since(start)

	for _, r := range reports {
		r.Submitted, r.Err = submitted, err
		vc.report(r)
	}
}

// vote runs the VC's PTC votes of a slot: at the payload due time it fetches payload_attestation_data with the
// Eth-DV-Selections header, checks the header's signing root against the body, signs round 2 for the listed quorums
// of each of its PTC members with a selection, and submits the PQ partials to the payload attestation pool.
func (vc *pqVC) vote(ctx context.Context, slot uint64) {
	duties, err := vc.epochPTCDuties(ctx, slot/vc.conf.SlotsPerEpoch)
	if err != nil {
		vc.report(PQReport{PTC: true, Slot: slot, Err: err})
		return
	}

	var mine []*eth2v1.PTCDuty

	for _, d := range duties {
		if key, ok := vc.keys[d.ValidatorIndex]; ok && uint64(d.Slot) == slot && !key.NoPTCRange {
			mine = append(mine, d)
		}
	}

	if len(mine) == 0 {
		return
	}

	start := vc.slotStart(slot)

	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Until(start.Add(vc.conf.PTCAskOffset(slot)))):
	}

	ctx, cancel := context.WithDeadline(ctx, vc.conf.PTCDeadline(slot))
	defer cancel()

	asked := time.Since(start)

	data, root, sels, err := vc.payloadAttestationData(ctx, slot)
	if err != nil {
		for _, d := range mine {
			vc.report(PQReport{PTC: true, Slot: slot, Validator: d.ValidatorIndex, Asked: asked, Err: err})
		}

		return
	}

	served := time.Since(start)

	dataJSON, err := json.Marshal(&data)
	if err != nil {
		vc.report(PQReport{PTC: true, Slot: slot, Err: err})
		return
	}

	var (
		reports []PQReport
		body    []string
	)

	for _, d := range mine {
		r := PQReport{PTC: true, Slot: slot, Validator: d.ValidatorIndex, Asked: asked, Served: served}

		sigs, err := vc.sign(ctx, &r, root, sels)
		if err != nil {
			r.Err = err
			vc.report(r)

			continue
		}

		for _, sig := range sigs {
			body = append(body, fmt.Sprintf(`{"validator_index":"%d","data":%s,"signature":"0x%s"}`,
				d.ValidatorIndex, dataJSON, hex.EncodeToString(sig)))
		}

		reports = append(reports, r)
	}

	if len(body) == 0 {
		return
	}

	status, resp, _, err := vc.do(ctx, http.MethodPost, "/eth/v1/beacon/pool/payload_attestations", []byte("["+strings.Join(body, ",")+"]"))
	if err == nil && status != http.StatusOK {
		err = errors.New("submit payload attestations failed", z.Int("status", status), z.Str("body", string(resp)))
	}

	submitted := time.Since(start)

	for _, r := range reports {
		r.Submitted, r.Err = submitted, err
		vc.report(r)
	}
}

// payloadAttestationData fetches the payload attestation data of a slot and its selections by validator index, after
// checking the header's signing root against the body.
func (vc *pqVC) payloadAttestationData(ctx context.Context, slot uint64) (gloas.PayloadAttestationData, [32]byte, map[string]headerSelection, error) {
	status, body, header, err := vc.do(ctx, http.MethodGet, fmt.Sprintf("/eth/v1/validator/payload_attestation_data?slot=%d", slot), nil)
	if err != nil {
		return gloas.PayloadAttestationData{}, [32]byte{}, nil, err
	}

	if status != http.StatusOK {
		return gloas.PayloadAttestationData{}, [32]byte{}, nil, errors.New("payload attestation data failed", z.Int("status", status), z.Str("body", string(body)))
	}

	var resp struct {
		Data gloas.PayloadAttestationData `json:"data"`
	}

	if err := json.Unmarshal(body, &resp); err != nil {
		return gloas.PayloadAttestationData{}, [32]byte{}, nil, errors.Wrap(err, "unmarshal payload attestation data")
	}

	var sels struct {
		SigningRoot string            `json:"signing_root"`
		Selections  []headerSelection `json:"selections"`
	}

	if err := json.Unmarshal([]byte(header.Get(pqdv.HeaderSelections)), &sels); err != nil {
		return gloas.PayloadAttestationData{}, [32]byte{}, nil, errors.Wrap(err, "unmarshal selections header")
	}

	root, err := vc.conf.PTCSigningRoot(ctx, resp.Data)
	if err != nil {
		return gloas.PayloadAttestationData{}, [32]byte{}, nil, err
	}

	padded := pqdv.PadRoot(root)
	if sels.SigningRoot != "0x"+hex.EncodeToString(padded[:]) {
		return gloas.PayloadAttestationData{}, [32]byte{}, nil, errors.New("selections header for another signing root")
	}

	byIndex := make(map[string]headerSelection)
	for _, s := range sels.Selections {
		byIndex[s.ValidatorIndex] = s
	}

	return resp.Data, root, byIndex, nil
}

// sign returns the PQ partials of a validator's attestation: round 2 for every listed quorum, as many quorums per
// partial as fit, in the header's order.
func (vc *pqVC) sign(ctx context.Context, r *PQReport, root [32]byte, sels map[string]headerSelection) ([][]byte, error) {
	key := vc.keys[r.Validator]
	idx := strconv.FormatUint(uint64(r.Validator), 10)

	// No selection, or one without rho: the duty is missed, and nothing is signed or posted.
	sel, ok := sels[idx]
	if !ok || sel.Rho == nil {
		return nil, ErrNoSelection
	}

	leaf, err := strconv.ParseUint(sel.Leaf, 10, 32)
	if err != nil {
		return nil, errors.Wrap(err, "parse leaf")
	}

	// The VC derives the leaf itself and refuses any other (flow spec §6.1), for attestations and PTC votes alike.
	if want, err := vc.leaf(r.PTC, r.Slot); err != nil || want != uint32(leaf) {
		return nil, errors.New("selection for another leaf")
	}

	rhoBytes, err := hex.DecodeString(strings.TrimPrefix(*sel.Rho, "0x"))
	if err != nil || len(rhoBytes) != pqdv.ShareSize {
		return nil, errors.New("malformed rho")
	}

	r.Leaf = uint32(leaf)

	var (
		resp [][]byte
		p    = pqdv.Partial{Operator: key.Signer.Index(), Leaf: uint32(leaf)}
	)

	flush := func() error {
		if len(p.Blocks) == 0 {
			return nil
		}

		b, err := pqdv.EncodePartial(p)
		if err != nil {
			return err
		}

		resp = append(resp, b)
		p.Blocks = nil

		return nil
	}

	for _, q := range sel.Quorums {
		set, err := strconv.ParseUint(q, 10, 16)
		if err != nil {
			return nil, errors.Wrap(err, "parse quorum")
		}

		if !slices.Contains(pqdv.Members(uint16(set)), key.Signer.Index()) {
			continue
		}

		out, err := vc.round2(ctx, key, r.PTC, r.Slot, uint32(leaf), root, uint16(set), [pqdv.ShareSize]byte(rhoBytes))
		if err != nil {
			return nil, err
		}

		r.Root = root
		r.Quorums++

		p.Chains = len(out) / pqdv.ShareSize
		if len(p.Blocks) == pqdv.PartialCapacity(p.Chains) {
			if err := flush(); err != nil {
				return nil, err
			}
		}

		p.Blocks = append(p.Blocks, pqdv.QuorumBlock{Quorum: uint16(set), Shares: out})
	}

	if err := flush(); err != nil {
		return nil, err
	}

	if len(resp) == 0 {
		return nil, errors.New("no quorum to sign")
	}

	return resp, nil
}

// round2 returns the round-2 output of a quorum. Without a verified commitment it refetches the proof by posting the
// duty's entry again, identical, at most pqdv.ProofRefetchMax times.
func (vc *pqVC) round2(ctx context.Context, key PQKey, ptc bool, slot uint64, leaf uint32, root [32]byte, set uint16, rho [pqdv.ShareSize]byte) ([]byte, error) {
	for n := 0; ; n++ {
		out, err := key.Signer.Round2Shares(leaf, pqdv.PadRoot(root), pqdv.Members(set), rho)
		if !errors.Is(err, pqdv.ErrNoCommitment) || n >= pqdv.ProofRefetchMax {
			return out, err
		}

		e, err := vc.entry(key, ptc, slot)
		if err != nil {
			return nil, err
		}

		_, _ = vc.postShares(ctx, []pqdv.SharesEntry{e})
	}
}

func (vc *pqVC) report(r PQReport) {
	if vc.conf.Report != nil {
		vc.conf.Report(r)
	}
}

// do sends a request to charon's PQ validator API and returns the status, body and headers.
func (vc *pqVC) do(ctx context.Context, method, path string, body []byte) (int, []byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, vc.conf.URL()+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errors.Wrap(err, "new request")
	}

	if body != nil {
		req.Header.Set("Content-Type", "application/json")

		if vc.conf.ConsensusVersion != nil {
			epoch := uint64(time.Since(vc.conf.Genesis)/vc.conf.SlotDuration) / vc.conf.SlotsPerEpoch
			req.Header.Set("Eth-Consensus-Version", vc.conf.ConsensusVersion(epoch))
		}
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, nil, errors.Wrap(err, "request", z.Str("path", path))
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, errors.Wrap(err, "read response")
	}

	return resp.StatusCode, b, resp.Header, nil
}
