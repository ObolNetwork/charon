// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package scheduler

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	apiv1izar "github.com/attestantio/go-eth2-client/api/v1/izar"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
)

// leanXMSS holds the cluster's leanXMSS validators (a v2 lock) and its view of their attester duties. From the Izar
// fork their duties come from the beacon node's Izar routes, keyed by XMSS key, and only attestations are scheduled.
// The view is cached per epoch, so the duties the scheduler triggers and the duties the validator API serves to the
// VC are the same: one view. An epoch is cached only once its attesting set is fixed: E + 1's from the start of E.
type leanXMSS struct {
	keys    []izar.XMSSPubKey
	cluster map[izar.XMSSPubKey]bool

	// current is the epoch of the last slot the scheduler ticked; until the first tick, nothing is cached.
	current atomic.Uint64
	ticked  atomic.Bool

	// ptcKeys are the cluster's keys that carry a PTC range (SetLeanXMSSPTCKeys): only they get PTC duties. A key
	// without one (a mainnet-class key) skips its PTC seats, with no consensus instance for them.
	ptcKeys map[izar.XMSSPubKey]bool

	mu         sync.Mutex
	duties     map[eth2p0.Epoch]*eth2api.Response[[]*apiv1izar.AttesterDuty]
	ptcDuties  map[eth2p0.Epoch]*eth2api.Response[[]*apiv1izar.PTCDuty]
	byKey      map[izar.XMSSPubKey]eth2p0.ValidatorIndex // The cluster's validator indices at the last resolution.
	ptcSkipped eth2p0.Epoch                              // The last epoch whose PTC seats of keys without a range were logged.
	prefetched eth2p0.Epoch                              // The next epoch fetched ahead, once per epoch.
	known      int                                       // The number of the cluster's validators the beacon node knew at the last resolution.

	// indexSubs receive the validator indices of the cluster's validators at each resolution.
	indexSubs []func(map[core.PubKey]eth2p0.ValidatorIndex)
}

// fixed returns whether the epoch's attesting set is fixed: it is at most one epoch ahead of the current one.
func (l *leanXMSS) fixed(epoch eth2p0.Epoch) bool {
	return l.ticked.Load() && uint64(epoch) <= l.current.Load()+1
}

// tick records the epoch of the slot the scheduler is at.
func (l *leanXMSS) tick(epoch uint64) {
	l.current.Store(epoch)
	l.ticked.Store(true)
}

// forget drops the cached duties of the epochs after epoch, after a chain reorg.
func (l *leanXMSS) forget(epoch eth2p0.Epoch) {
	l.mu.Lock()
	defer l.mu.Unlock()

	for e := range l.duties {
		if e > epoch {
			delete(l.duties, e)
		}
	}

	for e := range l.ptcDuties {
		if e > epoch {
			delete(l.ptcDuties, e)
		}
	}

	l.prefetched = 0
}

// SetLeanXMSSKeys gives the scheduler the cluster's leanXMSS validators. Call it before Run. From the Izar fork the
// scheduler resolves and triggers only their attester duties.
func (s *Scheduler) SetLeanXMSSKeys(keys []izar.XMSSPubKey) {
	cluster := make(map[izar.XMSSPubKey]bool, len(keys))
	for _, k := range keys {
		cluster[k] = true
	}

	s.lean = &leanXMSS{
		keys:      slices.Clone(keys),
		cluster:   cluster,
		ptcKeys:   make(map[izar.XMSSPubKey]bool),
		duties:    make(map[eth2p0.Epoch]*eth2api.Response[[]*apiv1izar.AttesterDuty]),
		ptcDuties: make(map[eth2p0.Epoch]*eth2api.Response[[]*apiv1izar.PTCDuty]),
		byKey:     make(map[izar.XMSSPubKey]eth2p0.ValidatorIndex),
	}
}

// SetLeanXMSSPTCKeys sets the cluster's leanXMSS keys that carry a PTC range: only their PTC seats become payload
// attestation duties. Call it after SetLeanXMSSKeys, before Run; without it no key has PTC duties.
func (s *Scheduler) SetLeanXMSSPTCKeys(keys []izar.XMSSPubKey) {
	for _, k := range keys {
		if s.lean.cluster[k] {
			s.lean.ptcKeys[k] = true
		}
	}
}

// SubscribeLeanXMSSIndices subscribes to the validator indices of the cluster's leanXMSS validators that the beacon
// node knows. The scheduler resolves them with each epoch's duties, as it does for BLS validators, so a validator that
// becomes known later (a new deposit) gets duties without a restart. Call it before Run.
func (s *Scheduler) SubscribeLeanXMSSIndices(fn func(map[core.PubKey]eth2p0.ValidatorIndex)) {
	s.lean.indexSubs = append(s.lean.indexSubs, fn)
}

// leanActive returns whether the epoch's duties are the cluster's leanXMSS duties.
func (s *Scheduler) leanActive(epoch uint64) bool {
	return s.lean != nil && s.forkSchedule().Active(eth2wrap.Izar, eth2p0.Epoch(epoch))
}

// LeanXMSSAttesterDuties returns the attester duties of the cluster's leanXMSS validators in an epoch, with the
// response's dependent root, from the scheduler's view: fetched once per epoch and kept. An orbit epoch's attesting
// set is fixed from the start of the epoch before it, so the duties of E and E + 1 are final when E starts. An epoch
// further ahead, or an answer that resolved none of the cluster's keys (a lagging head), is returned but not kept.
func (s *Scheduler) LeanXMSSAttesterDuties(ctx context.Context, epoch eth2p0.Epoch) (*eth2api.Response[[]*apiv1izar.AttesterDuty], error) {
	if s.lean == nil {
		return nil, errors.New("no leanXMSS validators")
	}

	s.lean.mu.Lock()
	cached, ok := s.lean.duties[epoch]
	s.lean.mu.Unlock()

	if ok {
		return cached, nil
	}

	vals, err := s.eth2Cl.IzarValidators(ctx, &eth2api.IzarValidatorsOpts{State: "head", PubKeys: s.lean.keys})
	if err != nil {
		return nil, errors.Wrap(err, "resolve leanXMSS validators")
	}

	indices := make([]eth2p0.ValidatorIndex, 0, len(vals.Data))
	byKey := make(map[core.PubKey]eth2p0.ValidatorIndex, len(vals.Data))
	byXMSS := make(map[izar.XMSSPubKey]eth2p0.ValidatorIndex, len(vals.Data))

	for index, v := range vals.Data {
		if v != nil && v.Validator != nil && s.lean.cluster[v.Validator.PublicKey] {
			indices = append(indices, index)
			byKey[core.PubKeyFromXMSS(v.Validator.PublicKey)] = index
			byXMSS[v.Validator.PublicKey] = index
		}
	}

	if len(byXMSS) > 0 {
		s.lean.mu.Lock()
		s.lean.byKey = byXMSS
		s.lean.mu.Unlock()
	}

	slices.Sort(indices)
	s.publishLeanXMSSIndices(ctx, byKey)

	resp := &eth2api.Response[[]*apiv1izar.AttesterDuty]{Data: []*apiv1izar.AttesterDuty{}, Metadata: map[string]any{}}

	if len(indices) > 0 {
		resp, err = s.eth2Cl.IzarAttesterDuties(ctx, &eth2api.AttesterDutiesOpts{Epoch: epoch, Indices: indices})
		if err != nil {
			return nil, errors.Wrap(err, "fetch leanXMSS attester duties")
		}

		resp.Data = slices.DeleteFunc(slices.Clone(resp.Data), func(d *apiv1izar.AttesterDuty) bool {
			return d == nil || !s.lean.cluster[d.PubKey]
		})
	}

	if !s.lean.fixed(epoch) || len(indices) == 0 {
		return resp, nil
	}

	s.lean.mu.Lock()
	defer s.lean.mu.Unlock()

	if cached, ok := s.lean.duties[epoch]; ok {
		return cached, nil // Another caller resolved it first: keep one view.
	}

	s.lean.duties[epoch] = resp

	for e := range s.lean.duties {
		if e+trimEpochOffset < epoch {
			delete(s.lean.duties, e)
		}
	}

	return resp, nil
}

// publishLeanXMSSIndices gives the subscribers the validator indices the beacon node knows, and logs when the number of
// known validators changes.
// LeanXMSSPTCDuties returns the PTC duties of the cluster's leanXMSS keys with a PTC range in an epoch, from the
// validator indices of the last attester duty resolution (LeanXMSSAttesterDuties resolves them first), cached like
// attester duties once the epoch's committees are fixed. The validator API serves this view.
func (s *Scheduler) LeanXMSSPTCDuties(ctx context.Context, epoch eth2p0.Epoch) (*eth2api.Response[[]*apiv1izar.PTCDuty], error) {
	if s.lean == nil {
		return nil, errors.New("no leanXMSS validators")
	}

	s.lean.mu.Lock()
	cached, ok := s.lean.ptcDuties[epoch]

	var indices []eth2p0.ValidatorIndex

	for key, index := range s.lean.byKey {
		if s.lean.ptcKeys[key] {
			indices = append(indices, index)
		}
	}
	s.lean.mu.Unlock()

	if ok {
		return cached, nil
	}

	resp := &eth2api.Response[[]*apiv1izar.PTCDuty]{Data: []*apiv1izar.PTCDuty{}, Metadata: map[string]any{}}
	if len(indices) == 0 {
		return resp, nil
	}

	slices.Sort(indices)

	resp, err := s.eth2Cl.IzarPTCDuties(ctx, &eth2api.PTCDutiesOpts{Epoch: epoch, Indices: indices})
	if err != nil {
		return nil, errors.Wrap(err, "fetch leanXMSS PTC duties")
	}

	resp.Data = slices.DeleteFunc(slices.Clone(resp.Data), func(d *apiv1izar.PTCDuty) bool {
		return d == nil || !s.lean.ptcKeys[d.PubKey]
	})

	if !s.lean.fixed(epoch) {
		return resp, nil
	}

	s.lean.mu.Lock()
	defer s.lean.mu.Unlock()

	if cached, ok := s.lean.ptcDuties[epoch]; ok {
		return cached, nil
	}

	s.lean.ptcDuties[epoch] = resp

	for e := range s.lean.ptcDuties {
		if e+trimEpochOffset < epoch {
			delete(s.lean.ptcDuties, e)
		}
	}

	return resp, nil
}

// resolveLeanXMSSPTCDuties sets the payload attestation duties of the cluster's keys with a PTC range for the epoch
// of the slot. A key without one has none, logged once per epoch.
func (s *Scheduler) resolveLeanXMSSPTCDuties(ctx context.Context, slot core.Slot) error {
	epoch := eth2p0.Epoch(slot.Epoch())

	s.lean.mu.Lock()
	without := len(s.lean.cluster) - len(s.lean.ptcKeys)

	logSkip := without > 0 && s.lean.ptcSkipped != epoch+1
	if logSkip {
		s.lean.ptcSkipped = epoch + 1 // +1: epoch 0 logs too.
	}
	s.lean.mu.Unlock()

	if logSkip {
		log.Info(ctx, "leanXMSS keys without a PTC range skip their PTC seats", z.Int("keys", without), z.U64("epoch", uint64(epoch)))
		ptcSkipped.Add(float64(without))
	}

	resp, err := s.LeanXMSSPTCDuties(ctx, epoch)
	if err != nil {
		return err
	}

	var resolved []string

	for _, d := range resp.Data {
		if d.Slot < eth2p0.Slot(slot.Slot) {
			continue // Skip duties of earlier slots in the first epoch.
		}

		def := core.NewPTCDefinition(&eth2v1.PTCDuty{PubKey: d.PubKey.Padded(), Slot: d.Slot, ValidatorIndex: d.ValidatorIndex})

		pubkey := core.PubKeyFromXMSS(d.PubKey)
		if s.setDutyDefinition(core.NewPayloadAttestationDuty(uint64(d.Slot)), slot.Epoch(), pubkey, def) {
			resolved = append(resolved, pubkey.String())
		}
	}

	logResolvedDuties(ctx, "Resolved leanXMSS PTC duties", slot.Epoch(), resolved)

	return nil
}

func (s *Scheduler) publishLeanXMSSIndices(ctx context.Context, byKey map[core.PubKey]eth2p0.ValidatorIndex) {
	if len(byKey) == 0 {
		return // A lagging head: keep the indices known so far.
	}

	s.lean.mu.Lock()
	changed := len(byKey) != s.lean.known
	s.lean.known = len(byKey)
	s.lean.mu.Unlock()

	if changed {
		log.Info(ctx, "Resolved leanXMSS validators", z.Int("known", len(byKey)), z.Int("validators", len(s.lean.keys)))
	}

	for _, fn := range s.lean.indexSubs {
		fn(byKey)
	}
}

// resolveLeanXMSSDuties resolves the attester duties of the cluster's leanXMSS validators for the slot's epoch.
// There are no aggregation, proposal, sync committee or PTC duties: the milestone is attestation-only. The fork epoch
// and the one after are drawn at the fork, so their duties are known just in time, or their first slots are skipped.
func (s *Scheduler) resolveLeanXMSSDuties(ctx context.Context, slot core.Slot) error {
	epoch := eth2p0.Epoch(slot.Epoch())

	resp, err := s.LeanXMSSAttesterDuties(ctx, epoch)
	if err != nil {
		return err
	}

	var resolved []string

	for _, d := range resp.Data {
		if d.Slot < eth2p0.Slot(slot.Slot) {
			continue // Skip duties of earlier slots in the first epoch.
		}

		def := core.NewAttesterDefinition(&eth2v1.AttesterDuty{
			Slot:                    d.Slot,
			ValidatorIndex:          d.ValidatorIndex,
			CommitteeIndex:          d.CommitteeIndex,
			CommitteeLength:         d.CommitteeLength,
			CommitteesAtSlot:        d.CommitteesAtSlot,
			ValidatorCommitteeIndex: d.ValidatorCommitteeIndex,
		})

		pubkey := core.PubKeyFromXMSS(d.PubKey)
		if s.setDutyDefinition(core.NewAttesterDuty(uint64(d.Slot)), slot.Epoch(), pubkey, def) {
			resolved = append(resolved, pubkey.String())
		}
	}

	logResolvedDuties(ctx, "Resolved leanXMSS attester duties", slot.Epoch(), resolved)

	return s.resolveLeanXMSSPTCDuties(ctx, slot)
}

// prefetchLeanXMSS fetches the next epoch's attester duties during the slot's epoch, once its attesting set is
// fixed, so the scheduler and the validator API (the VC posts its round-1 shares for it during this epoch) share them.
// It retries each slot until a fetch succeeds.
func (s *Scheduler) prefetchLeanXMSS(ctx context.Context, slot core.Slot) {
	next := eth2p0.Epoch(slot.Epoch() + 1)
	if !s.leanActive(uint64(next)) {
		return
	}

	s.lean.mu.Lock()
	_, cached := s.lean.duties[next]
	done := cached || s.lean.prefetched == next
	s.lean.mu.Unlock()

	if done {
		return
	}

	if _, err := s.LeanXMSSAttesterDuties(ctx, next); err != nil {
		log.Debug(ctx, "Next epoch's leanXMSS attester duties not available yet", z.U64("epoch", uint64(next)), z.Err(err))
		return
	}

	s.lean.mu.Lock()
	s.lean.prefetched = next
	s.lean.mu.Unlock()
}
