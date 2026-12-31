// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package scheduler

import (
	"context"
	"slices"
	"sync"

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
// VC are the same: one view.
type leanXMSS struct {
	keys    []izar.XMSSPubKey
	cluster map[izar.XMSSPubKey]bool

	mu     sync.Mutex
	duties map[eth2p0.Epoch]*eth2api.Response[[]*apiv1izar.AttesterDuty]
}

// SetLeanXMSSKeys gives the scheduler the cluster's leanXMSS validators. Call it before Run. From the Izar fork the
// scheduler resolves and triggers only their attester duties.
func (s *Scheduler) SetLeanXMSSKeys(keys []izar.XMSSPubKey) {
	cluster := make(map[izar.XMSSPubKey]bool, len(keys))
	for _, k := range keys {
		cluster[k] = true
	}

	s.lean = &leanXMSS{
		keys:    slices.Clone(keys),
		cluster: cluster,
		duties:  make(map[eth2p0.Epoch]*eth2api.Response[[]*apiv1izar.AttesterDuty]),
	}
}

// leanActive returns whether the epoch's duties are the cluster's leanXMSS duties.
func (s *Scheduler) leanActive(epoch uint64) bool {
	return s.lean != nil && s.forkSchedule().Active(eth2wrap.Izar, eth2p0.Epoch(epoch))
}

// LeanXMSSAttesterDuties returns the attester duties of the cluster's leanXMSS validators in an epoch, with the
// response's dependent root, from the scheduler's view: fetched once per epoch and kept. An orbit epoch's attesting
// set is fixed from the start of the epoch before it, so the duties of E and E + 1 are final when E starts.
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

	for index, v := range vals.Data {
		if v != nil && v.Validator != nil && s.lean.cluster[v.Validator.PublicKey] {
			indices = append(indices, index)
		}
	}

	slices.Sort(indices)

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

// resolveLeanXMSSDuties resolves the attester duties of the cluster's leanXMSS validators for the slot's epoch, and
// fetches the next epoch's ahead for the validator API (the VC posts its round-1 shares for it during this epoch).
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

	if s.forkSchedule().Active(eth2wrap.Izar, epoch+1) {
		if _, err := s.LeanXMSSAttesterDuties(ctx, epoch+1); err != nil {
			log.Debug(ctx, "Next epoch's leanXMSS attester duties not available yet", z.U64("epoch", uint64(epoch+1)), z.Err(err))
		}
	}

	return nil
}
