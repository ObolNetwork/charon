// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package scheduler

import (
	"context"
	"maps"
	"math"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	apiv1izar "github.com/attestantio/go-eth2-client/api/v1/izar"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/eth2wrap/mocks"
	"github.com/obolnetwork/charon/core"
)

// TestLeanXMSSDuties resolves the cluster's leanXMSS attester duties from the Izar fork: only the cluster's keys,
// fetched once per epoch for both the scheduler and the validator API, attestations only, and none before Izar.
func TestLeanXMSSDuties(t *testing.T) {
	const (
		slotsPerEpoch = 8
		izarEpoch     = 2
		epoch         = 3
	)

	key := func(b byte) izar.XMSSPubKey {
		var k izar.XMSSPubKey

		k[0] = b

		return k
	}

	ours, ours2, foreign := key(1), key(2), key(9)

	eth2Cl := mocks.NewClient(t)
	eth2Cl.On("IzarValidators", mock.Anything, mock.Anything).Return(&eth2api.Response[map[eth2p0.ValidatorIndex]*apiv1izar.Validator]{
		Data: map[eth2p0.ValidatorIndex]*apiv1izar.Validator{
			5: {Index: 5, Validator: &izar.Validator{PublicKey: ours}},
			7: {Index: 7, Validator: &izar.Validator{PublicKey: ours2}},
			9: {Index: 9, Validator: &izar.Validator{PublicKey: foreign}},
		},
	}, nil).Times(3) // For this epoch, the next one too early, and the next one once fixed.
	eth2Cl.On("IzarAttesterDuties", mock.Anything, mock.MatchedBy(func(opts *eth2api.AttesterDutiesOpts) bool {
		return opts.Epoch == epoch+1
	})).Return(&eth2api.Response[[]*apiv1izar.AttesterDuty]{Data: []*apiv1izar.AttesterDuty{}, Metadata: map[string]any{}}, nil).Twice()
	eth2Cl.On("IzarAttesterDuties", mock.Anything, mock.MatchedBy(func(opts *eth2api.AttesterDutiesOpts) bool {
		return opts.Epoch == epoch && len(opts.Indices) == 2 && opts.Indices[0] == 5 && opts.Indices[1] == 7
	})).Return(&eth2api.Response[[]*apiv1izar.AttesterDuty]{
		Data: []*apiv1izar.AttesterDuty{
			{PubKey: ours, Slot: epoch*slotsPerEpoch + 1, ValidatorIndex: 5},
			{PubKey: ours2, Slot: epoch*slotsPerEpoch + 4, ValidatorIndex: 7, CommitteeIndex: 0},
			{PubKey: foreign, Slot: epoch*slotsPerEpoch + 4, ValidatorIndex: 9},
		},
		Metadata: map[string]any{"dependent_root": "0x01"},
	}, nil).Once()

	forks := eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}, eth2wrap.Izar: {Epoch: izarEpoch}}

	s := &Scheduler{
		eth2Cl:         eth2Cl,
		forkSchedule:   func() eth2wrap.ForkForkSchedule { return forks },
		duties:         make(map[core.Duty]core.DutyDefinitionSet),
		dutiesByEpoch:  make(map[uint64][]core.Duty),
		epochResolved:  make(map[uint64]chan struct{}),
		resolvedEpoch:  math.MaxInt64,
		resolvingEpoch: math.MaxInt64,
	}
	s.SetLeanXMSSKeys([]izar.XMSSPubKey{ours, ours2})

	require.False(t, s.leanActive(izarEpoch-1), "BLS rules before Izar")
	require.True(t, s.leanActive(epoch))

	// The scheduler resolves an epoch in the last slot of the one before.
	s.lean.tick(epoch - 1)

	slot := core.Slot{Slot: epoch * slotsPerEpoch, Time: time.Now(), SlotDuration: time.Second, SlotsPerEpoch: slotsPerEpoch}
	require.NoError(t, s.resolveDuties(t.Context(), slot))
	require.True(t, s.isEpochResolved(epoch))

	defSet, ok := s.getDutyDefinitionSet(core.NewAttesterDuty(epoch*slotsPerEpoch + 4))
	require.True(t, ok)
	require.Len(t, defSet, 1, "only the cluster's keys")
	require.Contains(t, defSet, core.PubKeyFromXMSS(ours2))

	_, ok = s.getDutyDefinitionSet(core.NewAggregatorDuty(epoch*slotsPerEpoch + 4))
	require.False(t, ok, "no aggregation from Izar")

	// The validator API reads the same view: no second beacon node call (the mocks expect one each).
	resp, err := s.LeanXMSSAttesterDuties(t.Context(), epoch)
	require.NoError(t, err)
	require.Len(t, resp.Data, 2)
	require.Equal(t, "0x01", resp.Metadata["dependent_root"])

	// E + 1's attesting set is not fixed before E starts: answered, not kept.
	_, err = s.LeanXMSSAttesterDuties(t.Context(), epoch+1)
	require.NoError(t, err)
	require.NotContains(t, s.lean.duties, eth2p0.Epoch(epoch+1))

	// Once E starts it is fetched ahead and kept; later slots of E don't fetch it again.
	s.lean.tick(epoch)
	s.prefetchLeanXMSS(t.Context(), slot)
	require.Contains(t, s.lean.duties, eth2p0.Epoch(epoch+1))
	s.prefetchLeanXMSS(t.Context(), slot.Next())

	// A reorg drops the epochs after it.
	s.lean.forget(epoch)
	require.Contains(t, s.lean.duties, eth2p0.Epoch(epoch))
	require.NotContains(t, s.lean.duties, eth2p0.Epoch(epoch+1))
}

// TestLeanXMSSDutiesLaggingHead does not keep an answer that resolved none of the cluster's keys: a head state that
// lags their deposits is asked again.
func TestLeanXMSSDutiesLaggingHead(t *testing.T) {
	var ours, foreign izar.XMSSPubKey

	ours[0], foreign[0] = 1, 9

	eth2Cl := mocks.NewClient(t)
	eth2Cl.On("IzarValidators", mock.Anything, mock.Anything).Return(&eth2api.Response[map[eth2p0.ValidatorIndex]*apiv1izar.Validator]{
		Data: map[eth2p0.ValidatorIndex]*apiv1izar.Validator{9: {Index: 9, Validator: &izar.Validator{PublicKey: foreign}}},
	}, nil).Twice()

	s := &Scheduler{eth2Cl: eth2Cl}
	s.SetLeanXMSSKeys([]izar.XMSSPubKey{ours})
	s.lean.tick(3)

	for range 2 {
		resp, err := s.LeanXMSSAttesterDuties(t.Context(), 3)
		require.NoError(t, err)
		require.Empty(t, resp.Data)
	}

	require.Empty(t, s.lean.duties)
}

// TestLeanXMSSLaterValidator gives a validator that the beacon node learns after start (a later deposit) duties from
// the next resolution, without a restart, and publishes its index to the subscribers, as the BLS path resolves its
// validators each epoch.
func TestLeanXMSSLaterValidator(t *testing.T) {
	const (
		slotsPerEpoch = 8
		epoch         = 3
	)

	var early, later izar.XMSSPubKey

	early[0], later[0] = 1, 2

	known := map[eth2p0.ValidatorIndex]*apiv1izar.Validator{5: {Index: 5, Validator: &izar.Validator{PublicKey: early}}}

	eth2Cl := mocks.NewClient(t)
	eth2Cl.On("IzarValidators", mock.Anything, mock.Anything).Return(
		func(context.Context, *eth2api.IzarValidatorsOpts) (*eth2api.Response[map[eth2p0.ValidatorIndex]*apiv1izar.Validator], error) {
			return &eth2api.Response[map[eth2p0.ValidatorIndex]*apiv1izar.Validator]{Data: maps.Clone(known)}, nil
		})
	eth2Cl.On("IzarAttesterDuties", mock.Anything, mock.Anything).Return(
		func(_ context.Context, opts *eth2api.AttesterDutiesOpts) (*eth2api.Response[[]*apiv1izar.AttesterDuty], error) {
			var data []*apiv1izar.AttesterDuty
			for i, index := range opts.Indices {
				data = append(data, &apiv1izar.AttesterDuty{
					PubKey: known[index].Validator.PublicKey, Slot: eth2p0.Slot(uint64(opts.Epoch)*slotsPerEpoch + uint64(i)), ValidatorIndex: index,
				})
			}

			return &eth2api.Response[[]*apiv1izar.AttesterDuty]{Data: data, Metadata: map[string]any{}}, nil
		})

	forks := eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}, eth2wrap.Izar: {Epoch: 0}}

	s := &Scheduler{
		eth2Cl:         eth2Cl,
		forkSchedule:   func() eth2wrap.ForkForkSchedule { return forks },
		duties:         make(map[core.Duty]core.DutyDefinitionSet),
		dutiesByEpoch:  make(map[uint64][]core.Duty),
		epochResolved:  make(map[uint64]chan struct{}),
		resolvedEpoch:  math.MaxInt64,
		resolvingEpoch: math.MaxInt64,
	}
	s.SetLeanXMSSKeys([]izar.XMSSPubKey{early, later})

	indices := make(map[core.PubKey]eth2p0.ValidatorIndex)

	s.SubscribeLeanXMSSIndices(func(m map[core.PubKey]eth2p0.ValidatorIndex) { maps.Copy(indices, m) })

	// At start the beacon node knows one of the cluster's two validators: only it has duties.
	s.lean.tick(epoch - 1)
	slot := core.Slot{Slot: epoch * slotsPerEpoch, Time: time.Now(), SlotDuration: time.Second, SlotsPerEpoch: slotsPerEpoch}
	require.NoError(t, s.resolveDuties(t.Context(), slot))
	require.Equal(t, map[core.PubKey]eth2p0.ValidatorIndex{core.PubKeyFromXMSS(early): 5}, indices)

	// The other's deposit is processed: the next epoch's resolution gives it duties and its index.
	known[6] = &apiv1izar.Validator{Index: 6, Validator: &izar.Validator{PublicKey: later}}

	s.lean.tick(epoch)
	next := core.Slot{Slot: (epoch + 1) * slotsPerEpoch, Time: time.Now(), SlotDuration: time.Second, SlotsPerEpoch: slotsPerEpoch}
	require.NoError(t, s.resolveDuties(t.Context(), next))
	require.Equal(t, eth2p0.ValidatorIndex(6), indices[core.PubKeyFromXMSS(later)])

	defSet, ok := s.getDutyDefinitionSet(core.NewAttesterDuty((epoch+1)*slotsPerEpoch + 1))
	require.True(t, ok)
	require.Contains(t, defSet, core.PubKeyFromXMSS(later))
}
