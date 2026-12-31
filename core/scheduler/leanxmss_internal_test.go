// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package scheduler

import (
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
	}, nil).Twice() // For this epoch and, ahead, the next.
	eth2Cl.On("IzarAttesterDuties", mock.Anything, mock.MatchedBy(func(opts *eth2api.AttesterDutiesOpts) bool {
		return opts.Epoch == epoch+1
	})).Return(&eth2api.Response[[]*apiv1izar.AttesterDuty]{Data: []*apiv1izar.AttesterDuty{}, Metadata: map[string]any{}}, nil).Once()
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
}
