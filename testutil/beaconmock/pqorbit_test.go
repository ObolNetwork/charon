// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package beaconmock_test

import (
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/testutil/beaconmock"
)

func TestPQOrbitAttesterDuties(t *testing.T) {
	set := beaconmock.PQOrbitSet{
		Core:       []eth2p0.ValidatorIndex{1, 2},
		Candidates: []eth2p0.ValidatorIndex{10, 11, 12, 13},
		OrbitSize:  2,
	}

	const slotsPerEpoch = 32

	// Genesis 3 epochs ago: epoch 3 is current, epoch 4 next.
	genesis := time.Now().Add(-3 * slotsPerEpoch * time.Second)

	bmock, err := beaconmock.New(t.Context(),
		beaconmock.WithGenesisTime(genesis),
		beaconmock.WithSlotDuration(time.Second),
		beaconmock.WithSlotsPerEpoch(slotsPerEpoch),
		beaconmock.WithPQOrbitAttesterDuties(set),
		beaconmock.WithAttestationDataLatency(func(eth2p0.Slot) time.Duration { return 30 * time.Millisecond }),
	)
	require.NoError(t, err)

	orbits := make(map[eth2p0.ValidatorIndex]bool)

	for epoch := eth2p0.Epoch(0); epoch <= 4; epoch++ {
		resp, err := bmock.AttesterDuties(t.Context(), &eth2api.AttesterDutiesOpts{Epoch: epoch})
		require.NoError(t, err)
		require.Len(t, resp.Data, 4, "core and orbit")

		for _, d := range resp.Data {
			require.Equal(t, uint64(epoch), uint64(d.Slot)/slotsPerEpoch)
			require.Zero(t, d.CommitteeIndex)
			require.Contains(t, set.Attesting(epoch), d.ValidatorIndex)

			if d.ValidatorIndex >= 10 {
				orbits[d.ValidatorIndex] = true
			}
		}
	}

	require.Greater(t, len(orbits), 2, "the orbit changes between epochs")

	// The attesting set of the epoch after next is not drawn yet.
	_, err = bmock.AttesterDuties(t.Context(), &eth2api.AttesterDutiesOpts{Epoch: 5})
	require.ErrorContains(t, err, "not drawn yet")

	// Requested indices filter the duties.
	resp, err := bmock.AttesterDuties(t.Context(), &eth2api.AttesterDutiesOpts{Epoch: 3, Indices: []eth2p0.ValidatorIndex{2}})
	require.NoError(t, err)
	require.Len(t, resp.Data, 1)
	require.Equal(t, eth2p0.ValidatorIndex(2), resp.Data[0].ValidatorIndex)

	start := time.Now()
	_, err = bmock.AttestationData(t.Context(), &eth2api.AttestationDataOpts{Slot: 100})
	require.NoError(t, err)
	require.GreaterOrEqual(t, time.Since(start), 30*time.Millisecond)
}
