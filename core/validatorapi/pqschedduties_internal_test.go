// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"testing"

	eth2api "github.com/attestantio/go-eth2-client/api"
	apiv1izar "github.com/attestantio/go-eth2-client/api/v1/izar"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"
)

// TestPQSchedulerDuties serves attester duties from the scheduler's view, filtered to the indices asked for, without
// asking the beacon node.
func TestPQSchedulerDuties(t *testing.T) {
	var k1, k2 izar.XMSSPubKey

	k1[0], k2[0] = 1, 2

	calls := 0
	view := func(_ context.Context, epoch eth2p0.Epoch) (*eth2api.Response[[]*apiv1izar.AttesterDuty], error) {
		calls++

		require.Equal(t, eth2p0.Epoch(4), epoch)

		return &eth2api.Response[[]*apiv1izar.AttesterDuty]{
			Data:     []*apiv1izar.AttesterDuty{{PubKey: k1, ValidatorIndex: 5}, {PubKey: k2, ValidatorIndex: 7}},
			Metadata: map[string]any{"dependent_root": "0x02"},
		}, nil
	}

	src := NewPQSchedulerDuties(nil, []izar.XMSSPubKey{k1, k2}, view, nil)

	resp, err := src.AttesterDuties(t.Context(), 4, []eth2p0.ValidatorIndex{7})
	require.NoError(t, err)
	require.Len(t, resp.Data, 1)
	require.Equal(t, eth2p0.ValidatorIndex(7), resp.Data[0].ValidatorIndex)
	require.Equal(t, "0x02", resp.Metadata["dependent_root"])

	resp, err = src.AttesterDuties(t.Context(), 4, nil)
	require.NoError(t, err)
	require.Len(t, resp.Data, 2)
	require.Equal(t, 2, calls)
}
