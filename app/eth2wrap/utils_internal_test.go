// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package eth2wrap

import (
	"context"
	"testing"

	"github.com/attestantio/go-eth2-client/api"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
)

// stubSpecProvider returns the configured spec response and error.
type stubSpecProvider struct {
	resp *api.Response[map[string]any]
	err  error
}

func (p stubSpecProvider) Spec(context.Context, *api.SpecOpts) (*api.Response[map[string]any], error) {
	return p.resp, p.err
}

func TestFetchNetworkSpecErrors(t *testing.T) {
	// The network spec sentinel errors carry no stack trace of their own, so each fetch function
	// must wrap them to identify which fetch failed.
	tests := []struct {
		name     string
		provider stubSpecProvider
		sentinel error
	}{
		{
			name:     "fetch fails",
			provider: stubSpecProvider{err: errors.New("beacon node down")},
			sentinel: errFetchNetworkSpec,
		},
		{
			name:     "nil response",
			provider: stubSpecProvider{},
			sentinel: errMissingNetworkSpec,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := FetchSlotTimingConfig(t.Context(), test.provider)
			require.ErrorIs(t, err, test.sentinel)
			require.ErrorContains(t, err, "fetch slot timing config")

			_, _, err = FetchSlotsConfig(t.Context(), test.provider)
			require.ErrorIs(t, err, test.sentinel)
			require.ErrorContains(t, err, "fetch slots config")

			_, err = FetchForkConfig(t.Context(), test.provider)
			require.ErrorIs(t, err, test.sentinel)
			require.ErrorContains(t, err, "fetch fork config")
		})
	}
}

func TestParseSlotTimingConfig(t *testing.T) {
	// specDefaults is the config returned when the beacon node publishes none of the keys.
	specDefaults := SlotTimingConfig{
		Attestation:        ForkBPS{PreGloas: 3333, Gloas: 2500},
		Aggregate:          ForkBPS{PreGloas: 6667, Gloas: 5000},
		SyncMessage:        ForkBPS{PreGloas: 3333, Gloas: 2500},
		Contribution:       ForkBPS{PreGloas: 6667, Gloas: 5000},
		Payload:            ForkBPS{Gloas: 5000},
		PayloadAttestation: ForkBPS{Gloas: 7500},
	}

	tests := []struct {
		name    string
		data    map[string]any
		expect  SlotTimingConfig
		errorIs string
	}{
		{
			name:   "no keys published",
			data:   map[string]any{},
			expect: specDefaults,
		},
		{
			name: "all keys published",
			data: map[string]any{
				"ATTESTATION_DUE_BPS":         uint64(3333),
				"ATTESTATION_DUE_BPS_GLOAS":   uint64(2500),
				"AGGREGATE_DUE_BPS":           uint64(6667),
				"AGGREGATE_DUE_BPS_GLOAS":     uint64(5000),
				"SYNC_MESSAGE_DUE_BPS":        uint64(3333),
				"SYNC_MESSAGE_DUE_BPS_GLOAS":  uint64(2500),
				"CONTRIBUTION_DUE_BPS":        uint64(6667),
				"CONTRIBUTION_DUE_BPS_GLOAS":  uint64(5000),
				"PAYLOAD_DUE_BPS":             uint64(5000),
				"PAYLOAD_ATTESTATION_DUE_BPS": uint64(7500),
				"INCLUSION_LIST_DUE_BPS":      uint64(6667), // Heze only, must be ignored.
			},
			expect: SlotTimingConfig{
				Attestation:        ForkBPS{PreGloas: 3333, Gloas: 2500},
				Aggregate:          ForkBPS{PreGloas: 6667, Gloas: 5000},
				SyncMessage:        ForkBPS{PreGloas: 3333, Gloas: 2500},
				Contribution:       ForkBPS{PreGloas: 6667, Gloas: 5000},
				Payload:            ForkBPS{Gloas: 5000},
				PayloadAttestation: ForkBPS{Gloas: 7500},
			},
		},
		{
			name: "custom payload deadlines",
			data: map[string]any{
				"PAYLOAD_DUE_BPS":             uint64(4000),
				"PAYLOAD_ATTESTATION_DUE_BPS": uint64(8000),
			},
			expect: SlotTimingConfig{
				Attestation:        ForkBPS{PreGloas: 3333, Gloas: 2500},
				Aggregate:          ForkBPS{PreGloas: 6667, Gloas: 5000},
				SyncMessage:        ForkBPS{PreGloas: 3333, Gloas: 2500},
				Contribution:       ForkBPS{PreGloas: 6667, Gloas: 5000},
				Payload:            ForkBPS{Gloas: 4000},
				PayloadAttestation: ForkBPS{Gloas: 8000},
			},
		},
		{
			name:    "invalid payload attestation basis points",
			data:    map[string]any{"PAYLOAD_ATTESTATION_DUE_BPS": uint64(10001)},
			errorIs: "invalid basis points in network spec",
		},
		{
			name: "custom values override defaults",
			data: map[string]any{
				"ATTESTATION_DUE_BPS":       uint64(2000),
				"ATTESTATION_DUE_BPS_GLOAS": uint64(1500),
			},
			expect: SlotTimingConfig{
				Attestation:        ForkBPS{PreGloas: 2000, Gloas: 1500},
				Aggregate:          ForkBPS{PreGloas: 6667, Gloas: 5000},
				SyncMessage:        ForkBPS{PreGloas: 3333, Gloas: 2500},
				Contribution:       ForkBPS{PreGloas: 6667, Gloas: 5000},
				Payload:            ForkBPS{Gloas: 5000},
				PayloadAttestation: ForkBPS{Gloas: 7500},
			},
		},
		{
			name:    "basis points above slot duration",
			data:    map[string]any{"AGGREGATE_DUE_BPS": uint64(10001)},
			errorIs: "invalid basis points in network spec",
		},
		{
			name:    "zero basis points",
			data:    map[string]any{"SYNC_MESSAGE_DUE_BPS_GLOAS": uint64(0)},
			errorIs: "invalid basis points in network spec",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			timing, err := parseSlotTimingConfig(test.data)
			if test.errorIs != "" {
				require.ErrorContains(t, err, test.errorIs)

				return
			}

			require.NoError(t, err)
			require.Equal(t, test.expect, timing)
		})
	}
}

// TestForkDataVersions ensures every fork go-eth2-client models has a data version, so a new fork isn't silently
// resolved to the previous fork's data version. Heze and Izar have none by design: their epochs report Gloas objects,
// and ForkAt and ConsensusVersion name the fork itself.
func TestForkDataVersions(t *testing.T) {
	for fork := range forkLabels {
		_, ok := forkDataVersions[fork]
		require.True(t, ok, "fork %s", fork)
	}

	require.Equal(t, Izar, latestFork())
	require.Equal(t, eth2spec.DataVersionGloas, ForkForkSchedule{Gloas: {Epoch: 0}}.DataVersion(0))

	schedule := ForkForkSchedule{
		Altair: {Epoch: 0},
		Gloas:  {Epoch: 0},
		Heze:   {Epoch: 1},
		Izar:   {Epoch: 5},
	}

	versions := map[string]eth2spec.DataVersion{"gloas": eth2spec.DataVersionGloas, "heze": eth2spec.DataVersionHeze, "izar": eth2spec.DataVersionIzar}
	for epoch, want := range map[eth2p0.Epoch]string{0: "gloas", 1: "heze", 4: "heze", 5: "izar", 99: "izar"} {
		require.Equal(t, want, schedule.ConsensusVersion(epoch), "epoch %d", epoch)
		require.Equal(t, versions[want], schedule.DataVersion(epoch), "epoch %d", epoch)
	}

	fork, ok := schedule.ForkAt(5)
	require.True(t, ok)
	require.Equal(t, Izar, fork)

	_, ok = ForkForkSchedule{}.ForkAt(0)
	require.False(t, ok)
	require.Equal(t, "phase0", ForkForkSchedule{}.ConsensusVersion(0))
}
