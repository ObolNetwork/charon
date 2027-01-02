// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

// TestPQPTCDataEarlyRequest: a VC that asks for payload_attestation_data before the cluster has agreed it (for
// example on payload-available, ahead of the payload due time when charon's PTC consensus starts) waits for the
// decided value and gets it, with its Eth-DV-Selections header, rather than an error.
func TestPQPTCDataEarlyRequest(t *testing.T) {
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	vapi, err := NewComponentInsecure(t, bmock, 1)
	require.NoError(t, err)

	const slot = 9

	decided := make(chan struct{})
	data := &eth2spec.VersionedPayloadAttestationData{
		Version: eth2spec.DataVersionGloas,
		Gloas:   &gloas.PayloadAttestationData{BeaconBlockRoot: eth2p0.Root{0x11}, Slot: slot, PayloadPresent: true},
	}

	vapi.RegisterAwaitPayloadAttestationData(func(ctx context.Context, s uint64) (*eth2spec.VersionedPayloadAttestationData, bool, error) {
		require.EqualValues(t, slot, s)

		select {
		case <-decided:
			return data, true, nil
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	})

	router, err := NewRouter(vapi, false, WithPQ(new(fakePQ), noDuties()))
	require.NoError(t, err)

	server := httptest.NewServer(router)
	defer server.Close()

	type answer struct {
		status int
		sel    string
		body   []byte
		err    error
	}

	got := make(chan answer, 1)

	go func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/eth/v1/validator/payload_attestation_data?slot=9", nil)
		if err != nil {
			got <- answer{err: err}
			return
		}

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			got <- answer{err: err}
			return
		}
		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		got <- answer{status: resp.StatusCode, sel: resp.Header.Get(pqdv.HeaderSelections), body: body, err: err}
	}()

	select {
	case a := <-got:
		t.Fatalf("answered before the data was decided: %+v", a)
	case <-time.After(200 * time.Millisecond):
	}

	close(decided)

	a := <-got
	require.NoError(t, a.err)
	require.Equal(t, http.StatusOK, a.status)
	require.Equal(t, "[]", a.sel, "the selections header of the decided body")

	var resp struct {
		Version string `json:"version"`
		Data    struct {
			Slot string `json:"slot"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(a.body, &resp))
	require.Equal(t, "izar", resp.Version)
	require.Equal(t, "9", resp.Data.Slot)
}
