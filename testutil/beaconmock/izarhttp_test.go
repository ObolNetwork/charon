// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package beaconmock_test

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/eth2util/pqapi"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

const izarSlotsPerEpoch = 8

func izarKey(b byte) [pqapi.XMSSPubKeySize]byte {
	return [pqapi.XMSSPubKeySize]byte(bytes.Repeat([]byte{b}, pqapi.XMSSPubKeySize))
}

// newIzarMock returns a mock with 1 s slots, genesis two and a half epochs ago (epoch 2 current), an attesting set of
// validators 10..13 (core 10 and 11, one of 12 and 13 in the orbit) and their Izar registry.
func newIzarMock(t *testing.T) (beaconmock.Mock, beaconmock.PQOrbitSet, time.Time) {
	t.Helper()

	set := beaconmock.PQOrbitSet{
		Core:       []eth2p0.ValidatorIndex{10, 11},
		Candidates: []eth2p0.ValidatorIndex{12, 13},
		OrbitSize:  1,
	}

	var vals []beaconmock.IzarValidator
	for i := range 4 {
		vals = append(vals, beaconmock.IzarValidator{
			Index:   eth2p0.ValidatorIndex(10 + i),
			PubKey:  izarKey(byte(1 + i)),
			VRFRoot: izarKey(byte(5 + i)),
		})
	}

	genesis := time.Now().Truncate(time.Second).Add(-(2*izarSlotsPerEpoch + izarSlotsPerEpoch/2) * time.Second)

	bmock, err := beaconmock.New(t.Context(),
		beaconmock.WithGenesisTime(genesis),
		beaconmock.WithSlotDuration(time.Second),
		beaconmock.WithSlotsPerEpoch(izarSlotsPerEpoch),
		beaconmock.WithPQOrbitAttesterDuties(set),
		beaconmock.WithIzarHTTP(beaconmock.IzarHTTPConfig{Validators: vals, HeadDelay: 100 * time.Millisecond}),
	)
	require.NoError(t, err)

	return bmock, set, genesis
}

func TestIzarHTTP(t *testing.T) {
	bmock, set, genesis := newIzarMock(t)
	cl := pqapi.New(bmock.Address(), 5*time.Second, nil)
	ctx := t.Context()

	current := uint64(time.Since(genesis)/time.Second) / izarSlotsPerEpoch

	vals, err := cl.Validators(ctx, "head", []pqapi.XMSSPubKey{izarKey(3), izarKey(9)})
	require.NoError(t, err)
	require.Len(t, vals, 1, "unknown keys are dropped")
	require.NotEmpty(t, vals[0].Raw)
	vals[0].Raw = nil
	require.Equal(t, pqapi.Validator{
		Index:            12,
		Status:           "active_ongoing",
		PubKey:           izarKey(3),
		VRFRoot:          izarKey(7),
		EffectiveBalance: 32_000_000_000,
		ExitEpoch:        ^uint64(0),
	}, vals[0])

	byIndex, err := cl.ValidatorsByIndex(ctx, "head", []uint64{12, 99})
	require.NoError(t, err)
	require.Len(t, byIndex, 1)
	byIndex[0].Raw = nil
	require.Equal(t, vals, byIndex)

	var dependent [32]byte

	for _, epoch := range []uint64{current, current + 1} {
		duties, err := cl.AttesterDuties(ctx, epoch, []uint64{10, 11, 12, 13, 99})
		require.NoError(t, err)

		want := set.Duties(eth2p0.Epoch(epoch), izarSlotsPerEpoch, nil)
		require.Len(t, duties.Data, len(want), "core and orbit")

		for i, d := range duties.Data {
			require.Equal(t, uint64(want[i].ValidatorIndex), d.ValidatorIndex)
			require.Equal(t, uint64(want[i].Slot), d.Slot)
			require.Equal(t, izarKey(byte(d.ValidatorIndex-9)), [pqapi.XMSSPubKeySize]byte(d.PubKey))
			require.EqualValues(t, 1, d.CommitteesAtSlot)
		}

		if epoch == current {
			dependent = duties.DependentRoot
		}
	}

	// The attesting set of the epoch after next isn't drawn, and a past epoch isn't served.
	for _, epoch := range []uint64{current + 2, current - 1} {
		_, err = cl.AttesterDuties(ctx, epoch, []uint64{10})

		var apiErr pqapi.APIError
		require.ErrorAs(t, err, &apiErr, "epoch %d", epoch)
		require.Equal(t, http.StatusBadRequest, apiErr.Status)
	}

	proposers, err := cl.ProposerDuties(ctx, current)
	require.NoError(t, err)
	require.Len(t, proposers.Data, izarSlotsPerEpoch)
	require.Equal(t, dependent, proposers.DependentRoot)

	ptc, err := cl.PTCDuties(ctx, current, []uint64{10, 11, 12, 13})
	require.NoError(t, err)
	require.Len(t, ptc.Data, 2*izarSlotsPerEpoch)
	require.Equal(t, dependent, ptc.DependentRoot)

	data := &eth2p0.AttestationData{Slot: 17, Source: &eth2p0.Checkpoint{}, Target: &eth2p0.Checkpoint{Epoch: 2}}
	att := pqapi.SingleAttestation{AttesterIndex: 12, Data: data, Signature: pqapi.Signature{1, 2, 3}}
	require.NoError(t, cl.SubmitAttestations(ctx, "izar", []pqapi.SingleAttestation{att}))

	got := bmock.IzarAttestations()
	require.Len(t, got, 1)
	require.Equal(t, "izar", got[0].ConsensusVersion)
	require.EqualValues(t, 12, got[0].AttesterIndex)
	require.Equal(t, *data, got[0].Data)
	require.Equal(t, [pqapi.SignatureSize]byte(att.Signature), got[0].Signature)
}

type sseEvent struct {
	topic string
	data  []byte
	at    time.Time
}

// readEvents reads events of a stream until n have come or the timeout passes.
func readEvents(t *testing.T, resp *http.Response, n int, timeout time.Duration) []sseEvent {
	t.Helper()

	events := make(chan sseEvent, 64) // Buffered, so each event is timed when it arrives.

	go func() {
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(nil, 1<<20)

		var topic string

		for scanner.Scan() {
			line := scanner.Text()
			if v, ok := strings.CutPrefix(line, "event: "); ok {
				topic = v
			} else if v, ok := strings.CutPrefix(line, "data: "); ok {
				events <- sseEvent{topic: topic, data: []byte(v), at: time.Now()}
			}
		}

		close(events)
	}()

	var resp2 []sseEvent

	deadline := time.After(timeout)

	for len(resp2) < n {
		select {
		case e, ok := <-events:
			if !ok {
				return resp2
			}

			resp2 = append(resp2, e)
		case <-deadline:
			return resp2
		}
	}

	return resp2
}

func TestIzarEvents(t *testing.T) {
	bmock, _, genesis := newIzarMock(t)
	cl := pqapi.New(bmock.Address(), 5*time.Second, nil)

	// The topics Silver's validator client subscribes to, in one request.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, bmock.Address()+"/eth/v1/events?topics=head&topics=execution_payload_available", nil)
	require.NoError(t, err)

	resp, err := new(http.Client).Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Each slot's events come (flushed) within the slot: 1 s slots, so 6 events (3 slots) in under 4 s.
	events := readEvents(t, resp, 6, 4*time.Second)
	require.Len(t, events, 6)

	var heads int

	for _, e := range events {
		switch e.topic {
		case "head":
			heads++

			var head struct {
				Slot                      string `json:"slot"`
				PreviousDutyDependentRoot string `json:"previous_duty_dependent_root"`
				CurrentDutyDependentRoot  string `json:"current_duty_dependent_root"`
			}
			require.NoError(t, json.Unmarshal(e.data, &head))

			// The previous duty dependent root is the slot's epoch's attester duties' root; the current one the next
			// epoch's.
			var slot uint64
			require.NoError(t, json.Unmarshal([]byte(head.Slot), &slot))

			epoch := slot / izarSlotsPerEpoch
			for i, want := range []string{head.PreviousDutyDependentRoot, head.CurrentDutyDependentRoot} {
				duties, err := cl.AttesterDuties(t.Context(), epoch+uint64(i), nil)
				if err != nil {
					continue // The epoch turned between the event and the request.
				}

				require.Equal(t, want, "0x"+hex.EncodeToString(duties.DependentRoot[:]), "slot %d", slot)
			}

			// Later heads come HeadDelay (100 ms) into their slot. The first may be the head the mock publishes once
			// as it starts, whenever that is.
			if heads > 1 {
				delay := e.at.Sub(genesis.Add(time.Duration(slot) * time.Second))
				require.Greater(t, delay, 90*time.Millisecond)
				require.Less(t, delay, 400*time.Millisecond)
			}
		case "execution_payload_available":
			var available struct {
				Slot      string `json:"slot"`
				BlockRoot string `json:"block_root"`
			}
			require.NoError(t, json.Unmarshal(e.data, &available))
			require.NotEmpty(t, available.BlockRoot)
		default:
			t.Fatalf("unexpected topic %q", e.topic)
		}
	}

	require.Equal(t, 3, heads)

	// charon's own subscription asks for chain_reorg, which Silver doesn't serve: the whole request is refused.
	reorg, err := http.Get(bmock.Address() + "/eth/v1/events?topics=head,chain_reorg")
	require.NoError(t, err)

	defer reorg.Body.Close()

	require.Equal(t, http.StatusBadRequest, reorg.StatusCode)
}

// TestIzarHTTPOff checks the mock without WithIzarHTTP keeps its BLS behaviour.
func TestIzarHTTPOff(t *testing.T) {
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	resp, err := http.Get(bmock.Address() + "/eth/v1/events?topics=execution_payload_available")
	require.NoError(t, err)

	defer resp.Body.Close()

	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, "unknown topic, as before")

	post, err := http.Post(bmock.Address()+"/eth/v2/beacon/pool/attestations", "application/json", strings.NewReader("[]"))
	require.NoError(t, err)

	defer post.Body.Close()

	require.Equal(t, http.StatusNotFound, post.StatusCode, "no Izar attestation route")
	require.Empty(t, bmock.IzarAttestations())
}

// TestIzarHTTPShapes checks the mock's Izar answers against answers captured from a running orb-devnet-1 beacon node
// (testdata/izar/orb-devnet-1): the same fields, nesting and byte widths. Values differ.
func TestIzarHTTPShapes(t *testing.T) {
	bmock, _, genesis := newIzarMock(t)
	current := uint64(time.Since(genesis)/time.Second) / izarSlotsPerEpoch
	epoch := strconv.FormatUint(current, 10)

	key := izarKey(3)
	padded := "0x" + strings.Repeat("00", 8) + hex.EncodeToString(key[:])

	for _, tc := range []struct {
		method, path, body, captured string
	}{
		{http.MethodPost, "/eth/v1/beacon/states/head/validators", `{"ids":["` + padded + `"]}`, "validators_by_padded48.json"},
		{http.MethodPost, "/eth/v1/beacon/states/head/validators", `{"ids":["12"]}`, "validators_by_index.json"},
		{http.MethodPost, "/eth/v1/validator/duties/attester/" + epoch, `["10","11","12","13"]`, "attester_duties_e2.json"},
		{http.MethodGet, "/eth/v2/validator/duties/proposer/" + epoch, "", "proposer_duties_v2_e2.json"},
		{http.MethodGet, "/eth/v1/validator/duties/proposer/" + epoch, "", "proposer_duties_v1_e2.json"},
		{http.MethodPost, "/eth/v1/validator/duties/ptc/" + epoch, `["10","11","12","13"]`, "ptc_duties_e2.json"},
	} {
		t.Run(tc.captured, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tc.method, bmock.Address()+tc.path, strings.NewReader(tc.body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")

			resp, err := new(http.Client).Do(req)
			require.NoError(t, err)

			defer resp.Body.Close()

			require.Equal(t, http.StatusOK, resp.StatusCode)

			var got, want any
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))

			b, err := os.ReadFile(filepath.Join("testdata", "izar", "orb-devnet-1", tc.captured))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(b, &want))

			require.Equal(t, jsonShape(want), jsonShape(got))
		})
	}
}

// jsonShape returns v with each list cut to its first element and each leaf replaced by its kind: a 0x-prefixed
// string by its byte length, any other string by "string".
func jsonShape(v any) any {
	switch v := v.(type) {
	case map[string]any:
		resp := make(map[string]any, len(v))
		for k, x := range v {
			resp[k] = jsonShape(x)
		}

		return resp
	case []any:
		if len(v) == 0 {
			return []any{}
		}

		return []any{jsonShape(v[0])}
	case string:
		if hexStr, ok := strings.CutPrefix(v, "0x"); ok {
			return "hex" + strconv.Itoa(len(hexStr)/2)
		}

		return "string"
	default:
		return fmt.Sprintf("%T", v)
	}
}
