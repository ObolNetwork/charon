// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2http "github.com/attestantio/go-eth2-client/http"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

const replaySlotsPerEpoch = 16

// TestPQSilverReplay drives the PQ router with the requests silver-vc --distributed makes, in its order, with its paths,
// bodies and headers (ObolNetwork/pq-silver 7787fdcc, crates/vc: beacon_link/requests.rs, beacon_node.rs; the call
// table of /workspace/reports/pq-silver-cl-compat.md §1), against the Izar beaconmock through charon's real component
// and router. Every JSON answer is checked under silver-vc's parsing rules: decimal-string integers, exact byte widths
// (a key is 40 bytes, or 48 with eight zero bytes first), required fields present, data an array. The key routes are
// also parsed with go-eth2-client's typed Izar client, whose parsing is as strict and in which one malformed entry fails
// the list.
func TestPQSilverReplay(t *testing.T) {
	ctx := t.Context()

	// Validators 10..13 with keys 0x01..0x04; the cluster runs 10..12, 13 is another operator's.
	set := beaconmock.PQOrbitSet{Core: []eth2p0.ValidatorIndex{10, 11}, Candidates: []eth2p0.ValidatorIndex{12, 13}, OrbitSize: 1}

	var (
		registry []beaconmock.IzarValidator
		cluster  []izar.XMSSPubKey
	)

	for i := range 4 {
		key := xmssKey(byte(1 + i))
		registry = append(registry, beaconmock.IzarValidator{Index: eth2p0.ValidatorIndex(10 + i), PubKey: key, VRFRoot: izar.VRFRoot(xmssKey(byte(5 + i)))})

		if i < 3 {
			cluster = append(cluster, key)
		}
	}

	genesis := time.Now().Truncate(time.Second).Add(-(2*replaySlotsPerEpoch + replaySlotsPerEpoch/2) * time.Second)

	bmock, err := beaconmock.New(ctx,
		beaconmock.WithGenesisTime(genesis),
		beaconmock.WithSlotDuration(time.Second),
		beaconmock.WithSlotsPerEpoch(replaySlotsPerEpoch),
		beaconmock.WithPQOrbitAttesterDuties(set),
		beaconmock.WithIzarHTTP(beaconmock.IzarHTTPConfig{Validators: registry, HeadDelay: 100 * time.Millisecond}),
	)
	require.NoError(t, err)

	vapi, err := NewComponentInsecure(t, bmock, 1)
	require.NoError(t, err)
	vapi.RegisterAwaitAttestation(func(ctx context.Context, slot, commIdx uint64) (*eth2p0.AttestationData, error) {
		resp, err := bmock.AttestationData(ctx, &eth2api.AttestationDataOpts{Slot: eth2p0.Slot(slot), CommitteeIndex: eth2p0.CommitteeIndex(commIdx)})
		if err != nil {
			return nil, err
		}

		return resp.Data, nil
	})

	pq := new(fakePQ)

	router, err := NewRouter(vapi, false, WithPQ(pq, NewPQBeaconDuties(bmock, cluster)))
	require.NoError(t, err)

	srv := httptest.NewServer(router)
	defer srv.Close()

	// call sends a request as silver-vc does: Accept and Content-Type both JSON, Eth-Consensus-Version izar on submits.
	call := func(method, path, body string, submit bool) (*http.Response, []byte) {
		t.Helper()

		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}

		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, reader)
		require.NoError(t, err)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")

		if submit {
			req.Header.Set("Eth-Consensus-Version", "izar")
		}

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)

		defer resp.Body.Close()

		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"), path)

		return resp, b
	}

	current := uint64(time.Since(genesis)/time.Second) / replaySlotsPerEpoch

	// 1, 2. Genesis and syncing pass through to the beacon node.
	for _, path := range []string{"/eth/v1/beacon/genesis", "/eth/v1/node/syncing"} {
		resp, body := call(http.MethodGet, path, "", false)
		require.Equal(t, http.StatusOK, resp.StatusCode, path)
		require.True(t, json.Valid(body), path)
	}

	// 3. The event stream: Silver's two topics in one request, through charon's events proxy, a head event within a
	// slot, flushed as it comes.
	head := readHeadEvent(t, srv.URL)

	// 4. Validators by the 48-byte padded keys of silver-vc's own keys (the cluster's three and another operator's).
	resp, body := call(http.MethodPost, "/eth/v1/beacon/states/head/validators",
		`{"ids":["`+padded48(1)+`","`+padded48(2)+`","`+padded48(3)+`","`+padded48(4)+`"]}`, false)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

	vals := silverEntries(t, body, "", func(t *testing.T, e map[string]json.RawMessage) {
		t.Helper()
		silverUint(t, e, "index")

		var v map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(e["validator"], &v))
		silverKey(t, v, "pubkey")
	})
	require.Len(t, vals, 3, "the cluster's validators only")

	// 5. Attester duties for this epoch and the next, by index.
	for _, epoch := range []uint64{current, current + 1} {
		resp, body := call(http.MethodPost, "/eth/v1/validator/duties/attester/"+strconv.FormatUint(epoch, 10), `["10","11","12","13"]`, false)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

		duties := silverEntries(t, body, "dependent_root", func(t *testing.T, e map[string]json.RawMessage) {
			t.Helper()
			silverKey(t, e, "pubkey")

			for _, f := range []string{"validator_index", "committee_index", "committees_at_slot", "slot"} {
				silverUint(t, e, f)
			}
		})

		for _, d := range duties {
			idx := silverUint(t, d, "validator_index")
			require.NotEqual(t, uint64(13), idx, "another operator's duty is not served")
		}

		if epoch == current {
			var envelope struct {
				DependentRoot string `json:"dependent_root"`
			}
			require.NoError(t, json.Unmarshal(body, &envelope))
			require.Equal(t, head.PreviousDutyDependentRoot, envelope.DependentRoot, "duties and head events agree, so silver-vc doesn't refetch")
		}
	}

	// 6. Proposer (v2) duties: none for cluster validators (decision Q3), with the dependent root.
	resp6, body6 := call(http.MethodGet, "/eth/v2/validator/duties/proposer/"+strconv.FormatUint(current, 10), "", false)
	require.Equal(t, http.StatusOK, resp6.StatusCode, string(body6))
	require.Empty(t, silverEntries(t, body6, "dependent_root", nil))

	// 7. PTC duties: the cluster validators' seats, with the dependent root; charon runs leanXMSS PTC votes.
	resp7, body7 := call(http.MethodPost, "/eth/v1/validator/duties/ptc/"+strconv.FormatUint(current, 10), `["10","11","12"]`, false)
	require.Equal(t, http.StatusOK, resp7.StatusCode, string(body7))
	require.NotNil(t, silverEntries(t, body7, "dependent_root", nil))

	// 8. Attestation data of the current slot, with its Eth-DV-Selections header.
	slot := uint64(time.Since(genesis) / time.Second)
	resp, body = call(http.MethodGet, "/eth/v1/validator/attestation_data?slot="+strconv.FormatUint(slot, 10)+"&committee_index=0", "", false)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.NotEmpty(t, resp.Header.Get(pqdv.HeaderSelections))

	var data struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &data))
	require.Equal(t, slot, silverUint(t, data.Data, "slot"))

	// 9. The partial submit goes to the PQ path.
	resp, body = call(http.MethodPost, "/eth/v2/beacon/pool/attestations", `[]`, true)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.Equal(t, 1, pq.submitted)

	// The key routes parse with go-eth2-client's typed Izar client too, pointed at charon.
	cl, err := eth2http.New(ctx, eth2http.WithAddress(srv.URL), eth2http.WithLogLevel(zerolog.Disabled))
	require.NoError(t, err)

	viaCharon, ok := cl.(PQBeaconClient)
	require.True(t, ok)

	got, err := viaCharon.IzarValidators(ctx, &eth2api.IzarValidatorsOpts{State: "head", PubKeys: []izar.XMSSPubKey{xmssKey(1), xmssKey(4)}})
	require.NoError(t, err)
	require.Len(t, got.Data, 1)
	require.Contains(t, got.Data, eth2p0.ValidatorIndex(10))

	duties, err := viaCharon.IzarAttesterDuties(ctx, &eth2api.AttesterDutiesOpts{Epoch: eth2p0.Epoch(current), Indices: []eth2p0.ValidatorIndex{10, 11, 12, 13}})
	require.NoError(t, err)
	require.NotEmpty(t, duties.Data)
}

// headEvent is the part of a head event silver-vc reads.
type headEvent struct {
	Slot                      string `json:"slot"`
	Block                     string `json:"block"`
	PreviousDutyDependentRoot string `json:"previous_duty_dependent_root"`
	CurrentDutyDependentRoot  string `json:"current_duty_dependent_root"`
}

// readHeadEvent subscribes as silver-vc does and returns the first head event, which must come within two slots.
func readHeadEvent(t *testing.T, base string) headEvent {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second+time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/eth/v1/events?topics=head&topics=execution_payload_available", nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	var event string

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if name, ok := strings.CutPrefix(line, "event:"); ok {
			event = strings.TrimSpace(name)
			continue
		}

		payload, ok := strings.CutPrefix(line, "data:")
		if !ok || event != "head" {
			continue
		}

		var e headEvent
		require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(payload)), &e))
		require.NotEmpty(t, e.PreviousDutyDependentRoot)

		return e
	}

	require.Fail(t, "no head event", "%v", scanner.Err())

	return headEvent{}
}

// silverEntries checks a JSON answer's envelope as silver-vc parses it (data an array, a 32-byte root field if named)
// and each entry with check, and returns the entries.
func silverEntries(t *testing.T, body []byte, rootField string, check func(*testing.T, map[string]json.RawMessage)) []map[string]json.RawMessage {
	t.Helper()

	var envelope map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &envelope))

	if rootField != "" {
		silverHex(t, envelope, rootField, 32)
	}

	var entries []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(envelope["data"], &entries))
	require.NotNil(t, entries, "data is an array")

	if check != nil {
		for _, e := range entries {
			check(t, e)
		}
	}

	return entries
}

// silverUint checks a Uint64 field: a JSON string of decimal digits.
func silverUint(t *testing.T, obj map[string]json.RawMessage, field string) uint64 {
	t.Helper()

	var s string
	require.NoError(t, json.Unmarshal(obj[field], &s), field)
	require.NotEmpty(t, s, field)
	require.Empty(t, strings.TrimLeft(s, "0123456789"), field)

	v, err := strconv.ParseUint(s, 10, 64)
	require.NoError(t, err, field)

	return v
}

// silverHex checks a bytes field: 0x-prefixed hex of exactly n bytes.
func silverHex(t *testing.T, obj map[string]json.RawMessage, field string, n int) []byte {
	t.Helper()

	var s string
	require.NoError(t, json.Unmarshal(obj[field], &s), field)

	digits, ok := strings.CutPrefix(s, "0x")
	require.True(t, ok, field)

	b, err := hex.DecodeString(digits)
	require.NoError(t, err, field)
	require.Len(t, b, n, field)

	return b
}

// silverKey checks a public key field: 40 bytes, or 48 with eight zero bytes first.
func silverKey(t *testing.T, obj map[string]json.RawMessage, field string) {
	t.Helper()

	var s string
	require.NoError(t, json.Unmarshal(obj[field], &s), field)

	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	require.NoError(t, err, field)
	require.True(t, strings.HasPrefix(s, "0x"), field)

	switch len(b) {
	case izar.PublicKeyLength:
	case 48:
		require.Equal(t, make([]byte, 8), b[:8], "a 48-byte key is a padded XMSS key")
	default:
		require.Fail(t, "public key is neither 40 nor 48 bytes", "%s: %d bytes", field, len(b))
	}
}
