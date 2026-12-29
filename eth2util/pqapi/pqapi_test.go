// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqapi_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/eth2util/pqapi"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()

	b, err := os.ReadFile(filepath.Join("..", "..", "testutil", "beaconmock", "testdata", "izar", name))
	require.NoError(t, err)

	return b
}

// firstEntry returns the first entry of a fixture's data array.
func firstEntry(t *testing.T, body []byte) string {
	t.Helper()

	var envelope struct {
		Data []json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &envelope))
	require.NotEmpty(t, envelope.Data)

	return string(envelope.Data[0])
}

// stripRaw returns the entries without their raw JSON, after checking each has some.
func stripRaw[T any](t *testing.T, entries []T, raw func(*T) *json.RawMessage) []T {
	t.Helper()

	resp := make([]T, 0, len(entries))
	for _, e := range entries {
		r := raw(&e)
		require.NotEmpty(t, *r)
		*r = nil

		resp = append(resp, e)
	}

	return resp
}

func valRaw(v *pqapi.Validator) *json.RawMessage    { return &v.Raw }
func attRaw(d *pqapi.AttesterDuty) *json.RawMessage { return &d.Raw }
func slotRaw(d *pqapi.SlotDuty) *json.RawMessage    { return &d.Raw }

func key(b byte) pqapi.XMSSPubKey {
	return pqapi.XMSSPubKey(bytes.Repeat([]byte{b}, pqapi.XMSSPubKeySize))
}

type served struct {
	method, path, body string
	header             http.Header
}

// serve returns a client of a server answering each "METHOD path" with its body (status 200), or 404.
func serve(t *testing.T, answers map[string][]byte) (pqapi.Client, func() []served) {
	t.Helper()

	var (
		mu   sync.Mutex
		reqs []served
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)

		mu.Lock()

		reqs = append(reqs, served{method: r.Method, path: r.URL.Path, body: string(b), header: r.Header.Clone()})
		mu.Unlock()

		resp, ok := answers[r.Method+" "+r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":404,"message":"no fixture"}`))

			return
		}

		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)

	return pqapi.New(srv.URL, 5*time.Second, map[string]string{"X-Test": "1"}), func() []served {
		mu.Lock()
		defer mu.Unlock()

		return append([]served(nil), reqs...)
	}
}

func TestValidators(t *testing.T) {
	const path = "POST /eth/v1/beacon/states/head/validators"

	// Silver answers with the 48-byte padded key; a 40-byte key is accepted too.
	padded := fixture(t, "validators_by_padded48.json")
	short := bytes.Replace(padded, []byte(`"0x0000000000000000`), []byte(`"0x`), 1)
	require.NotEqual(t, padded, short)

	for name, answer := range map[string][]byte{"padded": padded, "short": short} {
		t.Run(name, func(t *testing.T) {
			cl, reqs := serve(t, map[string][]byte{path: answer})

			vals, err := cl.Validators(t.Context(), "head", []pqapi.XMSSPubKey{key(2)})
			require.NoError(t, err)
			require.Len(t, vals, 1)
			require.JSONEq(t, firstEntry(t, answer), string(vals[0].Raw), "the entry as the beacon node wrote it")
			require.Equal(t, pqapi.Validator{
				Index:            1,
				Status:           "active_ongoing",
				PubKey:           key(2),
				VRFRoot:          [pqapi.VRFRootSize]byte(bytes.Repeat([]byte{6}, pqapi.VRFRootSize)),
				EffectiveBalance: 32_000_000_000,
				ActivationEpoch:  0,
				ExitEpoch:        ^uint64(0),
			}, stripRaw(t, vals, valRaw)[0])

			got := reqs()
			require.Len(t, got, 1)
			require.JSONEq(t, `{"ids":["0x0000000000000000`+strings.Repeat("02", pqapi.XMSSPubKeySize)+`"]}`, got[0].body)
			require.Equal(t, "application/json", got[0].header.Get("Content-Type"))
			require.Equal(t, "1", got[0].header.Get("X-Test"))
		})
	}

	t.Run("by index", func(t *testing.T) {
		cl, reqs := serve(t, map[string][]byte{path: fixture(t, "validators_by_index.json")})

		vals, err := cl.ValidatorsByIndex(t.Context(), "head", []uint64{1})
		require.NoError(t, err)
		require.Len(t, vals, 1)
		require.Equal(t, key(2), vals[0].PubKey)
		require.JSONEq(t, `{"ids":["1"]}`, reqs()[0].body)
	})

	t.Run("by id", func(t *testing.T) {
		cl, reqs := serve(t, map[string][]byte{path: fixture(t, "validators_by_padded48.json")})

		set, err := cl.ValidatorsByID(t.Context(), "head", []pqapi.XMSSPubKey{key(2)}, []uint64{7})
		require.NoError(t, err)
		require.False(t, set.ExecutionOptimistic)
		require.True(t, set.Finalized)
		require.Len(t, set.Data, 1)
		require.JSONEq(t, `{"ids":["0x0000000000000000`+strings.Repeat("02", pqapi.XMSSPubKeySize)+`","7"]}`, reqs()[0].body)

		// No ids would ask for every validator: refused before any request.
		_, err = cl.ValidatorsByID(t.Context(), "head", nil, nil)
		require.ErrorContains(t, err, "without ids")
		require.Len(t, reqs(), 1)
	})
}

func TestDuties(t *testing.T) {
	cl, reqs := serve(t, map[string][]byte{
		"POST /eth/v1/validator/duties/attester/5": fixture(t, "attester_duties_e5.json"),
		"GET /eth/v2/validator/duties/proposer/5":  fixture(t, "proposer_duties_v2.json"),
		"POST /eth/v1/validator/duties/ptc/5":      fixture(t, "ptc_duties_e5.json"),
	})

	dependent := [32]byte{0x7f}

	att, err := cl.AttesterDuties(t.Context(), 5, []uint64{0, 1, 2, 3})
	require.NoError(t, err)
	require.Equal(t, dependent, att.DependentRoot)
	require.False(t, att.ExecutionOptimistic)
	require.Equal(t, []pqapi.AttesterDuty{
		{PubKey: key(2), ValidatorIndex: 1, CommitteeLength: 1, CommitteesAtSlot: 1, Slot: 175},
		{PubKey: key(3), ValidatorIndex: 2, CommitteeLength: 1, CommitteesAtSlot: 1, Slot: 183},
	}, stripRaw(t, att.Data, attRaw))
	require.JSONEq(t, firstEntry(t, fixture(t, "attester_duties_e5.json")), string(att.Data[0].Raw))
	require.JSONEq(t, `["0","1","2","3"]`, reqs()[0].body)

	// A padded duty key is accepted, as Silver's validator client accepts it.
	paddedCl, _ := serve(t, map[string][]byte{
		"POST /eth/v1/validator/duties/attester/5": bytes.ReplaceAll(fixture(t, "attester_duties_e5.json"), []byte(`"0x02`), []byte(`"0x000000000000000002`)),
	})
	padded, err := paddedCl.AttesterDuties(t.Context(), 5, []uint64{1})
	require.NoError(t, err)
	require.Equal(t, stripRaw(t, att.Data, attRaw)[0], stripRaw(t, padded.Data, attRaw)[0])

	prop, err := cl.ProposerDuties(t.Context(), 5)
	require.NoError(t, err)
	require.Equal(t, dependent, prop.DependentRoot)
	require.Len(t, prop.Data, 32)
	require.Equal(t, pqapi.SlotDuty{PubKey: key(4), ValidatorIndex: 3, Slot: 160}, stripRaw(t, prop.Data, slotRaw)[0])

	ptc, err := cl.PTCDuties(t.Context(), 5, []uint64{0, 1, 2, 3})
	require.NoError(t, err)
	require.Equal(t, dependent, ptc.DependentRoot)
	require.NotEmpty(t, ptc.Data)
	require.Equal(t, pqapi.SlotDuty{PubKey: key(1), ValidatorIndex: 0, Slot: 160}, stripRaw(t, ptc.Data, slotRaw)[0])
}

// TestStrict checks that a malformed field anywhere fails the whole response, as Silver's validator client parses.
func TestStrict(t *testing.T) {
	validators := string(fixture(t, "validators_by_padded48.json"))
	duties := string(fixture(t, "attester_duties_e5.json"))
	k2 := strings.Repeat("02", pqapi.XMSSPubKeySize)

	tests := []struct {
		name, validators, duties string
	}{
		{name: "39-byte duty key", duties: strings.Replace(duties, `"0x`+k2+`"`, `"0x`+k2[2:]+`"`, 1)},
		{name: "duty key without 0x", duties: strings.Replace(duties, `"0x`+k2+`"`, `"`+k2+`"`, 1)},
		{name: "48-byte duty key not padded", duties: strings.Replace(duties, `"0x`+k2+`"`, `"0x0000000000000001`+k2+`"`, 1)},
		{name: "number not string", duties: strings.Replace(duties, `"validator_index": "1"`, `"validator_index": 1`, 1)},
		{name: "hex uint", duties: strings.Replace(duties, `"slot": "175"`, `"slot": "0xaf"`, 1)},
		{name: "signed uint", duties: strings.Replace(duties, `"slot": "175"`, `"slot": "+175"`, 1)},
		{name: "missing field", duties: strings.Replace(duties, `"committees_at_slot": "1",`, ``, 1)},
		{name: "missing dependent root", duties: strings.Replace(duties, `"dependent_root"`, `"other_root"`, 1)},
		{name: "short dependent root", duties: strings.Replace(duties, `"0x7f00`, `"0x7f`, 1)},
		{name: "padding not zero", validators: strings.Replace(validators, `"0x0000000000000000`+k2, `"0x0100000000000000`+k2, 1)},
		{name: "41-byte key", validators: strings.Replace(validators, `"0x0000000000000000`+k2, `"0x00`+k2, 1)},
		{name: "missing vrf root", validators: strings.Replace(validators, `"vrf_root"`, `"vrf"`, 1)},
		{name: "no data", validators: strings.Replace(validators, `"data"`, `"other"`, 1)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.duties != "" {
				require.NotEqual(t, duties, test.duties, "the case changes the fixture")

				cl, _ := serve(t, map[string][]byte{"POST /eth/v1/validator/duties/attester/5": []byte(test.duties)})
				_, err := cl.AttesterDuties(t.Context(), 5, []uint64{1})
				require.Error(t, err)
			}

			if test.validators != "" {
				require.NotEqual(t, validators, test.validators, "the case changes the fixture")

				cl, _ := serve(t, map[string][]byte{"POST /eth/v1/beacon/states/head/validators": []byte(test.validators)})
				_, err := cl.Validators(t.Context(), "head", []pqapi.XMSSPubKey{key(2)})
				require.Error(t, err)
			}
		})
	}
}

func TestSubmitAttestations(t *testing.T) {
	var sig pqapi.Signature
	for i := range sig {
		sig[i] = byte(i)
	}

	var data eth2p0.AttestationData
	require.NoError(t, json.Unmarshal(mustData(t, fixture(t, "attestation_data.json")), &data))

	att := pqapi.SingleAttestation{CommitteeIndex: 0, AttesterIndex: 1, Data: &data, Signature: sig}

	cl, reqs := serve(t, map[string][]byte{"POST /eth/v2/beacon/pool/attestations": []byte(`{}`)})
	require.NoError(t, cl.SubmitAttestations(t.Context(), "izar", []pqapi.SingleAttestation{att}))

	got := reqs()
	require.Len(t, got, 1)
	require.Equal(t, "izar", got[0].header.Get("Eth-Consensus-Version"))

	var body []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(got[0].body), &body))
	require.Len(t, body, 1)
	require.JSONEq(t, `"0"`, string(body[0]["committee_index"]))
	require.JSONEq(t, `"1"`, string(body[0]["attester_index"]))
	require.JSONEq(t, string(mustData(t, fixture(t, "attestation_data.json"))), string(body[0]["data"]))
	require.JSONEq(t, `"0x`+hex.EncodeToString(sig[:])+`"`, string(body[0]["signature"]))
	require.Len(t, body[0], 4)

	require.ErrorContains(t, cl.SubmitAttestations(t.Context(), "", []pqapi.SingleAttestation{att}), "consensus version")

	// A refusal carries the beacon node's per-entry messages.
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":400,"message":"some failed","failures":[{"index":"0","message":"invalid attestation signature"}]}`))
	}))
	defer refusing.Close()

	err := pqapi.New(refusing.URL, time.Second, nil).SubmitAttestations(t.Context(), "izar", []pqapi.SingleAttestation{att})

	var apiErr pqapi.APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusBadRequest, apiErr.Status)
	require.Equal(t, "/eth/v2/beacon/pool/attestations", apiErr.Path)
	require.Equal(t, "some failed; 0: invalid attestation signature", apiErr.Message)
}

func mustData(t *testing.T, b []byte) []byte {
	t.Helper()

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal(b, &envelope))

	return envelope.Data
}

// TestForkNameAt reads fork names from the spec as go-eth2-client parses Silver's answer: Gloas at genesis, Heze at
// epoch 1, Izar at epoch 5.
func TestForkNameAt(t *testing.T) {
	files := map[string]string{
		"/eth/v1/config/spec":    "spec.json",
		"/eth/v1/node/syncing":   "node_syncing.json",
		"/eth/v1/node/version":   "node_version.json",
		"/eth/v1/beacon/genesis": "genesis.json",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := files[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		_, _ = w.Write(fixture(t, name))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	cl, err := eth2wrap.NewMultiHTTP(ctx, 5*time.Second, [4]byte{9}, nil, []string{srv.URL}, nil)
	require.NoError(t, err)

	spec, err := cl.Spec(ctx, &eth2api.SpecOpts{})
	require.NoError(t, err)

	for epoch, want := range map[uint64]string{0: "gloas", 1: "heze", 4: "heze", 5: "izar", 1 << 40: "izar"} {
		got, err := pqapi.ForkNameAt(spec.Data, epoch)
		require.NoError(t, err)
		require.Equal(t, want, got, "epoch %d", epoch)
	}

	got, err := pqapi.ForkNameAt(map[string]any{}, 3)
	require.NoError(t, err)
	require.Equal(t, "phase0", got)

	_, err = pqapi.ForkNameAt(map[string]any{"IZAR_FORK_EPOCH": "5"}, 5)
	require.Error(t, err)
}

// TestOrbDevnet1Captures parses answers captured from a running orb-devnet-1 beacon node (Silver;
// testutil/beaconmock/testdata/izar/orb-devnet-1) and checks they agree with each other: the same keys by validator
// index across routes, and the dependent roots of a head event of epoch 2.
func TestOrbDevnet1Captures(t *testing.T) {
	captured := func(name string) []byte {
		return fixture(t, filepath.Join("orb-devnet-1", name))
	}

	cl, _ := serve(t, map[string][]byte{
		"POST /eth/v1/validator/duties/attester/2": captured("attester_duties_e2.json"),
		"POST /eth/v1/validator/duties/attester/3": captured("attester_duties_e3.json"),
		"GET /eth/v2/validator/duties/proposer/2":  captured("proposer_duties_v2_e2.json"),
		"GET /eth/v1/validator/duties/proposer/2":  captured("proposer_duties_v1_e2.json"),
		"POST /eth/v1/validator/duties/ptc/2":      captured("ptc_duties_e2.json"),
	})

	// Validator records carry the 48-byte padded key, whichever form the request used.
	keys := make(map[uint64]pqapi.XMSSPubKey)

	for _, name := range []string{"validators_by_padded48.json", "validators_by_index.json", "validators_by_xmss40.json"} {
		valCl, _ := serve(t, map[string][]byte{"POST /eth/v1/beacon/states/head/validators": captured(name)})

		vals, err := valCl.ValidatorsByIndex(t.Context(), "head", []uint64{0, 1, 2, 3})
		require.NoError(t, err, name)
		require.NotEmpty(t, vals, name)

		for _, v := range vals {
			if k, ok := keys[v.Index]; ok {
				require.Equal(t, k, v.PubKey, "%s: validator %d", name, v.Index)
			}

			keys[v.Index] = v.PubKey
		}
	}

	require.Len(t, keys, 4)

	var head struct {
		Previous string `json:"previous_duty_dependent_root"`
		Current  string `json:"current_duty_dependent_root"`
	}

	for line := range strings.Lines(string(captured("events.txt"))) {
		if data, ok := strings.CutPrefix(line, "data: "); ok && strings.Contains(data, "duty_dependent_root") {
			require.NoError(t, json.Unmarshal([]byte(data), &head))
			break
		}
	}

	root := func(s string) [32]byte {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		require.NoError(t, err)

		return [32]byte(b)
	}
	previous, current := root(head.Previous), root(head.Current)

	att, err := cl.AttesterDuties(t.Context(), 2, []uint64{0, 1, 2, 3})
	require.NoError(t, err)
	require.Equal(t, previous, att.DependentRoot, "attester duties of E: the previous duty dependent root")
	require.Len(t, att.Data, 4)

	for _, d := range att.Data {
		require.Equal(t, keys[d.ValidatorIndex], d.PubKey, "a duty's 40-byte key is the validator's")
	}

	next, err := cl.AttesterDuties(t.Context(), 3, []uint64{0, 1, 2, 3})
	require.NoError(t, err)
	require.Equal(t, current, next.DependentRoot, "attester duties of E+1: the current duty dependent root")

	prop, err := cl.ProposerDuties(t.Context(), 2)
	require.NoError(t, err)
	require.Equal(t, previous, prop.DependentRoot, "proposer v2 duties of E")
	require.Len(t, prop.Data, 32)

	propV1, err := cl.ProposerDutiesV1(t.Context(), 2)
	require.NoError(t, err)
	require.Equal(t, current, propV1.DependentRoot, "proposer v1 duties of E")

	ptc, err := cl.PTCDuties(t.Context(), 2, []uint64{0, 1, 2, 3})
	require.NoError(t, err)
	require.Equal(t, previous, ptc.DependentRoot, "PTC duties of E")

	for _, d := range ptc.Data {
		require.Equal(t, keys[d.ValidatorIndex], d.PubKey)
	}
}
