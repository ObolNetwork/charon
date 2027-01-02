// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	apiv1izar "github.com/attestantio/go-eth2-client/api/v1/izar"
	eth2http "github.com/attestantio/go-eth2-client/http"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// izarFixture returns a beacon API answer of Silver's beacon node (testutil/beaconmock/testdata/izar).
func izarFixture(t *testing.T, name string) []byte {
	t.Helper()

	b, err := os.ReadFile(filepath.Join("..", "..", "testutil", "beaconmock", "testdata", "izar", name))
	require.NoError(t, err)

	return b
}

func xmssKey(b byte) izar.XMSSPubKey {
	return izar.XMSSPubKey(bytes.Repeat([]byte{b}, izar.PublicKeyLength))
}

// padded48 is the 48-byte id of an XMSS key, 0x00×8 ‖ key, as Silver's validator client sends it.
func padded48(b byte) string {
	return "0x0000000000000000" + strings.Repeat(hexByte(b), izar.PublicKeyLength)
}

func hexByte(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&0xf]})
}

type bnRequest struct {
	method, path, body string
}

// fakeIzarBN serves fixed answers by "METHOD path" through a go-eth2-client HTTP client, and records the requests other
// than its sync, version and spec checks; any other request gets a 404.
func fakeIzarBN(t *testing.T, answers map[string][]byte, statuses map[string]int) (PQBeaconClient, func() []bnRequest) {
	t.Helper()

	var (
		mu   sync.Mutex
		reqs []bnRequest
		spec = izarFixture(t, "spec.json")
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/eth/v1/node/syncing":
			_, _ = w.Write([]byte(`{"data":{"head_slot":"1","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}`))
			return
		case "/eth/v1/node/version":
			_, _ = w.Write([]byte(`{"data":{"version":"silver/v0.1.0"}}`))
			return
		case "/eth/v1/config/spec":
			_, _ = w.Write(spec)
			return
		}

		body, _ := io.ReadAll(r.Body)
		k := r.Method + " " + r.URL.Path

		mu.Lock()

		reqs = append(reqs, bnRequest{method: r.Method, path: r.URL.Path, body: string(body)})
		mu.Unlock()

		if status, ok := statuses[k]; ok {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"code":503,"message":"not yet"}`))

			return
		}

		answer, ok := answers[k]
		if !ok {
			http.NotFound(w, r)
			return
		}

		_, _ = w.Write(answer)
	}))
	t.Cleanup(srv.Close)

	cl, err := eth2http.New(t.Context(), eth2http.WithAddress(srv.URL), eth2http.WithLogLevel(zerolog.Disabled))
	require.NoError(t, err)

	bn, ok := cl.(PQBeaconClient)
	require.True(t, ok)

	return bn, func() []bnRequest {
		mu.Lock()
		defer mu.Unlock()

		return append([]bnRequest(nil), reqs...)
	}
}

func TestPQValidatorIDs(t *testing.T) {
	keys, indices, err := pqValidatorIDs([]string{"7", "0x" + strings.Repeat("02", 40), padded48(3), "0"})
	require.NoError(t, err)
	require.Equal(t, []izar.XMSSPubKey{xmssKey(2), xmssKey(3)}, keys)
	require.Equal(t, []eth2p0.ValidatorIndex{7, 0}, indices)

	for _, bad := range []string{
		"",
		"-1",
		"1e3",
		"18446744073709551616",          // past uint64
		"0x" + strings.Repeat("aa", 48), // a BLS key: 48 bytes not starting with eight zero bytes
		"0x" + strings.Repeat("02", 41), // neither width
		"0x" + strings.Repeat("zz", 40), // not hex
		strings.Repeat("02", 40),        // no 0x
		"0x00000000000000" + strings.Repeat("02", 41), // 48 bytes with seven zero bytes
	} {
		_, _, err := pqValidatorIDs([]string{bad})
		require.Error(t, err, "%q", bad)

		var aerr apiError
		require.ErrorAs(t, err, &aerr)
		require.Equal(t, http.StatusBadRequest, aerr.StatusCode)
	}
}

// TestPQDutyRoutes covers the intercepted routes against Silver's answers: only cluster validators come back, re-encoded
// from the typed values, other validators' ids never reach the beacon node, proposer and PTC duties are empty with the
// beacon node's dependent root, the v1 proposer route is refused, and a beacon node refusal keeps its status.
func TestPQDutyRoutes(t *testing.T) {
	bn, reqs := fakeIzarBN(t, map[string][]byte{
		"POST /eth/v1/beacon/states/head/validators": izarFixture(t, "validators_by_padded48.json"),
		"POST /eth/v1/validator/duties/attester/5":   izarFixture(t, "attester_duties_e5.json"),
		"GET /eth/v2/validator/duties/proposer/5":    izarFixture(t, "proposer_duties_v2.json"),
		"POST /eth/v1/validator/duties/ptc/5":        izarFixture(t, "ptc_duties_e5.json"),
	}, map[string]int{
		"POST /eth/v1/validator/duties/attester/9": http.StatusServiceUnavailable,
	})

	// The cluster has the keys of indices 0, 1 and 3 (0x01…, 0x02… and 0x04…).
	src := NewPQBeaconDuties(bn, []izar.XMSSPubKey{xmssKey(1), xmssKey(2), xmssKey(4)})
	router, err := NewRouter(testHandler{}, false, WithPQ(new(fakePQ), src))
	require.NoError(t, err)

	do := func(method, target, body string) (int, []byte) {
		t.Helper()

		req := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		return rec.Code, rec.Body.Bytes()
	}

	entries := func(body []byte) []json.RawMessage {
		t.Helper()

		var resp struct {
			Data []json.RawMessage `json:"data"`
		}
		require.NoError(t, json.Unmarshal(body, &resp))
		require.NotNil(t, resp.Data, "data is an array, never null")

		return resp.Data
	}

	// typedEntry is a fixture's first entry decoded and re-encoded through the typed values, as charon serves it.
	typedEntry := func(name string, typed json.Marshaler) string {
		t.Helper()

		require.NoError(t, json.Unmarshal(entries(izarFixture(t, name))[0], typed))
		b, err := typed.MarshalJSON()
		require.NoError(t, err)

		return string(b)
	}

	t.Run("validators", func(t *testing.T) {
		before := len(reqs())

		code, body := do(http.MethodPost, "/eth/v1/beacon/states/head/validators", `{"ids":["`+padded48(2)+`","`+padded48(9)+`"]}`)
		require.Equal(t, http.StatusOK, code, string(body))
		require.JSONEq(t, `{"execution_optimistic":false,"finalized":true,"data":[`+typedEntry("validators_by_padded48.json", new(apiv1izar.Validator))+`]}`, string(body))

		got := reqs()[before:]
		require.Len(t, got, 1)
		require.JSONEq(t, `{"ids":["0x`+strings.Repeat("02", 40)+`"]}`, got[0].body, "another validator's key never reaches the beacon node")

		// The same by query, with a 40-byte key.
		code, body = do(http.MethodGet, "/eth/v1/beacon/states/head/validators?id=0x"+strings.Repeat("02", 40), "")
		require.Equal(t, http.StatusOK, code, string(body))
		require.Len(t, entries(body), 1)
	})

	t.Run("validators of others only", func(t *testing.T) {
		before := len(reqs())

		code, body := do(http.MethodPost, "/eth/v1/beacon/states/head/validators", `{"ids":["`+padded48(9)+`"]}`)
		require.Equal(t, http.StatusOK, code)
		require.Empty(t, entries(body))
		require.Len(t, reqs(), before, "no beacon node call: an empty id list would ask for every validator")
	})

	t.Run("validators refused", func(t *testing.T) {
		for _, body := range []string{
			`{"ids":["0x` + strings.Repeat("aa", 48) + `"]}`,
			`{"ids":["1"],"statuses":["active_ongoing"]}`,
			`{"ids":`,
		} {
			code, _ := do(http.MethodPost, "/eth/v1/beacon/states/head/validators", body)
			require.Equal(t, http.StatusBadRequest, code, body)
		}

		code, _ := do(http.MethodGet, "/eth/v1/beacon/states/head/validators?id=1&status=active_ongoing", "")
		require.Equal(t, http.StatusBadRequest, code)
	})

	t.Run("validator", func(t *testing.T) {
		code, body := do(http.MethodGet, "/eth/v1/beacon/states/head/validators/"+padded48(2), "")
		require.Equal(t, http.StatusOK, code, string(body))
		require.JSONEq(t, `{"execution_optimistic":false,"finalized":true,"data":`+typedEntry("validators_by_padded48.json", new(apiv1izar.Validator))+`}`, string(body))

		code, _ = do(http.MethodGet, "/eth/v1/beacon/states/head/validators/"+padded48(9), "")
		require.Equal(t, http.StatusNotFound, code)
	})

	t.Run("attester duties", func(t *testing.T) {
		before := len(reqs())

		// Silver's answer has indices 1 (0x02…) and 2 (0x03…): only the cluster's is served.
		code, body := do(http.MethodPost, "/eth/v1/validator/duties/attester/5", `["1","2"]`)
		require.Equal(t, http.StatusOK, code, string(body))
		require.JSONEq(t, `{"dependent_root":"0x7f00000000000000000000000000000000000000000000000000000000000000","execution_optimistic":false,"data":[`+typedEntry("attester_duties_e5.json", new(apiv1izar.AttesterDuty))+`]}`, string(body))
		require.JSONEq(t, `["1","2"]`, reqs()[before].body)
	})

	t.Run("proposer duties are empty, ptc duties served", func(t *testing.T) {
		// The source has cluster duties in both (0x04… proposes, 0x01… is in the PTC); the router serves the PTC ones
		// only: charon runs leanXMSS PTC votes, not proposals yet.
		prop, err := src.ProposerDuties(t.Context(), 5)
		require.NoError(t, err)
		require.NotEmpty(t, prop.Data)

		ptc, err := src.PTCDuties(t.Context(), 5, []eth2p0.ValidatorIndex{0, 1, 3})
		require.NoError(t, err)
		require.NotEmpty(t, ptc.Data)

		code, body := do(http.MethodGet, "/eth/v2/validator/duties/proposer/5", `["0","1","3"]`)
		require.Equal(t, http.StatusOK, code)
		require.JSONEq(t, `{"dependent_root":"0x7f00000000000000000000000000000000000000000000000000000000000000","execution_optimistic":false,"data":[]}`, string(body))

		code, body = do(http.MethodPost, "/eth/v1/validator/duties/ptc/5", `["0","1","3"]`)
		require.Equal(t, http.StatusOK, code)

		var served struct {
			Data []*apiv1izar.PTCDuty `json:"data"`
		}
		require.NoError(t, json.Unmarshal(body, &served))
		require.Len(t, served.Data, len(ptc.Data))

		// The v1 route is refused: Izar validator clients use v2.
		code, _ = do(http.MethodGet, "/eth/v1/validator/duties/proposer/5", "")
		require.Equal(t, http.StatusBadRequest, code)
	})

	t.Run("beacon node refusal keeps its status", func(t *testing.T) {
		code, body := do(http.MethodPost, "/eth/v1/validator/duties/attester/9", `["1"]`)
		require.Equal(t, http.StatusServiceUnavailable, code, string(body))
	})
}

// TestPQBeaconDutiesFilter: entries of other validators in the beacon node's answer are dropped, here a validator
// asked by index that isn't the cluster's.
func TestPQBeaconDutiesFilter(t *testing.T) {
	other := bytes.ReplaceAll(izarFixture(t, "validators_by_padded48.json"), []byte(strings.Repeat("02", 40)), []byte(strings.Repeat("03", 40)))
	bn, _ := fakeIzarBN(t, map[string][]byte{"POST /eth/v1/beacon/states/head/validators": other}, nil)

	set, err := NewPQBeaconDuties(bn, []izar.XMSSPubKey{xmssKey(2)}).Validators(t.Context(), "head", nil, []eth2p0.ValidatorIndex{1})
	require.NoError(t, err)
	require.True(t, metadataBool(set.Metadata, "finalized"))
	require.Empty(t, set.Data)
}
