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
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/eth2util/pqapi"
)

// izarFixture returns a beacon API answer of Silver's beacon node (testutil/beaconmock/testdata/izar).
func izarFixture(t *testing.T, name string) []byte {
	t.Helper()

	b, err := os.ReadFile(filepath.Join("..", "..", "testutil", "beaconmock", "testdata", "izar", name))
	require.NoError(t, err)

	return b
}

func xmssKey(b byte) pqapi.XMSSPubKey {
	return pqapi.XMSSPubKey(bytes.Repeat([]byte{b}, pqapi.XMSSPubKeySize))
}

// padded48 is the 48-byte id of an XMSS key, 0x00×8 ‖ key, as Silver's validator client sends it.
func padded48(b byte) string {
	return "0x0000000000000000" + strings.Repeat(hexByte(b), pqapi.XMSSPubKeySize)
}

func hexByte(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&0xf]})
}

type bnRequest struct {
	method, path, body string
}

// fakeIzarBN serves fixed answers by "METHOD path" and records the requests; any other request gets a 404.
func fakeIzarBN(t *testing.T, answers map[string][]byte, statuses map[string]int) (pqapi.Client, func() []bnRequest) {
	t.Helper()

	var (
		mu   sync.Mutex
		reqs []bnRequest
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	return pqapi.New(srv.URL, 5*time.Second, nil), func() []bnRequest {
		mu.Lock()
		defer mu.Unlock()

		return append([]bnRequest(nil), reqs...)
	}
}

func TestPQValidatorIDs(t *testing.T) {
	keys, indices, err := pqValidatorIDs([]string{"7", "0x" + strings.Repeat("02", 40), padded48(3), "0"})
	require.NoError(t, err)
	require.Equal(t, []pqapi.XMSSPubKey{xmssKey(2), xmssKey(3)}, keys)
	require.Equal(t, []uint64{7, 0}, indices)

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

// TestPQDutyRoutes covers the intercepted routes against Silver's answers: only cluster validators come back, entries
// pass unchanged, other validators' ids never reach the beacon node, proposer and PTC duties are empty with the
// beacon node's dependent root, and a beacon node refusal keeps its status.
func TestPQDutyRoutes(t *testing.T) {
	bn, reqs := fakeIzarBN(t, map[string][]byte{
		"POST /eth/v1/beacon/states/head/validators": izarFixture(t, "validators_by_padded48.json"),
		"POST /eth/v1/validator/duties/attester/5":   izarFixture(t, "attester_duties_e5.json"),
		"GET /eth/v2/validator/duties/proposer/5":    izarFixture(t, "proposer_duties_v2.json"),
		"GET /eth/v1/validator/duties/proposer/5":    izarFixture(t, "proposer_duties_v1.json"),
		"POST /eth/v1/validator/duties/ptc/5":        izarFixture(t, "ptc_duties_e5.json"),
	}, map[string]int{
		"POST /eth/v1/validator/duties/attester/9": http.StatusServiceUnavailable,
	})

	// The cluster has the keys of indices 0, 1 and 3 (0x01…, 0x02… and 0x04…).
	src := NewPQBeaconDuties(bn, []pqapi.XMSSPubKey{xmssKey(1), xmssKey(2), xmssKey(4)})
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

	firstFixtureEntry := func(name string) string {
		t.Helper()
		return string(entries(izarFixture(t, name))[0])
	}

	t.Run("validators", func(t *testing.T) {
		before := len(reqs())

		code, body := do(http.MethodPost, "/eth/v1/beacon/states/head/validators", `{"ids":["`+padded48(2)+`","`+padded48(9)+`"]}`)
		require.Equal(t, http.StatusOK, code, string(body))
		require.JSONEq(t, `{"execution_optimistic":false,"finalized":true,"data":[`+firstFixtureEntry("validators_by_padded48.json")+`]}`, string(body))

		got := reqs()[before:]
		require.Len(t, got, 1)
		require.JSONEq(t, `{"ids":["`+padded48(2)+`"]}`, got[0].body, "another validator's key never reaches the beacon node")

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
		require.JSONEq(t, `{"execution_optimistic":false,"finalized":true,"data":`+firstFixtureEntry("validators_by_padded48.json")+`}`, string(body))

		code, _ = do(http.MethodGet, "/eth/v1/beacon/states/head/validators/"+padded48(9), "")
		require.Equal(t, http.StatusNotFound, code)
	})

	t.Run("attester duties", func(t *testing.T) {
		before := len(reqs())

		// Silver's answer has indices 1 (0x02…) and 2 (0x03…): only the cluster's is served.
		code, body := do(http.MethodPost, "/eth/v1/validator/duties/attester/5", `["1","2"]`)
		require.Equal(t, http.StatusOK, code, string(body))
		require.JSONEq(t, `{"dependent_root":"0x7f00000000000000000000000000000000000000000000000000000000000000","execution_optimistic":false,"data":[`+firstFixtureEntry("attester_duties_e5.json")+`]}`, string(body))
		require.JSONEq(t, `["1","2"]`, reqs()[before].body)
	})

	t.Run("proposer and ptc duties are empty", func(t *testing.T) {
		// The source has cluster duties in both (0x04… proposes, 0x01… is in the PTC); the router serves none.
		prop, err := src.ProposerDuties(t.Context(), 5, false)
		require.NoError(t, err)
		require.NotEmpty(t, prop.Data)

		ptc, err := src.PTCDuties(t.Context(), 5, []uint64{0, 1, 3})
		require.NoError(t, err)
		require.NotEmpty(t, ptc.Data)

		for target, method := range map[string]string{
			"/eth/v2/validator/duties/proposer/5": http.MethodGet,
			"/eth/v1/validator/duties/ptc/5":      http.MethodPost,
		} {
			code, body := do(method, target, `["0","1","3"]`)
			require.Equal(t, http.StatusOK, code, target)
			require.JSONEq(t, `{"dependent_root":"0x7f00000000000000000000000000000000000000000000000000000000000000","execution_optimistic":false,"data":[]}`, string(body), target)
		}

		// The v1 route asks the beacon node's v1 route, for its dependent root.
		var v1 struct {
			DependentRoot string `json:"dependent_root"`
		}
		require.NoError(t, json.Unmarshal(izarFixture(t, "proposer_duties_v1.json"), &v1))

		code, body := do(http.MethodGet, "/eth/v1/validator/duties/proposer/5", "")
		require.Equal(t, http.StatusOK, code)
		require.JSONEq(t, `{"dependent_root":"`+v1.DependentRoot+`","execution_optimistic":false,"data":[]}`, string(body))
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

	set, err := NewPQBeaconDuties(bn, []pqapi.XMSSPubKey{xmssKey(2)}).Validators(t.Context(), "head", nil, []uint64{1})
	require.NoError(t, err)
	require.True(t, set.Finalized)
	require.Empty(t, set.Data)
}
