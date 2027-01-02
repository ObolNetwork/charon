// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	eth2api "github.com/attestantio/go-eth2-client/api"
	apiv1izar "github.com/attestantio/go-eth2-client/api/v1/izar"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/core/pqdv"
)

// fakePQ is a PQ handler that records the submitted attestations.
type fakePQ struct {
	submitted int
}

func (*fakePQ) SubmitShares(context.Context, []byte) ([]pqdv.SharesResult, error) { return nil, nil }

func (*fakePQ) SelectionHeader(context.Context, uint64, eth2p0.AttestationData) (string, error) {
	return "[]", nil
}

func (*fakePQ) PTCSelectionHeader(context.Context, uint64, gloas.PayloadAttestationData) (string, error) {
	return "[]", nil
}

func (*fakePQ) SubmitPayloadAttestations(context.Context, []byte) error { return nil }

func (f *fakePQ) SubmitAttestations(_ context.Context, body []byte) error {
	f.submitted++

	if !bytes.HasPrefix(body, []byte("[")) {
		return pqdv.RequestError{Message: "invalid attestations body"}
	}

	if strings.Contains(string(body), "bls") {
		return pqdv.RequestError{Message: "some attestations failed", Failures: []pqdv.Failure{{Index: 0, Message: "BAD_PARTIAL: not a pq partial attestation"}}}
	}

	return nil
}

// noDuties is a duty source for tests that don't call the duty routes: its beacon node is unreachable.
func noDuties() PQDutySource {
	return NewPQBeaconDuties(unreachableBN{}, nil)
}

// unreachableBN is a beacon node client whose every call fails.
type unreachableBN struct{}

var errUnreachable = errors.New("beacon node unreachable")

func (unreachableBN) IzarValidators(context.Context, *eth2api.IzarValidatorsOpts) (*eth2api.Response[map[eth2p0.ValidatorIndex]*apiv1izar.Validator], error) {
	return nil, errUnreachable
}

func (unreachableBN) IzarAttesterDuties(context.Context, *eth2api.AttesterDutiesOpts) (*eth2api.Response[[]*apiv1izar.AttesterDuty], error) {
	return nil, errUnreachable
}

func (unreachableBN) IzarProposerDuties(context.Context, *eth2api.ProposerDutiesOpts) (*eth2api.Response[[]*apiv1izar.ProposerDuty], error) {
	return nil, errUnreachable
}

func (unreachableBN) IzarPTCDuties(context.Context, *eth2api.PTCDutiesOpts) (*eth2api.Response[[]*apiv1izar.PTCDuty], error) {
	return nil, errUnreachable
}

// TestPQCarrier covers the PQ routes: every response is no-store (an empty 200, a 400, a 415 and a proxied response),
// submitted attestations never reach the BLS handler, unsupported media types are refused, and a request is served
// whatever listener it arrived on (decision Q4: the PQ routes ride the normal validator API). A router without
// WithPQ is unchanged, and WithPQ without a duty source is refused.
func TestPQCarrier(t *testing.T) {
	handler := testHandler{
		ProxyFunc: func(context.Context, *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Header: make(http.Header)}, nil
		},
	}

	pq := new(fakePQ)

	router, err := NewRouter(handler, false, WithPQ(pq, noDuties()))
	require.NoError(t, err)

	server := httptest.NewServer(router)
	defer server.Close()

	post := func(path, contentType, body string) *http.Response {
		t.Helper()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", contentType)

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)

		_ = resp.Body.Close()

		return resp
	}

	const submit = "/eth/v2/beacon/pool/attestations"

	for _, tc := range []struct {
		name, path, contentType, body string
		status                        int
	}{
		{name: "empty 200", path: "/eth/v1/validator/distributed_validator_selections", contentType: "application/json", body: "[]", status: http.StatusOK},
		{name: "pq partials", path: submit, contentType: "application/json", body: "[]", status: http.StatusOK},
		{name: "bls signature on the pq path", path: submit, contentType: "application/json", body: `[{"signature":"bls"}]`, status: http.StatusBadRequest},
		{name: "malformed body", path: submit, contentType: "application/json", body: "{", status: http.StatusBadRequest},
		{name: "ssz", path: submit, contentType: "application/octet-stream", body: "\x00", status: http.StatusUnsupportedMediaType},
		{name: "unknown media type", path: submit, contentType: "text/plain", body: "[]", status: http.StatusUnsupportedMediaType},
		{name: "ssz selections", path: "/eth/v1/validator/distributed_validator_selections", contentType: "application/octet-stream", body: "\x00", status: http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := post(tc.path, tc.contentType, tc.body)
			require.Equal(t, tc.status, resp.StatusCode)
			require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		})
	}

	require.Equal(t, 3, pq.submitted, "every JSON submission goes to the PQ handler")

	// A proxied response is no-store too.
	resp, err := http.Get(server.URL + "/eth/v1/node/syncing")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))

	// Any listener is served: a LAN address, a wildcard, none recorded, loopback and a unix socket.
	for _, addr := range []net.Addr{
		&net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 3600},
		&net.TCPAddr{IP: net.IPv4zero, Port: 3600},
		nil,
		&net.TCPAddr{IP: net.IPv6loopback, Port: 3600},
		&net.UnixAddr{Name: "/run/charon/vapi.sock", Net: "unix"},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/eth/v1/validator/distributed_validator_selections", strings.NewReader("[]"))
		if addr != nil {
			req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, addr))
		}

		req.Header.Set("Content-Type", "application/json")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, "%v", addr)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	}

	_, err = NewRouter(handler, false, WithPQ(pq, nil))
	require.ErrorContains(t, err, "without a duty source")

	// Without WithPQ: no no-store, and the BLS submit handler gets the attestations. (The PQ router has no BLS submit
	// function: a call would have failed above.)
	var bls int

	handler.SubmitAttestationsFunc = func(context.Context, *eth2api.SubmitAttestationsOpts) error {
		bls++
		return nil
	}

	plain, err := NewRouter(handler, false)
	require.NoError(t, err)

	plainServer := httptest.NewServer(plain)
	defer plainServer.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, plainServer.URL+submit, strings.NewReader("[]"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Eth-Consensus-Version", "electra")

	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Empty(t, resp.Header.Get("Cache-Control"))
	require.Equal(t, 1, bls)
}

// resultsPQ is a PQ handler whose selections reply carries results: all stored, or a partial failure.
type resultsPQ struct {
	fakePQ

	fail bool
}

func (r *resultsPQ) SubmitShares(context.Context, []byte) ([]pqdv.SharesResult, error) {
	results := []pqdv.SharesResult{{ValidatorIndex: "7", LeafIndex: "16777217"}}
	if r.fail {
		return nil, pqdv.RequestError{Message: "some entries failed", Failures: []pqdv.Failure{{Index: 0, Message: "LATE: past the duty's cutoff"}}, Data: results}
	}

	return results, nil
}

// TestPQSelectionsResults: the selections reply carries the per-entry results in data, in a 200 and next to the
// failures of a 400, and never in a header.
func TestPQSelectionsResults(t *testing.T) {
	for _, fail := range []bool{false, true} {
		router, err := NewRouter(testHandler{}, false, WithPQ(&resultsPQ{fail: fail}, noDuties()))
		require.NoError(t, err)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/eth/v1/validator/distributed_validator_selections", strings.NewReader("[]"))
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}))
		req.Header.Set("Content-Type", "application/json")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		var body struct {
			Code     int                 `json:"code"`
			Failures []indexedFailure    `json:"failures"`
			Data     []pqdv.SharesResult `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
		require.Len(t, body.Data, 1)
		require.Equal(t, "16777217", body.Data[0].LeafIndex)
		require.Contains(t, rec.Body.String(), `"commitment":null,"proof":null`)

		for name := range rec.Header() {
			require.NotContains(t, strings.ToLower(name), "proof")
		}

		if fail {
			require.Equal(t, http.StatusBadRequest, rec.Code)
			require.Len(t, body.Failures, 1)
		} else {
			require.Equal(t, http.StatusOK, rec.Code)
			require.Empty(t, body.Failures)
		}
	}
}
