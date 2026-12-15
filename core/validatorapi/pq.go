// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"net"
	"net/http"
	"net/url"

	eth2client "github.com/attestantio/go-eth2-client"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/core/pqdv"
)

// maxPQSelectionsBody bounds a distributed_validator_selections request: 8192 entries of a few hundred bytes (614 B at
// 3-of-4 with K = 3: 240 bytes of 20-byte shares in hex).
const maxPQSelectionsBody = 16 << 20

// PQHandler serves the experimental post-quantum DV extensions of the validator API (core/pqdv).
type PQHandler interface {
	// SubmitShares stores the round-1 shares of a distributed_validator_selections request and returns the per-entry
	// results (with each leaf's commitment proof). A pqdv.RequestError carries the results as Data.
	SubmitShares(ctx context.Context, body []byte) ([]pqdv.SharesResult, error)
	// SelectionHeader returns the Eth-DV-Selections header of an attestation_data response for a slot: an object
	// with the signing root of data, the response body, and the selections of the validators whose decided signing
	// root is that root.
	SelectionHeader(ctx context.Context, slot uint64, data eth2p0.AttestationData) (string, error)
	// SubmitAttestations handles submitted attestations with PQ partial signatures.
	SubmitAttestations(ctx context.Context, body []byte) error
}

// RouterOption configures the router.
type RouterOption func(*routerOptions)

type routerOptions struct {
	pq PQHandler
}

// WithPQ enables the post-quantum DV endpoints and extensions: the distributed_validator_selections endpoint, the
// Eth-DV-Selections header of attestation_data, and PQ partial signatures in submitted attestations.
//
// Deployment scope: a router with WithPQ serves exactly one PQ validator client on a dedicated local listener (a
// loopback address or a unix socket that only the VC can reach), never a shared or LAN-facing one, and never the
// listener of BLS validator clients. The selections and the randomness they carry are not scoped per caller: any client
// that reaches the listener gets every validator's. The router enforces what it can see: it refuses requests that did
// not arrive on a loopback or unix listener, sends Cache-Control: no-store on every response, and routes every
// submitted attestation to the PQ path. One VC per listener remains an operator requirement; a shared deployment needs
// authenticated per-caller scoping first.
func WithPQ(h PQHandler) RouterOption {
	return func(o *routerOptions) {
		o.pq = h
	}
}

// pqError converts a pqdv request error into a 400 with its failed entries.
func pqError(err error) error {
	var rerr pqdv.RequestError
	if !errors.As(err, &rerr) {
		return err
	}

	aerr := apiError{StatusCode: http.StatusBadRequest, Message: rerr.Message, Err: err, Data: rerr.Data}
	for _, f := range rerr.Failures {
		aerr.Failures = append(aerr.Failures, indexedFailure{Index: f.Index, Message: f.Message})
	}

	return aerr
}

// sharesResponse is the 200 body of distributed_validator_selections: a result per request entry, in request order.
type sharesResponse struct {
	Data []pqdv.SharesResult `json:"data"`
}

// pqSubmitShares returns the handler of POST /eth/v1/validator/distributed_validator_selections. Every reply that
// processed the entries (200, and 400 with failures) carries data: one result per entry with the leaf's commitment
// and its SSZ proof against the lock's cache root. Proofs travel only in this body, never in a header.
func pqSubmitShares(h PQHandler) handlerFunc {
	return func(ctx context.Context, _ map[string]string, _ http.Header, _ url.Values, _ contentType, body []byte) (any, http.Header, error) {
		results, err := h.SubmitShares(ctx, body)
		if err != nil {
			return nil, nil, pqError(err)
		}

		return sharesResponse{Data: results}, nil, nil
	}
}

// pqAttestationData returns the attestation_data handler of the PQ listener: the body is the duty data as without PQ,
// and the Eth-DV-Selections header is derived from that same body. It lists only the validators whose decided signing
// root is the root of this body, so a VC never gets a selection for data it was not served: another committee's data
// may differ in its head (the duty DB keeps one per committee), and opening a validator's leaf for another root would
// spend the leaf.
func pqAttestationData(h PQHandler, p eth2client.AttestationDataProvider) handlerFunc {
	return func(ctx context.Context, _ map[string]string, _ http.Header, query url.Values, _ contentType, _ []byte) (any, http.Header, error) {
		slot, err := uintQuery(query, "slot")
		if err != nil {
			return nil, nil, err
		}

		data, err := fetchAttestationData(ctx, p, query)
		if err != nil {
			return nil, nil, err
		}

		if data == nil {
			return nil, nil, errors.New("no attestation data")
		}

		sel, err := h.SelectionHeader(ctx, slot, *data)
		if err != nil {
			return nil, nil, err
		}

		headers := make(http.Header)
		headers.Set(pqdv.HeaderSelections, sel)

		return attestationDataResponse{Data: data}, headers, nil
	}
}

// pqSubmitAttestations handles every submitted attestation of the PQ listener: JSON PQ partials only. There is no
// fallback to the BLS submit handler; an unsupported media type is refused with 415, and a malformed body or an entry
// that is not a PQ partial with 400.
func pqSubmitAttestations(h PQHandler) handlerFunc {
	return func(ctx context.Context, _ map[string]string, _ http.Header, _ url.Values, typ contentType, body []byte) (any, http.Header, error) {
		if typ != contentTypeJSON {
			return nil, nil, apiError{StatusCode: http.StatusUnsupportedMediaType, Message: "the pq validator api accepts json attestations only"}
		}

		if err := h.SubmitAttestations(ctx, body); err != nil {
			return nil, nil, pqError(err)
		}

		return nil, nil, nil
	}
}

// pqListener is the middleware of a router with WithPQ: it refuses a request that did not arrive on a local listener
// (loopback or unix socket), and marks every response Cache-Control: no-store, so no proxy or client caches the
// selections or partial results.
func pqListener(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		if !localListener(r) {
			writeError(log.WithTopic(r.Context(), "vapi"), w, "pq_listener", apiError{
				StatusCode: http.StatusForbidden,
				Message:    "the pq validator api serves only a dedicated local listener",
			})

			return
		}

		next.ServeHTTP(w, r)
	})
}

// localListener returns true if the request arrived on a unix socket or a loopback address.
func localListener(r *http.Request) bool {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}

	switch a := addr.(type) {
	case *net.UnixAddr:
		return true
	case *net.TCPAddr:
		return a.IP.IsLoopback()
	default:
		return false
	}
}
