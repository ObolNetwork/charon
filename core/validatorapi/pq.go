// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"net/http"
	"net/url"

	eth2client "github.com/attestantio/go-eth2-client"
	eth2api "github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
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
	// PTCSelectionHeader returns the Eth-DV-Selections header of a payload_attestation_data response for a slot, as
	// SelectionHeader does for attestation data.
	PTCSelectionHeader(ctx context.Context, slot uint64, data gloas.PayloadAttestationData) (string, error)
	// SubmitPayloadAttestations handles submitted payload attestation messages (PTC votes) with PQ partial signatures.
	SubmitPayloadAttestations(ctx context.Context, body []byte) error
}

// RouterOption configures the router.
type RouterOption func(*routerOptions)

type routerOptions struct {
	pq       PQHandler
	pqDuties PQDutySource
}

// WithPQ enables the post-quantum DV endpoints and extensions on the validator API:
//   - the distributed_validator_selections endpoint;
//   - the Eth-DV-Selections header of attestation_data;
//   - PQ partial signatures in submitted attestations (every v2 submit goes to the PQ path);
//   - validator lookups and duties answered for the cluster's PQ validators from duties, with 40-byte keys that the
//     BLS handlers can't carry: only cluster validators, attester duties as the source has them, and no proposer or
//     PTC duty, since charon doesn't run those as PQ DV duties yet (decision Q3).
//
// Deployment scope: the PQ routes ride the normal validator API listener, as the VC reaches charon for BLS (decision
// Q4, 12-27). The selections and the randomness they carry are not scoped per caller: any client that reaches the
// validator API gets every validator's, which is why the validator API must not be exposed beyond its VC, as for BLS.
// Every response carries Cache-Control: no-store, so no proxy or client caches selections or partial results.
func WithPQ(h PQHandler, duties PQDutySource) RouterOption {
	return func(o *routerOptions) {
		o.pq = h
		o.pqDuties = duties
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

// pqAttestationData returns the attestation_data handler of the PQ router: the body is the duty data as without PQ,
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

// pqPayloadAttestationData returns the payload_attestation_data handler of the PQ router: the decided data, as without
// PQ, under the Izar version, with the Eth-DV-Selections header derived from that same body. No block seen for the slot
// answers 204, with nothing to sign.
func pqPayloadAttestationData(h PQHandler, p eth2client.PayloadAttestationDataProvider) handlerFunc {
	return func(ctx context.Context, _ map[string]string, _ http.Header, query url.Values, _ contentType, _ []byte) (any, http.Header, error) {
		slot, err := uintQuery(query, "slot")
		if err != nil {
			return nil, nil, err
		}

		eth2Resp, err := p.PayloadAttestationData(ctx, &eth2api.PayloadAttestationDataOpts{Slot: eth2p0.Slot(slot)})
		if errors.Is(err, eth2client.ErrNoPayloadAttestationData) {
			return noContentResponse{}, nil, nil
		} else if err != nil {
			return nil, nil, err
		}

		if eth2Resp.Data == nil || eth2Resp.Data.Gloas == nil {
			return nil, nil, errors.New("no payload attestation data")
		}

		sel, err := h.PTCSelectionHeader(ctx, slot, *eth2Resp.Data.Gloas)
		if err != nil {
			return nil, nil, err
		}

		const version = "izar" // Izar keeps the Gloas container.

		headers := make(http.Header)
		headers.Set(pqdv.HeaderSelections, sel)
		headers.Set(versionHeader, version)

		return payloadAttestationDataResponse{Version: version, Data: eth2Resp.Data.Gloas}, headers, nil
	}
}

// pqSubmitPayloadAttestations handles every submitted payload attestation message of the PQ router: JSON PQ partials
// only, as pqSubmitAttestations.
func pqSubmitPayloadAttestations(h PQHandler) handlerFunc {
	return func(ctx context.Context, _ map[string]string, _ http.Header, _ url.Values, typ contentType, body []byte) (any, http.Header, error) {
		if typ != contentTypeJSON {
			return nil, nil, apiError{StatusCode: http.StatusUnsupportedMediaType, Message: "the pq validator api accepts json payload attestations only"}
		}

		if err := h.SubmitPayloadAttestations(ctx, body); err != nil {
			return nil, nil, pqError(err)
		}

		return nil, nil, nil
	}
}

// pqSubmitAttestations handles every submitted attestation of the PQ router: JSON PQ partials only. There is no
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

// pqNoStore is the middleware of a router with WithPQ: it marks every response Cache-Control: no-store, so no proxy or
// client caches the selections or partial results.
func pqNoStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
