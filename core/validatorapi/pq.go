// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"net/http"
	"net/url"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/core/pqdv"
)

// maxPQSelectionsBody bounds a distributed_validator_selections request: 8192 entries of a few hundred bytes.
const maxPQSelectionsBody = 16 << 20

// PQHandler serves the experimental post-quantum DV extensions of the validator API (core/pqdv).
type PQHandler interface {
	// SubmitShares stores the round-1 shares of a distributed_validator_selections request.
	SubmitShares(ctx context.Context, body []byte) error
	// SelectionHeader returns the Eth-DV-Selections header of a slot's attestations.
	SelectionHeader(ctx context.Context, slot uint64) (string, error)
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

	aerr := apiError{StatusCode: http.StatusBadRequest, Message: rerr.Message, Err: err}
	for _, f := range rerr.Failures {
		aerr.Failures = append(aerr.Failures, indexedFailure{Index: f.Index, Message: f.Message})
	}

	return aerr
}

// pqSubmitShares returns the handler of POST /eth/v1/validator/distributed_validator_selections.
func pqSubmitShares(h PQHandler) handlerFunc {
	return func(ctx context.Context, _ map[string]string, _ http.Header, _ url.Values, _ contentType, body []byte) (any, http.Header, error) {
		if err := h.SubmitShares(ctx, body); err != nil {
			return nil, nil, pqError(err)
		}

		return nil, nil, nil
	}
}

// pqAttestationData appends the Eth-DV-Selections header to the attestation_data response; the body is unchanged.
func pqAttestationData(h PQHandler, next handlerFunc) handlerFunc {
	return func(ctx context.Context, params map[string]string, header http.Header, query url.Values, typ contentType, body []byte) (any, http.Header, error) {
		res, headers, err := next(ctx, params, header, query, typ, body)
		if err != nil {
			return nil, nil, err
		}

		slot, err := uintQuery(query, "slot")
		if err != nil {
			return nil, nil, err
		}

		sel, err := h.SelectionHeader(ctx, slot)
		if err != nil {
			return nil, nil, err
		}

		if headers == nil {
			headers = make(http.Header)
		}

		headers.Set(pqdv.HeaderSelections, sel)

		return res, headers, nil
	}
}

// pqSubmitAttestations routes submitted attestations with PQ partial signatures to the PQ handler, others to next.
func pqSubmitAttestations(h PQHandler, next handlerFunc) handlerFunc {
	return func(ctx context.Context, params map[string]string, header http.Header, query url.Values, typ contentType, body []byte) (any, http.Header, error) {
		if typ != contentTypeJSON || !pqdv.IsPartialBody(body) {
			return next(ctx, params, header, query, typ, body)
		}

		if err := h.SubmitAttestations(ctx, body); err != nil {
			return nil, nil, pqError(err)
		}

		return nil, nil, nil
	}
}
