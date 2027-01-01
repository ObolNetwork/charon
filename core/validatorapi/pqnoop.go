// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"net/http"
	"net/url"

	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
)

// A leanXMSS cluster runs attestations only (orbit-v0 has no aggregates, and charon runs no sync committee or exit
// duty for it). The validator API answers the calls behind those duties itself, with success and no effect, so a VC
// neither fails on them nor reaches the beacon node with requests it can't serve (Silver refuses forwarded committee
// subscriptions with a 400). The BLS code behind them stays for now.

// pqNoOp returns a handler that accepts a request and drops it: a 200 with no body.
func pqNoOp(endpoint string) handlerFunc {
	return func(ctx context.Context, _ map[string]string, _ http.Header, _ url.Values, _ contentType, _ []byte) (any, http.Header, error) {
		log.Debug(ctx, "Dropped a leanXMSS cluster request with no duty behind it", z.Str("endpoint", endpoint))
		return nil, nil, nil
	}
}

// pqDropExit returns the handler of POST /eth/v1/beacon/pool/voluntary_exits for a leanXMSS cluster: accepted and
// dropped, logged at info so an operator who submitted one sees that nothing was sent.
func pqDropExit() handlerFunc {
	return func(ctx context.Context, _ map[string]string, _ http.Header, _ url.Values, _ contentType, _ []byte) (any, http.Header, error) {
		log.Info(ctx, "Dropped a voluntary exit: a leanXMSS cluster doesn't sign exits, and nothing was sent to the beacon node")
		return nil, nil, nil
	}
}

// pqNoSyncDuties returns the handler of POST /eth/v1/validator/duties/sync/{epoch} for a leanXMSS cluster: no sync
// committee duty, so a VC never prepares sync messages or contributions.
func pqNoSyncDuties() handlerFunc {
	return func(context.Context, map[string]string, http.Header, url.Values, contentType, []byte) (any, http.Header, error) {
		return syncCommitteeDutiesResponse{Data: []*eth2v1.SyncCommitteeDuty{}}, nil, nil
	}
}

// pqNoSyncSelections returns the handler of POST /eth/v1/validator/sync_committee_selections for a leanXMSS cluster:
// no selection, as there is no sync committee duty.
func pqNoSyncSelections() handlerFunc {
	return func(context.Context, map[string]string, http.Header, url.Values, contentType, []byte) (any, http.Header, error) {
		return syncCommitteeSelectionsJSON{Data: []*eth2v1.SyncCommitteeSelection{}}, nil, nil
	}
}

// errPQNoSyncContribution answers a sync committee contribution request: a leanXMSS cluster produces none.
var errPQNoSyncContribution = apiError{
	StatusCode: http.StatusNotFound,
	Message:    "a leanXMSS cluster has no sync committee duty",
	Err:        errors.New("no sync committee contribution for a leanXMSS cluster"),
}

// pqNoSyncContribution returns the handler of GET /eth/v1/validator/sync_committee_contribution for a leanXMSS
// cluster: a 404, as no sync duty ever leads a VC to ask.
func pqNoSyncContribution() handlerFunc {
	return func(context.Context, map[string]string, http.Header, url.Values, contentType, []byte) (any, http.Header, error) {
		return nil, nil, errPQNoSyncContribution
	}
}
