// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/altair"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"
)

// testExitBody is a signed voluntary exit with a well-formed 96-byte signature.
var testExitBody = `{"message":{"epoch":"1","validator_index":"1"},"signature":"0x` + strings.Repeat("b0", 96) + `"}`

const testSubscriptionArr = `[{"validator_index":"1","committee_index":"0","committees_at_slot":"1","slot":"1","is_aggregator":false}]`

// TestPQNoOpEndpoints: a leanXMSS cluster's validator API answers the sync committee, subscription and exit calls
// itself, with success and no effect, and none reaches the BLS handler or the beacon node. A BLS router still sends
// them on.
func TestPQNoOpEndpoints(t *testing.T) {
	var proxied, handled int

	handler := testHandler{
		ProxyFunc: func(context.Context, *http.Request) (*http.Response, error) {
			proxied++
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Header: make(http.Header)}, nil
		},
		SubmitVoluntaryExitFunc: func(context.Context, *eth2p0.SignedVoluntaryExit) error {
			handled++
			return nil
		},
		SubmitSyncCommitteeMessagesFunc: func(context.Context, []*altair.SyncCommitteeMessage) error {
			handled++
			return nil
		},
		SyncCommitteeDutiesFunc: func(context.Context, *eth2api.SyncCommitteeDutiesOpts) (*eth2api.Response[[]*eth2v1.SyncCommitteeDuty], error) {
			handled++
			return &eth2api.Response[[]*eth2v1.SyncCommitteeDuty]{Data: []*eth2v1.SyncCommitteeDuty{{ValidatorIndex: 1}}}, nil
		},
	}

	do := func(t *testing.T, router http.Handler, method, path, body string) (int, string) {
		t.Helper()

		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		return rec.Code, strings.TrimSpace(rec.Body.String())
	}

	calls := []struct {
		name, method, path, body string
		status                   int
		response                 string
	}{
		{name: "beacon committee subscriptions", method: http.MethodPost, path: "/eth/v1/validator/beacon_committee_subscriptions", body: testSubscriptionArr, status: http.StatusOK},
		{name: "sync committee subscriptions", method: http.MethodPost, path: "/eth/v1/validator/sync_committee_subscriptions", body: `[{"validator_index":"1","sync_committee_indices":["0"],"until_epoch":"2"}]`, status: http.StatusOK},
		{name: "sync committee duties", method: http.MethodPost, path: "/eth/v1/validator/duties/sync/1", body: `["1"]`, status: http.StatusOK, response: `{"execution_optimistic":false,"data":[]}`},
		{name: "sync committee messages", method: http.MethodPost, path: "/eth/v1/beacon/pool/sync_committees", body: `[]`, status: http.StatusOK},
		{name: "sync committee selections", method: http.MethodPost, path: "/eth/v1/validator/sync_committee_selections", body: `[]`, status: http.StatusOK, response: `{"data":[]}`},
		{name: "sync committee contribution", method: http.MethodGet, path: "/eth/v1/validator/sync_committee_contribution?slot=1&subcommittee_index=0&beacon_block_root=0x01", status: http.StatusNotFound},
		{name: "contribution and proofs", method: http.MethodPost, path: "/eth/v1/validator/contribution_and_proofs", body: `[]`, status: http.StatusOK},
		{name: "voluntary exit", method: http.MethodPost, path: "/eth/v1/beacon/pool/voluntary_exits", body: testExitBody, status: http.StatusOK},
	}

	t.Run("leanXMSS", func(t *testing.T) {
		proxied, handled = 0, 0

		router, err := NewRouter(handler, false, WithPQ(new(fakePQ), noDuties()))
		require.NoError(t, err)

		for _, c := range calls {
			status, body := do(t, router, c.method, c.path, c.body)
			require.Equal(t, c.status, status, c.name)

			if c.response != "" {
				require.JSONEq(t, c.response, body, c.name)
			}
		}

		require.Zero(t, proxied, "nothing reaches the beacon node")
		require.Zero(t, handled, "nothing reaches the BLS handlers")
	})

	t.Run("BLS unchanged", func(t *testing.T) {
		proxied, handled = 0, 0

		router, err := NewRouter(handler, false)
		require.NoError(t, err)

		status, _ := do(t, router, http.MethodPost, "/eth/v1/validator/beacon_committee_subscriptions", testSubscriptionArr)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, 1, proxied, "a BLS cluster proxies committee subscriptions")

		status, body := do(t, router, http.MethodPost, "/eth/v1/validator/duties/sync/1", `["1"]`)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, `"validator_index":"1"`)

		status, _ = do(t, router, http.MethodPost, "/eth/v1/beacon/pool/voluntary_exits", testExitBody)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, 2, handled, "a BLS cluster runs sync duties and exits")
	})
}
