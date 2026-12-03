// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package eth2wrap

import (
	"context"
	"encoding/hex"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/api"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2http "github.com/attestantio/go-eth2-client/http"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/eth2util"
)

// dutiesTimeout is the minimum timeout of duties requests. Beacon nodes can take seconds to
// compute the duties of an epoch they have not served yet, notably the next epoch's at an epoch start.
const dutiesTimeout = 6 * time.Second

// NewHTTPAdapterForT returns a http adapter for testing non-eth2service methods as it is nil.
func NewHTTPAdapterForT(_ *testing.T, address string, headers map[string]string, timeout time.Duration) Client {
	return newHTTPAdapter(nil, address, headers, timeout)
}

// AdaptEth2HTTP returns a Client wrapping an eth2http service by adding experimental endpoints.
// Note that the returned client doesn't wrap errors, so they are unstructured without stacktraces.
func AdaptEth2HTTP(eth2Svc *eth2http.Service, headers map[string]string, timeout time.Duration) Client {
	return newHTTPAdapter(eth2Svc, eth2Svc.Address(), headers, timeout)
}

// newHTTPAdapter returns a new http adapter.
func newHTTPAdapter(ethSvc *eth2http.Service, address string, headers map[string]string, timeout time.Duration) *httpAdapter {
	return &httpAdapter{
		Service: ethSvc,
		address: address,
		headers: headers,
		timeout: timeout,
	}
}

// httpAdapter implements Client by wrapping and adding the following to eth2http.Service:
//   - interfaces not present in go-eth2-client
//   - experimental interfaces
type httpAdapter struct {
	*eth2http.Service

	address                 string
	headers                 map[string]string
	timeout                 time.Duration
	valCacheMu              sync.RWMutex
	valCache                func(context.Context) (ActiveValidators, CompleteValidators, error)
	proposerDutiesCacheMu   sync.RWMutex
	proposerDutiesCache     func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error)
	attesterDutiesCacheMu   sync.RWMutex
	attesterDutiesCache     func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (AttesterDutyWithMeta, error)
	proposerDutiesV2CacheMu sync.RWMutex
	proposerDutiesV2Cache   func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error)
	syncCommDutiesCacheMu   sync.RWMutex
	syncCommDutiesCache     func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (SyncDutyWithMeta, error)
	forkVersion             [4]byte
}

func (h *httpAdapter) SetForkVersion(forkVersion [4]byte) {
	h.forkVersion = forkVersion
}

func (h *httpAdapter) SetValidatorCache(valCache func(context.Context) (ActiveValidators, CompleteValidators, error)) {
	h.valCacheMu.Lock()
	h.valCache = valCache
	h.valCacheMu.Unlock()
}

func (h *httpAdapter) ActiveValidators(ctx context.Context) (ActiveValidators, error) {
	h.valCacheMu.RLock()
	defer h.valCacheMu.RUnlock()

	if h.valCache == nil {
		return nil, errors.New("no active validator cache")
	}

	active, _, err := h.valCache(ctx)

	return active, err
}

func (h *httpAdapter) CompleteValidators(ctx context.Context) (CompleteValidators, error) {
	h.valCacheMu.RLock()
	defer h.valCacheMu.RUnlock()

	if h.valCache == nil {
		return nil, errors.New("no active validator cache")
	}

	_, complete, err := h.valCache(ctx)

	return complete, err
}

func (h *httpAdapter) SetDutiesCache(
	proposerDutiesCache func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error),
	proposerDutiesV2Cache func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error),
	attesterDutiesCache func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (AttesterDutyWithMeta, error),
	syncCommDutiesCache func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (SyncDutyWithMeta, error),
) {
	h.proposerDutiesCacheMu.Lock()
	h.proposerDutiesCache = proposerDutiesCache
	h.proposerDutiesCacheMu.Unlock()

	h.proposerDutiesV2CacheMu.Lock()
	h.proposerDutiesV2Cache = proposerDutiesV2Cache
	h.proposerDutiesV2CacheMu.Unlock()

	h.attesterDutiesCacheMu.Lock()
	h.attesterDutiesCache = attesterDutiesCache
	h.attesterDutiesCacheMu.Unlock()

	h.syncCommDutiesCacheMu.Lock()
	h.syncCommDutiesCache = syncCommDutiesCache
	h.syncCommDutiesCacheMu.Unlock()
}

func (h *httpAdapter) ProposerDutiesCache(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error) {
	h.proposerDutiesCacheMu.RLock()
	defer h.proposerDutiesCacheMu.RUnlock()

	if h.proposerDutiesCache == nil {
		return ProposerDutyWithMeta{}, errors.New("no active proposer duties cache")
	}

	return h.proposerDutiesCache(ctx, epoch, vidxs)
}

func (h *httpAdapter) ProposerDutiesV2Cache(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error) {
	h.proposerDutiesV2CacheMu.RLock()
	defer h.proposerDutiesV2CacheMu.RUnlock()

	if h.proposerDutiesV2Cache == nil {
		return ProposerDutyWithMeta{}, errors.New("no active v2 proposer duties cache")
	}

	return h.proposerDutiesV2Cache(ctx, epoch, vidxs)
}

func (h *httpAdapter) AttesterDutiesCache(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (AttesterDutyWithMeta, error) {
	h.attesterDutiesCacheMu.RLock()
	defer h.attesterDutiesCacheMu.RUnlock()

	if h.attesterDutiesCache == nil {
		return AttesterDutyWithMeta{}, errors.New("no active attester duties cache")
	}

	return h.attesterDutiesCache(ctx, epoch, vidxs)
}

func (h *httpAdapter) SyncCommDutiesCache(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (SyncDutyWithMeta, error) {
	h.syncCommDutiesCacheMu.RLock()
	defer h.syncCommDutiesCacheMu.RUnlock()

	if h.syncCommDutiesCache == nil {
		return SyncDutyWithMeta{}, errors.New("no active sync duties cache")
	}

	return h.syncCommDutiesCache(ctx, epoch, vidxs)
}

// Validators returns the validators as requested in opts.
// If the amount of validators requested is greater than 200, exponentially increase the timeout: on crowded testnets
// this HTTP call takes a long time.
func (h *httpAdapter) Validators(ctx context.Context, opts *api.ValidatorsOpts) (
	*api.Response[map[eth2p0.ValidatorIndex]*apiv1.Validator],
	error,
) {
	reqCtx := ctx

	maxValAmt := max(len(opts.PubKeys), len(opts.Indices))

	if maxValAmt > 200 {
		reqTimeout := time.Duration(50*maxValAmt) * time.Millisecond

		var cancel context.CancelFunc

		reqCtx, cancel = context.WithTimeout(reqCtx, reqTimeout)
		defer cancel()
	}

	return h.Service.Validators(reqCtx, opts)
}

// AttesterDuties returns the attester duties as requested in opts, see dutiesTimeout.
func (h *httpAdapter) AttesterDuties(ctx context.Context, opts *api.AttesterDutiesOpts) (*api.Response[[]*apiv1.AttesterDuty], error) {
	var dutiesOpts *api.AttesterDutiesOpts
	if opts == nil {
		dutiesOpts = nil
	} else {
		withTimeout := *opts
		withTimeout.Common.Timeout = max(h.timeout, dutiesTimeout)
		dutiesOpts = &withTimeout
	}

	return h.Service.AttesterDuties(ctx, dutiesOpts)
}

// SyncCommitteeDuties returns the sync committee duties as requested in opts, see dutiesTimeout.
func (h *httpAdapter) SyncCommitteeDuties(ctx context.Context, opts *api.SyncCommitteeDutiesOpts) (*api.Response[[]*apiv1.SyncCommitteeDuty], error) {
	var dutiesOpts *api.SyncCommitteeDutiesOpts
	if opts == nil {
		dutiesOpts = nil
	} else {
		withTimeout := *opts
		withTimeout.Common.Timeout = max(h.timeout, dutiesTimeout)
		dutiesOpts = &withTimeout
	}

	return h.Service.SyncCommitteeDuties(ctx, dutiesOpts)
}

// ProposerDuties returns the proposer duties as requested in opts, see dutiesTimeout.
func (h *httpAdapter) ProposerDuties(ctx context.Context, opts *api.ProposerDutiesOpts) (*api.Response[[]*apiv1.ProposerDuty], error) {
	var dutiesOpts *api.ProposerDutiesOpts
	if opts == nil {
		dutiesOpts = nil
	} else {
		withTimeout := *opts
		withTimeout.Common.Timeout = max(h.timeout, dutiesTimeout)
		dutiesOpts = &withTimeout
	}

	return h.Service.ProposerDuties(ctx, dutiesOpts)
}

// ProposerDutiesV2 returns the v2 proposer duties as requested in opts, see dutiesTimeout.
func (h *httpAdapter) ProposerDutiesV2(ctx context.Context, opts *api.ProposerDutiesOpts) (*api.Response[[]*apiv1.ProposerDuty], error) {
	var dutiesOpts *api.ProposerDutiesOpts
	if opts == nil {
		dutiesOpts = nil
	} else {
		withTimeout := *opts
		withTimeout.Common.Timeout = max(h.timeout, dutiesTimeout)
		dutiesOpts = &withTimeout
	}

	return h.Service.ProposerDutiesV2(ctx, dutiesOpts)
}

// PTCDuties returns the PTC duties as requested in opts, see dutiesTimeout.
func (h *httpAdapter) PTCDuties(ctx context.Context, opts *api.PTCDutiesOpts) (*api.Response[[]*apiv1.PTCDuty], error) {
	var dutiesOpts *api.PTCDutiesOpts
	if opts == nil {
		dutiesOpts = nil
	} else {
		withTimeout := *opts
		withTimeout.Common.Timeout = max(h.timeout, dutiesTimeout)
		dutiesOpts = &withTimeout
	}

	return h.Service.PTCDuties(ctx, dutiesOpts)
}

// Domain returns the signing domain for a given domain type.
// After EIP-7044, the VOLUNTARY_EXIT domain must always return a domain relative to the Capella hardfork.
// This method returns just that for that domain type, otherwise follows the standard go-eth2-client flow.
func (h *httpAdapter) Domain(ctx context.Context, domainType eth2p0.DomainType, epoch eth2p0.Epoch) (eth2p0.Domain, error) {
	if domainType == (eth2p0.DomainType{0x04, 0x00, 0x00, 0x00}) { // voluntary exit domain
		domain, err := eth2util.CapellaDomain(ctx, "0x"+hex.EncodeToString(h.forkVersion[:]), h.Service, h.Service)
		if err != nil {
			return eth2p0.Domain{}, errors.Wrap(err, "get domain")
		}

		return domain, nil
	}

	return h.Service.Domain(ctx, domainType, epoch)
}

func (h *httpAdapter) Proxy(ctx context.Context, req *http.Request) (*http.Response, error) {
	log.Debug(ctx, "Proxying request to beacon node", z.Any("url", h.address))
	return h.Service.Proxy(ctx, req)
}

// ClientForAddress returns the same client (self) since httpAdapter wraps a single address.
// The addr parameter is ignored as this client is already scoped to a specific address.
func (h *httpAdapter) ClientForAddress(_ string) Client {
	return h
}

func (h *httpAdapter) Headers() map[string]string {
	return h.headers
}
