// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	eth2client "github.com/attestantio/go-eth2-client"
	eth2api "github.com/attestantio/go-eth2-client/api"
	apiv1izar "github.com/attestantio/go-eth2-client/api/v1/izar"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
)

// PQDutySource answers the key-carrying beacon API routes of a leanXMSS validator client for the cluster's validators:
// validator lookups and attester, proposer and PTC duties. Every implementation returns entries of cluster validators
// only. The router decides what it serves of them (see WithPQ), re-encoded from the typed values.
//
// NewPQBeaconDuties asks the beacon node on every call. charon's scheduler will answer from its own view of the epoch
// instead, so that charon and its VC see the same duties.
type PQDutySource interface {
	// Validators returns the cluster validators among the XMSS keys and indices at a state, ordered by index. Ids of
	// other validators are dropped.
	Validators(ctx context.Context, stateID string, keys []izar.XMSSPubKey, indices []eth2p0.ValidatorIndex) (*eth2api.Response[[]*apiv1izar.Validator], error)
	// AttesterDuties returns the cluster validators' attester duties among the indices in an epoch.
	AttesterDuties(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) (*eth2api.Response[[]*apiv1izar.AttesterDuty], error)
	// ProposerDuties returns the cluster validators' proposer duties of an epoch (the v2 route).
	ProposerDuties(ctx context.Context, epoch eth2p0.Epoch) (*eth2api.Response[[]*apiv1izar.ProposerDuty], error)
	// PTCDuties returns the cluster validators' payload timeliness committee duties among the indices in an epoch.
	PTCDuties(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) (*eth2api.Response[[]*apiv1izar.PTCDuty], error)
}

// PQBeaconClient is the part of the beacon node client a PQDutySource uses: the typed Izar routes.
type PQBeaconClient interface {
	eth2client.IzarValidatorsProvider
	eth2client.IzarAttesterDutiesProvider
	eth2client.IzarProposerDutiesProvider
	eth2client.IzarPTCDutiesProvider
}

// NewPQBeaconDuties returns a PQDutySource that asks the beacon node and keeps the entries of the cluster's XMSS keys.
func NewPQBeaconDuties(bn PQBeaconClient, keys []izar.XMSSPubKey) PQDutySource {
	return newPQBeaconDuties(bn, keys)
}

func newPQBeaconDuties(bn PQBeaconClient, keys []izar.XMSSPubKey) pqBeaconDuties {
	cluster := make(map[izar.XMSSPubKey]bool, len(keys))
	for _, k := range keys {
		cluster[k] = true
	}

	return pqBeaconDuties{bn: bn, cluster: cluster}
}

// AttesterDutiesView returns the cluster's leanXMSS attester duties of an epoch from the scheduler's view
// (scheduler.LeanXMSSAttesterDuties), so the VC is served the duties charon triggers.
type AttesterDutiesView func(ctx context.Context, epoch eth2p0.Epoch) (*eth2api.Response[[]*apiv1izar.AttesterDuty], error)

// PTCDutiesView returns the cluster's leanXMSS PTC duties of an epoch from the scheduler's view
// (scheduler.LeanXMSSPTCDuties): only keys with a PTC range have them.
type PTCDutiesView func(ctx context.Context, epoch eth2p0.Epoch) (*eth2api.Response[[]*apiv1izar.PTCDuty], error)

// NewPQSchedulerDuties returns a PQDutySource whose attester and PTC duties come from the scheduler's view, and whose
// validators and proposer duties come from the beacon node like NewPQBeaconDuties. A nil ptc view serves no PTC duty.
func NewPQSchedulerDuties(bn PQBeaconClient, keys []izar.XMSSPubKey, attester AttesterDutiesView, ptc PTCDutiesView) PQDutySource {
	d := newPQBeaconDuties(bn, keys)
	d.attester = attester
	d.ptc = ptc

	return d
}

type pqBeaconDuties struct {
	bn       PQBeaconClient
	cluster  map[izar.XMSSPubKey]bool
	attester AttesterDutiesView
	ptc      PTCDutiesView
}

func (d pqBeaconDuties) Validators(ctx context.Context, stateID string, keys []izar.XMSSPubKey, indices []eth2p0.ValidatorIndex) (*eth2api.Response[[]*apiv1izar.Validator], error) {
	var ours []izar.XMSSPubKey

	for _, k := range keys {
		if d.cluster[k] {
			ours = append(ours, k)
		}
	}

	// The beacon API answers an empty id list with every validator: nothing to ask then.
	if len(ours) == 0 && len(indices) == 0 {
		return &eth2api.Response[[]*apiv1izar.Validator]{Data: []*apiv1izar.Validator{}}, nil
	}

	resp, err := d.bn.IzarValidators(ctx, &eth2api.IzarValidatorsOpts{State: stateID, PubKeys: ours, Indices: indices})
	if err != nil {
		return nil, err
	}

	data := make([]*apiv1izar.Validator, 0, len(resp.Data))

	for _, v := range resp.Data {
		if v.Validator != nil && d.cluster[v.Validator.PublicKey] {
			data = append(data, v)
		}
	}

	slices.SortFunc(data, func(a, b *apiv1izar.Validator) int { return cmp.Compare(a.Index, b.Index) })

	return &eth2api.Response[[]*apiv1izar.Validator]{Data: data, Metadata: resp.Metadata}, nil
}

func (d pqBeaconDuties) AttesterDuties(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) (*eth2api.Response[[]*apiv1izar.AttesterDuty], error) {
	if d.attester != nil {
		view, err := d.attester(ctx, epoch)
		if err != nil {
			return nil, err
		}

		asked := make(map[eth2p0.ValidatorIndex]bool, len(indices))
		for _, i := range indices {
			asked[i] = true
		}

		data := make([]*apiv1izar.AttesterDuty, 0, len(view.Data))

		for _, duty := range view.Data {
			if len(indices) == 0 || asked[duty.ValidatorIndex] {
				data = append(data, duty)
			}
		}

		return &eth2api.Response[[]*apiv1izar.AttesterDuty]{Data: data, Metadata: view.Metadata}, nil
	}

	resp, err := d.bn.IzarAttesterDuties(ctx, &eth2api.AttesterDutiesOpts{Epoch: epoch, Indices: indices})
	if err != nil {
		return nil, err
	}

	resp.Data = keepCluster(d.cluster, resp.Data, func(a *apiv1izar.AttesterDuty) izar.XMSSPubKey { return a.PubKey })

	return resp, nil
}

func (d pqBeaconDuties) ProposerDuties(ctx context.Context, epoch eth2p0.Epoch) (*eth2api.Response[[]*apiv1izar.ProposerDuty], error) {
	resp, err := d.bn.IzarProposerDuties(ctx, &eth2api.ProposerDutiesOpts{Epoch: epoch})
	if err != nil {
		return nil, err
	}

	resp.Data = keepCluster(d.cluster, resp.Data, func(s *apiv1izar.ProposerDuty) izar.XMSSPubKey { return s.PubKey })

	return resp, nil
}

func (d pqBeaconDuties) PTCDuties(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) (*eth2api.Response[[]*apiv1izar.PTCDuty], error) {
	if d.ptc != nil {
		view, err := d.ptc(ctx, epoch)
		if err != nil {
			return nil, err
		}

		resp := &eth2api.Response[[]*apiv1izar.PTCDuty]{Metadata: view.Metadata}
		for _, duty := range view.Data {
			if slices.Contains(indices, duty.ValidatorIndex) {
				resp.Data = append(resp.Data, duty)
			}
		}

		return resp, nil
	}

	resp, err := d.bn.IzarPTCDuties(ctx, &eth2api.PTCDutiesOpts{Epoch: epoch, Indices: indices})
	if err != nil {
		return nil, err
	}

	resp.Data = keepCluster(d.cluster, resp.Data, func(s *apiv1izar.PTCDuty) izar.XMSSPubKey { return s.PubKey })

	return resp, nil
}

// keepCluster returns the entries whose key is a cluster key.
func keepCluster[T any](cluster map[izar.XMSSPubKey]bool, entries []T, key func(T) izar.XMSSPubKey) []T {
	resp := make([]T, 0, len(entries))

	for _, e := range entries {
		if cluster[key(e)] {
			resp = append(resp, e)
		}
	}

	return resp
}

// pqValidatorsResponse is a validators answer of the PQ router: the cluster validators.
type pqValidatorsResponse struct {
	ExecutionOptimistic bool                   `json:"execution_optimistic"`
	Finalized           bool                   `json:"finalized"`
	Data                []*apiv1izar.Validator `json:"data"`
}

// pqValidatorResponse is a single validator answer of the PQ router.
type pqValidatorResponse struct {
	ExecutionOptimistic bool                 `json:"execution_optimistic"`
	Finalized           bool                 `json:"finalized"`
	Data                *apiv1izar.Validator `json:"data"`
}

// pqDutiesResponse is a duties answer of the PQ router.
type pqDutiesResponse[T any] struct {
	DependentRoot       root `json:"dependent_root"`
	ExecutionOptimistic bool `json:"execution_optimistic"`
	Data                []T  `json:"data"`
}

// newPQDutiesResponse returns a duties answer with the beacon node's dependent root and the entries (an empty json
// array for none, not null).
func newPQDutiesResponse[T any](metadata map[string]any, data []T) (pqDutiesResponse[T], error) {
	dependentRoot, err := getDependentRootFromMetadata(metadata)
	if err != nil {
		return pqDutiesResponse[T]{}, err
	}

	if data == nil {
		data = []T{}
	}

	return pqDutiesResponse[T]{DependentRoot: dependentRoot, ExecutionOptimistic: metadataBool(metadata, "execution_optimistic"), Data: data}, nil
}

// metadataBool returns a boolean field of a beacon node answer's metadata, false if it's missing or not a boolean.
func metadataBool(metadata map[string]any, key string) bool {
	b, ok := metadata[key].(bool)
	return ok && b
}

// pqBNError passes a beacon node's refusal on with its status (a 503 for duties asked too early stays a 503), and any
// other error as is.
func pqBNError(err error) error {
	var bnErr *eth2api.Error
	if !errors.As(err, &bnErr) {
		return err
	}

	return apiError{StatusCode: bnErr.StatusCode, Message: string(bnErr.Data), Err: err}
}

// pqValidatorIDs parses validator ids: a decimal index, a 40-byte XMSS key, or a 48-byte key field holding one
// (0x00×8 ‖ key, as Silver's validator client sends it). Anything else, a BLS key among them, is refused.
func pqValidatorIDs(ids []string) ([]izar.XMSSPubKey, []eth2p0.ValidatorIndex, error) {
	var (
		keys    []izar.XMSSPubKey
		indices []eth2p0.ValidatorIndex
	)

	for _, id := range ids {
		digits, isHex := strings.CutPrefix(id, "0x")
		if !isHex {
			if id == "" || strings.TrimLeft(id, "0123456789") != "" {
				return nil, nil, pqBadID(id)
			}

			idx, err := strconv.ParseUint(id, 10, 64)
			if err != nil {
				return nil, nil, pqBadID(id)
			}

			indices = append(indices, eth2p0.ValidatorIndex(idx))

			continue
		}

		b, err := hex.DecodeString(digits)
		if err != nil {
			return nil, nil, pqBadID(id)
		}

		const padding = izar.PaddedPublicKeyLength - izar.PublicKeyLength

		switch {
		case len(b) == izar.PublicKeyLength:
		case len(b) == izar.PaddedPublicKeyLength && [padding]byte(b[:padding]) == [padding]byte{}:
			b = b[padding:]
		default:
			return nil, nil, pqBadID(id)
		}

		keys = append(keys, izar.XMSSPubKey(b))
	}

	return keys, indices, nil
}

func pqBadID(id string) error {
	return apiError{
		StatusCode: http.StatusBadRequest,
		Message:    "invalid validator id: not an index or a leanXMSS key: " + id,
	}
}

// errPQStatusUnsupported refuses a status filter: the PQ validators route takes ids only (Silver's validator client sends
// none), and answering it unfiltered would be wrong.
var errPQStatusUnsupported = apiError{
	StatusCode: http.StatusBadRequest,
	Message:    "the pq validators route does not filter by status",
}

// pqGetValidators returns the handler of GET and POST /eth/v1/beacon/states/{state_id}/validators: the cluster
// validators among the ids.
func pqGetValidators(src PQDutySource) handlerFunc {
	return func(ctx context.Context, params map[string]string, _ http.Header, query url.Values, _ contentType, body []byte) (any, http.Header, error) {
		ids := getValidatorIDs(query)
		if query.Has("status") {
			return nil, nil, errPQStatusUnsupported
		}

		if len(ids) == 0 && len(body) > 0 {
			var req struct {
				IDs      []string `json:"ids"`
				Statuses []string `json:"statuses"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, nil, apiError{StatusCode: http.StatusBadRequest, Message: "failed parsing json request body", Err: err}
			}

			if len(req.Statuses) > 0 {
				return nil, nil, errPQStatusUnsupported
			}

			ids = req.IDs
		}

		keys, indices, err := pqValidatorIDs(ids)
		if err != nil {
			return nil, nil, err
		}

		set, err := src.Validators(ctx, params["state_id"], keys, indices)
		if err != nil {
			return nil, nil, pqBNError(err)
		}

		return pqValidatorsResponse{
			ExecutionOptimistic: metadataBool(set.Metadata, "execution_optimistic"),
			Finalized:           metadataBool(set.Metadata, "finalized"),
			Data:                set.Data,
		}, nil, nil
	}
}

// pqGetValidator returns the handler of GET /eth/v1/beacon/states/{state_id}/validators/{validator_id}: 404 unless
// the id is a cluster validator.
func pqGetValidator(src PQDutySource) handlerFunc {
	return func(ctx context.Context, params map[string]string, _ http.Header, _ url.Values, _ contentType, _ []byte) (any, http.Header, error) {
		keys, indices, err := pqValidatorIDs([]string{params["validator_id"]})
		if err != nil {
			return nil, nil, err
		}

		set, err := src.Validators(ctx, params["state_id"], keys, indices)
		if err != nil {
			return nil, nil, pqBNError(err)
		}

		switch len(set.Data) {
		case 0:
			return nil, nil, apiError{StatusCode: http.StatusNotFound, Message: "NotFound"}
		case 1:
			return pqValidatorResponse{
				ExecutionOptimistic: metadataBool(set.Metadata, "execution_optimistic"),
				Finalized:           metadataBool(set.Metadata, "finalized"),
				Data:                set.Data[0],
			}, nil, nil
		default:
			return nil, nil, errors.New("unexpected number of validators")
		}
	}
}

// pqAttesterDuties returns the handler of POST /eth/v1/validator/duties/attester/{epoch}: the cluster validators'
// duties, with the beacon node's dependent root.
func pqAttesterDuties(src PQDutySource) handlerFunc {
	return func(ctx context.Context, params map[string]string, _ http.Header, _ url.Values, typ contentType, body []byte) (any, http.Header, error) {
		epoch, indices, err := pqEpochAndIndices(params, typ, body)
		if err != nil {
			return nil, nil, err
		}

		duties, err := src.AttesterDuties(ctx, epoch, indices)
		if err != nil {
			return nil, nil, pqBNError(err)
		}

		resp, err := newPQDutiesResponse(duties.Metadata, duties.Data)
		if err != nil {
			return nil, nil, err
		}

		return resp, nil, nil
	}
}

// pqProposerDuties returns the handler of GET /eth/v2/validator/duties/proposer/{epoch}. charon doesn't run leanXMSS
// proposals as a DV duty yet, so it serves no proposer duty for a cluster validator: the answer has the beacon node's
// dependent root and an empty list, and the VC never tries to sign a block with its share (decision Q3, 12-27).
func pqProposerDuties(src PQDutySource) handlerFunc {
	return func(ctx context.Context, params map[string]string, _ http.Header, _ url.Values, _ contentType, _ []byte) (any, http.Header, error) {
		epoch, err := uintParam(params, "epoch")
		if err != nil {
			return nil, nil, err
		}

		duties, err := src.ProposerDuties(ctx, eth2p0.Epoch(epoch))
		if err != nil {
			return nil, nil, pqBNError(err)
		}

		resp, err := newPQDutiesResponse[*apiv1izar.ProposerDuty](duties.Metadata, nil)
		if err != nil {
			return nil, nil, err
		}

		return resp, nil, nil
	}
}

// errPQProposerDutiesV1 refuses the v1 proposer duties route: Izar validator clients use v2, whose dependent root the
// typed client reads.
var errPQProposerDutiesV1 = apiError{
	StatusCode: http.StatusBadRequest,
	Message:    "leanXMSS proposer duties are served on /eth/v2/validator/duties/proposer only",
}

// pqProposerDutiesV1 returns the handler of GET /eth/v1/validator/duties/proposer/{epoch}: a refusal (see
// errPQProposerDutiesV1).
func pqProposerDutiesV1() handlerFunc {
	return func(context.Context, map[string]string, http.Header, url.Values, contentType, []byte) (any, http.Header, error) {
		return nil, nil, errPQProposerDutiesV1
	}
}

// pqPTCDuties returns the handler of POST /eth/v1/validator/duties/ptc/{epoch}: the PTC duties of the cluster's
// validators with a PTC range, as the duty source has them (the scheduler's view from the Izar fork).
func pqPTCDuties(src PQDutySource) handlerFunc {
	return func(ctx context.Context, params map[string]string, _ http.Header, _ url.Values, typ contentType, body []byte) (any, http.Header, error) {
		epoch, indices, err := pqEpochAndIndices(params, typ, body)
		if err != nil {
			return nil, nil, err
		}

		duties, err := src.PTCDuties(ctx, epoch, indices)
		if err != nil {
			return nil, nil, pqBNError(err)
		}

		resp, err := newPQDutiesResponse(duties.Metadata, duties.Data)
		if err != nil {
			return nil, nil, err
		}

		return resp, nil, nil
	}
}

func pqEpochAndIndices(params map[string]string, typ contentType, body []byte) (eth2p0.Epoch, []eth2p0.ValidatorIndex, error) {
	epoch, err := uintParam(params, "epoch")
	if err != nil {
		return 0, nil, err
	}

	var req valIndexesJSON
	if err := unmarshal(typ, body, &req); err != nil {
		return 0, nil, err
	}

	indices := make([]eth2p0.ValidatorIndex, 0, len(req))
	for _, idx := range req {
		indices = append(indices, idx)
	}

	return eth2p0.Epoch(epoch), indices, nil
}
