// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/eth2util/pqapi"
)

// PQDutySource answers the key-carrying beacon API routes of a PQ validator client for the cluster's PQ validators:
// validator lookups and attester, proposer and PTC duties. Every implementation returns entries of cluster validators
// only, and passes the beacon node's entries on as they came (their Raw field), so the VC parses what its beacon node
// would have sent. The router decides what it serves of them (see WithPQ).
//
// NewPQBeaconDuties asks the beacon node on every call. charon's PQ scheduler, once it exists, will answer from its
// own view of the epoch instead, so that charon and its VC see the same duties.
type PQDutySource interface {
	// Validators returns the cluster validators among the XMSS keys and indices at a state. Ids of other validators
	// are dropped.
	Validators(ctx context.Context, stateID string, keys []pqapi.XMSSPubKey, indices []uint64) (pqapi.ValidatorSet, error)
	// AttesterDuties returns the cluster validators' attester duties among the indices in an epoch.
	AttesterDuties(ctx context.Context, epoch uint64, indices []uint64) (pqapi.Duties[pqapi.AttesterDuty], error)
	// ProposerDuties returns the cluster validators' proposer duties of an epoch, from the v1 route (dependent root at
	// the end of the previous epoch) or the v2 route (dependent root one epoch earlier).
	ProposerDuties(ctx context.Context, epoch uint64, v1 bool) (pqapi.Duties[pqapi.SlotDuty], error)
	// PTCDuties returns the cluster validators' payload timeliness committee duties among the indices in an epoch.
	PTCDuties(ctx context.Context, epoch uint64, indices []uint64) (pqapi.Duties[pqapi.SlotDuty], error)
}

// NewPQBeaconDuties returns a PQDutySource that asks the beacon node and keeps the entries of the cluster's XMSS keys.
func NewPQBeaconDuties(bn pqapi.Client, keys []pqapi.XMSSPubKey) PQDutySource {
	cluster := make(map[pqapi.XMSSPubKey]bool, len(keys))
	for _, k := range keys {
		cluster[k] = true
	}

	return pqBeaconDuties{bn: bn, cluster: cluster}
}

type pqBeaconDuties struct {
	bn      pqapi.Client
	cluster map[pqapi.XMSSPubKey]bool
}

func (d pqBeaconDuties) Validators(ctx context.Context, stateID string, keys []pqapi.XMSSPubKey, indices []uint64) (pqapi.ValidatorSet, error) {
	var ours []pqapi.XMSSPubKey

	for _, k := range keys {
		if d.cluster[k] {
			ours = append(ours, k)
		}
	}

	// The beacon API answers an empty id list with every validator: nothing to ask then.
	if len(ours) == 0 && len(indices) == 0 {
		return pqapi.ValidatorSet{}, nil
	}

	set, err := d.bn.ValidatorsByID(ctx, stateID, ours, indices)
	if err != nil {
		return pqapi.ValidatorSet{}, err
	}

	kept := set.Data[:0:0]

	for _, v := range set.Data {
		if d.cluster[v.PubKey] {
			kept = append(kept, v)
		}
	}

	set.Data = kept

	return set, nil
}

func (d pqBeaconDuties) AttesterDuties(ctx context.Context, epoch uint64, indices []uint64) (pqapi.Duties[pqapi.AttesterDuty], error) {
	duties, err := d.bn.AttesterDuties(ctx, epoch, indices)
	if err != nil {
		return pqapi.Duties[pqapi.AttesterDuty]{}, err
	}

	duties.Data = keepCluster(d.cluster, duties.Data, func(a pqapi.AttesterDuty) pqapi.XMSSPubKey { return a.PubKey })

	return duties, nil
}

func (d pqBeaconDuties) ProposerDuties(ctx context.Context, epoch uint64, v1 bool) (pqapi.Duties[pqapi.SlotDuty], error) {
	get := d.bn.ProposerDuties
	if v1 {
		get = d.bn.ProposerDutiesV1
	}

	duties, err := get(ctx, epoch)
	if err != nil {
		return pqapi.Duties[pqapi.SlotDuty]{}, err
	}

	duties.Data = keepCluster(d.cluster, duties.Data, func(s pqapi.SlotDuty) pqapi.XMSSPubKey { return s.PubKey })

	return duties, nil
}

func (d pqBeaconDuties) PTCDuties(ctx context.Context, epoch uint64, indices []uint64) (pqapi.Duties[pqapi.SlotDuty], error) {
	duties, err := d.bn.PTCDuties(ctx, epoch, indices)
	if err != nil {
		return pqapi.Duties[pqapi.SlotDuty]{}, err
	}

	duties.Data = keepCluster(d.cluster, duties.Data, func(s pqapi.SlotDuty) pqapi.XMSSPubKey { return s.PubKey })

	return duties, nil
}

// keepCluster returns the entries whose key is a cluster key.
func keepCluster[T any](cluster map[pqapi.XMSSPubKey]bool, entries []T, key func(T) pqapi.XMSSPubKey) []T {
	resp := entries[:0:0]

	for _, e := range entries {
		if cluster[key(e)] {
			resp = append(resp, e)
		}
	}

	return resp
}

// pqValidatorsResponse is a validators answer of the PQ router: the beacon node's entries of cluster validators.
type pqValidatorsResponse struct {
	ExecutionOptimistic bool              `json:"execution_optimistic"`
	Finalized           bool              `json:"finalized"`
	Data                []json.RawMessage `json:"data"`
}

// pqValidatorResponse is a single validator answer of the PQ router.
type pqValidatorResponse struct {
	ExecutionOptimistic bool            `json:"execution_optimistic"`
	Finalized           bool            `json:"finalized"`
	Data                json.RawMessage `json:"data"`
}

// pqDutiesResponse is a duties answer of the PQ router.
type pqDutiesResponse struct {
	DependentRoot       string            `json:"dependent_root"`
	ExecutionOptimistic bool              `json:"execution_optimistic"`
	Data                []json.RawMessage `json:"data"`
}

func newPQDutiesResponse(dependentRoot [32]byte, executionOptimistic bool, data []json.RawMessage) pqDutiesResponse {
	if data == nil {
		data = []json.RawMessage{} // An empty json array, not null.
	}

	return pqDutiesResponse{
		DependentRoot:       fmt.Sprintf("%#x", dependentRoot),
		ExecutionOptimistic: executionOptimistic,
		Data:                data,
	}
}

// pqBNError passes a beacon node's refusal on with its status (a 503 for duties asked too early stays a 503), and any
// other error as is.
func pqBNError(err error) error {
	var bnErr pqapi.APIError
	if !errors.As(err, &bnErr) {
		return err
	}

	return apiError{StatusCode: bnErr.Status, Message: bnErr.Message, Err: err}
}

// pqValidatorIDs parses validator ids: a decimal index, a 40-byte XMSS key, or a 48-byte key field holding one
// (0x00×8 ‖ key, as Silver's validator client sends it). Anything else, a BLS key among them, is refused.
func pqValidatorIDs(ids []string) ([]pqapi.XMSSPubKey, []uint64, error) {
	var (
		keys    []pqapi.XMSSPubKey
		indices []uint64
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

			indices = append(indices, idx)

			continue
		}

		b, err := hex.DecodeString(digits)
		if err != nil {
			return nil, nil, pqBadID(id)
		}

		const padding = 48 - pqapi.XMSSPubKeySize

		switch {
		case len(b) == pqapi.XMSSPubKeySize:
		case len(b) == pqapi.XMSSPubKeySize+padding && [padding]byte(b[:padding]) == [padding]byte{}:
			b = b[padding:]
		default:
			return nil, nil, pqBadID(id)
		}

		keys = append(keys, pqapi.XMSSPubKey(b))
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

		data := make([]json.RawMessage, 0, len(set.Data))
		for _, v := range set.Data {
			data = append(data, v.Raw)
		}

		return pqValidatorsResponse{ExecutionOptimistic: set.ExecutionOptimistic, Finalized: set.Finalized, Data: data}, nil, nil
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
			return pqValidatorResponse{ExecutionOptimistic: set.ExecutionOptimistic, Finalized: set.Finalized, Data: set.Data[0].Raw}, nil, nil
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

		data := make([]json.RawMessage, 0, len(duties.Data))
		for _, d := range duties.Data {
			data = append(data, d.Raw)
		}

		return newPQDutiesResponse(duties.DependentRoot, duties.ExecutionOptimistic, data), nil, nil
	}
}

// pqProposerDuties returns the handler of GET /eth/v{1,2}/validator/duties/proposer/{epoch}. charon doesn't run PQ
// proposals as a DV duty yet, so it serves no proposer duty for a cluster validator: the answer has the beacon node's
// dependent root and an empty list, and the VC never tries to sign a block with its share (decision Q3, 12-27).
func pqProposerDuties(src PQDutySource, v1 bool) handlerFunc {
	return func(ctx context.Context, params map[string]string, _ http.Header, _ url.Values, _ contentType, _ []byte) (any, http.Header, error) {
		epoch, err := uintParam(params, "epoch")
		if err != nil {
			return nil, nil, err
		}

		duties, err := src.ProposerDuties(ctx, epoch, v1)
		if err != nil {
			return nil, nil, pqBNError(err)
		}

		return newPQDutiesResponse(duties.DependentRoot, duties.ExecutionOptimistic, nil), nil, nil
	}
}

// pqPTCDuties returns the handler of POST /eth/v1/validator/duties/ptc/{epoch}: no PTC duty for a cluster validator,
// as for proposals (decision Q3).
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

		return newPQDutiesResponse(duties.DependentRoot, duties.ExecutionOptimistic, nil), nil, nil
	}
}

func pqEpochAndIndices(params map[string]string, typ contentType, body []byte) (uint64, []uint64, error) {
	epoch, err := uintParam(params, "epoch")
	if err != nil {
		return 0, nil, err
	}

	var req valIndexesJSON
	if err := unmarshal(typ, body, &req); err != nil {
		return 0, nil, err
	}

	indices := make([]uint64, 0, len(req))
	for _, idx := range req {
		indices = append(indices, uint64(idx))
	}

	return epoch, indices, nil
}
