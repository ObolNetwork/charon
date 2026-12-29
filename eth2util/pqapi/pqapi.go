// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pqapi is a small beacon API client for the routes whose Izar shapes go-eth2-client can't carry: 40-byte
// leanXMSS keys and 2,264-byte signatures. It covers only what charon needs from an Izar beacon node: validators by
// XMSS key or index, attester, proposer and PTC duties, and the attestation submit. Parsing is strict, as Silver's
// validator client is: exact byte widths (a key in an answer is 40 bytes, or 48 with eight zero bytes first),
// decimal-string integers, required fields present, and one malformed entry fails the whole response. Unknown fields
// are ignored.
//
// Key-free routes (spec, genesis, attestation data, events) stay on go-eth2-client.
package pqapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// maxResponseSize bounds a response body, as Silver's validator client does (19.7 MB).
const maxResponseSize = 20 << 20

// Client calls an Izar beacon node.
type Client struct {
	addr       string
	httpClient *http.Client
	headers    map[string]string
}

// New returns a client of the beacon node at addr (scheme, host and optional path prefix), with a timeout per request
// and extra headers sent on every request.
func New(addr string, timeout time.Duration, headers map[string]string) Client {
	return Client{
		addr:       strings.TrimSuffix(addr, "/"),
		httpClient: &http.Client{Timeout: timeout},
		headers:    headers,
	}
}

// Validators returns the validator records of the XMSS keys at a state. Keys the state doesn't hold are left out, as
// the beacon API does. Keys are sent in their 48-byte padded form, as Silver's validator client sends them.
func (c Client) Validators(ctx context.Context, stateID string, keys []XMSSPubKey) ([]Validator, error) {
	set, err := c.ValidatorsByID(ctx, stateID, keys, nil)
	if err != nil {
		return nil, err
	}

	return set.Data, nil
}

// ValidatorsByIndex returns the validator records of the indices at a state.
func (c Client) ValidatorsByIndex(ctx context.Context, stateID string, indices []uint64) ([]Validator, error) {
	set, err := c.ValidatorsByID(ctx, stateID, nil, indices)
	if err != nil {
		return nil, err
	}

	return set.Data, nil
}

// ValidatorsByID returns the validator records of the XMSS keys and indices at a state, with the state's metadata. At
// least one id is required: the beacon API answers an empty list with every validator.
func (c Client) ValidatorsByID(ctx context.Context, stateID string, keys []XMSSPubKey, indices []uint64) (ValidatorSet, error) {
	if len(keys) == 0 && len(indices) == 0 {
		return ValidatorSet{}, errors.New("validators lookup without ids")
	}

	ids := make([]string, 0, len(keys)+len(indices))
	for _, key := range keys {
		padded := key.Padded()
		ids = append(ids, fmt.Sprintf("%#x", padded[:]))
	}

	for _, idx := range indices {
		ids = append(ids, strconv.FormatUint(idx, 10))
	}

	return c.validators(ctx, stateID, ids)
}

func (c Client) validators(ctx context.Context, stateID string, ids []string) (ValidatorSet, error) {
	body, err := json.Marshal(struct {
		IDs []string `json:"ids"`
	}{ids})
	if err != nil {
		return ValidatorSet{}, errors.Wrap(err, "marshal validator ids")
	}

	resp, err := c.do(ctx, http.MethodPost, "/eth/v1/beacon/states/"+url.PathEscape(stateID)+"/validators", body, nil)
	if err != nil {
		return ValidatorSet{}, err
	}

	var envelope struct {
		ExecutionOptimistic bool               `json:"execution_optimistic"`
		Finalized           bool               `json:"finalized"`
		Data                *[]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(resp, &envelope); err != nil {
		return ValidatorSet{}, errors.Wrap(err, "unmarshal validators")
	}

	if envelope.Data == nil {
		return ValidatorSet{}, errors.New("validators response without data")
	}

	set := ValidatorSet{
		ExecutionOptimistic: envelope.ExecutionOptimistic,
		Finalized:           envelope.Finalized,
		Data:                make([]Validator, 0, len(*envelope.Data)),
	}

	for _, raw := range *envelope.Data {
		var v validatorJSON
		if err := json.Unmarshal(raw, &v); err != nil {
			return ValidatorSet{}, errors.Wrap(err, "unmarshal validator")
		}

		val, err := v.validator()
		if err != nil {
			return ValidatorSet{}, err
		}

		val.Raw = raw
		set.Data = append(set.Data, val)
	}

	return set, nil
}

// AttesterDuties returns the attester duties of the validator indices in an epoch. An Izar beacon node serves the
// epoch of its head state and the next only.
func (c Client) AttesterDuties(ctx context.Context, epoch uint64, indices []uint64) (Duties[AttesterDuty], error) {
	body, err := indicesBody(indices)
	if err != nil {
		return Duties[AttesterDuty]{}, err
	}

	resp, err := c.do(ctx, http.MethodPost, "/eth/v1/validator/duties/attester/"+strconv.FormatUint(epoch, 10), body, nil)
	if err != nil {
		return Duties[AttesterDuty]{}, err
	}

	return parseDuties(resp, attesterDutyJSON.duty)
}

// ProposerDuties returns the proposer duties of an epoch (the v2 route, with the lookahead's dependent root).
func (c Client) ProposerDuties(ctx context.Context, epoch uint64) (Duties[SlotDuty], error) {
	return c.proposerDuties(ctx, "v2", epoch)
}

// ProposerDutiesV1 returns the proposer duties of an epoch from the v1 route, whose dependent root is the block at the
// end of the previous epoch.
func (c Client) ProposerDutiesV1(ctx context.Context, epoch uint64) (Duties[SlotDuty], error) {
	return c.proposerDuties(ctx, "v1", epoch)
}

func (c Client) proposerDuties(ctx context.Context, version string, epoch uint64) (Duties[SlotDuty], error) {
	resp, err := c.do(ctx, http.MethodGet, "/eth/"+version+"/validator/duties/proposer/"+strconv.FormatUint(epoch, 10), nil, nil)
	if err != nil {
		return Duties[SlotDuty]{}, err
	}

	return parseDuties(resp, slotDutyJSON.duty)
}

// PTCDuties returns the payload timeliness committee duties of the validator indices in an epoch.
func (c Client) PTCDuties(ctx context.Context, epoch uint64, indices []uint64) (Duties[SlotDuty], error) {
	body, err := indicesBody(indices)
	if err != nil {
		return Duties[SlotDuty]{}, err
	}

	resp, err := c.do(ctx, http.MethodPost, "/eth/v1/validator/duties/ptc/"+strconv.FormatUint(epoch, 10), body, nil)
	if err != nil {
		return Duties[SlotDuty]{}, err
	}

	return parseDuties(resp, slotDutyJSON.duty)
}

// SubmitAttestations submits attestations with their leanXMSS signatures to the beacon node, with the fork name of
// their slot as Eth-Consensus-Version (see ForkNameAt).
func (c Client) SubmitAttestations(ctx context.Context, consensusVersion string, atts []SingleAttestation) error {
	if consensusVersion == "" {
		return errors.New("attestation submit without a consensus version")
	}

	body, err := json.Marshal(atts)
	if err != nil {
		return errors.Wrap(err, "marshal attestations")
	}

	_, err = c.do(ctx, http.MethodPost, "/eth/v2/beacon/pool/attestations", body, map[string]string{"Eth-Consensus-Version": consensusVersion})

	return err
}

func indicesBody(indices []uint64) ([]byte, error) {
	strs := make([]string, 0, len(indices))
	for _, idx := range indices {
		strs = append(strs, strconv.FormatUint(idx, 10))
	}

	b, err := json.Marshal(strs)
	if err != nil {
		return nil, errors.Wrap(err, "marshal indices")
	}

	return b, nil
}

func parseDuties[J any, T any](resp []byte, convert func(J, json.RawMessage) (T, error)) (Duties[T], error) {
	var envelope struct {
		DependentRoot       *root              `json:"dependent_root"`
		ExecutionOptimistic bool               `json:"execution_optimistic"`
		Data                *[]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(resp, &envelope); err != nil {
		return Duties[T]{}, errors.Wrap(err, "unmarshal duties")
	}

	if envelope.DependentRoot == nil {
		return Duties[T]{}, errors.New("duties response without dependent_root")
	}

	if envelope.Data == nil {
		return Duties[T]{}, errors.New("duties response without data")
	}

	duties := Duties[T]{
		DependentRoot:       *envelope.DependentRoot,
		ExecutionOptimistic: envelope.ExecutionOptimistic,
		Data:                make([]T, 0, len(*envelope.Data)),
	}

	for _, raw := range *envelope.Data {
		var d J
		if err := json.Unmarshal(raw, &d); err != nil {
			return Duties[T]{}, errors.Wrap(err, "unmarshal duty")
		}

		duty, err := convert(d, raw)
		if err != nil {
			return Duties[T]{}, err
		}

		duties.Data = append(duties.Data, duty)
	}

	return duties, nil
}

// do sends a request and returns the body of a 200 response. Any other status is an error carrying the beacon node's
// message.
func (c Client) do(ctx context.Context, method, path string, body []byte, headers map[string]string) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.addr+path, reader)
	if err != nil {
		return nil, errors.Wrap(err, "new request", z.Str("path", path))
	}

	req.Header.Set("Accept", "application/json")

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	for k, v := range c.headers {
		req.Header.Set(k, v)
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, errors.Wrap(err, "beacon node request", z.Str("path", path))
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, errors.Wrap(err, "read beacon node response", z.Str("path", path))
	}

	if len(b) > maxResponseSize {
		return nil, errors.New("beacon node response too large", z.Str("path", path))
	}

	if resp.StatusCode != http.StatusOK {
		return nil, APIError{Path: path, Status: resp.StatusCode, Message: errorMessage(b)}
	}

	return b, nil
}

// APIError is a beacon node's answer other than 200: the status and the node's message, with the messages of its
// per-entry failures. A caller tells a transient refusal (503, such as duties asked before the epoch boundary) from a
// permanent one by the status.
type APIError struct {
	Path    string
	Status  int
	Message string
}

func (e APIError) Error() string {
	return fmt.Sprintf("beacon node error response: %s: status %d: %s", e.Path, e.Status, e.Message)
}

// errorMessage returns the message of a beacon API error body, with the messages of its per-entry failures, or the
// start of the body if it isn't one.
func errorMessage(b []byte) string {
	var e struct {
		Message  string `json:"message"`
		Failures []struct {
			Index   json.Number `json:"index"`
			Message string      `json:"message"`
		} `json:"failures"`
	}
	if err := json.Unmarshal(b, &e); err != nil || e.Message == "" {
		const maxLen = 256
		if len(b) > maxLen {
			b = b[:maxLen]
		}

		return string(b)
	}

	var sb strings.Builder

	_, _ = sb.WriteString(e.Message)

	for _, f := range e.Failures {
		_, _ = fmt.Fprintf(&sb, "; %s: %s", f.Index, f.Message)
	}

	return sb.String()
}

// forkOrder lists the forks whose name a beacon node accepts in Eth-Consensus-Version, oldest first, by the prefix of
// their spec keys (GENESIS_FORK_VERSION is phase0).
var forkOrder = []struct{ key, name string }{
	{"GENESIS", "phase0"},
	{"ALTAIR", "altair"},
	{"BELLATRIX", "bellatrix"},
	{"CAPELLA", "capella"},
	{"DENEB", "deneb"},
	{"ELECTRA", "electra"},
	{"FULU", "fulu"},
	{"GLOAS", "gloas"},
	{"HEZE", "heze"},
	{"IZAR", "izar"},
}

// ForkNameAt returns the name of the latest fork active at an epoch by the beacon node's spec (as go-eth2-client
// parses it: fork epochs as uint64), for Eth-Consensus-Version. Phase0's epoch is GENESIS_EPOCH, 0 if absent. A fork
// whose epoch key is missing or the far future is not scheduled.
func ForkNameAt(spec map[string]any, epoch uint64) (string, error) {
	resp := ""

	for _, fork := range forkOrder {
		key := fork.key + "_FORK_EPOCH"
		if fork.key == "GENESIS" {
			key = "GENESIS_EPOCH"
		}

		v, ok := spec[key]
		if !ok {
			if fork.key == "GENESIS" {
				resp = fork.name
			}

			continue
		}

		forkEpoch, ok := v.(uint64)
		if !ok {
			return "", errors.New("fork epoch in spec is not a uint64", z.Str("key", key))
		}

		if forkEpoch != math.MaxUint64 && forkEpoch <= epoch {
			resp = fork.name
		}
	}

	if resp == "" {
		return "", errors.New("no fork active at epoch", z.U64("epoch", epoch))
	}

	return resp, nil
}
