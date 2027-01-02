// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package beaconmock

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/gorilla/mux"
	"github.com/jonboulle/clockwork"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
)

const (
	izarKeySize       = izar.PublicKeyLength
	izarPaddedKeySize = izar.PaddedPublicKeyLength
	izarPTCSize       = 2
	farFutureEpoch    = "18446744073709551615"
)

// IzarValidator is a validator of the mock's Izar registry.
type IzarValidator struct {
	Index   eth2p0.ValidatorIndex
	PubKey  izar.XMSSPubKey
	VRFRoot izar.VRFRoot
	// EffectiveBalance is the validator's effective balance, 32 ETH if zero.
	EffectiveBalance eth2p0.Gwei
}

// IzarHTTPConfig configures the mock's Izar HTTP routes (WithIzarHTTP).
type IzarHTTPConfig struct {
	// Validators is the registry: every validator active from genesis, none slashed or exiting.
	Validators []IzarValidator
	// HeadDelay is how long after slot start the head event comes, as the block arrives.
	HeadDelay time.Duration
}

// IzarAttestation is a leanXMSS attestation submitted to the mock (POST /eth/v2/beacon/pool/attestations).
type IzarAttestation struct {
	ConsensusVersion string
	CommitteeIndex   uint64
	AttesterIndex    uint64
	Data             eth2p0.AttestationData
	Signature        izar.XMSSSignature
}

// izarHTTP serves the Izar shapes of the beacon API routes that carry keys or leanXMSS signatures, as Silver's beacon
// node does (testdata/izar): 40-byte keys in duties, 48-byte padded keys in validator records, dependent roots that
// match the head events, and the attestation submit. One instance is shared by both passes of New's options.
type izarHTTP struct {
	conf IzarHTTPConfig

	mu          sync.Mutex
	set         *PQOrbitSet
	httpMock    HTTPMock
	clock       clockwork.Clock
	submissions []IzarAttestation
	// ptcSubmissions are the submitted payload attestation messages.
	ptcSubmissions []IzarPayloadAttestation
	// attData serves GET /eth/v1/validator/attestation_data from the mock's AttestationDataFunc.
	attData func(context.Context, eth2p0.Slot, eth2p0.CommitteeIndex) (*eth2p0.AttestationData, error)
}

// WithIzarHTTP serves the Izar routes of the registry on the mock's HTTP server:
//   - POST /eth/v1/beacon/states/{state_id}/validators;
//   - POST /eth/v1/validator/duties/attester/{epoch}, from the attesting set of WithPQOrbitAttesterDuties (required);
//   - GET /eth/v{1,2}/validator/duties/proposer/{epoch} and POST /eth/v1/validator/duties/ptc/{epoch}, deterministic;
//   - POST /eth/v2/beacon/pool/attestations, recorded (IzarAttestations) and not verified;
//   - GET /eth/v1/validator/attestation_data, from the mock's AttestationDataFunc.
//
// The event stream then frames events as Silver does ("event:" before "data:", flushed), serves the topics head, block
// and execution_payload_available (any other topic refuses the subscription with 400, as Silver), sends each slot's
// events HeadDelay into the slot on the wall clock, and carries stable dependent roots that match the duties. Without
// this option the mock's BLS behaviour is unchanged.
func WithIzarHTTP(conf IzarHTTPConfig) Option {
	shared := &izarHTTP{conf: conf}

	return func(mock *Mock) {
		mock.izar = shared
	}
}

// IzarAttestations returns the attestations submitted to the mock's Izar attestation route, in order.
func (m Mock) IzarAttestations() []IzarAttestation {
	if m.izar == nil {
		return nil
	}

	m.izar.mu.Lock()
	defer m.izar.mu.Unlock()

	return slices.Clone(m.izar.submissions)
}

func (h *izarHTTP) init(set *PQOrbitSet, httpMock HTTPMock, clock clockwork.Clock) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.set = set
	h.httpMock = httpMock
	h.clock = clock
}

func (h *izarHTTP) handlers() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"/eth/v1/beacon/states/{state_id}/validators": h.handleValidators,
		"/eth/v1/validator/duties/attester/{epoch}":   h.handleAttesterDuties,
		"/eth/v1/validator/duties/proposer/{epoch}":   h.handleProposerDutiesV1,
		"/eth/v2/validator/duties/proposer/{epoch}":   h.handleProposerDuties,
		"/eth/v1/validator/duties/ptc/{epoch}":        h.handlePTCDuties,
		"/eth/v2/beacon/pool/attestations":            h.handleSubmitAttestations,
		"/eth/v1/validator/attestation_data":          h.handleAttestationData,
		"/eth/v1/validator/payload_attestation_data":  h.handlePayloadAttestationData,
		"/eth/v1/beacon/pool/payload_attestations":    h.handleSubmitPayloadAttestations,
	}
}

// setAttestationData sets the mock's attestation data function that GET /eth/v1/validator/attestation_data serves.
func (h *izarHTTP) setAttestationData(fn func(context.Context, eth2p0.Slot, eth2p0.CommitteeIndex) (*eth2p0.AttestationData, error)) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.attData = fn
}

// handleAttestationData serves GET /eth/v1/validator/attestation_data?slot=&committee_index= from the mock's
// AttestationDataFunc, so a client over HTTP (charon run) fetches the same data the in-process mock gives.
func (h *izarHTTP) handleAttestationData(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	fn := h.attData
	h.mu.Unlock()

	if fn == nil {
		izarError(w, http.StatusNotFound, "no attestation data")
		return
	}

	slot, err := strconv.ParseUint(r.URL.Query().Get("slot"), 10, 64)
	if err != nil {
		izarError(w, http.StatusBadRequest, "invalid slot")
		return
	}

	var index uint64
	if q := r.URL.Query().Get("committee_index"); q != "" {
		if index, err = strconv.ParseUint(q, 10, 64); err != nil {
			izarError(w, http.StatusBadRequest, "invalid committee_index")
			return
		}
	}

	data, err := fn(r.Context(), eth2p0.Slot(slot), eth2p0.CommitteeIndex(index))
	if err != nil {
		izarError(w, http.StatusInternalServerError, err.Error())
		return
	}

	izarJSON(w, struct {
		Data *eth2p0.AttestationData `json:"data"`
	}{Data: data})
}

// chain returns the slots per epoch of the mock's chain and its current epoch on the mock's clock.
func (h *izarHTTP) chain(ctx context.Context) (slotsPerEpoch uint64, current uint64, err error) {
	h.mu.Lock()
	httpMock, clock := h.httpMock, h.clock
	h.mu.Unlock()

	if httpMock == nil {
		return 0, 0, errors.New("izar http not initialised")
	}

	genesis, err := eth2wrap.FetchGenesisTime(ctx, httpMock)
	if err != nil {
		return 0, 0, err
	}

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, httpMock)
	if err != nil {
		return 0, 0, err
	}

	if now := clock.Now(); now.After(genesis) {
		current = uint64(now.Sub(genesis)/slotDuration) / slotsPerEpoch
	}

	return slotsPerEpoch, current, nil
}

func (h *izarHTTP) validator(idx eth2p0.ValidatorIndex) (IzarValidator, bool) {
	for _, v := range h.conf.Validators {
		if v.Index == idx {
			return v, true
		}
	}

	return IzarValidator{}, false
}

func (h *izarHTTP) handleValidators(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		izarError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}

	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		izarError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	type record struct {
		Version                    string `json:"version"`
		PubKey                     string `json:"pubkey"`
		VRFRoot                    string `json:"vrf_root"`
		ExecutionAddress           string `json:"execution_address"`
		MaxEffectiveBalance        string `json:"max_effective_balance"`
		EffectiveBalance           string `json:"effective_balance"`
		Slashed                    bool   `json:"slashed"`
		ActivationEligibilityEpoch string `json:"activation_eligibility_epoch"`
		ActivationEpoch            string `json:"activation_epoch"`
		ExitEpoch                  string `json:"exit_epoch"`
		WithdrawableEpoch          string `json:"withdrawable_epoch"`
	}

	type entry struct {
		Index     string `json:"index"`
		Balance   string `json:"balance"`
		Status    string `json:"status"`
		Validator record `json:"validator"`
	}

	data := []entry{}

	ids := body.IDs
	if len(ids) == 0 { // No ids asks for every validator, as the beacon API does.
		for _, v := range h.conf.Validators {
			ids = append(ids, strconv.FormatUint(uint64(v.Index), 10))
		}
	}

	for _, id := range ids {
		v, ok, err := h.resolve(id)
		if err != nil {
			izarError(w, http.StatusBadRequest, "invalid id")
			return
		} else if !ok {
			continue // Ids that name no validator are dropped, as the beacon API asks.
		}

		var padded [izarPaddedKeySize]byte
		copy(padded[izarPaddedKeySize-izarKeySize:], v.PubKey[:])

		balance := "32000000000"
		if v.EffectiveBalance > 0 {
			balance = strconv.FormatUint(uint64(v.EffectiveBalance), 10)
		}

		data = append(data, entry{
			Index:   strconv.FormatUint(uint64(v.Index), 10),
			Balance: balance,
			Status:  "active_ongoing",
			Validator: record{
				Version:                    "0",
				PubKey:                     hexStr(padded[:]),
				VRFRoot:                    hexStr(v.VRFRoot[:]),
				ExecutionAddress:           hexStr(make([]byte, 20)),
				MaxEffectiveBalance:        balance,
				EffectiveBalance:           balance,
				ActivationEligibilityEpoch: "0",
				ActivationEpoch:            "0",
				ExitEpoch:                  farFutureEpoch,
				WithdrawableEpoch:          farFutureEpoch,
			},
		})
	}

	izarJSON(w, struct {
		ExecutionOptimistic bool    `json:"execution_optimistic"`
		Finalized           bool    `json:"finalized"`
		Data                []entry `json:"data"`
	}{false, false, data})
}

// resolve returns the validator an id names: a decimal index, a 40-byte key or a 48-byte key padded with eight zero
// bytes. An id that names no validator isn't an error.
func (h *izarHTTP) resolve(id string) (IzarValidator, bool, error) {
	digits, isHex := strings.CutPrefix(id, "0x")
	if !isHex {
		idx, err := strconv.ParseUint(id, 10, 64)
		if err != nil {
			return IzarValidator{}, false, errors.Wrap(err, "parse index")
		}

		v, ok := h.validator(eth2p0.ValidatorIndex(idx))

		return v, ok, nil
	}

	b, err := hex.DecodeString(digits)
	if err != nil {
		return IzarValidator{}, false, errors.Wrap(err, "decode key")
	}

	switch {
	case len(b) == izarKeySize:
	case len(b) == izarPaddedKeySize && slices.Equal(b[:izarPaddedKeySize-izarKeySize], make([]byte, izarPaddedKeySize-izarKeySize)):
		b = b[izarPaddedKeySize-izarKeySize:]
	default:
		return IzarValidator{}, false, nil // A BLS key or another width: no Izar validator has it.
	}

	for _, v := range h.conf.Validators {
		if izar.XMSSPubKey(b) == v.PubKey {
			return v, true, nil
		}
	}

	return IzarValidator{}, false, nil
}

// requestedEpoch returns the {epoch} of a duties route and the requested indices (a JSON array of decimal strings),
// or writes the error.
func requestedEpoch(w http.ResponseWriter, r *http.Request, withIndices bool) (uint64, []eth2p0.ValidatorIndex, bool) {
	epoch, err := strconv.ParseUint(mux.Vars(r)["epoch"], 10, 64)
	if err != nil {
		izarError(w, http.StatusBadRequest, "invalid epoch")
		return 0, nil, false
	}

	if !withIndices {
		return epoch, nil, true
	}

	var strs []string
	if err := json.NewDecoder(r.Body).Decode(&strs); err != nil {
		izarError(w, http.StatusBadRequest, "invalid request body")
		return 0, nil, false
	}

	indices := make([]eth2p0.ValidatorIndex, 0, len(strs))
	for _, s := range strs {
		idx, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			izarError(w, http.StatusBadRequest, "invalid validator index")
			return 0, nil, false
		}

		indices = append(indices, eth2p0.ValidatorIndex(idx))
	}

	return epoch, indices, true
}

type izarDuty struct {
	PubKey                  string `json:"pubkey"`
	ValidatorIndex          string `json:"validator_index"`
	CommitteeIndex          string `json:"committee_index,omitempty"`
	CommitteeLength         string `json:"committee_length,omitempty"`
	CommitteesAtSlot        string `json:"committees_at_slot,omitempty"`
	ValidatorCommitteeIndex string `json:"validator_committee_index,omitempty"`
	Slot                    string `json:"slot"`
}

type izarDuties struct {
	DependentRoot       string     `json:"dependent_root"`
	ExecutionOptimistic bool       `json:"execution_optimistic"`
	Data                []izarDuty `json:"data"`
}

func (h *izarHTTP) handleAttesterDuties(w http.ResponseWriter, r *http.Request) {
	epoch, indices, ok := requestedEpoch(w, r, true)
	if !ok {
		return
	}

	slotsPerEpoch, current, err := h.chain(r.Context())
	if err != nil {
		izarError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// As Silver: the attesting set of E + 1 is drawn at the start of E.
	if epoch < current || epoch > current+1 {
		izarError(w, http.StatusBadRequest, "attester duties cover the head state's epoch and the one after it")
		return
	}

	h.mu.Lock()
	set := h.set
	h.mu.Unlock()

	if set == nil {
		izarError(w, http.StatusInternalServerError, "no attesting set: configure WithPQOrbitAttesterDuties")
		return
	}

	resp := izarDuties{DependentRoot: hexStr(attesterDependentRoot(epoch, slotsPerEpoch)), Data: []izarDuty{}}

	for _, d := range set.Duties(eth2p0.Epoch(epoch), slotsPerEpoch, nil) {
		if !slices.Contains(indices, d.ValidatorIndex) {
			continue
		}

		v, ok := h.validator(d.ValidatorIndex)
		if !ok {
			izarError(w, http.StatusInternalServerError, "attesting set names a validator outside the registry")
			return
		}

		resp.Data = append(resp.Data, izarDuty{
			PubKey:                  hexStr(v.PubKey[:]),
			ValidatorIndex:          strconv.FormatUint(uint64(d.ValidatorIndex), 10),
			CommitteeIndex:          strconv.FormatUint(uint64(d.CommitteeIndex), 10),
			CommitteeLength:         strconv.FormatUint(d.CommitteeLength, 10),
			CommitteesAtSlot:        strconv.FormatUint(d.CommitteesAtSlot, 10),
			ValidatorCommitteeIndex: strconv.FormatUint(d.ValidatorCommitteeIndex, 10),
			Slot:                    strconv.FormatUint(uint64(d.Slot), 10),
		})
	}

	izarJSON(w, resp)
}

// handleProposerDuties serves a proposer for every slot of the epoch but the chain's slot 0, drawn from the registry
// by a per-slot hash. The v2 route's dependent root is the attester duties' one.
func (h *izarHTTP) handleProposerDuties(w http.ResponseWriter, r *http.Request) {
	h.proposerDuties(w, r, 1)
}

// handleProposerDutiesV1 serves the same proposers as the v2 route, with the v1 dependent root: the block root of the
// last slot before the epoch, as Silver's v1 route has it.
func (h *izarHTTP) handleProposerDutiesV1(w http.ResponseWriter, r *http.Request) {
	h.proposerDuties(w, r, 0)
}

// proposerDuties serves the proposer duties of the requested epoch, with the dependent root of the last slot before
// epoch - back.
func (h *izarHTTP) proposerDuties(w http.ResponseWriter, r *http.Request, back uint64) {
	epoch, _, ok := requestedEpoch(w, r, false)
	if !ok {
		return
	}

	slotsPerEpoch, _, err := h.chain(r.Context())
	if err != nil {
		izarError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp := izarDuties{DependentRoot: hexStr(dependentRootAt(epoch, back, slotsPerEpoch)), Data: []izarDuty{}}

	for slot := epoch * slotsPerEpoch; slot < (epoch+1)*slotsPerEpoch && len(h.conf.Validators) > 0; slot++ {
		if slot == 0 {
			continue
		}

		v := h.conf.Validators[izarHash(slot, 0)%uint64(len(h.conf.Validators))]
		resp.Data = append(resp.Data, izarDuty{
			PubKey:         hexStr(v.PubKey[:]),
			ValidatorIndex: strconv.FormatUint(uint64(v.Index), 10),
			Slot:           strconv.FormatUint(slot, 10),
		})
	}

	izarJSON(w, resp)
}

// handlePTCDuties serves a payload timeliness committee of up to izarPTCSize validators per slot, drawn from that slot's
// attesters as Izar draws it (each attester is in one committee per epoch, so a validator holds at most one PTC seat per
// epoch), for the requested indices.
func (h *izarHTTP) handlePTCDuties(w http.ResponseWriter, r *http.Request) {
	epoch, indices, ok := requestedEpoch(w, r, true)
	if !ok {
		return
	}

	slotsPerEpoch, _, err := h.chain(r.Context())
	if err != nil {
		izarError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.mu.Lock()
	set := h.set
	h.mu.Unlock()

	resp := izarDuties{DependentRoot: hexStr(attesterDependentRoot(epoch, slotsPerEpoch)), Data: []izarDuty{}}

	if set == nil {
		izarJSON(w, resp)
		return
	}

	bySlot := make(map[eth2p0.Slot][]eth2p0.ValidatorIndex)
	for _, d := range set.Duties(eth2p0.Epoch(epoch), slotsPerEpoch, nil) {
		bySlot[d.Slot] = append(bySlot[d.Slot], d.ValidatorIndex)
	}

	for slot := epoch * slotsPerEpoch; slot < (epoch+1)*slotsPerEpoch; slot++ {
		attesters := bySlot[eth2p0.Slot(slot)]
		slices.Sort(attesters)

		for i, idx := range attesters {
			if i >= izarPTCSize {
				break
			}

			if !slices.Contains(indices, idx) {
				continue
			}

			v, ok := h.validator(idx)
			if !ok {
				continue
			}

			resp.Data = append(resp.Data, izarDuty{
				PubKey:         hexStr(v.PubKey[:]),
				ValidatorIndex: strconv.FormatUint(uint64(v.Index), 10),
				Slot:           strconv.FormatUint(slot, 10),
			})
		}
	}

	izarJSON(w, resp)
}

// handlePayloadAttestationData serves the payload attestation data of a slot: the head producer's block root of the
// slot, with the payload present and its blob data available, under the Izar consensus version.
func (*izarHTTP) handlePayloadAttestationData(w http.ResponseWriter, r *http.Request) {
	slot, err := strconv.ParseUint(r.URL.Query().Get("slot"), 10, 64)
	if err != nil {
		izarError(w, http.StatusBadRequest, "invalid slot")
		return
	}

	root := izarBlockRoot(slot)

	w.Header().Set("Eth-Consensus-Version", "izar")
	izarJSON(w, struct {
		Version string                       `json:"version"`
		Data    gloas.PayloadAttestationData `json:"data"`
	}{Version: "izar", Data: gloas.PayloadAttestationData{
		BeaconBlockRoot: root, Slot: eth2p0.Slot(slot), PayloadPresent: true, BlobDataAvailable: true,
	}})
}

// IzarPayloadAttestation is a payload attestation message (PTC vote) submitted to the mock.
type IzarPayloadAttestation struct {
	ConsensusVersion string
	ValidatorIndex   uint64
	Data             gloas.PayloadAttestationData
	Signature        izar.XMSSSignature
}

// IzarPayloadAttestations returns the payload attestation messages submitted to the mock.
func (m Mock) IzarPayloadAttestations() []IzarPayloadAttestation {
	if m.izar == nil {
		return nil
	}

	m.izar.mu.Lock()
	defer m.izar.mu.Unlock()

	return slices.Clone(m.izar.ptcSubmissions)
}

func (h *izarHTTP) handleSubmitPayloadAttestations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		izarError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}

	b, err := io.ReadAll(r.Body)
	if err != nil {
		izarError(w, http.StatusBadRequest, "read body")
		return
	}

	var msgs []*izar.PayloadAttestationMessage
	if err := json.Unmarshal(b, &msgs); err != nil || len(msgs) == 0 || slices.Contains(msgs, nil) {
		izarError(w, http.StatusBadRequest, "invalid PayloadAttestationMessage list")
		return
	}

	parsed := make([]IzarPayloadAttestation, 0, len(msgs))
	for _, m := range msgs {
		parsed = append(parsed, IzarPayloadAttestation{
			ConsensusVersion: r.Header.Get("Eth-Consensus-Version"),
			ValidatorIndex:   uint64(m.ValidatorIndex),
			Data:             *m.Data,
			Signature:        m.Signature,
		})
	}

	h.mu.Lock()
	h.ptcSubmissions = append(h.ptcSubmissions, parsed...)
	h.mu.Unlock()

	w.WriteHeader(http.StatusOK)
}

func (h *izarHTTP) handleSubmitAttestations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		izarError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}

	b, err := io.ReadAll(r.Body)
	if err != nil {
		izarError(w, http.StatusBadRequest, "read body")
		return
	}

	// The typed decoding is as strict as Silver's beacon node: exact widths, every field present.
	var atts []*izar.SingleAttestation
	if err := json.Unmarshal(b, &atts); err != nil || len(atts) == 0 || slices.Contains(atts, nil) {
		izarError(w, http.StatusBadRequest, "invalid SingleAttestation list")
		return
	}

	parsed := make([]IzarAttestation, 0, len(atts))
	for _, a := range atts {
		parsed = append(parsed, IzarAttestation{
			ConsensusVersion: r.Header.Get("Eth-Consensus-Version"),
			CommitteeIndex:   uint64(a.CommitteeIndex),
			AttesterIndex:    uint64(a.AttesterIndex),
			Data:             *a.Data,
			Signature:        a.Signature,
		})
	}

	h.mu.Lock()
	h.submissions = append(h.submissions, parsed...)
	h.mu.Unlock()

	w.WriteHeader(http.StatusOK)
}

// izarBlockRoot is the block root of a slot: the head producer's block of that slot.
func izarBlockRoot(slot uint64) eth2p0.Root {
	return pseudoRandomHeadEvent(eth2p0.Slot(slot)).Block
}

// attesterDependentRoot is the dependent root of an epoch's attester duties (and of its v2 proposer and PTC duties): the
// block root of the last slot of epoch E - 2, the genesis block's before that.
func attesterDependentRoot(epoch, slotsPerEpoch uint64) []byte {
	return dependentRootAt(epoch, 1, slotsPerEpoch)
}

// dependentRootAt is the block root of the last slot before epoch - back, the genesis block's root if there is none.
func dependentRootAt(epoch, back, slotsPerEpoch uint64) []byte {
	var slot uint64
	if epoch > back {
		slot = (epoch-back)*slotsPerEpoch - 1
	}

	root := izarBlockRoot(slot)

	return root[:]
}

func izarHash(slot uint64, domain byte) uint64 {
	var b [9]byte
	binary.LittleEndian.PutUint64(b[:8], slot)
	b[8] = domain
	h := sha256.Sum256(b[:])

	return binary.LittleEndian.Uint64(h[:8])
}

func hexStr(b []byte) string {
	return "0x" + hex.EncodeToString(b)
}

func izarJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		izarError(w, http.StatusInternalServerError, "marshal response")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func izarError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, `{"code":%d,"message":%q}`, code, message)
}

// izarHeadJSON is a head event as Silver writes it (http/json.rs head_event).
type izarHeadJSON struct {
	Slot                      string `json:"slot"`
	Block                     string `json:"block"`
	State                     string `json:"state"`
	EpochTransition           bool   `json:"epoch_transition"`
	PreviousDutyDependentRoot string `json:"previous_duty_dependent_root"`
	CurrentDutyDependentRoot  string `json:"current_duty_dependent_root"`
	ExecutionOptimistic       bool   `json:"execution_optimistic"`
}

// izarHead returns the head event of a slot with its dependent roots: previous_duty_dependent_root is the attester
// duties' root of the slot's epoch, current_duty_dependent_root the next epoch's.
func izarHead(slot, slotsPerEpoch uint64) izarHeadJSON {
	head := pseudoRandomHeadEvent(eth2p0.Slot(slot))
	epoch := slot / slotsPerEpoch

	return izarHeadJSON{
		Slot:                      strconv.FormatUint(slot, 10),
		Block:                     hexStr(head.Block[:]),
		State:                     hexStr(head.State[:]),
		EpochTransition:           slot%slotsPerEpoch == 0,
		PreviousDutyDependentRoot: hexStr(attesterDependentRoot(epoch, slotsPerEpoch)),
		CurrentDutyDependentRoot:  hexStr(dependentRootAt(epoch, 0, slotsPerEpoch)),
		ExecutionOptimistic:       false,
	}
}

// izarPayloadAvailableJSON is an execution_payload_available event as Silver writes it.
type izarPayloadAvailableJSON struct {
	Slot      string `json:"slot"`
	BlockRoot string `json:"block_root"`
}
