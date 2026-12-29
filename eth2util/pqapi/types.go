// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqapi

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
)

const (
	// XMSSPubKeySize is the size of a leanXMSS public key, P ‖ root.
	XMSSPubKeySize = 40
	// SignatureSize is the size of a leanXMSS signature.
	SignatureSize = 2264
	// VRFRootSize is the size of a validator's VRF root.
	VRFRootSize = 40
	// paddedKeySize is the size of an XMSS key in a 48-byte public key field: eight zero bytes, then the key.
	paddedKeySize = 48
	paddingSize   = paddedKeySize - XMSSPubKeySize
)

// XMSSPubKey is a leanXMSS public key. In JSON it is 0x-prefixed hex of exactly 40 bytes.
type XMSSPubKey [XMSSPubKeySize]byte

func (k XMSSPubKey) String() string {
	return "0x" + hex.EncodeToString(k[:])
}

// Padded returns the key in a 48-byte public key field, 0x00×8 ‖ key, as Izar deposits and validator records carry it.
func (k XMSSPubKey) Padded() [paddedKeySize]byte {
	var resp [paddedKeySize]byte
	copy(resp[paddingSize:], k[:])

	return resp
}

func (k XMSSPubKey) MarshalJSON() ([]byte, error) {
	return []byte(`"` + k.String() + `"`), nil
}

func (k *XMSSPubKey) UnmarshalJSON(b []byte) error {
	return unmarshalHex(b, k[:], "xmss public key")
}

// answerKey is a public key in a beacon node's answer: 40 bytes, or 48 bytes of which the first eight are zero. Silver
// writes validator records padded and duties unpadded; its validator client accepts either form in both, and so does
// this package.
type answerKey XMSSPubKey

func (k *answerKey) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return errors.Wrap(err, "unmarshal public key")
	}

	digits, ok := strings.CutPrefix(text, "0x")
	if !ok {
		return errors.New("public key without 0x prefix")
	}

	switch len(digits) {
	case 2 * XMSSPubKeySize:
		return decodeHex(digits, k[:], "public key")
	case 2 * paddedKeySize:
		var padded [paddedKeySize]byte
		if err := decodeHex(digits, padded[:], "public key"); err != nil {
			return err
		}

		if [paddingSize]byte(padded[:paddingSize]) != [paddingSize]byte{} {
			return errors.New("48-byte public key is not a padded XMSS key")
		}

		copy(k[:], padded[paddingSize:])

		return nil
	default:
		return errors.New("public key is neither 40 nor 48 bytes")
	}
}

// Signature is a leanXMSS signature: 0x-prefixed hex of exactly 2,264 bytes in JSON.
type Signature [SignatureSize]byte

func (s Signature) MarshalJSON() ([]byte, error) {
	return []byte(`"0x` + hex.EncodeToString(s[:]) + `"`), nil
}

func (s *Signature) UnmarshalJSON(b []byte) error {
	return unmarshalHex(b, s[:], "signature")
}

// root is a 32-byte root: 0x-prefixed hex of exactly 32 bytes in JSON.
type root [32]byte

func (r *root) UnmarshalJSON(b []byte) error {
	return unmarshalHex(b, r[:], "root")
}

// vrfRoot is a validator's VRF root: 0x-prefixed hex of exactly 40 bytes in JSON.
type vrfRoot [VRFRootSize]byte

func (r *vrfRoot) UnmarshalJSON(b []byte) error {
	return unmarshalHex(b, r[:], "vrf root")
}

// uint64Str is the beacon API's Uint64: a JSON string of decimal digits only.
type uint64Str uint64

func (u uint64Str) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatUint(uint64(u), 10) + `"`), nil
}

func (u *uint64Str) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return errors.Wrap(err, "unmarshal uint64 string")
	}

	if text == "" || strings.TrimLeft(text, "0123456789") != "" {
		return errors.New("uint64 is not a string of decimal digits")
	}

	v, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return errors.Wrap(err, "parse uint64")
	}

	*u = uint64Str(v)

	return nil
}

func unmarshalHex(b []byte, out []byte, field string) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return errors.Wrap(err, "unmarshal "+field)
	}

	digits, ok := strings.CutPrefix(text, "0x")
	if !ok {
		return errors.New(field + " without 0x prefix")
	}

	if len(digits) != 2*len(out) {
		return errors.New(field + " has the wrong length")
	}

	return decodeHex(digits, out, field)
}

func decodeHex(digits string, out []byte, field string) error {
	if _, err := hex.Decode(out, []byte(digits)); err != nil {
		return errors.Wrap(err, "decode "+field)
	}

	return nil
}

// Validator is the part of an Izar validator record that charon reads, with the beacon node's entry as it came.
type Validator struct {
	Index            uint64
	Status           string
	PubKey           XMSSPubKey
	VRFRoot          [VRFRootSize]byte
	EffectiveBalance uint64
	Slashed          bool
	ActivationEpoch  uint64
	ExitEpoch        uint64
	// Raw is the response entry as the beacon node wrote it, for passing on unchanged (core/validatorapi).
	Raw json.RawMessage
}

// ValidatorSet is a validators response: the records and the state's metadata.
type ValidatorSet struct {
	ExecutionOptimistic bool
	Finalized           bool
	Data                []Validator
}

type validatorJSON struct {
	Index     *uint64Str `json:"index"`
	Status    *string    `json:"status"`
	Validator *struct {
		PubKey           *answerKey `json:"pubkey"`
		VRFRoot          *vrfRoot   `json:"vrf_root"`
		EffectiveBalance *uint64Str `json:"effective_balance"`
		Slashed          *bool      `json:"slashed"`
		ActivationEpoch  *uint64Str `json:"activation_epoch"`
		ExitEpoch        *uint64Str `json:"exit_epoch"`
	} `json:"validator"`
}

func (v validatorJSON) validator() (Validator, error) {
	if v.Index == nil || v.Status == nil || v.Validator == nil {
		return Validator{}, errors.New("validator entry misses index, status or validator")
	}

	r := v.Validator
	if r.PubKey == nil || r.VRFRoot == nil || r.EffectiveBalance == nil || r.Slashed == nil || r.ActivationEpoch == nil || r.ExitEpoch == nil {
		return Validator{}, errors.New("validator record misses a field")
	}

	return Validator{
		Index:            uint64(*v.Index),
		Status:           *v.Status,
		PubKey:           XMSSPubKey(*r.PubKey),
		VRFRoot:          *r.VRFRoot,
		EffectiveBalance: uint64(*r.EffectiveBalance),
		Slashed:          *r.Slashed,
		ActivationEpoch:  uint64(*r.ActivationEpoch),
		ExitEpoch:        uint64(*r.ExitEpoch),
	}, nil
}

// Duties is a duties response: the dependent root the duties hold for, and the duties.
type Duties[T any] struct {
	DependentRoot       [32]byte
	ExecutionOptimistic bool
	Data                []T
}

// AttesterDuty is an attester duty of an Izar validator.
type AttesterDuty struct {
	PubKey                  XMSSPubKey
	ValidatorIndex          uint64
	CommitteeIndex          uint64
	CommitteeLength         uint64
	CommitteesAtSlot        uint64
	ValidatorCommitteeIndex uint64
	Slot                    uint64
	// Raw is the response entry as the beacon node wrote it.
	Raw json.RawMessage
}

type attesterDutyJSON struct {
	PubKey                  *answerKey `json:"pubkey"`
	ValidatorIndex          *uint64Str `json:"validator_index"`
	CommitteeIndex          *uint64Str `json:"committee_index"`
	CommitteeLength         *uint64Str `json:"committee_length"`
	CommitteesAtSlot        *uint64Str `json:"committees_at_slot"`
	ValidatorCommitteeIndex *uint64Str `json:"validator_committee_index"`
	Slot                    *uint64Str `json:"slot"`
}

func (d attesterDutyJSON) duty(raw json.RawMessage) (AttesterDuty, error) {
	if d.PubKey == nil || d.ValidatorIndex == nil || d.CommitteeIndex == nil || d.CommitteeLength == nil ||
		d.CommitteesAtSlot == nil || d.ValidatorCommitteeIndex == nil || d.Slot == nil {
		return AttesterDuty{}, errors.New("attester duty misses a field")
	}

	return AttesterDuty{
		PubKey:                  XMSSPubKey(*d.PubKey),
		ValidatorIndex:          uint64(*d.ValidatorIndex),
		CommitteeIndex:          uint64(*d.CommitteeIndex),
		CommitteeLength:         uint64(*d.CommitteeLength),
		CommitteesAtSlot:        uint64(*d.CommitteesAtSlot),
		ValidatorCommitteeIndex: uint64(*d.ValidatorCommitteeIndex),
		Slot:                    uint64(*d.Slot),
		Raw:                     raw,
	}, nil
}

// SlotDuty is a proposer or PTC duty of an Izar validator: a validator and a slot.
type SlotDuty struct {
	PubKey         XMSSPubKey
	ValidatorIndex uint64
	Slot           uint64
	// Raw is the response entry as the beacon node wrote it.
	Raw json.RawMessage
}

type slotDutyJSON struct {
	PubKey         *answerKey `json:"pubkey"`
	ValidatorIndex *uint64Str `json:"validator_index"`
	Slot           *uint64Str `json:"slot"`
}

func (d slotDutyJSON) duty(raw json.RawMessage) (SlotDuty, error) {
	if d.PubKey == nil || d.ValidatorIndex == nil || d.Slot == nil {
		return SlotDuty{}, errors.New("slot duty misses a field")
	}

	return SlotDuty{PubKey: XMSSPubKey(*d.PubKey), ValidatorIndex: uint64(*d.ValidatorIndex), Slot: uint64(*d.Slot), Raw: raw}, nil
}

// SingleAttestation is an attestation of one Izar validator with its leanXMSS signature, as submitted to
// POST /eth/v2/beacon/pool/attestations.
type SingleAttestation struct {
	CommitteeIndex uint64
	AttesterIndex  uint64
	Data           *eth2p0.AttestationData
	Signature      Signature
}

func (a SingleAttestation) MarshalJSON() ([]byte, error) {
	if a.Data == nil {
		return nil, errors.New("attestation without data")
	}

	b, err := json.Marshal(struct {
		CommitteeIndex uint64Str               `json:"committee_index"`
		AttesterIndex  uint64Str               `json:"attester_index"`
		Data           *eth2p0.AttestationData `json:"data"`
		Signature      Signature               `json:"signature"`
	}{uint64Str(a.CommitteeIndex), uint64Str(a.AttesterIndex), a.Data, a.Signature})
	if err != nil {
		return nil, errors.Wrap(err, "marshal single attestation")
	}

	return b, nil
}
