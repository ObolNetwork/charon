// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core

import (
	"encoding/json"

	"github.com/attestantio/go-eth2-client/spec/izar"

	"github.com/obolnetwork/charon/app/errors"
)

var _ SignedData = IzarAttestation{}

// NewIzarAttestation returns a wrapped Izar single attestation.
func NewIzarAttestation(att *izar.SingleAttestation) IzarAttestation {
	return IzarAttestation{SingleAttestation: *att}
}

// IzarAttestation is a signed Izar single attestation: a leanXMSS signature over the attestation data. It is not a
// BLS Eth2SignedData; the leanXMSS component combines it and bcast submits it.
type IzarAttestation struct {
	izar.SingleAttestation
}

func (a IzarAttestation) Signature() Signature {
	return a.SingleAttestation.Signature[:]
}

func (a IzarAttestation) SetSignature(sig Signature) (SignedData, error) {
	if len(sig) != izar.SignatureLength {
		return nil, errors.New("invalid leanXMSS signature length")
	}

	resp, err := a.clone()
	if err != nil {
		return nil, err
	}

	copy(resp.SingleAttestation.Signature[:], sig)

	return resp, nil
}

func (a IzarAttestation) MessageRoot() ([32]byte, error) {
	if a.Data == nil {
		return [32]byte{}, errors.New("izar attestation without data")
	}

	return a.Data.HashTreeRoot()
}

func (a IzarAttestation) Clone() (SignedData, error) {
	return a.clone()
}

func (a IzarAttestation) clone() (IzarAttestation, error) {
	b, err := json.Marshal(&a.SingleAttestation)
	if err != nil {
		return IzarAttestation{}, errors.Wrap(err, "marshal izar attestation")
	}

	var resp IzarAttestation
	if err := json.Unmarshal(b, &resp.SingleAttestation); err != nil {
		return IzarAttestation{}, errors.Wrap(err, "unmarshal izar attestation")
	}

	return resp, nil
}

func (a IzarAttestation) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(&a.SingleAttestation)
	if err != nil {
		return nil, errors.Wrap(err, "marshal izar attestation")
	}

	return b, nil
}

func (a *IzarAttestation) UnmarshalJSON(b []byte) error {
	if err := json.Unmarshal(b, &a.SingleAttestation); err != nil {
		return errors.Wrap(err, "unmarshal izar attestation")
	}

	return nil
}

var _ SignedData = IzarPayloadAttestation{}

// NewIzarPayloadAttestation returns a wrapped Izar payload attestation message.
func NewIzarPayloadAttestation(msg *izar.PayloadAttestationMessage) IzarPayloadAttestation {
	return IzarPayloadAttestation{PayloadAttestationMessage: *msg}
}

// IzarPayloadAttestation is a signed Izar payload attestation message (a PTC vote): a leanXMSS signature over the
// payload attestation data. Like IzarAttestation, the leanXMSS component combines it and bcast submits it.
type IzarPayloadAttestation struct {
	izar.PayloadAttestationMessage
}

func (m IzarPayloadAttestation) Signature() Signature {
	return m.PayloadAttestationMessage.Signature[:]
}

func (m IzarPayloadAttestation) SetSignature(sig Signature) (SignedData, error) {
	if len(sig) != izar.SignatureLength {
		return nil, errors.New("invalid leanXMSS signature length")
	}

	resp, err := m.clone()
	if err != nil {
		return nil, err
	}

	copy(resp.PayloadAttestationMessage.Signature[:], sig)

	return resp, nil
}

func (m IzarPayloadAttestation) MessageRoot() ([32]byte, error) {
	if m.Data == nil {
		return [32]byte{}, errors.New("izar payload attestation without data")
	}

	return m.Data.HashTreeRoot()
}

func (m IzarPayloadAttestation) Clone() (SignedData, error) {
	return m.clone()
}

func (m IzarPayloadAttestation) clone() (IzarPayloadAttestation, error) {
	b, err := json.Marshal(&m.PayloadAttestationMessage)
	if err != nil {
		return IzarPayloadAttestation{}, errors.Wrap(err, "marshal izar payload attestation")
	}

	var resp IzarPayloadAttestation
	if err := json.Unmarshal(b, &resp.PayloadAttestationMessage); err != nil {
		return IzarPayloadAttestation{}, errors.Wrap(err, "unmarshal izar payload attestation")
	}

	return resp, nil
}

func (m IzarPayloadAttestation) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(&m.PayloadAttestationMessage)
	if err != nil {
		return nil, errors.Wrap(err, "marshal izar payload attestation")
	}

	return b, nil
}

func (m *IzarPayloadAttestation) UnmarshalJSON(b []byte) error {
	if err := json.Unmarshal(b, &m.PayloadAttestationMessage); err != nil {
		return errors.Wrap(err, "unmarshal izar payload attestation")
	}

	return nil
}
