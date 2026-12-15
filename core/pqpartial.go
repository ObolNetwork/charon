// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core

import (
	"bytes"
	"encoding/json"

	"github.com/obolnetwork/charon/app/errors"
)

// PQPartialSize is the size of a post-quantum partial signature: the size of a leanXMSS signature, so it travels in
// the signature field of the normal submit endpoints.
const PQPartialSize = 2264

// pqPartialMarker starts every PQ partial: a leaf index (u32le 2^32-1) that no key holds, then ASCII "PQDV". A leanXMSS
// signature starts with its u32le leaf, below 2^31 in every layout, so no signature starts with the marker; nor does
// a BLS signature (0xFF sets the compression, infinity and sign flags, which no valid G2 point has).
var pqPartialMarker = []byte{0xff, 0xff, 0xff, 0xff, 'P', 'Q', 'D', 'V'}

// IsPQPartial returns true if the signature bytes are a PQ partial signature (PQ_PARTIAL_V1 and later).
func IsPQPartial(sig []byte) bool {
	return len(sig) == PQPartialSize && bytes.HasPrefix(sig, pqPartialMarker)
}

// PQPartialMarker returns a copy of the 8-byte marker of PQ partial signatures.
func PQPartialMarker() []byte {
	return bytes.Clone(pqPartialMarker)
}

// PQPartial is a post-quantum (threshold leanXMSS) partial signature of a signing root: an operator's PRAWNS round-2
// outputs, encoded as PQ_PARTIAL_V1 (see core/pqdv). It is exchanged via parsigex like a BLS partial signature.
type PQPartial struct {
	// Root is the signing root that the partial signs.
	Root [32]byte
	// Partial is the encoded partial signature.
	Partial []byte
}

var _ SignedData = PQPartial{}

type pqPartialJSON struct {
	Root    []byte `json:"root"`
	Partial []byte `json:"pq_partial"`
}

func (p PQPartial) Signature() Signature {
	return Signature(bytes.Clone(p.Partial))
}

func (p PQPartial) SetSignature(sig Signature) (SignedData, error) {
	if !IsPQPartial(sig) {
		return nil, errors.New("not a pq partial signature")
	}

	return PQPartial{Root: p.Root, Partial: bytes.Clone(sig)}, nil
}

func (p PQPartial) MessageRoot() ([32]byte, error) {
	return p.Root, nil
}

func (p PQPartial) Clone() (SignedData, error) {
	return PQPartial{Root: p.Root, Partial: bytes.Clone(p.Partial)}, nil
}

func (p PQPartial) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(pqPartialJSON{Root: p.Root[:], Partial: p.Partial})
	if err != nil {
		return nil, errors.Wrap(err, "marshal pq partial")
	}

	return b, nil
}

func (p *PQPartial) UnmarshalJSON(b []byte) error {
	var raw pqPartialJSON
	if err := json.Unmarshal(b, &raw); err != nil {
		return errors.Wrap(err, "unmarshal pq partial")
	}

	if len(raw.Root) != 32 {
		return errors.New("invalid pq partial root")
	}

	if !IsPQPartial(raw.Partial) {
		return errors.New("invalid pq partial signature")
	}

	p.Root = [32]byte(raw.Root)
	p.Partial = raw.Partial

	return nil
}
