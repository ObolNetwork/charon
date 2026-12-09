// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pqdv is the experimental post-quantum (threshold leanXMSS, PRAWNS) signing path of a distributed validator,
// for the attester duty only. The validator client holds the key share; charon gates the release of its round-1
// randomness shares and combines.
//
//   - The VC posts its PRAWNS round-1 shares for upcoming attestations (per leaf, per QBFT round 1..K, per quorum
//     containing it) to POST /eth/v1/validator/distributed_validator_selections. charon keeps them in memory.
//   - charon attaches the round-r shares only to its QBFT COMMIT of round r (core/consensus/qbft PQHook), under the
//     COMMIT's signature. On the decision it combines rho from the decided COMMITs of one quorum and checks it against
//     the commitment c_e of the public cache.
//   - The attestation_data response gets the Eth-DV-Selections header: per validator of the slot, its leaf, rho and
//     quorums.
//   - The VC submits its round-2 outputs through the normal attestation submit endpoint, in the signature field,
//     encoded as PQ_PARTIAL_V1 (an 8-byte marker, see core.IsPQPartial). charon exchanges them via parsigex, combines
//     the first complete quorum with the public cache, verifies the leanXMSS signature and hands it to its subscribers
//     (a PQ beacon node does not exist yet).
//
// Leaves follow the dv-v1 layout (eth2util/dvlayout): the attestation of epoch e signs at 2^24 + (e - anchor_epoch).
package pqdv

import (
	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// SignatureSize is the size of a leanXMSS signature.
const SignatureSize = 1556

// HeaderSelections is the response header of attestation_data with the selections of the slot.
const HeaderSelections = "Eth-DV-Selections"

// ErrUnsupported is returned when charon is built without the `pq` build tag.
var ErrUnsupported = errors.NewSentinel("charon built without PQ support: rebuild with -tags pq and the tlxmss static library (see dkg/pq/README.md)")

// ErrRefused is wrapped by tlxmss errors of requests that the signer refuses: a leaf with no key or with another root,
// or a quorum without this operator.
var ErrRefused = errors.NewSentinel("tlxmss refused")

// Key is the public combining handle of a DV key: rho from round-1 shares and the signature from round-2 outputs,
// both checked against the public cache.
type Key interface {
	PublicKey() [32]byte
	// Ranges are the leaf ranges of the key.
	Ranges() []dvlayout.Range
	CombineRound1(leaf uint32, quorum []int, shares [][ShareSize]byte) ([ShareSize]byte, error)
	CombineRound2(leaf uint32, root [32]byte, quorum []int, rho [ShareSize]byte, shares [][]byte) ([SignatureSize]byte, error)
}

// Failure is a failed entry of a request, by request index.
type Failure struct {
	Index   int    `json:"index"`
	Message string `json:"message"`
}

// RequestError is a 400 answer with per-entry failures (the beacon-API IndexedErrorMessage); the entries not listed
// were processed.
type RequestError struct {
	Message  string
	Failures []Failure
}

func (e RequestError) Error() string {
	return e.Message
}

// Failure codes, the first token of a failure message.
const (
	codeWrongEpoch    = "WRONG_EPOCH"
	codeLate          = "LATE"
	codeUnknownDuty   = "UNKNOWN_DUTY"
	codeLeafMismatch  = "LEAF_MISMATCH"
	codeLeafRange     = "LEAF_OUT_OF_RANGE"
	codeLeafBound     = "LEAF_BOUND_ELSEWHERE"
	codeBadShares     = "BAD_SHARES"
	codeDuplicate     = "DUPLICATE"
	codeConflict      = "CONFLICT"
	codeBadPartial    = "BAD_PARTIAL"
	codeNoSelection   = "NO_SELECTION"
	codeRootMismatch  = "ROOT_MISMATCH"
	dutyAttestationJS = "ATTESTATION"
)
