// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
)

const (
	// ShareSize is the size of one PRAWNS round-1 share, of rho and of each chain value of a round-2 output (N).
	ShareSize = 20
	// maxOperators bounds the cluster size so that a quorum fits a u16 bitmask and a node is in at most 126 quorums.
	maxOperators = 10
	// partialVersion is the version of the PQ_PARTIAL_V1 encoding.
	partialVersion = 1
	// partialHeader is the size of the header of a partial: marker, version, operator, q, m and leaf.
	partialHeader = 16
	// maxChains bounds m, the chains that round 2 opens: at most V = 80 (TLXMSS_ROUND2_MAX = 20 × 80).
	maxChains = 80
)

// DutyCode is the code of a duty in the round-1 context.
type DutyCode uint8

// DutyAttestation is the code of an attestation duty; the duty key is its slot.
const DutyAttestation DutyCode = 1

// DutyPayloadAttestation is the code of a payload attestation (PTC vote) duty, 6 in the flow spec's table; the duty key
// is its slot.
const DutyPayloadAttestation DutyCode = 6

// The codes of the one-offs, signed outside the VC path at their fixed leaves (flow spec §4.0, §6.6). They have no QBFT
// rounds: the round-1 context of a one-off is Round1Context(pubkey, code, leaf, 0). 8 is the EIP-8394 deposit proof of
// possession at leaf 1 and 9 the EIP-8483 proof of possession at leaf 0, both provisional. Nothing signs 7.
const (
	DutyExit              DutyCode = 7
	DutyDeposit           DutyCode = 8
	DutyProofOfPossession DutyCode = 9
)

// round1Domain is the domain of the round-1 mask context: the generic threshold-signing tag of the remote-signing-api
// and distributed-validator-specs drafts (it was "eth-dv/prawns/round1/v1" before 2026-12-26).
const round1Domain = "threshold-leanxmss/v1"

// Round1Context returns the 32-byte mask context of the round-1 share of a duty in a QBFT round: SHA-256 of the domain,
// the key context (the 40-byte group public key), the duty code, the duty key (u64le) and the
// QBFT round (u32le). Shares under the contexts of two rounds do not combine, so t shares that combine come from t
// COMMITs of one round.
func Round1Context(keyContext [PublicKeySize]byte, duty DutyCode, dutyKey uint64, round uint32) [32]byte {
	b := make([]byte, 0, len(round1Domain)+PublicKeySize+1+8+4)
	b = append(b, round1Domain...)
	b = append(b, keyContext[:]...)
	b = append(b, byte(duty))
	b = binary.LittleEndian.AppendUint64(b, dutyKey)
	b = binary.LittleEndian.AppendUint32(b, round)

	return sha256.Sum256(b)
}

// Quorums returns the bitmasks of the t-subsets of n operators that contain operator idx (0-based), in ascending
// order: the canonical order of a node's round-1 shares.
func Quorums(n, t, idx int) []uint16 {
	var resp []uint16

	for set := range uint32(1) << n {
		if bits.OnesCount32(set) == t && set>>idx&1 == 1 {
			resp = append(resp, uint16(set))
		}
	}

	return resp
}

// AllQuorums returns the bitmasks of all t-subsets of n operators, in ascending order.
func AllQuorums(n, t int) []uint16 {
	var resp []uint16

	for set := range uint32(1) << n {
		if bits.OnesCount32(set) == t {
			resp = append(resp, uint16(set))
		}
	}

	return resp
}

// Members returns the 0-based operator indexes of a quorum bitmask, ascending.
func Members(set uint16) []int {
	var resp []int

	for j := range 16 {
		if set>>j&1 == 1 {
			resp = append(resp, j)
		}
	}

	return resp
}

// QuorumBlock is the round-2 output of an operator for one quorum: 20 bytes per opened chain, ascending chain index.
type QuorumBlock struct {
	Quorum uint16
	Shares []byte
}

// Partial is a decoded PQ_PARTIAL_V1 partial signature.
type Partial struct {
	// Operator is the 0-based operator index (keystore index).
	Operator int
	// Leaf is the leaf that the partial signs at.
	Leaf uint32
	// Chains is m, the chains below digit 3 of the codeword, opened by round 2.
	Chains int
	// Blocks are the round-2 outputs, one per quorum, in the VC's order.
	Blocks []QuorumBlock
}

// Block returns the round-2 output of the partial for a quorum.
func (p Partial) Block(quorum uint16) ([]byte, bool) {
	for _, b := range p.Blocks {
		if b.Quorum == quorum {
			return b.Shares, true
		}
	}

	return nil, false
}

// PartialCapacity returns the most quorum blocks that fit a partial for m chains: (2264 - 16) / (2 + 20m), so 3 for
// m <= 37, 2 for m <= 56 and 1 above. At V = 80 chains with positions summing to 160, m (the chains below position
// 3) is 27 to 80 and about 46.4 on average: a partial carries 2 quorums, 3 in about 1 of 10^4 signings (m <= 37)
// and 1 in about 5 of 10^5 (m >= 57). At 3-of-4 an operator is in 3 quorums. The VC signs every listed quorum and sends
// all of them at once, in the order of the Eth-DV-Selections header: as many blocks as fit in the first partial, the
// rest right after it in supplementary partials (one more at m > 37), never waiting for a request. A first partial
// with the 2 preferred quorums can miss the only completing one: after a COMMIT quorum {0,1,2} whose operator 0 then
// withholds, operators 1, 2 and 3 prefer different pairs and all omit {1,2,3}.
func PartialCapacity(chains int) int {
	return (core.PQPartialSize - partialHeader) / (2 + ShareSize*chains)
}

// EncodePartial returns the 2,264-byte PQ_PARTIAL_V1 encoding of a partial, the size of a leanXMSS signature:
//
//	0   4  0xFFFFFFFF, a u32le leaf index that no key holds
//	4   4  ASCII "PQDV"
//	8   1  version 1
//	9   1  operator index (0-based)
//	10  1  q, the quorum blocks (>= 1)
//	11  1  m, the opened chains
//	12  4  leaf index, u32le
//	16  q x (2 + 20m)  per quorum: the bitmask (u16le), then the round-2 output
//	rest   zero
func EncodePartial(p Partial) ([]byte, error) {
	if p.Operator < 0 || p.Operator >= maxOperators {
		return nil, errors.New("invalid operator index", z.Int("operator", p.Operator))
	}

	if p.Chains <= 0 || p.Chains > maxChains {
		return nil, errors.New("invalid chain count", z.Int("chains", p.Chains))
	}

	if len(p.Blocks) == 0 || len(p.Blocks) > PartialCapacity(p.Chains) {
		return nil, errors.New("invalid quorum block count", z.Int("blocks", len(p.Blocks)))
	}

	b := make([]byte, 0, core.PQPartialSize)
	b = append(b, core.PQPartialMarker()...)
	b = append(b, partialVersion, byte(p.Operator), byte(len(p.Blocks)), byte(p.Chains))
	b = binary.LittleEndian.AppendUint32(b, p.Leaf)

	for _, block := range p.Blocks {
		if len(block.Shares) != ShareSize*p.Chains {
			return nil, errors.New("invalid round-2 output length", z.Int("length", len(block.Shares)))
		}

		b = binary.LittleEndian.AppendUint16(b, block.Quorum)
		b = append(b, block.Shares...)
	}

	return append(b, make([]byte, core.PQPartialSize-len(b))...), nil
}

// DecodePartial decodes a PQ_PARTIAL_V1 partial signature; it rejects an unknown version, more blocks than fit, a
// duplicate quorum, a quorum without the operator, or non-zero padding.
func DecodePartial(sig []byte) (Partial, error) {
	if !core.IsPQPartial(sig) {
		return Partial{}, errors.New("not a pq partial signature")
	}

	if sig[8] != partialVersion {
		return Partial{}, errors.New("unknown pq partial version", z.Int("version", int(sig[8])))
	}

	p := Partial{
		Operator: int(sig[9]),
		Chains:   int(sig[11]),
		Leaf:     binary.LittleEndian.Uint32(sig[12:16]),
	}
	q := int(sig[10])

	if p.Operator >= maxOperators || p.Chains == 0 || p.Chains > maxChains || q == 0 || q > PartialCapacity(p.Chains) {
		return Partial{}, errors.New("invalid pq partial header")
	}

	size := 2 + ShareSize*p.Chains
	seen := make(map[uint16]bool)

	for k := range q {
		off := partialHeader + k*size
		block := QuorumBlock{
			Quorum: binary.LittleEndian.Uint16(sig[off : off+2]),
			Shares: bytes.Clone(sig[off+2 : off+size]),
		}

		if seen[block.Quorum] || block.Quorum>>p.Operator&1 == 0 {
			return Partial{}, errors.New("invalid pq partial quorum", z.U64("quorum", uint64(block.Quorum)))
		}

		seen[block.Quorum] = true
		p.Blocks = append(p.Blocks, block)
	}

	for _, c := range sig[partialHeader+q*size:] {
		if c != 0 {
			return Partial{}, errors.New("non-zero pq partial padding")
		}
	}

	return p, nil
}
