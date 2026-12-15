// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"encoding/hex"
	"strings"

	"github.com/obolnetwork/charon/app/errors"
)

const (
	// proofFixed is the size of a commitment proof before its branch: the 20-byte commitment and the 32-byte root of
	// the leaf record's rows (TLXMSS_PROOF_FIXED).
	proofFixed = ShareSize + 32
	// proofMax is the most bytes of a commitment proof: 32 branch nodes for the SSZ list limit 2^32 (TLXMSS_PROOF_MAX).
	proofMax = proofFixed + 32*32

	// ProofRefetchMax is the most refetches of a missing commitment proof a VC makes per (key, leaf): each re-posts the
	// duty's round-0 entry alone, which charon answers with the proof whether or not it stores the share.
	ProofRefetchMax = 2
)

// CommitmentProof is the commitment c_e of a leaf with its SSZ proof against the cache's hash_tree_root, which every
// node signed in the lock: the root of the leaf record's rows and ceil(log2 L) sibling roots, bottom-up, for a key of L
// leaves (tlxmss doc/formats.md). It is 52 + 32 d bytes: 532 for an eight-week key, 660 for three years. It shows only
// that c_e is in the cache of that root; the ceremony's full check showed the cache is right.
type CommitmentProof struct {
	Commitment [ShareSize]byte
	RowsRoot   [32]byte
	Branch     [][32]byte
}

// Bytes returns the tlxmss encoding of the proof: commitment || rows_root || branch.
func (p CommitmentProof) Bytes() []byte {
	b := make([]byte, 0, proofFixed+32*len(p.Branch))
	b = append(b, p.Commitment[:]...)
	b = append(b, p.RowsRoot[:]...)

	for _, node := range p.Branch {
		b = append(b, node[:]...)
	}

	return b
}

// ParseCommitmentProof parses the tlxmss encoding of a proof. It checks only the shape; the signer checks the branch
// length against the key and the proof against the pinned root.
func ParseCommitmentProof(b []byte) (CommitmentProof, error) {
	if len(b) < proofFixed || len(b) > proofMax || (len(b)-proofFixed)%32 != 0 {
		return CommitmentProof{}, errors.New("malformed commitment proof")
	}

	p := CommitmentProof{
		Commitment: [ShareSize]byte(b[:ShareSize]),
		RowsRoot:   [32]byte(b[ShareSize:proofFixed]),
	}

	for i := proofFixed; i < len(b); i += 32 {
		p.Branch = append(p.Branch, [32]byte(b[i:i+32]))
	}

	return p, nil
}

// proofJSON is the JSON form of a commitment proof in a selections result.
type proofJSON struct {
	RowsRoot string   `json:"rows_root"`
	Branch   []string `json:"branch"`
}

// SharesResult is the per-entry result of a distributed_validator_selections request, in request order: the entry's
// validator and leaf as posted, and the leaf's commitment with its proof whenever the leaf is charon's agreed leaf for
// the duty and in the key's ranges, whatever else happened to the entry (stored, a duplicate, a just-in-time round 0,
// or a failure such as LATE). Otherwise both are null.
type SharesResult struct {
	ValidatorIndex string     `json:"validator_index"`
	LeafIndex      string     `json:"leaf_index"`
	Commitment     *string    `json:"commitment"`
	Proof          *proofJSON `json:"proof"`
}

// newSharesResult returns the result of an entry with the proof p, if any.
func newSharesResult(e SharesEntry, p *CommitmentProof) SharesResult {
	r := SharesResult{ValidatorIndex: e.ValidatorIndex, LeafIndex: e.LeafIndex}
	if p == nil {
		return r
	}

	commitment := "0x" + hex.EncodeToString(p.Commitment[:])
	proof := &proofJSON{RowsRoot: "0x" + hex.EncodeToString(p.RowsRoot[:]), Branch: make([]string, 0, len(p.Branch))}

	for _, node := range p.Branch {
		proof.Branch = append(proof.Branch, "0x"+hex.EncodeToString(node[:]))
	}

	r.Commitment, r.Proof = &commitment, proof

	return r
}

// CommitmentProof decodes the commitment proof of a result, false if it has none. The VC still verifies it.
func (r SharesResult) CommitmentProof() (CommitmentProof, bool, error) {
	if r.Commitment == nil || r.Proof == nil {
		return CommitmentProof{}, false, nil
	}

	b, err := hex.DecodeString(strings.TrimPrefix(*r.Commitment, "0x"))
	if err != nil || len(b) != ShareSize {
		return CommitmentProof{}, false, errors.New("malformed commitment")
	}

	enc := append([]byte(nil), b...)

	for _, s := range append([]string{r.Proof.RowsRoot}, r.Proof.Branch...) {
		node, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil || len(node) != 32 {
			return CommitmentProof{}, false, errors.New("malformed proof node")
		}

		enc = append(enc, node...)
	}

	p, err := ParseCommitmentProof(enc)
	if err != nil {
		return CommitmentProof{}, false, err
	}

	return p, true, nil
}
