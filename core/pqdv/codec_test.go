// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/pqdv"
)

func TestQuorums(t *testing.T) {
	require.Equal(t, []uint16{7, 11, 13}, pqdv.Quorums(4, 3, 0))
	require.Equal(t, []uint16{7, 11, 14}, pqdv.Quorums(4, 3, 1))
	require.Equal(t, []uint16{11, 13, 14}, pqdv.Quorums(4, 3, 3))
	require.Equal(t, []uint16{7, 11, 13, 14}, pqdv.AllQuorums(4, 3))
	require.Equal(t, []int{0, 2, 3}, pqdv.Members(13))
	require.Len(t, pqdv.Quorums(10, 5, 0), 126)
}

func TestRound1Context(t *testing.T) {
	var key [pqdv.PublicKeySize]byte

	a := pqdv.Round1Context(key, pqdv.DutyAttestation, 100, 1)
	require.Equal(t, a, pqdv.Round1Context(key, pqdv.DutyAttestation, 100, 1))
	require.NotEqual(t, a, pqdv.Round1Context(key, pqdv.DutyAttestation, 100, 2))
	require.NotEqual(t, a, pqdv.Round1Context(key, pqdv.DutyAttestation, 101, 1))

	key[0] = 1
	require.NotEqual(t, a, pqdv.Round1Context(key, pqdv.DutyAttestation, 100, 1))

	// The context as distributed-validator-specs and the remote-signing-api draft state it: SHA-256("threshold-leanxmss/v1"
	// (21 ASCII bytes) ‖ group key (40) ‖ u8(type code) ‖ u64le(slot) ‖ u32le(attempt)).
	want := []byte("threshold-leanxmss/v1")
	require.Len(t, want, 21)
	want = append(want, key[:]...)
	want = append(want, byte(pqdv.DutyAttestation))
	want = binary.LittleEndian.AppendUint64(want, 100)
	want = binary.LittleEndian.AppendUint32(want, 1)
	require.Equal(t, sha256.Sum256(want), pqdv.Round1Context(key, pqdv.DutyAttestation, 100, 1))
}

func TestPartialCodec(t *testing.T) {
	const chains = 46 // About the average m at V = 80.

	// (2264 - 16) / (2 + 20m): 3 quorums up to m = 37, 2 up to 56, then 1, down to the 80 chains of TLXMSS_ROUND2_MAX.
	require.Equal(t, 2264, core.PQPartialSize)
	require.Equal(t, 2, pqdv.PartialCapacity(chains))
	require.Equal(t, 3, pqdv.PartialCapacity(37))
	require.Equal(t, 2, pqdv.PartialCapacity(38))
	require.Equal(t, 2, pqdv.PartialCapacity(56))
	require.Equal(t, 1, pqdv.PartialCapacity(57))
	require.Equal(t, 1, pqdv.PartialCapacity(80))
	require.Equal(t, 4, pqdv.PartialCapacity(25))

	p := pqdv.Partial{
		Operator: 1,
		Leaf:     1<<24 + 7,
		Chains:   chains,
		Blocks: []pqdv.QuorumBlock{
			{Quorum: 7, Shares: bytes.Repeat([]byte{0xaa}, pqdv.ShareSize*chains)},
			{Quorum: 14, Shares: bytes.Repeat([]byte{0xbb}, pqdv.ShareSize*chains)},
		},
	}

	b, err := pqdv.EncodePartial(p)
	require.NoError(t, err)
	require.Len(t, b, core.PQPartialSize)
	require.True(t, core.IsPQPartial(b))
	require.Equal(t, []byte{0xff, 0xff, 0xff, 0xff, 'P', 'Q', 'D', 'V', 1, 1, 2, chains}, b[:12])
	require.Equal(t, uint32(1<<24+7), binary.LittleEndian.Uint32(b[12:16]))

	got, err := pqdv.DecodePartial(b)
	require.NoError(t, err)
	require.Equal(t, p, got)

	block, ok := got.Block(14)
	require.True(t, ok)
	require.Equal(t, p.Blocks[1].Shares, block)

	// Too many blocks, a quorum without the operator, a wrong length.
	bad := p
	bad.Blocks = append(bad.Blocks, pqdv.QuorumBlock{Quorum: 11, Shares: p.Blocks[0].Shares})
	_, err = pqdv.EncodePartial(bad)
	require.Error(t, err)

	mutate := func(f func([]byte)) error {
		c := bytes.Clone(b)
		f(c)
		_, err := pqdv.DecodePartial(c)

		return err
	}

	require.Error(t, mutate(func(c []byte) { c[8] = 2 }))                                                       // version
	require.Error(t, mutate(func(c []byte) { c[16] = 8 }))                                                      // quorum 8 lacks operator 1
	require.Error(t, mutate(func(c []byte) { c[len(c)-1] = 1 }))                                                // padding
	require.Error(t, mutate(func(c []byte) { binary.LittleEndian.PutUint16(c[18+pqdv.ShareSize*chains:], 7) })) // duplicate quorum
	require.Error(t, mutate(func(c []byte) { c[0] = 0 }))                                                       // marker

	// A BLS-sized signature is not a partial, nor is a shorter one.
	require.False(t, core.IsPQPartial(b[:96]))
	require.False(t, core.IsPQPartial(b[:core.PQPartialSize-1]))

	// The most chains, 80, fit one quorum block; more are refused.
	full := pqdv.Partial{Operator: 1, Leaf: 1, Chains: 80, Blocks: []pqdv.QuorumBlock{{Quorum: 7, Shares: make([]byte, pqdv.ShareSize*80)}}}
	b, err = pqdv.EncodePartial(full)
	require.NoError(t, err)
	got, err = pqdv.DecodePartial(b)
	require.NoError(t, err)
	require.Equal(t, full, got)

	full.Chains = 81
	full.Blocks[0].Shares = make([]byte, pqdv.ShareSize*81)
	_, err = pqdv.EncodePartial(full)
	require.Error(t, err)
}

func TestPQPartialJSON(t *testing.T) {
	p := pqdv.Partial{Operator: 0, Leaf: 5, Chains: 20, Blocks: []pqdv.QuorumBlock{{Quorum: 7, Shares: make([]byte, pqdv.ShareSize*20)}}}
	b, err := pqdv.EncodePartial(p)
	require.NoError(t, err)

	data := core.ParSignedData{SignedData: core.PQPartial{Root: [32]byte{1}, Partial: b}, ShareIdx: 1}

	pb, err := core.ParSignedDataToProto(data)
	require.NoError(t, err)

	got, err := core.ParSignedDataFromProto(core.DutyAttester, pb)
	require.NoError(t, err)
	require.Equal(t, data, got)

	require.NoError(t, pqdv.VerifyPeerPartial(got))

	got.ShareIdx = 2
	require.Error(t, pqdv.VerifyPeerPartial(got))
}

// TestRound1ContextRounds checks that every round number has a context of its own: the QBFT rounds 1..K, and round 0,
// kept free for a post-decision round should one come back (design log 27), so shares of one round never combine with
// another's.
func TestRound1ContextRounds(t *testing.T) {
	seen := make(map[[32]byte]uint32)

	for r := range uint32(pqdv.DefaultAttesterRounds + 1) {
		ctx := pqdv.Round1Context([pqdv.PublicKeySize]byte{1}, pqdv.DutyAttestation, 99, r)
		prev, ok := seen[ctx]
		require.False(t, ok, "round %d has the context of round %d", r, prev)

		seen[ctx] = r
	}
}
