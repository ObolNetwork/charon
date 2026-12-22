// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

func sigAt(leaf uint32) []byte {
	sig := bytes.Repeat([]byte{0xaa}, pqreg.SignatureSize)
	binary.BigEndian.PutUint32(sig, leaf)

	return sig
}

func TestPoPDomain(t *testing.T) {
	// ethstaker-deposit-cli tests/test_pq_registration_vectors/leanxmss_pop_vector.json popDomain.
	require.Equal(t, "2fe199f0484c92004a7143682fc0a7d76126031eb8591245f6db46fed8589497", hex.EncodeToString(pqreg.PoPDomain[:]))
	// sys-asm VERIFY_SELECTOR (pq_pop.eas), keccak256("verify(bytes,bytes,bytes)")[:4].
	require.Equal(t, [4]byte(crypto.Keccak256([]byte("verify(bytes,bytes,bytes)"))), pqreg.VerifySelector)
	require.Equal(t, [4]byte{0xde, 0x8f, 0x50, 0xa1}, pqreg.VerifySelector)
}

func TestPoPMessage(t *testing.T) {
	var (
		bls  [48]byte
		xmss [40]byte
	)

	msg, err := pqreg.PoPMessage(big.NewInt(1), bls, xmss)
	require.NoError(t, err)
	require.Equal(t, make([]byte, 8), msg[32:], "m1 is 8 zero bytes")

	other, err := pqreg.PoPMessage(big.NewInt(2), bls, xmss)
	require.NoError(t, err)
	require.NotEqual(t, msg, other, "the chain id is signed")

	// A chain id that needs all 32 bytes.
	maxID := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	_, err = pqreg.PoPMessage(maxID, bls, xmss)
	require.NoError(t, err)

	for _, bad := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1), new(big.Int).Lsh(big.NewInt(1), 256)} {
		_, err = pqreg.PoPMessage(bad, bls, xmss)
		require.Error(t, err)
	}
}

func TestRegistrationCalldata(t *testing.T) {
	var bls [48]byte
	for i := range bls {
		bls[i] = byte(i)
	}

	pqData := [80]byte{1}

	cd, err := pqreg.RegistrationCalldata(bls, pqData, 1000, sigAt(0))
	require.NoError(t, err)
	require.Len(t, cd, pqreg.RegistrationSize)
	require.Equal(t, 2394, pqreg.RegistrationSize)
	require.Equal(t, bls[:], cd[:48])
	require.Equal(t, pqData[:], cd[48:128])
	require.Equal(t, []byte{0xe8, 0x03}, cd[128:130], "sweep threshold little-endian")
	require.Equal(t, sigAt(0), cd[130:])

	r, err := pqreg.DecodeRegistration(cd)
	require.NoError(t, err)
	require.Equal(t, uint16(1000), r.SweepThreshold)
	require.Equal(t, bls, r.BLSPubkey)
	require.Equal(t, sigAt(0), r.Signature)

	_, err = pqreg.RegistrationCalldata(bls, pqData, 0, sigAt(7))
	require.ErrorContains(t, err, "leaf 0")

	_, err = pqreg.RegistrationCalldata(bls, [80]byte{}, 0, sigAt(0))
	require.ErrorContains(t, err, "consolidation")

	_, err = pqreg.RegistrationCalldata(bls, pqData, 0, sigAt(0)[:100])
	require.Error(t, err)

	for th, ok := range map[uint64]bool{0: true, 32: true, 2048: true, 1: false, 31: false, 2049: false} {
		_, err = pqreg.RegistrationCalldata(bls, pqData, th, sigAt(0))
		require.Equal(t, ok, err == nil, th)
	}
}

func TestConsolidationCalldata(t *testing.T) {
	a, b := [48]byte{0xa}, [48]byte{0xb}

	cd, err := pqreg.ConsolidationCalldata(a, b)
	require.NoError(t, err)
	require.Len(t, cd, 128)
	require.Equal(t, a[:], cd[:48])
	require.Equal(t, make([]byte, 32), cd[48:80])
	require.Equal(t, b[:], cd[80:])

	_, err = pqreg.ConsolidationCalldata(a, a)
	require.Error(t, err)
}

func TestVerifierCalldata(t *testing.T) {
	xmss := [40]byte{1}
	msg := [40]byte{2}

	cd := pqreg.VerifierCalldata(xmss, msg, sigAt(0))
	require.Len(t, cd, pqreg.VerifierCalldataSize, "sys-asm VERIFIER_CALLDATA_SIZE")
	require.Len(t, cd, 2596)
	require.Equal(t, pqreg.VerifySelector[:], cd[:4])

	word := func(at int) uint64 { return binary.BigEndian.Uint64(cd[at+24 : at+32]) }

	// The canonical offsets and lengths of sys-asm's pq_pop.eas, relative to the arguments at 0x04.
	require.Equal(t, uint64(0x60), word(0x04))
	require.Equal(t, uint64(0xc0), word(0x24))
	require.Equal(t, uint64(0x120), word(0x44))
	require.Equal(t, uint64(40), word(0x64))
	require.Equal(t, xmss[:], cd[0x84:0xac])
	require.Equal(t, make([]byte, 24), cd[0xac:0xc4])
	require.Equal(t, uint64(40), word(0xc4))
	require.Equal(t, msg[:], cd[0xe4:0x10c])
	require.Equal(t, uint64(2264), word(0x124))
	require.Equal(t, sigAt(0), cd[0x144:0x144+2264])
	require.Equal(t, make([]byte, 8), cd[0xa1c:])
}

func TestExecutionCredentials(t *testing.T) {
	creds, err := pqreg.ExecutionCredentials(0x02, [20]byte{0x41})
	require.NoError(t, err)
	require.Equal(t, byte(0x02), creds[0])
	require.Equal(t, byte(0x41), creds[12])

	_, err = pqreg.ExecutionCredentials(0x00, [20]byte{})
	require.Error(t, err)
}

func TestFormatLeafIndex(t *testing.T) {
	sig := sigAt(1)

	leaf, err := pqreg.FormatLeanXMSS.LeafIndex(sig)
	require.NoError(t, err)
	require.Equal(t, uint32(1), leaf)
	require.Equal(t, []byte{0, 0, 0, 1}, sig[:4], "big-endian")

	leaf, err = pqreg.LeafIndex(sig)
	require.NoError(t, err)
	require.Equal(t, uint32(1), leaf)

	f, err := pqreg.ParseFormat("leanxmss-160-v1")
	require.NoError(t, err)
	require.Equal(t, pqreg.PinnedFormat, f)

	_, err = pqreg.ParseFormat("leanvm-0.24")
	require.ErrorContains(t, err, "no longer supported")

	_, err = pqreg.ParseFormat("other")
	require.Error(t, err)
}
