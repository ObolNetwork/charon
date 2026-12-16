// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	dynssz "github.com/pk910/dynamic-ssz"
	"github.com/stretchr/testify/require"

	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

func sigAt(leaf uint32) []byte {
	sig := bytes.Repeat([]byte{0xaa}, pqreg.SignatureSize)
	binary.LittleEndian.PutUint32(sig, leaf)

	return sig
}

func TestPoPDomain(t *testing.T) {
	// ethstaker-deposit-cli tests/test_pq_registration_vectors/leanxmss_pop_vector.json popDomain.
	require.Equal(t, "2fe199f0484c92004a7143682fc0a7d76126031eb8591245f6db46fed8589497", hex.EncodeToString(pqreg.PoPDomain[:]))
	// sys-asm#62 VERIFY_SELECTOR, keccak256("verify(bytes20,bytes20,bytes32,bytes8,bytes)")[:4].
	require.Equal(t, [4]byte{0xfa, 0x09, 0xdd, 0x53}, pqreg.VerifySelector)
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
	require.Len(t, cd, 2468, "sys-asm#62 VERIFIER_CALLDATA_SIZE")
	require.Equal(t, pqreg.VerifySelector[:], cd[:4])
	require.Equal(t, xmss[:20], cd[4:24])
	require.Equal(t, xmss[20:], cd[36:56])
	require.Equal(t, msg[:32], cd[68:100])
	require.Equal(t, msg[32:], cd[100:108])
	require.Equal(t, byte(0xa0), cd[4+4*32+31])
	require.Equal(t, uint64(2264), binary.BigEndian.Uint64(cd[4+5*32+24:4+6*32]))
	require.Equal(t, sigAt(0), cd[0xc4:0xc4+2264])
}

// prereg is the provisional signing container, hashed by dynamic-ssz as a cross-check of the hand-written root.
type prereg struct {
	Pubkey      []byte `ssz-size:"40"`
	Credentials []byte `ssz-size:"32"`
	VRFRoot     []byte `ssz-size:"40"`
}

type forkData struct {
	CurrentVersion        []byte `ssz-size:"4"`
	GenesisValidatorsRoot []byte `ssz-size:"32"`
}

type signingData struct {
	ObjectRoot []byte `ssz-size:"32"`
	Domain     []byte `ssz-size:"32"`
}

func TestPreregistrationMessage(t *testing.T) {
	xmss := [40]byte{0x11, 39: 0x12}
	vrf := [40]byte{0x21, 39: 0x22}
	gvr := [32]byte{0x31}
	fv := [4]byte{0x10, 0x00, 0x09, 0x10}

	creds, err := pqreg.ExecutionCredentials(0x02, [20]byte{0x41})
	require.NoError(t, err)
	require.Equal(t, byte(0x02), creds[0])
	require.Equal(t, byte(0x41), creds[12])

	_, err = pqreg.ExecutionCredentials(0x00, [20]byte{})
	require.Error(t, err)

	msg := pqreg.PreregistrationMessage(xmss, creds, vrf, fv, gvr)
	require.Equal(t, make([]byte, 8), msg[32:])

	root := func(v any) [32]byte {
		r, err := dynssz.GetGlobalDynSsz().HashTreeRoot(v)
		require.NoError(t, err)

		return r
	}

	objectRoot := root(&prereg{Pubkey: xmss[:], Credentials: creds[:], VRFRoot: vrf[:]})
	forkRoot := root(&forkData{CurrentVersion: fv[:], GenesisValidatorsRoot: gvr[:]})
	domain := append(append([]byte{}, pqreg.DomainPreregistration[:]...), forkRoot[:28]...)
	require.Equal(t, pqreg.ComputeDomain(pqreg.DomainPreregistration, fv, gvr), [32]byte(domain))

	signingRoot := root(&signingData{ObjectRoot: objectRoot[:], Domain: domain})
	require.Equal(t, signingRoot[:], msg[:32])

	cd, err := pqreg.PreregistrationCalldata(xmss, creds, vrf, sigAt(1))
	require.NoError(t, err)
	require.Len(t, cd, 2376)
	require.Equal(t, xmss[:], cd[:40])
	require.Equal(t, creds[:], cd[40:72])
	require.Equal(t, vrf[:], cd[72:112])

	_, err = pqreg.PreregistrationCalldata(xmss, [32]byte{}, vrf, sigAt(1))
	require.Error(t, err)
}
