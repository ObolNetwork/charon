// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pqregistration encodes the execution layer requests that bind a post-quantum (leanXMSS) key to a validator:
//
//   - the EIP-8483 migration registration of an existing BLS validator, as the validator registration contract of
//     ethereum/sys-asm#62 (bc5fa024) takes it: bls_pubkey (48) ‖ pq_data (80: xmss_pubkey (40) ‖ vrf_root (40)) ‖
//     sweep_threshold (2, little-endian ETH) ‖ a 2,264-byte leanXMSS proof of possession, 2,394 bytes;
//   - the EIP-8483 consolidation (consensus-specs #5987): bls_pubkey (48) ‖ 32 zero bytes ‖ target_pubkey (48), 128
//     bytes, with no proof of possession;
//   - the EIP-8394 deposit, preregistration and finalization of a new validator, as ethereum/EIPs#12968 revises
//     EIP-8394 (provisional: an open draft, see eip8394.go).
//
// It is free of cgo: signature verification is in core/pqdv (pq build tag).
package pqregistration

import (
	"encoding/binary"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// Sizes of the request fields and requests.
const (
	BLSPubkeySize      = 48
	XMSSPubkeySize     = 40
	VRFRootSize        = 40
	MessageSize        = 40
	SignatureSize      = 2264
	LeafIndexSize      = 4
	SweepThresholdSize = 2
	PQDataSize         = XMSSPubkeySize + VRFRootSize // 80
	CredentialsSize    = 32

	// RegistrationSize is the calldata of an EIP-8483 validator registration (sys-asm#62 REQUEST_SIZE).
	RegistrationSize = BLSPubkeySize + PQDataSize + SweepThresholdSize + SignatureSize // 2,394
	// ConsolidationSize is the calldata of an EIP-8483 consolidation (sys-asm#62 CONSOLIDATION_SIZE).
	ConsolidationSize = BLSPubkeySize + 32 + BLSPubkeySize // 128

	// PoPLeaf is the leaf of the proof of possession in charon's leaf layouts (eth2util/dvlayout). The contract accepts
	// any leaf (EIPs#12923); ethstaker-deposit-cli and charon sign at leaf 0 only.
	PoPLeaf = 0
	// PreregistrationLeaf is the leaf of the deposit binding (the EIP-8394 deposit or preregistration message) in
	// charon's leaf layouts, signed once per key.
	PreregistrationLeaf = 1

	// MinSweepThreshold and MaxSweepThreshold bound a non-zero sweep threshold in whole ETH (EIP-8148): 0 sets none.
	MinSweepThreshold = 32
	MaxSweepThreshold = 2048
)

// FeeWei is the fixed fee of a request to the EIP-8483 validator registration contract (sys-asm#62 FEE, 0.0005 ETH).
var FeeWei = big.NewInt(500_000_000_000_000)

// VerifierAddress is the EIP-7997 CREATE2 address of the standalone leanXMSS verifier (ethereum/lean-xmss) that
// sys-asm#62 STATICCALLs, derived with the placeholder salt 42: it changes once the salt is fixed.
const VerifierAddress = "0x55A0529f56631235589839885Be55f8a40f704f8"

// VerifySelector is the selector of verify(bytes20,bytes20,bytes32,bytes8,bytes) on the verifier.
var VerifySelector = [4]byte{0xfa, 0x09, 0xdd, 0x53}

// PoPDomain is keccak256("leanXMSS registration proof of possession v1").
var PoPDomain = [32]byte(crypto.Keccak256([]byte("leanXMSS registration proof of possession v1")))

// PoPMessage returns the 40-byte message of an EIP-8483 proof of possession: keccak256(PoPDomain ‖ uint256(chainID) ‖
// blsPubkey ‖ xmssPubkey) followed by 8 zero bytes (m1).
func PoPMessage(chainID *big.Int, blsPubkey [BLSPubkeySize]byte, xmssPubkey [XMSSPubkeySize]byte) ([MessageSize]byte, error) {
	if chainID == nil || chainID.Sign() <= 0 || chainID.BitLen() > 256 {
		return [MessageSize]byte{}, errors.New("chain id must be between 1 and 2^256-1")
	}

	var chain [32]byte
	chainID.FillBytes(chain[:])

	digest := crypto.Keccak256(PoPDomain[:], chain[:], blsPubkey[:], xmssPubkey[:])

	var msg [MessageSize]byte
	copy(msg[:], digest)

	return msg, nil
}

// LeafIndex returns the leaf index that a leanXMSS signature carries, little-endian in its first 4 bytes.
func LeafIndex(sig []byte) (uint32, error) {
	if len(sig) != SignatureSize {
		return 0, errors.New("leanXMSS signature has the wrong size", z.Int("size", len(sig)), z.Int("expected", SignatureSize))
	}

	return binary.LittleEndian.Uint32(sig[:LeafIndexSize]), nil
}

// CheckSweepThreshold returns an error unless threshold is 0 (none) or whole ETH between 32 and 2048.
func CheckSweepThreshold(threshold uint64) error {
	if threshold != 0 && (threshold < MinSweepThreshold || threshold > MaxSweepThreshold) {
		return errors.New("sweep threshold must be 0 (none) or between 32 and 2048 ETH", z.U64("sweep_threshold", threshold))
	}

	return nil
}

// PQData returns a validator's 80-byte pq_data: the leanXMSS public key and the VRF root.
func PQData(xmssPubkey [XMSSPubkeySize]byte, vrfRoot [VRFRootSize]byte) [PQDataSize]byte {
	var d [PQDataSize]byte
	copy(d[:XMSSPubkeySize], xmssPubkey[:])
	copy(d[XMSSPubkeySize:], vrfRoot[:])

	return d
}

// RegistrationCalldata returns the calldata of an EIP-8483 validator registration. Like ethstaker-deposit-cli it
// refuses a proof of possession at any leaf other than PoPLeaf, and a pq_data that the contract would read as a
// consolidation (its first 32 bytes zero).
func RegistrationCalldata(blsPubkey [BLSPubkeySize]byte, pqData [PQDataSize]byte, sweepThreshold uint64, sig []byte) ([]byte, error) {
	if err := CheckSweepThreshold(sweepThreshold); err != nil {
		return nil, err
	}

	leaf, err := LeafIndex(sig)
	if err != nil {
		return nil, err
	}

	if leaf != PoPLeaf {
		return nil, errors.New("the proof of possession must be signed at leaf 0", z.U64("leaf", uint64(leaf)))
	}

	if isZero(pqData[:32]) {
		return nil, errors.New("pq_data starting with 32 zero bytes is a consolidation, not a registration")
	}

	out := make([]byte, 0, RegistrationSize)
	out = append(out, blsPubkey[:]...)
	out = append(out, pqData[:]...)
	out = binary.LittleEndian.AppendUint16(out, uint16(sweepThreshold))
	out = append(out, sig...)

	return out, nil
}

// ConsolidationCalldata returns the calldata of an EIP-8483 consolidation of blsPubkey into targetPubkey. The contract
// does not refuse a self-consolidation (the CL ignores it); this does, as ethstaker-deposit-cli does.
func ConsolidationCalldata(blsPubkey, targetPubkey [BLSPubkeySize]byte) ([]byte, error) {
	if blsPubkey == targetPubkey {
		return nil, errors.New("a validator cannot consolidate into itself: register it instead")
	}

	out := make([]byte, 0, ConsolidationSize)
	out = append(out, blsPubkey[:]...)
	out = append(out, make([]byte, 32)...)
	out = append(out, targetPubkey[:]...)

	return out, nil
}

// Registration is a decoded EIP-8483 validator registration.
type Registration struct {
	BLSPubkey      [BLSPubkeySize]byte
	PQData         [PQDataSize]byte
	SweepThreshold uint16
	Signature      []byte
}

// XMSSPubkey returns the leanXMSS public key, the first 40 bytes of pq_data.
func (r Registration) XMSSPubkey() [XMSSPubkeySize]byte {
	return [XMSSPubkeySize]byte(r.PQData[:XMSSPubkeySize])
}

// VRFRoot returns the VRF root, the last 40 bytes of pq_data.
func (r Registration) VRFRoot() [VRFRootSize]byte {
	return [VRFRootSize]byte(r.PQData[XMSSPubkeySize:])
}

// DecodeRegistration splits the calldata of a registration, refusing any other size.
func DecodeRegistration(calldata []byte) (Registration, error) {
	if len(calldata) != RegistrationSize {
		return Registration{}, errors.New("registration calldata has the wrong size", z.Int("size", len(calldata)), z.Int("expected", RegistrationSize))
	}

	var r Registration

	copy(r.BLSPubkey[:], calldata[:BLSPubkeySize])
	copy(r.PQData[:], calldata[BLSPubkeySize:BLSPubkeySize+PQDataSize])
	r.SweepThreshold = binary.LittleEndian.Uint16(calldata[BLSPubkeySize+PQDataSize:])
	r.Signature = append([]byte(nil), calldata[BLSPubkeySize+PQDataSize+SweepThresholdSize:]...)

	return r, nil
}

// VerifierCalldata returns the ABI call verify(root, P, m0, m1, sig) on the leanXMSS verifier exactly as sys-asm#62
// encodes it (2,468 bytes): root and P are the halves of the public key, m0 and m1 the first 32 and last 8 bytes of
// the message.
func VerifierCalldata(xmssPubkey [XMSSPubkeySize]byte, msg [MessageSize]byte, sig []byte) []byte {
	word := func(b []byte) []byte { // left-aligned bytesN
		w := make([]byte, 32)
		copy(w, b)

		return w
	}

	uint256 := func(v uint64) []byte {
		w := make([]byte, 32)
		binary.BigEndian.PutUint64(w[24:], v)

		return w
	}

	padded := (len(sig) + 31) / 32 * 32

	out := make([]byte, 0, 4+6*32+padded)
	out = append(out, VerifySelector[:]...)
	out = append(out, word(xmssPubkey[:20])...)
	out = append(out, word(xmssPubkey[20:])...)
	out = append(out, word(msg[:32])...)
	out = append(out, word(msg[32:])...)
	out = append(out, uint256(0xa0)...)
	out = append(out, uint256(uint64(len(sig)))...)
	out = append(out, sig...)
	out = append(out, make([]byte, padded-len(sig))...)

	return out
}

// ExecutionCredentials returns the 32-byte withdrawal credentials of prefix (0x01 or 0x02) and an execution address.
func ExecutionCredentials(prefix byte, address [20]byte) ([CredentialsSize]byte, error) {
	if prefix != 0x01 && prefix != 0x02 {
		return [CredentialsSize]byte{}, errors.New("execution withdrawal credentials take the prefix 0x01 or 0x02", z.Int("prefix", int(prefix)))
	}

	var c [CredentialsSize]byte

	c[0] = prefix
	copy(c[12:], address[:])

	return c, nil
}

func isZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}

	return true
}
