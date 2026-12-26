// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pqregistration encodes the execution layer requests that bind a post-quantum (leanXMSS) key to a validator:
//
//   - the EIP-8483 migration registration of an existing BLS validator, as the validator registration contract of
//     ethereum/sys-asm (#62 and #63, main at 38c6ece) takes it: bls_pubkey (48) ‖ pq_data (80: xmss_pubkey (40, P ‖
//     root) ‖ vrf_root (40)) ‖
//     sweep_threshold (2, little-endian ETH) ‖ a 2,264-byte leanXMSS proof of possession, 2,394 bytes;
//   - the EIP-8483 consolidation (consensus-specs #5987): bls_pubkey (48) ‖ 32 zero bytes ‖ target_pubkey (48), 128
//     bytes, with no proof of possession;
//   - the unsigned deposit of a new validator under Izar (consensus-specs v1.7.3, see izar.go);
//   - the EIP-8394 deposit, preregistration and finalization of a new validator, as ethereum/EIPs#12968 revises
//     EIP-8394 (provisional: an open draft with no consensus consumer at v1.7.3, see eip8394.go).
//
// The EIP-8483 constants (PoPDomain, FeeWei, VerifierAddress, VerifierCalldataSize, the little-endian sweep threshold)
// follow sys-asm 38c6ece0 (SysAsmPin), the commit that orb-devnet-1 has in its genesis. sys-asm#64 (for
// hegota-devnet-2, open) changes all of them: separate validator and builder PoP domains
// (keccak256("leanXMSS validator registration proof of possession v1") and the builder one), no fee and no fee getter
// (a request with value reverts), a big-endian sweep threshold in calldata, the lean-xmss v0.2 verifier (85ea0cc, still
// 2,596-byte ABI calldata) and new addresses. Follow it only when a devnet pins it.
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
	// MinSweepThreshold and MaxSweepThreshold bound a non-zero sweep threshold in whole ETH (EIP-8148): 0 sets none.
	MinSweepThreshold = 32
	MaxSweepThreshold = 2048
)

// SysAsmPin is the ethereum/sys-asm commit whose EIP-8483 contracts the constants below follow: main after #62 and #63,
// as orb-devnet-1 pins it. sys-asm#64 changes them (see the package doc).
const SysAsmPin = "38c6ece0"

// FeeWei is the fixed fee of a request to the EIP-8483 validator registration contract (sys-asm#62 FEE, 0.0005 ETH, at
// SysAsmPin; sys-asm#64 drops the fee).
var FeeWei = big.NewInt(500_000_000_000_000)

// VerifierAddress is the EIP-7997 CREATE2 address of the standalone leanXMSS verifier (ethereum/lean-xmss 627950c)
// that the sys-asm EIP-8483 contracts STATICCALL, with the salt 5845599 of sys-asm#63.
const VerifierAddress = "0x0435CdB9d078c10dD7bf49838f916C1A260c8483"

// VerifySelector is the selector of verify(bytes,bytes,bytes) on the verifier: the key, the message and the signature.
var VerifySelector = [4]byte{0xde, 0x8f, 0x50, 0xa1}

// VerifierCalldataSize is the size of the canonical ABI calldata of a verify call (sys-asm VERIFIER_CALLDATA_SIZE).
const VerifierCalldataSize = 2596

// PoPDomain is keccak256("leanXMSS registration proof of possession v1"), the single PoP domain at SysAsmPin; sys-asm#64
// splits it into a validator and a builder domain.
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

// LeafIndex returns the leaf index that a leanXMSS signature carries, big-endian in its first 4 bytes.
func LeafIndex(sig []byte) (uint32, error) {
	return PinnedFormat.LeafIndex(sig)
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

// VerifierCalldata returns the ABI call verify(pk, message, sig) on the leanXMSS verifier exactly as the sys-asm
// EIP-8483 contracts encode it (VerifierCalldataSize bytes for a 2,264-byte signature): canonical offsets, then the
// 40-byte key, the 40-byte message and the signature, each length-prefixed and zero-padded to words.
func VerifierCalldata(xmssPubkey [XMSSPubkeySize]byte, msg [MessageSize]byte, sig []byte) []byte {
	uint256 := func(v int) []byte {
		w := make([]byte, 32)
		binary.BigEndian.PutUint64(w[24:], uint64(v))

		return w
	}

	// bytesArg is the ABI tail of a bytes argument: its length and its bytes, zero-padded to 32-byte words.
	bytesArg := func(b []byte) []byte {
		return append(append(uint256(len(b)), b...), make([]byte, (len(b)+31)/32*32-len(b))...)
	}

	pk, m, s := bytesArg(xmssPubkey[:]), bytesArg(msg[:]), bytesArg(sig)

	out := make([]byte, 0, 4+3*32+len(pk)+len(m)+len(s))
	out = append(out, VerifySelector[:]...)
	out = append(out, uint256(3*32)...)
	out = append(out, uint256(3*32+len(pk))...)
	out = append(out, uint256(3*32+len(pk)+len(m))...)
	out = append(out, pk...)
	out = append(out, m...)
	out = append(out, s...)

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
