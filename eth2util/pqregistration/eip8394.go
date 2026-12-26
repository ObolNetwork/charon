// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration

import (
	"encoding/binary"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// The EIP-8394 post-quantum deposit contract as ethereum/EIPs#12968 revises it (head d5a394b6, an open draft).
// Everything here is provisional until that PR merges and the contract has bytecode:
//
//   - A deposit is signed: a leanXMSS signature (any leaf; charon signs at DepositLeaf) over Eip8394Message, which binds
//     the chain, the contract, the key, its VRF material, the withdrawal credentials and the sweep threshold. The
//     amount is not signed.
//   - The contract keeps a registry with one word per key: zero for unused, one for occupied, or the digest of a
//     preregistration. A deposit or a preregistration of a key whose word is not zero reverts. A preregistration is set
//     once: it never expires and cannot be replaced, only finalized.
//   - The calls take a one-byte selector, not a Solidity ABI. The value of a deposit, finalization or top-up must be
//     exactly its amount in gwei times 10^9; there is no fee.
//   - The contract address (CREDENTIAL_DEPOSIT_CONTRACT_ADDRESS) is TBD, and it is part of the signed message: a
//     binding signed against a stand-in address is worthless on the real contract, and burns the key's sign-once leaf.
//   - The EIP's text still describes the key as root ‖ P and the leaf index little-endian, leanVM 0.24's format.
//     charon signs the lean-xmss format of EIP-8483 and sys-asm (P ‖ root, big-endian index), on the assumption that
//     EIP-8394 follows it; which one the activating fork verifies is open.
const (
	// Eip8394RecordSize is a CredentialDepositRequest: pubkey (40) ‖ vrf_material (40) ‖ withdrawal_credentials (32) ‖
	// sweep_threshold (8, little-endian gwei) ‖ amount (8, little-endian gwei).
	Eip8394RecordSize = XMSSPubkeySize + VRFRootSize + CredentialsSize + 8 + 8 // 128
	// Eip8394SignedSize is the signed part of a record: all of it but the amount.
	Eip8394SignedSize = Eip8394RecordSize - 8 // 120
	// Eip8394TopUpRecordSize is a CredentialTopUpRequest: pubkey (40) ‖ amount (8, little-endian gwei).
	Eip8394TopUpRecordSize = XMSSPubkeySize + 8 // 48

	// Eip8394DepositSize is the calldata of a deposit: 0x00 ‖ record ‖ signature.
	Eip8394DepositSize = 1 + Eip8394RecordSize + SignatureSize // 2,393
	// Eip8394PreregisterSize is the calldata of a preregistration: 0x06 ‖ signed fields ‖ signature, sent with no value.
	Eip8394PreregisterSize = 1 + Eip8394SignedSize + SignatureSize // 2,385
	// Eip8394FinalizeSize is the calldata of a finalization of a preregistration: 0x07 ‖ record, from anyone.
	Eip8394FinalizeSize = 1 + Eip8394RecordSize // 129
	// Eip8394TopUpSize is the calldata of a top-up of an occupied key: 0x01 ‖ top-up record.
	Eip8394TopUpSize = 1 + Eip8394TopUpRecordSize // 49

	// DepositLeaf is the leaf of the deposit binding in charon's leaf layouts (dvlayout.DepositBindingLeaf), signed
	// once per key. The contract accepts any leaf. Dormant at consensus-specs v1.7.3 (no consensus consumer yet):
	// charon signs it only when dormant one-offs are enabled explicitly.
	DepositLeaf = 1

	// GweiPerETH converts the whole-ETH flags to the gwei of the records.
	GweiPerETH = 1_000_000_000
)

// The selectors of the EIP-8394 contract's calls.
const (
	Eip8394SelectorDeposit         byte = 0x00
	Eip8394SelectorTopUp           byte = 0x01
	Eip8394SelectorOccupancyLookup byte = 0x03
	Eip8394SelectorDepositCapacity byte = 0x04
	Eip8394SelectorTopUpCapacity   byte = 0x05
	Eip8394SelectorPreregister     byte = 0x06
	Eip8394SelectorFinalizePrereg  byte = 0x07
)

// Eip8394PoPDomain is POP_DOMAIN, keccak256("PQ validator deposit v1").
var Eip8394PoPDomain = [32]byte(crypto.Keccak256([]byte("PQ validator deposit v1")))

// Eip8394OccupancyDomain is OCCUPANCY_SLOT_DOMAIN, keccak256("PQ validator key occupancy").
var Eip8394OccupancyDomain = [32]byte(crypto.Keccak256([]byte("PQ validator key occupancy")))

// Eip8394Deposit is the content of an EIP-8394 deposit: the signed binding and the unsigned amount.
type Eip8394Deposit struct {
	XMSSPubkey  [XMSSPubkeySize]byte
	VRFMaterial [VRFRootSize]byte
	Credentials [CredentialsSize]byte
	// SweepThresholdGwei is signed, in gwei (EIP-8483's is 2 bytes of whole ETH).
	SweepThresholdGwei uint64
	// AmountGwei is not signed: any funder chooses it.
	AmountGwei uint64
}

// SignedFields returns the 120 signed bytes of the record: pubkey ‖ vrf_material ‖ withdrawal_credentials ‖
// sweep_threshold.
func (d Eip8394Deposit) SignedFields() [Eip8394SignedSize]byte {
	var out [Eip8394SignedSize]byte

	n := copy(out[:], d.XMSSPubkey[:])
	n += copy(out[n:], d.VRFMaterial[:])
	n += copy(out[n:], d.Credentials[:])
	binary.LittleEndian.PutUint64(out[n:], d.SweepThresholdGwei)

	return out
}

// Record returns the 128-byte CredentialDepositRequest: the signed fields and the amount.
func (d Eip8394Deposit) Record() [Eip8394RecordSize]byte {
	var out [Eip8394RecordSize]byte

	signed := d.SignedFields()
	copy(out[:], signed[:])
	binary.LittleEndian.PutUint64(out[Eip8394SignedSize:], d.AmountGwei)

	return out
}

// Check returns an error for a binding that charon refuses to sign or send: credentials other than 0x01 or 0x02, the
// zero address, or a sweep threshold that is not 0 or whole ETH between 32 and 2048.
func (d Eip8394Deposit) Check() error {
	if d.Credentials[0] != 0x01 && d.Credentials[0] != 0x02 {
		return errors.New("deposit withdrawal credentials need the prefix 0x01 or 0x02", z.Int("prefix", int(d.Credentials[0])))
	}

	if isZero(d.Credentials[12:]) {
		return errors.New("refusing a deposit to the zero address: the binding is permanent")
	}

	if d.SweepThresholdGwei%GweiPerETH != 0 {
		return errors.New("sweep threshold must be whole ETH", z.U64("sweep_threshold_gwei", d.SweepThresholdGwei))
	}

	return CheckSweepThreshold(d.SweepThresholdGwei / GweiPerETH)
}

// Eip8394Digest returns deposit_digest: keccak256(POP_DOMAIN ‖ uint256(chainID) ‖ contract ‖ signed fields). A
// preregistration stores it as the key's commitment.
func Eip8394Digest(chainID *big.Int, contract [20]byte, d Eip8394Deposit) ([32]byte, error) {
	if chainID == nil || chainID.Sign() <= 0 || chainID.BitLen() > 256 {
		return [32]byte{}, errors.New("chain id must be between 1 and 2^256-1")
	}

	if contract == [20]byte{} {
		return [32]byte{}, errors.New("the EIP-8394 deposit contract address is not set: it is part of the signed message")
	}

	var chain [32]byte
	chainID.FillBytes(chain[:])

	signed := d.SignedFields()

	return [32]byte(crypto.Keccak256(Eip8394PoPDomain[:], chain[:], contract[:], signed[:])), nil
}

// Eip8394Message returns the 40 bytes that the key signs for a deposit or a preregistration: the digest and 8 zero
// bytes. One signature serves both calls.
func Eip8394Message(chainID *big.Int, contract [20]byte, d Eip8394Deposit) ([MessageSize]byte, error) {
	digest, err := Eip8394Digest(chainID, contract, d)
	if err != nil {
		return [MessageSize]byte{}, err
	}

	var msg [MessageSize]byte
	copy(msg[:], digest[:])

	return msg, nil
}

// Eip8394DepositCalldata returns the calldata of a direct deposit, sent with value AmountGwei · 10^9 by anyone.
func Eip8394DepositCalldata(d Eip8394Deposit, sig []byte) ([]byte, error) {
	if err := checkEip8394(d, sig, true); err != nil {
		return nil, err
	}

	rec := d.Record()

	out := make([]byte, 0, Eip8394DepositSize)
	out = append(out, Eip8394SelectorDeposit)
	out = append(out, rec[:]...)
	out = append(out, sig...)

	return out, nil
}

// Eip8394PreregisterCalldata returns the calldata of a preregistration, sent with no value by anyone. It reserves the
// key for this binding, for good.
func Eip8394PreregisterCalldata(d Eip8394Deposit, sig []byte) ([]byte, error) {
	if err := checkEip8394(d, sig, false); err != nil {
		return nil, err
	}

	signed := d.SignedFields()

	out := make([]byte, 0, Eip8394PreregisterSize)
	out = append(out, Eip8394SelectorPreregister)
	out = append(out, signed[:]...)
	out = append(out, sig...)

	return out, nil
}

// Eip8394FinalizeCalldata returns the calldata that funds a preregistered key, sent with value AmountGwei · 10^9 by
// anyone. It carries no signature.
func Eip8394FinalizeCalldata(d Eip8394Deposit) ([]byte, error) {
	if err := checkEip8394(d, nil, true); err != nil {
		return nil, err
	}

	rec := d.Record()

	return append([]byte{Eip8394SelectorFinalizePrereg}, rec[:]...), nil
}

// Eip8394TopUpCalldata returns the calldata of an unsigned top-up of an occupied key.
func Eip8394TopUpCalldata(xmssPubkey [XMSSPubkeySize]byte, amountGwei uint64) ([]byte, error) {
	if amountGwei == 0 {
		return nil, errors.New("a top-up needs a positive amount")
	}

	out := make([]byte, 0, Eip8394TopUpSize)
	out = append(out, Eip8394SelectorTopUp)
	out = append(out, xmssPubkey[:]...)

	return binary.LittleEndian.AppendUint64(out, amountGwei), nil
}

// Eip8394OccupancyLookupCalldata returns the calldata of the read-only occupancy lookup: a 32-byte word, one for a
// preregistered or occupied key, zero for an unused one. Eip8394OccupancySlot tells the two apart.
func Eip8394OccupancyLookupCalldata(xmssPubkey [XMSSPubkeySize]byte) []byte {
	return append([]byte{Eip8394SelectorOccupancyLookup}, xmssPubkey[:]...)
}

// Eip8394OccupancySlot returns the storage slot of the key's registry word, keccak256(OCCUPANCY_SLOT_DOMAIN ‖ pubkey).
func Eip8394OccupancySlot(xmssPubkey [XMSSPubkeySize]byte) [32]byte {
	return [32]byte(crypto.Keccak256(Eip8394OccupancyDomain[:], xmssPubkey[:]))
}

// Eip8394KeyState is the state of a key's registry word.
type Eip8394KeyState int

const (
	// Eip8394Unused is a key with no deposit or preregistration: a deposit or preregistration can claim it.
	Eip8394Unused Eip8394KeyState = iota
	// Eip8394Occupied is a deposited, finalized or EIP-8483-registered key: only top-ups are accepted.
	Eip8394Occupied
	// Eip8394Preregistered is a key reserved by a preregistration: only a finalization of the same binding is accepted.
	Eip8394Preregistered
)

// Eip8394StateOf decodes a registry word: zero, one, or the digest of a preregistration.
func Eip8394StateOf(word [32]byte) Eip8394KeyState {
	v := new(big.Int).SetBytes(word[:])

	switch {
	case v.Sign() == 0:
		return Eip8394Unused
	case v.IsInt64() && v.Int64() == 1:
		return Eip8394Occupied
	default:
		return Eip8394Preregistered
	}
}

// DecodeEip8394Deposit decodes the calldata of a deposit, a preregistration or a finalization; the signature is nil
// for a finalization and the amount zero for a preregistration.
func DecodeEip8394Deposit(calldata []byte) (Eip8394Deposit, []byte, error) {
	var (
		d      Eip8394Deposit
		signed []byte
		sig    []byte
	)

	switch {
	case len(calldata) == Eip8394DepositSize && calldata[0] == Eip8394SelectorDeposit:
		signed = calldata[1 : 1+Eip8394SignedSize]
		d.AmountGwei = binary.LittleEndian.Uint64(calldata[1+Eip8394SignedSize:])
		sig = calldata[1+Eip8394RecordSize:]
	case len(calldata) == Eip8394PreregisterSize && calldata[0] == Eip8394SelectorPreregister:
		signed = calldata[1 : 1+Eip8394SignedSize]
		sig = calldata[1+Eip8394SignedSize:]
	case len(calldata) == Eip8394FinalizeSize && calldata[0] == Eip8394SelectorFinalizePrereg:
		signed = calldata[1 : 1+Eip8394SignedSize]
		d.AmountGwei = binary.LittleEndian.Uint64(calldata[1+Eip8394SignedSize:])
	default:
		return Eip8394Deposit{}, nil, errors.New("not the calldata of an EIP-8394 deposit, preregistration or finalization", z.Int("size", len(calldata)))
	}

	n := copy(d.XMSSPubkey[:], signed)
	n += copy(d.VRFMaterial[:], signed[n:])
	n += copy(d.Credentials[:], signed[n:])
	d.SweepThresholdGwei = binary.LittleEndian.Uint64(signed[n:])

	return d, append([]byte(nil), sig...), nil
}

func checkEip8394(d Eip8394Deposit, sig []byte, funded bool) error {
	if err := d.Check(); err != nil {
		return err
	}

	if funded && d.AmountGwei == 0 {
		return errors.New("a deposit needs a positive amount")
	}

	if sig != nil || !funded {
		if _, err := LeafIndex(sig); err != nil {
			return err
		}
	}

	return nil
}
