// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration

import (
	"bytes"
	"encoding/binary"

	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// Izar deposits (consensus-specs v1.7.3, specs/izar "Submit deposit", EIP-8530) carry no signature. A deposit to the
// deposit contract names the validator by its 48-byte pubkey 0x00×8 ‖ XMSS public key, and its 96-byte signature field
// holds the VRF root and 56 zero bytes. The CL checks no signature: the first deposit for a key creates the validator
// with the execution address of its withdrawal credentials, and every later one tops it up. Nothing binds the key to
// its credentials before that first deposit lands, so a deposit seen in the mempool, or dropped by a reorg, can be
// front-run by a deposit with other credentials, which the victim's deposit then tops up. Submit privately, fund with
// a small first deposit and wait for its finality, and never deposit to a key the CL knows with another execution
// address (IzarDepositState).
const (
	// GweiPerETH converts whole ETH to gwei.
	GweiPerETH = 1_000_000_000
	// IzarDepositPubkeySize is the size of a deposit's pubkey field.
	IzarDepositPubkeySize = 48
	// IzarDepositSignatureSize is the size of a deposit's signature field.
	IzarDepositSignatureSize = 96
	// IzarXMSSPrefixSize is the size of the zero prefix (XMSS_DEPOSIT_PREFIX) of an XMSS key in a deposit's pubkey.
	IzarXMSSPrefixSize = IzarDepositPubkeySize - XMSSPubkeySize
	// IzarMinSweepThreshold is the least sweep threshold in whole ETH that credentials can request
	// (MIN_ACTIVATION_BALANCE); a smaller request gets IzarMaxSweepThreshold.
	IzarMinSweepThreshold = 32
	// IzarMaxSweepThreshold is MAX_EFFECTIVE_BALANCE_IZAR in whole ETH, the sweep threshold of credentials that request
	// none.
	IzarMaxSweepThreshold = 8192
	// DepositContractCalldataSize is the ABI calldata of deposit(bytes,bytes,bytes,bytes32) with a 48-byte pubkey,
	// 32-byte credentials and a 96-byte signature.
	DepositContractCalldataSize = 4 + 4*32 + (32 + 64) + (32 + 32) + (32 + 96) // 420
)

// DepositContractSelector is the selector of deposit(bytes,bytes,bytes,bytes32) on the deposit contract.
var DepositContractSelector = [4]byte{0x22, 0x89, 0x51, 0x18}

// IzarDepositPubkey returns the 48-byte deposit pubkey of an XMSS key: 8 zero bytes, then the key.
func IzarDepositPubkey(xmssPubkey [XMSSPubkeySize]byte) [IzarDepositPubkeySize]byte {
	var pk [IzarDepositPubkeySize]byte
	copy(pk[IzarXMSSPrefixSize:], xmssPubkey[:])

	return pk
}

// IzarDepositSignature returns the 96-byte signature field of an Izar deposit: the VRF root, then 56 zero bytes.
func IzarDepositSignature(vrfRoot [VRFRootSize]byte) [IzarDepositSignatureSize]byte {
	var sig [IzarDepositSignatureSize]byte
	copy(sig[:], vrfRoot[:])

	return sig
}

// ParseXMSSPubkey returns the XMSS key of b, which is either the 40-byte key or the 48-byte deposit pubkey
// 0x00×8 ‖ key, as beacon APIs may show it. A 48-byte value with a non-zero prefix is a BLS key and refused.
func ParseXMSSPubkey(b []byte) ([XMSSPubkeySize]byte, error) {
	var pk [XMSSPubkeySize]byte

	switch len(b) {
	case XMSSPubkeySize:
		copy(pk[:], b)
	case IzarDepositPubkeySize:
		if !isZero(b[:IzarXMSSPrefixSize]) {
			return pk, errors.New("48-byte key without the zero XMSS prefix: a BLS key")
		}

		copy(pk[:], b[IzarXMSSPrefixSize:])
	default:
		return pk, errors.New("XMSS key must be 40 bytes, or 48 bytes with 8 zero bytes first", z.Int("length", len(b)))
	}

	return pk, nil
}

// CheckIzarSweepThreshold returns an error unless threshold is 0 (none: MAX_EFFECTIVE_BALANCE_IZAR) or whole ETH
// between 32 and 8,192. The CL reads other values too, but as 8,192, which is never what a caller meant.
func CheckIzarSweepThreshold(threshold uint64) error {
	if threshold != 0 && (threshold < IzarMinSweepThreshold || threshold > IzarMaxSweepThreshold) {
		return errors.New("Izar sweep threshold must be 0 (none) or between 32 and 8192 ETH", z.U64("sweep_threshold", threshold))
	}

	return nil
}

// IzarWithdrawalCredentials returns the withdrawal credentials of an Izar deposit: the prefix (0x01 or 0x02), the sweep
// threshold in whole ETH as a little-endian uint16 in bytes 1 and 2 (0 for none), zeros, and the execution address in
// the last 20 bytes. A 0x00 prefix creates no validator and is refused.
func IzarWithdrawalCredentials(prefix byte, address [20]byte, sweepThreshold uint64) ([CredentialsSize]byte, error) {
	var creds [CredentialsSize]byte

	if prefix != 0x01 && prefix != 0x02 {
		return creds, errors.New("withdrawal credentials prefix must be 0x01 or 0x02", z.Int("prefix", int(prefix)))
	}

	if err := CheckIzarSweepThreshold(sweepThreshold); err != nil {
		return creds, err
	}

	creds[0] = prefix
	binary.LittleEndian.PutUint16(creds[1:3], uint16(sweepThreshold))
	copy(creds[12:], address[:])

	return creds, nil
}

// IzarSweepThreshold returns the sweep threshold in whole ETH that the CL gives the validator of credentials creds
// (get_validator_from_deposit): bytes 1 and 2 little-endian, or 8,192 below 32 or above 8,192.
func IzarSweepThreshold(creds [CredentialsSize]byte) uint64 {
	t := uint64(binary.LittleEndian.Uint16(creds[1:3]))
	if t < IzarMinSweepThreshold || t > IzarMaxSweepThreshold {
		return IzarMaxSweepThreshold
	}

	return t
}

// IzarDeposit is an unsigned Izar deposit of a new validator.
type IzarDeposit struct {
	XMSSPubkey  [XMSSPubkeySize]byte
	VRFRoot     [VRFRootSize]byte
	Credentials [CredentialsSize]byte
	AmountGwei  uint64
}

// Check returns an error if the deposit would not create the validator it names.
func (d IzarDeposit) Check() error {
	if isZero(d.XMSSPubkey[:]) {
		return errors.New("zero XMSS public key")
	}

	if isZero(d.VRFRoot[:]) {
		return errors.New("zero VRF root")
	}

	if d.Credentials[0] != 0x01 && d.Credentials[0] != 0x02 {
		return errors.New("withdrawal credentials prefix must be 0x01 or 0x02: the CL creates no validator for 0x00")
	}

	if !isZero(d.Credentials[3:12]) {
		return errors.New("withdrawal credentials bytes 3 to 11 must be zero")
	}

	if isZero(d.Credentials[12:]) {
		return errors.New("zero execution address in the withdrawal credentials")
	}

	if d.AmountGwei < GweiPerETH {
		return errors.New("deposit amount must be at least 1 ETH", z.U64("amount_gwei", d.AmountGwei))
	}

	if d.AmountGwei%GweiPerETH != 0 {
		return errors.New("deposit amount must be whole ETH", z.U64("amount_gwei", d.AmountGwei))
	}

	return nil
}

// ExecutionAddress returns the execution address that the validator gets (the last 20 bytes of the credentials).
func (d IzarDeposit) ExecutionAddress() [20]byte {
	return [20]byte(d.Credentials[12:])
}

// Data returns the deposit's phase0 DepositData, as the deposit contract hashes it.
func (d IzarDeposit) Data() eth2p0.DepositData {
	return eth2p0.DepositData{
		PublicKey:             eth2p0.BLSPubKey(IzarDepositPubkey(d.XMSSPubkey)),
		WithdrawalCredentials: bytes.Clone(d.Credentials[:]),
		Amount:                eth2p0.Gwei(d.AmountGwei),
		Signature:             eth2p0.BLSSignature(IzarDepositSignature(d.VRFRoot)),
	}
}

// MessageRoot returns the hash tree root of the deposit's DepositMessage (deposit_message_root of a deposit_data file).
func (d IzarDeposit) MessageRoot() ([32]byte, error) {
	msg := eth2p0.DepositMessage{
		PublicKey:             eth2p0.BLSPubKey(IzarDepositPubkey(d.XMSSPubkey)),
		WithdrawalCredentials: bytes.Clone(d.Credentials[:]),
		Amount:                eth2p0.Gwei(d.AmountGwei),
	}

	root, err := msg.HashTreeRoot()
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "deposit message root")
	}

	return root, nil
}

// DataRoot returns the hash tree root of the deposit's DepositData, which the deposit contract checks.
func (d IzarDeposit) DataRoot() ([32]byte, error) {
	data := d.Data()

	root, err := data.HashTreeRoot()
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "deposit data root")
	}

	return root, nil
}

// Calldata returns the calldata of deposit(pubkey, withdrawal_credentials, signature, deposit_data_root) on the
// deposit contract, sent with the amount as value.
func (d IzarDeposit) Calldata() ([]byte, error) {
	if err := d.Check(); err != nil {
		return nil, err
	}

	root, err := d.DataRoot()
	if err != nil {
		return nil, err
	}

	pk := IzarDepositPubkey(d.XMSSPubkey)
	sig := IzarDepositSignature(d.VRFRoot)

	word := func(n uint64) []byte {
		var w [32]byte
		binary.BigEndian.PutUint64(w[24:], n)

		return w[:]
	}
	padded := func(b []byte) []byte {
		out := word(uint64(len(b)))
		out = append(out, b...)

		if r := len(b) % 32; r != 0 {
			out = append(out, make([]byte, 32-r)...)
		}

		return out
	}

	pkEnc, credsEnc, sigEnc := padded(pk[:]), padded(d.Credentials[:]), padded(sig[:])

	out := make([]byte, 0, DepositContractCalldataSize)
	out = append(out, DepositContractSelector[:]...)
	out = append(out, word(4*32)...)
	out = append(out, word(uint64(4*32+len(pkEnc)))...)
	out = append(out, word(uint64(4*32+len(pkEnc)+len(credsEnc)))...)
	out = append(out, root[:]...)
	out = append(out, pkEnc...)
	out = append(out, credsEnc...)
	out = append(out, sigEnc...)

	return out, nil
}

// IzarKeyState is what the CL knows of a key before a deposit to it.
type IzarKeyState int

const (
	// IzarKeyUnknown: no validator and no pending deposit has the key; a deposit creates the validator.
	IzarKeyUnknown IzarKeyState = iota
	// IzarKeyOurs: the key's validator, or its first pending deposit, has our execution address; a deposit tops it up.
	IzarKeyOurs
	// IzarKeyTaken: the key's validator, or its first pending deposit, has another execution address. A deposit would
	// top up someone else's validator (a front-run): never deposit.
	IzarKeyTaken
)

// IzarDepositState returns the state of a key from the execution address of its validator (if any) and those of its
// pending deposits in queue order (creating ones only: a 0x00 prefix creates nothing), against ours.
func IzarDepositState(ours [20]byte, validator *[20]byte, pending [][20]byte) IzarKeyState {
	first := validator
	if first == nil && len(pending) > 0 {
		first = &pending[0]
	}

	switch {
	case first == nil:
		return IzarKeyUnknown
	case *first == ours:
		return IzarKeyOurs
	default:
		return IzarKeyTaken
	}
}
