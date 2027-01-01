// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration

import (
	"encoding/binary"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/obolnetwork/charon/app/errors"
)

// The EIP-8394 deposit proof of possession, as ethereum/EIPs#12968 revises it (1917feab, an open draft) and
// consensus-specs #6117 puts it in Izar. A key signs it once, at DepositLeaf; the same proof serves a direct deposit and
// a preregistration, and a top-up needs none. It matches tlxmss src/deposit.rs.
//
//	configuration = xmss_pubkey (40) ‖ vrf_root (40) ‖ execution_address (20) ‖ max_effective_balance (8, little-endian gwei)
//	message       = keccak256(DepositDomain ‖ uint256(chain_id) ‖ configuration) ‖ 0^8
//
// configuration is the SSZ ValidatorDepositRequest without its amount, so the amount is not signed.
//
// NOT YET THE MERGED EIP. This follows the 12-30 draft (1917feab). The merged EIP-8394 (13161a65, 12-31, and later
// edits) splits it in two, and this proof matches neither:
//   - a direct deposit (request type 0x07) signs the full 116-byte record, amount included, under
//     keccak256("PQ validator deposit v1");
//   - a preregistration (0x0b) signs the 108-byte configuration under keccak256("PQ validator preregistration v1"),
//     and a finalization (0x0c) lets a funder pick the amount.
//
// consensus-specs v1.7.5 still cites an older EIP commit (98ec91fb), and no orb devnet has the deposit contract
// (sys-asm#67). Realign once they converge; for a DV, preregistration plus finalization is the likely fit (one proof,
// any amount). Leaf 1 signs once, so don't sign it on keys meant to last until then.
const (
	// GweiPerETH converts whole ETH to gwei.
	GweiPerETH = 1_000_000_000
	// DepositLeaf is the fixed one-off leaf of the deposit proof of possession.
	DepositLeaf = 1
	// DepositConfigurationSize is the size of the signed configuration.
	DepositConfigurationSize = XMSSPubkeySize + VRFRootSize + 20 + 8 // 108
)

// DepositDomain is VALIDATOR_PROOF_DOMAIN, keccak256("PQ validator deposit v1").
var DepositDomain = [32]byte(crypto.Keccak256([]byte("PQ validator deposit v1")))

// DepositConfig is what a deposit proof of possession binds.
type DepositConfig struct {
	XMSSPubkey       [XMSSPubkeySize]byte
	VRFRoot          [VRFRootSize]byte
	ExecutionAddress [20]byte
	// MaxEffectiveBalance is in gwei.
	MaxEffectiveBalance uint64
}

// Bytes returns the SSZ configuration: xmss_pubkey ‖ vrf_root ‖ execution_address ‖ max_effective_balance.
func (c DepositConfig) Bytes() [DepositConfigurationSize]byte {
	var out [DepositConfigurationSize]byte

	copy(out[0:40], c.XMSSPubkey[:])
	copy(out[40:80], c.VRFRoot[:])
	copy(out[80:100], c.ExecutionAddress[:])
	binary.LittleEndian.PutUint64(out[100:], c.MaxEffectiveBalance)

	return out
}

// DepositMessage returns the 40-byte message of the deposit proof of possession of c on the chain chainID. A zero VRF
// root is refused: it would bind a key that can never reveal.
func DepositMessage(chainID uint64, c DepositConfig) ([MessageSize]byte, error) {
	if chainID == 0 {
		return [MessageSize]byte{}, errors.New("chain id must be positive")
	}

	if isZero(c.VRFRoot[:]) {
		return [MessageSize]byte{}, errors.New("a deposit needs the key's VRF root")
	}

	var chain [32]byte
	new(big.Int).SetUint64(chainID).FillBytes(chain[:])

	conf := c.Bytes()
	digest := crypto.Keccak256(DepositDomain[:], chain[:], conf[:])

	var msg [MessageSize]byte
	copy(msg[:], digest)

	return msg, nil
}
