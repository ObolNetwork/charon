// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// eip8394Vector is testdata/eip8394_vector.json, written from the EIP's pseudocode by gen_eip8394_vector.py.
type eip8394Vector struct {
	PoPDomain       string `json:"pop_domain"`
	OccupancyDomain string `json:"occupancy_slot_domain"`
	ChainID         int64  `json:"chain_id"`
	Contract        string `json:"contract"`
	Pubkey          string `json:"pubkey"`
	VRFMaterial     string `json:"vrf_material"`
	Credentials     string `json:"withdrawal_credentials"`
	SweepGwei       uint64 `json:"sweep_threshold_gwei"`
	AmountGwei      uint64 `json:"amount_gwei"`
	Record          string `json:"record"`
	Digest          string `json:"digest"`
	Message         string `json:"message"`
	OccupancySlot   string `json:"occupancy_slot"`
	Signature       string `json:"signature"`
	Deposit         string `json:"deposit_calldata"`
	Preregister     string `json:"preregister_calldata"`
	Finalize        string `json:"finalize_calldata"`
	TopUp           string `json:"top_up_calldata"`
	Lookup          string `json:"occupancy_lookup_calldata"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

func TestEip8394Vector(t *testing.T) {
	b, err := os.ReadFile("testdata/eip8394_vector.json")
	require.NoError(t, err)

	var v eip8394Vector
	require.NoError(t, json.Unmarshal(b, &v))

	require.Equal(t, v.PoPDomain, hex.EncodeToString(pqreg.Eip8394PoPDomain[:]))
	require.Equal(t, v.OccupancyDomain, hex.EncodeToString(pqreg.Eip8394OccupancyDomain[:]))

	d := pqreg.Eip8394Deposit{
		XMSSPubkey:         [40]byte(unhex(t, v.Pubkey)),
		VRFMaterial:        [40]byte(unhex(t, v.VRFMaterial)),
		Credentials:        [32]byte(unhex(t, v.Credentials)),
		SweepThresholdGwei: v.SweepGwei,
		AmountGwei:         v.AmountGwei,
	}
	contract := [20]byte(unhex(t, v.Contract))
	chain := big.NewInt(v.ChainID)

	rec := d.Record()
	require.Equal(t, v.Record, hex.EncodeToString(rec[:]))

	digest, err := pqreg.Eip8394Digest(chain, contract, d)
	require.NoError(t, err)
	require.Equal(t, v.Digest, hex.EncodeToString(digest[:]))

	msg, err := pqreg.Eip8394Message(chain, contract, d)
	require.NoError(t, err)
	require.Equal(t, v.Message, hex.EncodeToString(msg[:]))

	// The amount is not signed.
	other := d
	other.AmountGwei++
	otherMsg, err := pqreg.Eip8394Message(chain, contract, other)
	require.NoError(t, err)
	require.Equal(t, msg, otherMsg)

	// The chain, the contract and the sweep threshold are.
	for _, mut := range []func() ([40]byte, error){
		func() ([40]byte, error) { return pqreg.Eip8394Message(big.NewInt(1), contract, d) },
		func() ([40]byte, error) { return pqreg.Eip8394Message(chain, [20]byte{1}, d) },
		func() ([40]byte, error) {
			o := d
			o.SweepThresholdGwei = 0

			return pqreg.Eip8394Message(chain, contract, o)
		},
	} {
		m, err := mut()
		require.NoError(t, err)
		require.NotEqual(t, msg, m)
	}

	_, err = pqreg.Eip8394Message(chain, [20]byte{}, d)
	require.ErrorContains(t, err, "contract address")

	slot := pqreg.Eip8394OccupancySlot(d.XMSSPubkey)
	require.Equal(t, v.OccupancySlot, hex.EncodeToString(slot[:]))

	sig := unhex(t, v.Signature)

	cd, err := pqreg.Eip8394DepositCalldata(d, sig)
	require.NoError(t, err)
	require.Equal(t, v.Deposit, hex.EncodeToString(cd))
	require.Len(t, cd, pqreg.Eip8394DepositSize)

	got, gotSig, err := pqreg.DecodeEip8394Deposit(cd)
	require.NoError(t, err)
	require.Equal(t, d, got)
	require.Equal(t, sig, gotSig)

	cd, err = pqreg.Eip8394PreregisterCalldata(d, sig)
	require.NoError(t, err)
	require.Equal(t, v.Preregister, hex.EncodeToString(cd))
	require.Len(t, cd, pqreg.Eip8394PreregisterSize)

	got, _, err = pqreg.DecodeEip8394Deposit(cd)
	require.NoError(t, err)
	require.Equal(t, uint64(0), got.AmountGwei)

	cd, err = pqreg.Eip8394FinalizeCalldata(d)
	require.NoError(t, err)
	require.Equal(t, v.Finalize, hex.EncodeToString(cd))
	require.Len(t, cd, pqreg.Eip8394FinalizeSize)

	cd, err = pqreg.Eip8394TopUpCalldata(d.XMSSPubkey, d.AmountGwei)
	require.NoError(t, err)
	require.Equal(t, v.TopUp, hex.EncodeToString(cd))

	require.Equal(t, v.Lookup, hex.EncodeToString(pqreg.Eip8394OccupancyLookupCalldata(d.XMSSPubkey)))
}

func TestEip8394Refusals(t *testing.T) {
	d := pqreg.Eip8394Deposit{XMSSPubkey: [40]byte{1}, Credentials: [32]byte{0x02, 12: 0x11}, AmountGwei: 32 * pqreg.GweiPerETH}
	sig := sigAt(1)

	_, err := pqreg.Eip8394DepositCalldata(d, sig)
	require.NoError(t, err)

	zeroAmount := d
	zeroAmount.AmountGwei = 0
	_, err = pqreg.Eip8394DepositCalldata(zeroAmount, sig)
	require.Error(t, err)
	_, err = pqreg.Eip8394PreregisterCalldata(zeroAmount, sig)
	require.NoError(t, err, "a preregistration carries no amount")

	for _, bad := range []pqreg.Eip8394Deposit{
		{XMSSPubkey: d.XMSSPubkey, Credentials: [32]byte{0x00, 12: 0x11}, AmountGwei: 1},
		{XMSSPubkey: d.XMSSPubkey, Credentials: [32]byte{0x02}, AmountGwei: 1},
		{XMSSPubkey: d.XMSSPubkey, Credentials: d.Credentials, AmountGwei: 1, SweepThresholdGwei: 31 * pqreg.GweiPerETH},
		{XMSSPubkey: d.XMSSPubkey, Credentials: d.Credentials, AmountGwei: 1, SweepThresholdGwei: 32*pqreg.GweiPerETH + 1},
	} {
		_, err = pqreg.Eip8394DepositCalldata(bad, sig)
		require.Error(t, err)
	}

	_, err = pqreg.Eip8394DepositCalldata(d, sig[:10])
	require.Error(t, err)

	require.Equal(t, pqreg.Eip8394Unused, pqreg.Eip8394StateOf([32]byte{}))
	require.Equal(t, pqreg.Eip8394Occupied, pqreg.Eip8394StateOf([32]byte{31: 1}))
	require.Equal(t, pqreg.Eip8394Preregistered, pqreg.Eip8394StateOf([32]byte{0: 1}))
}
