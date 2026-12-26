// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/stretchr/testify/require"

	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

func izarDeposit(t *testing.T, sweep uint64) pqreg.IzarDeposit {
	t.Helper()

	var d pqreg.IzarDeposit
	copy(d.XMSSPubkey[:], bytes.Repeat([]byte{0x11}, pqreg.XMSSPubkeySize))
	copy(d.VRFRoot[:], bytes.Repeat([]byte{0x22}, pqreg.VRFRootSize))

	creds, err := pqreg.IzarWithdrawalCredentials(0x02, [20]byte(bytes.Repeat([]byte{0x33}, 20)), sweep)
	require.NoError(t, err)

	d.Credentials = creds
	d.AmountGwei = 32 * pqreg.GweiPerETH

	return d
}

func TestIzarDepositFields(t *testing.T) {
	d := izarDeposit(t, 2048)

	pk := pqreg.IzarDepositPubkey(d.XMSSPubkey)
	require.Equal(t, make([]byte, 8), pk[:8])
	require.Equal(t, d.XMSSPubkey[:], pk[8:])

	sig := pqreg.IzarDepositSignature(d.VRFRoot)
	require.Equal(t, d.VRFRoot[:], sig[:40])
	require.Equal(t, make([]byte, 56), sig[40:])

	// Bytes 1 and 2 hold the sweep threshold little-endian; 2048 = 0x0800.
	require.Equal(t, []byte{0x02, 0x00, 0x08}, d.Credentials[:3])
	require.Equal(t, make([]byte, 9), d.Credentials[3:12])
	require.Equal(t, [20]byte(bytes.Repeat([]byte{0x33}, 20)), d.ExecutionAddress())
	require.EqualValues(t, 2048, pqreg.IzarSweepThreshold(d.Credentials))
	require.NoError(t, d.Check())

	// No threshold, or one out of range on chain, is MAX_EFFECTIVE_BALANCE_IZAR.
	require.EqualValues(t, 8192, pqreg.IzarSweepThreshold(izarDeposit(t, 0).Credentials))

	var odd [pqreg.CredentialsSize]byte

	odd[0], odd[1], odd[2] = 0x01, 0xff, 0xff
	require.EqualValues(t, 8192, pqreg.IzarSweepThreshold(odd))

	for _, bad := range []uint64{1, 31, 8193} {
		_, err := pqreg.IzarWithdrawalCredentials(0x01, [20]byte{1}, bad)
		require.Error(t, err, bad)
	}

	_, err := pqreg.IzarWithdrawalCredentials(0x00, [20]byte{1}, 0)
	require.Error(t, err)

	bad := d
	bad.Credentials[0] = 0x00
	require.ErrorContains(t, bad.Check(), "0x00")

	bad = d
	bad.AmountGwei = pqreg.GweiPerETH / 2
	require.Error(t, bad.Check())

	bad = d
	bad.VRFRoot = [pqreg.VRFRootSize]byte{}
	require.Error(t, bad.Check())
}

func TestParseXMSSPubkey(t *testing.T) {
	key := [pqreg.XMSSPubkeySize]byte(bytes.Repeat([]byte{0x44}, pqreg.XMSSPubkeySize))

	got, err := pqreg.ParseXMSSPubkey(key[:])
	require.NoError(t, err)
	require.Equal(t, key, got)

	padded := pqreg.IzarDepositPubkey(key)
	got, err = pqreg.ParseXMSSPubkey(padded[:])
	require.NoError(t, err)
	require.Equal(t, key, got)

	padded[0] = 0x80 // A BLS key.
	_, err = pqreg.ParseXMSSPubkey(padded[:])
	require.Error(t, err)

	_, err = pqreg.ParseXMSSPubkey(key[:32])
	require.Error(t, err)
}

// TestIzarDepositCalldata checks the hand-encoded deposit call against go-ethereum's ABI encoder, and that the data
// root commits to the padded key and the VRF root.
func TestIzarDepositCalldata(t *testing.T) {
	d := izarDeposit(t, 0)

	calldata, err := d.Calldata()
	require.NoError(t, err)
	require.Len(t, calldata, pqreg.DepositContractCalldataSize)

	parsed, err := abi.JSON(strings.NewReader(`[{"name":"deposit","type":"function","stateMutability":"payable","inputs":[
		{"name":"pubkey","type":"bytes"},{"name":"withdrawal_credentials","type":"bytes"},
		{"name":"signature","type":"bytes"},{"name":"deposit_data_root","type":"bytes32"}],"outputs":[]}]`))
	require.NoError(t, err)

	root, err := d.DataRoot()
	require.NoError(t, err)

	pk := pqreg.IzarDepositPubkey(d.XMSSPubkey)
	sig := pqreg.IzarDepositSignature(d.VRFRoot)

	want, err := parsed.Pack("deposit", pk[:], d.Credentials[:], sig[:], root)
	require.NoError(t, err)
	require.Equal(t, want, calldata)
	require.Equal(t, pqreg.DepositContractSelector[:], calldata[:4])

	other := d
	other.VRFRoot[0] ^= 1
	otherRoot, err := other.DataRoot()
	require.NoError(t, err)
	require.NotEqual(t, root, otherRoot, "the VRF root is in the signature field, which the data root covers")

	msgRoot, err := d.MessageRoot()
	require.NoError(t, err)
	otherMsg, err := other.MessageRoot()
	require.NoError(t, err)
	require.Equal(t, msgRoot, otherMsg, "the deposit message has no signature field")
}

func TestIzarDepositState(t *testing.T) {
	ours := [20]byte{1}
	theirs := [20]byte{2}

	require.Equal(t, pqreg.IzarKeyUnknown, pqreg.IzarDepositState(ours, nil, nil))
	require.Equal(t, pqreg.IzarKeyOurs, pqreg.IzarDepositState(ours, &ours, nil))
	require.Equal(t, pqreg.IzarKeyTaken, pqreg.IzarDepositState(ours, &theirs, nil))
	// The first pending deposit creates the validator; ours behind a front-run would top it up.
	require.Equal(t, pqreg.IzarKeyTaken, pqreg.IzarDepositState(ours, nil, [][20]byte{theirs, ours}))
	require.Equal(t, pqreg.IzarKeyOurs, pqreg.IzarDepositState(ours, nil, [][20]byte{ours, theirs}))
	// The validator decides once it exists.
	require.Equal(t, pqreg.IzarKeyOurs, pqreg.IzarDepositState(ours, &ours, [][20]byte{theirs}))
}
