// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// TestDepositMessage checks the deposit message against the vector of tlxmss src/deposit.rs, which demo/prereg.py
// computes independently.
func TestDepositMessage(t *testing.T) {
	var c pqreg.DepositConfig
	for i := range c.XMSSPubkey {
		c.XMSSPubkey[i] = byte(i + 1)
		c.VRFRoot[i] = byte(i + 41)
	}

	addr, err := hex.DecodeString(strings.Repeat("8394", 10))
	require.NoError(t, err)
	copy(c.ExecutionAddress[:], addr)
	c.MaxEffectiveBalance = 2048 * pqreg.GweiPerETH

	conf := c.Bytes()
	require.Equal(t, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233343536"+
		"3738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f508394839483948394839483948394839483948394000050d6dc010000",
		hex.EncodeToString(conf[:]))

	msg, err := pqreg.DepositMessage(1, c)
	require.NoError(t, err)
	require.Equal(t, "9f67715ef33d0d1d639e71bd5d69b32ccd466acb33e1110d0f639bbe5b0214dd0000000000000000", hex.EncodeToString(msg[:]))

	// The chain and every field are bound.
	other, err := pqreg.DepositMessage(2, c)
	require.NoError(t, err)
	require.NotEqual(t, msg, other)

	for _, change := range []func(*pqreg.DepositConfig){
		func(c *pqreg.DepositConfig) { c.XMSSPubkey[0] ^= 1 },
		func(c *pqreg.DepositConfig) { c.VRFRoot[39] ^= 1 },
		func(c *pqreg.DepositConfig) { c.ExecutionAddress[0] ^= 1 },
		func(c *pqreg.DepositConfig) { c.MaxEffectiveBalance++ },
	} {
		changed := c
		change(&changed)
		got, err := pqreg.DepositMessage(1, changed)
		require.NoError(t, err)
		require.NotEqual(t, msg, got)
	}

	_, err = pqreg.DepositMessage(0, c)
	require.Error(t, err)

	c.VRFRoot = [pqreg.VRFRootSize]byte{}
	_, err = pqreg.DepositMessage(1, c)
	require.ErrorContains(t, err, "VRF root")
}
