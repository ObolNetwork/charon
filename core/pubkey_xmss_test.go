// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core_test

import (
	"testing"

	"github.com/attestantio/go-eth2-client/spec/izar"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core"
)

// TestXMSSPubKeyString abbreviates a leanXMSS key in logs as it does a BLS key.
func TestXMSSPubKeyString(t *testing.T) {
	var key izar.XMSSPubKey
	for i := range key {
		key[i] = byte(i)
	}

	require.Equal(t, "000_262", core.PubKeyFromXMSS(key).String())
	require.Equal(t, "<invalid public key:0x01>", core.PubKey("0x01").String())
}
