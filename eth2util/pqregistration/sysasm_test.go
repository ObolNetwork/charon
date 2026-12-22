// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
	"github.com/stretchr/testify/require"

	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// TestSysAsmContract runs the validator registration contract and the leanXMSS verifier of sys-asm (main at 38c6ece) in an
// in-process EVM on the tlxmss-signed vector: the contract's own STATICCALL verifies the proof of possession.
func TestSysAsmContract(t *testing.T) {
	readHex := func(path string) []byte {
		b, err := os.ReadFile(path)
		require.NoError(t, err)

		code, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(b)), "0x"))
		require.NoError(t, err)

		return code
	}

	var entries []struct {
		BLSPubkey  string `json:"bls_pubkey"`
		XMSSPubkey string `json:"xmss_pubkey"`
		VRFRoot    string `json:"vrf_root"`
		Signature  string `json:"signature"`
		Calldata   string `json:"calldata"`
	}

	b, err := os.ReadFile("../../cmd/testdata/pqregistration/vector.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &entries))

	calldata, err := hex.DecodeString(strings.TrimPrefix(entries[0].Calldata, "0x"))
	require.NoError(t, err)
	require.Len(t, calldata, pqreg.RegistrationSize)

	contract := common.HexToAddress("0x00000000000000000000000000000000000000aa")
	sender := common.HexToAddress("0x00000000000000000000000000000000000000bb")

	call := func(chainID int64, input []byte, value *big.Int) ([]byte, error) {
		st, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		require.NoError(t, err)

		st.SetCode(contract, readHex("testdata/pq_validator_registrations.hex"), tracing.CodeChangeUnspecified)
		st.SetCode(common.HexToAddress(pqreg.VerifierAddress), readHex("testdata/leanxmss.hex"), tracing.CodeChangeUnspecified)
		st.AddBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)

		cfg := *params.MergedTestChainConfig
		cfg.ChainID = big.NewInt(chainID)

		out, _, err := runtime.Call(contract, input, &runtime.Config{
			ChainConfig: &cfg,
			Origin:      sender,
			Value:       value,
			GasLimit:    30_000_000,
			State:       st,
		})

		return out, err //nolint:wrapcheck // A revert is the result under test.
	}

	t.Run("fee getter", func(t *testing.T) {
		out, err := call(31337, nil, nil)
		require.NoError(t, err)
		require.Equal(t, pqreg.FeeWei, new(big.Int).SetBytes(out))
	})

	t.Run("registration", func(t *testing.T) {
		_, err := call(31337, calldata, pqreg.FeeWei)
		require.NoError(t, err)
	})

	t.Run("registration on another chain", func(t *testing.T) {
		_, err := call(31338, calldata, pqreg.FeeWei)
		require.Error(t, err)
	})

	t.Run("below the fee", func(t *testing.T) {
		_, err := call(31337, calldata, new(big.Int).Sub(pqreg.FeeWei, big.NewInt(1)))
		require.Error(t, err)
	})

	t.Run("tampered signature", func(t *testing.T) {
		bad := append([]byte(nil), calldata...)
		bad[len(bad)-1] ^= 1

		_, err := call(31337, bad, pqreg.FeeWei)
		require.Error(t, err)
	})

	t.Run("verifier call", func(t *testing.T) {
		msg, err := pqreg.PoPMessage(big.NewInt(31337), [48]byte(calldata[:48]), [40]byte(calldata[48:88]))
		require.NoError(t, err)

		sig := calldata[pqreg.RegistrationSize-pqreg.SignatureSize:]
		input := pqreg.VerifierCalldata([40]byte(calldata[48:88]), msg, sig)
		require.Len(t, input, pqreg.VerifierCalldataSize)

		verify := func(input []byte) []byte {
			st, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			require.NoError(t, err)

			verifier := common.HexToAddress(pqreg.VerifierAddress)
			st.SetCode(verifier, readHex("testdata/leanxmss.hex"), tracing.CodeChangeUnspecified)

			out, _, err := runtime.Call(verifier, input, &runtime.Config{ChainConfig: params.MergedTestChainConfig, GasLimit: 30_000_000, State: st})
			if err != nil {
				return nil
			}

			return out
		}

		one := append(make([]byte, 31), 1)
		require.Equal(t, one, verify(input), "charon's verify calldata, as sys-asm encodes it")

		msg[0] ^= 1
		require.NotEqual(t, one, verify(pqreg.VerifierCalldata([40]byte(calldata[48:88]), msg, sig)))
	})

	t.Run("consolidation", func(t *testing.T) {
		cd, err := pqreg.ConsolidationCalldata([48]byte{0xbb}, [48]byte(calldata[:48]))
		require.NoError(t, err)

		_, err = call(31337, cd, pqreg.FeeWei)
		require.NoError(t, err)
	})
}
