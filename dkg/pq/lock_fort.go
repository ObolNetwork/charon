// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/eth2util"
)

// NewLockForT returns a PQ cluster lock of the validators for the definition, signed by every operator key in operator
// order, as a completed ceremony writes it. For tests of other packages that need a lock ReadLock accepts.
func NewLockForT(t *testing.T, def cluster.Definition, keys []*k1.PrivateKey, vals []LockValidator) Lock {
	t.Helper()

	lock, err := newLock(def, vals)
	require.NoError(t, err)

	hash, err := hashLock(lock)
	require.NoError(t, err)

	sigs := make([][]byte, 0, len(keys))

	for _, key := range keys {
		sig, err := k1util.Sign(key, hash[:])
		require.NoError(t, err)

		sigs = append(sigs, sig)
	}

	return setNodeSigs(lock, sigs)
}

// TestForkVersion is the fork version of TestNetworkForT, a test network with Izar at genesis.
var TestForkVersion = []byte{0x9b, 0x9b, 0x00, 0x00}

// testGenesis is the genesis time of the test networks.
var testGenesis = time.Unix(1_700_000_000, 0).UTC()

var (
	testNetworksMu sync.Mutex
	testNetworks   = make(map[uint64]bool)
)

// TestNetworkForT registers, once per anchor, a test network with 12 s slots and its Izar fork at the anchor epoch, and
// returns its fork version: 0x9b9b followed by the anchor as two bytes (TestForkVersion for anchor 0).
func TestNetworkForT(t *testing.T, anchor uint64) []byte {
	t.Helper()
	require.Less(t, anchor, uint64(1<<16))

	fork := []byte{0x9b, 0x9b, byte(anchor >> 8), byte(anchor)}

	testNetworksMu.Lock()
	defer testNetworksMu.Unlock()

	if !testNetworks[anchor] {
		testNetworks[anchor] = true
		izar := anchor
		eth2util.AddTestNetwork(eth2util.Network{
			ChainID: 0x9b9b0000 + anchor, Name: fmt.Sprintf("leanxmss-test-%d", anchor), GenesisForkVersionHex: fmt.Sprintf("%#x", fork),
			GenesisTimestamp: testGenesis.Unix(), SlotDuration: 12, PQForkEpoch: &izar,
		})
	}

	return fork
}

// V2DefinitionForT returns def as an unsigned v2 leanXMSS definition (orbit-v0, the given key lifetime, a key
// ceremony's or a dealer's) on the test network with Izar at genesis, with its timestamp at genesis so the keys start at
// epoch 0.
func V2DefinitionForT(t *testing.T, def cluster.Definition, lifetime uint64, dealer bool) cluster.Definition {
	t.Helper()

	return V2DefinitionAtForT(t, def, lifetime, dealer, 0)
}

// V2DefinitionAtForT is V2DefinitionForT on the test network with Izar at the anchor epoch: the keys start there.
func V2DefinitionAtForT(t *testing.T, def cluster.Definition, lifetime uint64, dealer bool, anchor uint64) cluster.Definition {
	t.Helper()

	algo := cluster.DKGAlgoLeanXMSS
	if dealer {
		algo = cluster.DKGAlgoDealer
	}

	cluster.WithLeanXMSS(algo, cluster.LayoutOrbitV0, lifetime)(&def)
	def.ForkVersion = TestNetworkForT(t, anchor)
	def.Timestamp = testGenesis.Format(time.RFC3339)
	def.DepositAmounts, def.Compounding = nil, false
	def.Creator.ConfigSignature = nil
	def.Operators = slices.Clone(def.Operators)

	for i := range def.Operators {
		def.Operators[i].ConfigSignature, def.Operators[i].ENRSignature = nil, nil
	}

	def, err := def.SetDefinitionHashes()
	require.NoError(t, err)

	return def
}

// WriteLockForT writes a lock as the ceremony does.
func WriteLockForT(t *testing.T, path string, lock Lock) {
	t.Helper()

	require.NoError(t, writeLock(path, lock))
}
