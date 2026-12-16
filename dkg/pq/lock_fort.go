// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"testing"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/cluster"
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

// WriteLockForT writes a lock as the ceremony does.
func WriteLockForT(t *testing.T, path string, lock Lock) {
	t.Helper()

	require.NoError(t, writeLock(path, lock))
}
