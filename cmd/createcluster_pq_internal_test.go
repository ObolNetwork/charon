// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package cmd

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
)

// TestCreateClusterDealer makes a leanXMSS cluster with a trusted dealer on a custom test network and checks each
// node's output: the v2 lock (a dealer's, signed by every node), the caches and a fresh participation mark for charon,
// and validator_keys/ for the VC, which charon's own files never contain.
func TestCreateClusterDealer(t *testing.T) {
	dir := t.TempDir()

	stdout, code, err := runCLI(t, "create", "cluster", "--dealer", "--nodes", "4", "--threshold", "3",
		"--num-validators", "2", "--insecure-keys", "--cluster-dir", dir, "--key-lifetime-epochs", "4",
		"--testnet-name", "leanxmss-create", "--testnet-fork-version", "0x9c9c0001", "--testnet-chain-id", "39996",
		"--testnet-genesis-timestamp", "1700000000", "--testnet-slot-duration", "12", "--testnet-izar-fork-epoch", "0")
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)
	require.Contains(t, stdout, "Created a leanXMSS cluster with a trusted dealer")

	node := func(i int) string { return filepath.Join(dir, "node"+strconv.Itoa(i)) }

	lock, err := pq.ReadLock(filepath.Join(node(0), "cluster-lock.json"), pq.ImportDealer)
	require.NoError(t, err)
	require.Len(t, lock.Validators, 2)
	require.True(t, cluster.IsV2(lock.Definition.Version))
	require.Equal(t, cluster.DKGAlgoDealer, lock.Definition.DKGAlgorithm)
	require.EqualValues(t, 4, lock.Definition.LifetimeEpochs)

	_, err = pq.ReadLock(filepath.Join(node(0), "cluster-lock.json"), pq.ImportDKG)
	require.ErrorContains(t, err, "give --dealer")

	for i := range 4 {
		a, err := os.ReadFile(filepath.Join(node(0), "cluster-lock.json"))
		require.NoError(t, err)

		b, err := os.ReadFile(filepath.Join(node(i), "cluster-lock.json"))
		require.NoError(t, err)
		require.Equal(t, string(a), string(b), "every operator holds the same lock")

		require.FileExists(t, filepath.Join(node(i), "charon-enr-private-key"))
		require.FileExists(t, filepath.Join(node(i), pqdv.ParticipationFile))
		require.NoError(t, pq.CheckNoSecrets(filepath.Join(node(i), pq.CachesDirName)))

		for v, val := range lock.Validators {
			require.FileExists(t, pq.CacheFile(node(i), val.XMSSPubKey))

			keystore, password := pq.KeystoreFiles(filepath.Join(node(i), pq.ValidatorKeysDirName), v)
			require.FileExists(t, keystore)
			require.FileExists(t, password)

			// The one-off record of leaf 0's proof of possession and its precomputed round 1.
			require.DirExists(t, pq.OneOffRecords(pq.OneOffDir(keystore), i))
			require.FileExists(t, filepath.Join(pq.OneOffDir(keystore), pq.OneOffRhoFile))
		}

		// charon opens each key's combiner from the lock and the cache alone.
		c, err := pq.OpenCombiner(lock.Validators[0], pq.CacheFile(node(i), lock.Validators[0].XMSSPubKey))
		require.NoError(t, err)
		c.Close()
	}
}
