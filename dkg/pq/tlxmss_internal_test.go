// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package pq

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

func TestTlxmssDKG2of3(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 2, 2, 3, 0, rand.New(rand.NewSource(0)))

	dirs := runCluster(t, lock.Definition, keys, nil, func(_ int, conf *Config) {
		conf.VRFSlots = 16
		conf.Threads = 2
	})

	pqLock := requireSameLocks(t, dirs, 2)
	for _, val := range pqLock.Validators {
		root, err := hex.DecodeString(strings.TrimPrefix(val.VRFRoot, "0x"))
		require.NoError(t, err)
		require.Len(t, root, vrfRootSize)
	}

	requireKeysSign(t, dirs, pqLock, 2, [][]int{{0, 1}, {1, 2}}, []uint32{0, 1})
}

// TestTlxmssDKG3of4FromLock runs from an existing cluster lock file, with one validator less than the lock has.
func TestTlxmssDKG3of4FromLock(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 2, 3, 4, 0, rand.New(rand.NewSource(0)))

	b, err := json.Marshal(lock)
	require.NoError(t, err)

	lockFile := filepath.Join(t.TempDir(), "cluster-lock.json")
	require.NoError(t, os.WriteFile(lockFile, b, 0o644))

	dirs := runCluster(t, lock.Definition, keys, nil, func(_ int, conf *Config) {
		conf.TestConfig.Def = nil
		conf.LockFile = lockFile
		conf.Validators = 1
		conf.Threads = 2
	})

	pqLock := requireSameLocks(t, dirs, 1)
	require.Equal(t, lock.DefinitionHash, pqLock.Definition.DefinitionHash)

	requireKeysSign(t, dirs, pqLock, 3, [][]int{{0, 1, 2}, {1, 2, 3}}, []uint32{0, 1})
}

// TestTlxmssDKG3of4Layout runs a ceremony of a tiny gasper-v0 key: the one-off leaves, 8 attestation epochs and one
// leaf per rare-duty class, and signs at an attestation leaf and a rare leaf.
func TestTlxmssDKG3of4Layout(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 1, 3, 4, 0, rand.New(rand.NewSource(0)))

	dirs := runCluster(t, lock.Definition, keys, nil, func(_ int, conf *Config) {
		conf.Layout = dvlayout.GasperV0
		conf.AnchorEpoch, conf.AnchorEpochSet = 100, true
		conf.StartEpoch = 102
		conf.LifetimeEpochs = 8
		conf.ClassLeaves = 1
		conf.BatchesInFlight = 96 // The flag default.
		conf.Threads = 2
	})

	pqLock := requireSameLocks(t, dirs, 1)
	val := pqLock.Validators[0]
	require.Equal(t, dvlayout.GasperV0, val.Layout)
	require.EqualValues(t, 100, val.AnchorEpoch)

	// The keystore names its layout and nests its cache pin.
	b, err := os.ReadFile(filepath.Join(dirs[0], ValidatorKeysDirName, "validator_0", keystoreName))
	require.NoError(t, err)

	var keystore struct {
		Layout string `json:"layout"`
		Cache  struct {
			SHA256       string `json:"sha256"`
			Size         uint64 `json:"size"`
			HashTreeRoot string `json:"hash_tree_root"`
		} `json:"cache"`
	}
	require.NoError(t, json.Unmarshal(b, &keystore))
	require.Equal(t, dvlayout.GasperV0, keystore.Layout)
	require.Equal(t, strings.TrimPrefix(val.CacheSHA256, "0x"), strings.TrimPrefix(keystore.Cache.SHA256, "0x"))
	require.NotZero(t, keystore.Cache.Size)
	// The lock's cache root, which each node derived from its own verified cache, is the keystore's.
	require.Len(t, keystore.Cache.HashTreeRoot, 64)
	require.Equal(t, strings.TrimPrefix(val.CacheRoot, "0x"), keystore.Cache.HashTreeRoot)

	layout, err := dvlayout.NewGasperV0(100, 8).WithClassLeaves(1)
	require.NoError(t, err)

	want, err := layout.KeyRanges(102, 8)
	require.NoError(t, err)
	require.Equal(t, want, val.Leaves)

	att, err := layout.AttestationLeaf(109)
	require.NoError(t, err)

	rare, err := layout.RareLeaf(dvlayout.ClassAggregate, 0)
	require.NoError(t, err)

	requireKeysSign(t, dirs, pqLock, 3, [][]int{{0, 1, 2}, {1, 2, 3}}, []uint32{att, rare})
	requireOneOffFiles(t, dirs, pqLock)
}

// requireOneOffFiles checks the one-off files of the ceremony, as a trusted dealer writes them: each operator's
// provisioned records with a sidecar bound to the lock and its chain, and the same one_off_rho.json at every operator,
// with which a quorum signs at the proof-of-possession leaf from those records with round 2 alone.
func requireOneOffFiles(t *testing.T, dirs []string, lock Lock) {
	t.Helper()

	for v, val := range lock.Validators {
		pin, err := val.Pin()
		require.NoError(t, err)

		var (
			rhoFile []byte
			signers = make([]*pqdv.Signer, len(dirs))
		)

		for i, dir := range dirs {
			vdir := filepath.Join(dir, ValidatorKeysDirName, fmt.Sprintf("validator_%d", v))
			cache := filepath.Join(dir, pqDirName, fmt.Sprintf("validator_%d", v), cacheName)
			records := OneOffRecords(vdir, i)

			require.FileExists(t, filepath.Join(records, "leafguard-0"))

			var sc OneOffSidecar

			b, err := os.ReadFile(filepath.Join(records, OneOffSidecarFile))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(b, &sc))
			require.Equal(t, NewOneOffSidecar(lock, val, i), sc)

			b, err = os.ReadFile(filepath.Join(vdir, OneOffRhoFile))
			require.NoError(t, err)

			if i == 0 {
				rhoFile = b
			}

			require.Equal(t, string(rhoFile), string(b), "every operator writes the same rho")

			password, err := os.ReadFile(filepath.Join(vdir, passwordName))
			require.NoError(t, err)

			s, err := pqdv.OpenSigner(filepath.Join(vdir, keystoreName), password, cache, records, pqdv.OpenResume, pin)
			require.NoError(t, err)

			defer s.Close()

			signers[i] = s
		}

		var rhos map[string]map[string]string
		require.NoError(t, json.Unmarshal(rhoFile, &rhos))

		leaves := rhos[val.XMSSPubKey]
		require.Len(t, leaves, 256, "the gasper-v0 one-off region")

		rhoBytes, err := hex.DecodeString(strings.TrimPrefix(leaves["0"], "0x"))
		require.NoError(t, err)

		var (
			rho    = [pqdv.ShareSize]byte(rhoBytes)
			quorum = []int{1, 2, 3}
			msg    = pqdv.PadRoot([32]byte{0x0f, byte(v)})
			shares [][]byte
		)

		for _, j := range quorum {
			share, err := signers[j].Round2Shares(0, msg, quorum, rho)
			require.NoError(t, err)

			shares = append(shares, share)
		}

		sig, err := signers[1].CombineRound2(0, msg, quorum, rho, shares)
		require.NoError(t, err)
		require.True(t, pqdv.Verify(pin.PublicKey, msg, sig[:]))
	}
}

// requireKeysSign loads every operator's keystore of each validator and signs one message per quorum at its own leaf.
func requireKeysSign(t *testing.T, dirs []string, lock Lock, threshold int, quorums [][]int, leaves []uint32) {
	t.Helper()

	for v, val := range lock.Validators {
		require.Equal(t, threshold, val.Threshold)
		require.Equal(t, len(dirs), val.Operators)

		pkBytes, err := hex.DecodeString(strings.TrimPrefix(val.XMSSPubKey, "0x"))
		require.NoError(t, err)

		require.Len(t, pkBytes, pqdv.PublicKeySize)

		var pubkey [pqdv.PublicKeySize]byte

		copy(pubkey[:], pkBytes)

		signers := make([]*signer, len(dirs))

		for i, dir := range dirs {
			vdir := filepath.Join(dir, ValidatorKeysDirName, fmt.Sprintf("validator_%d", v))
			cache := filepath.Join(dir, pqDirName, fmt.Sprintf("validator_%d", v), cacheName)

			password, err := os.ReadFile(filepath.Join(vdir, passwordName))
			require.NoError(t, err)

			s, err := openSigner(filepath.Join(vdir, keystoreName), password, cache, filepath.Join(t.TempDir(), "records"), openProvision)
			require.NoError(t, err)

			defer s.Close()

			require.Equal(t, pubkey, s.PublicKey)
			require.Equal(t, i, s.ID)
			require.Equal(t, threshold, s.Threshold)
			require.EqualValues(t, dvlayout.Count(val.Leaves), s.Leaves)

			signers[i] = s
		}

		for k, quorum := range quorums {
			msg := pqdv.PadRoot([32]byte{byte(v), byte(k), 0xaa})
			sig := sign(t, signers, leaves[k], msg, quorum)

			require.Len(t, sig, pqdv.SignatureSize)
			require.True(t, verify(pubkey, msg, sig[:]))
			require.False(t, verify(pubkey, [pqdv.RootSize]byte{}, sig[:]))
		}
	}
}

// sign runs the two signing rounds of the tlxmss C ABI for one quorum.
func sign(t *testing.T, signers []*signer, leaf uint32, root [pqdv.RootSize]byte, quorum []int) [signatureSize]byte {
	t.Helper()

	var context [32]byte

	round1 := make([][pqdv.ShareSize]byte, len(quorum))

	for i, j := range quorum {
		share, err := signers[j].Round1Share(leaf, quorum, context)
		require.NoError(t, err)

		round1[i] = share
	}

	rho, err := signers[quorum[0]].CombineRound1(leaf, quorum, round1)
	require.NoError(t, err)

	round2 := make([][]byte, len(quorum))

	for i, j := range quorum {
		share, err := signers[j].Round2Shares(leaf, root, quorum, rho)
		require.NoError(t, err)

		round2[i] = share
	}

	sig, err := signers[quorum[0]].CombineRound2(leaf, root, quorum, rho, round2)
	require.NoError(t, err)

	return sig
}
