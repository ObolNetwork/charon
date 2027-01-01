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

	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

func TestTlxmssDKG2of3(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 2, 2, 3, 0, rand.New(rand.NewSource(0)))
	def := V2DefinitionForT(t, lock.Definition, 2, false)

	dirs := runCluster(t, def, keys, nil, func(_ int, conf *Config) {
		conf.Threads = 2
	})

	pqLock := requireSameLocks(t, dirs, 2)
	requireKeysSign(t, dirs, pqLock, 2, [][]int{{0, 1}, {1, 2}}, []uint32{1 << 24, 1<<24 + 1})
}

// TestTlxmssDeal5of7: the library charon builds against deals a 5-of-7 key, a shape checkShape offers, and charon
// opens its combiner from the lock and the cache. The tlxmss pin before izar-integration refused the shape; tlxmss's
// own tests sign with all 21 quorums.
func TestTlxmssDeal5of7(t *testing.T) {
	cl, keys, _ := cluster.NewForT(t, 1, 5, 7, 0, rand.New(rand.NewSource(0)))
	def := V2DefinitionForT(t, cl.Definition, 2, true)

	dirs := make([]string, 7)
	for i := range dirs {
		dirs[i] = t.TempDir()
	}

	conf := Config{Log: log.DefaultConfig(), TestConfig: TestConfig{FastKDF: true}}

	lock, err := Deal(t.Context(), conf, def, dirs, keys)
	require.NoError(t, err)

	require.Len(t, lock.Validators, 1)

	val := lock.Validators[0]
	require.Equal(t, 5, val.Threshold)
	require.Equal(t, 7, val.Operators)

	c, err := OpenCombiner(val, CacheFile(dirs[0], val.XMSSPubKey))
	require.NoError(t, err)
	require.Equal(t, val.XMSSPubKey, fmt.Sprintf("%#x", c.PublicKey()))
	c.Close()
}

// TestTlxmssDKG3of4FromLock takes the operators, threshold and validators from an existing v2 lock file.
func TestTlxmssDKG3of4FromLock(t *testing.T) {
	cl, keys, _ := cluster.NewForT(t, 1, 3, 4, 0, rand.New(rand.NewSource(0)))
	def := V2DefinitionForT(t, cl.Definition, 2, false)

	lockFile := filepath.Join(t.TempDir(), "cluster-lock.json")
	require.NoError(t, writeLock(lockFile, signedLock(t, def, keys, testLockVals(1))))

	dirs := runCluster(t, def, keys, nil, func(_ int, conf *Config) {
		conf.TestConfig.Def = nil
		conf.LockFile = lockFile
		conf.Threads = 2
	})

	pqLock := requireSameLocks(t, dirs, 1)
	require.Equal(t, def.DefinitionHash, pqLock.Definition.DefinitionHash)

	requireKeysSign(t, dirs, pqLock, 3, [][]int{{0, 1, 2}, {1, 2, 3}}, []uint32{1 << 24, 1<<24 + 1})
}

// TestTlxmssDKG3of4Layout runs a ceremony of a tiny orbit-v0 key (the one-off leaves and 8 attestation epochs), checks
// the keystore against the lock and signs at two attestation leaves.
func TestTlxmssDKG3of4Layout(t *testing.T) {
	cl, keys, _ := cluster.NewForT(t, 1, 3, 4, 0, rand.New(rand.NewSource(0)))
	def := V2DefinitionForT(t, cl.Definition, 8, false)

	dirs := runCluster(t, def, keys, nil, func(_ int, conf *Config) {
		conf.BatchesInFlight = 96 // The flag default.
		conf.Threads = 2
	})

	pqLock := requireSameLocks(t, dirs, 1)
	val := pqLock.Validators[0]
	require.Equal(t, dvlayout.OrbitV0, val.Layout)
	require.Zero(t, val.AnchorEpoch)

	// The keystore names its layout and nests its cache pin.
	keystorePath, _ := KeystoreFiles(filepath.Join(dirs[0], ValidatorKeysDirName), 0)
	b, err := os.ReadFile(keystorePath)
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
	require.Equal(t, dvlayout.OrbitV0, keystore.Layout)
	require.Equal(t, strings.TrimPrefix(val.CacheSHA256, "0x"), strings.TrimPrefix(keystore.Cache.SHA256, "0x"))
	require.Equal(t, val.CacheSize, keystore.Cache.Size)
	// The lock's cache root, which each node derived from its own verified cache, is the keystore's.
	require.Len(t, keystore.Cache.HashTreeRoot, 64)
	require.Equal(t, strings.TrimPrefix(val.CacheRoot, "0x"), keystore.Cache.HashTreeRoot)

	_, want, err := KeyPlan(def)
	require.NoError(t, err)
	require.Equal(t, want, val.Leaves)
	require.Equal(t, withClasses(8, lr(0, 15), lr(1<<24, 1<<24+7)), val.Leaves)

	// Attestation leaves and the first leaf of each class: the ceremony built the class ranges.
	requireKeysSign(t, dirs, pqLock, 3, [][]int{{0, 1, 2}, {1, 2, 3}},
		[]uint32{1<<24 + 1, 1<<24 + 7, dvlayout.ProposerBase, dvlayout.PreferencesBase, dvlayout.PTCBase + 7})

	// charon opens its combiner from the lock and the cache alone; a lock whose key plan differs from the cache's
	// header (here, another lifetime) is refused at the open.
	c, err := OpenCombiner(val, CacheFile(dirs[0], val.XMSSPubKey))
	require.NoError(t, err)
	require.Equal(t, val.XMSSPubKey, fmt.Sprintf("%#x", c.PublicKey()))
	c.Close()

	other := val
	other.Leaves = []LeafRange{lr(0, 15), lr(1<<24, 1<<24+8)}
	_, err = OpenCombiner(other, CacheFile(dirs[0], val.XMSSPubKey))
	require.ErrorContains(t, err, "differ from the lock")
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
			keystore, passwordFile := KeystoreFiles(filepath.Join(dir, ValidatorKeysDirName), v)
			cache := CacheFile(dir, val.XMSSPubKey)

			password, err := os.ReadFile(passwordFile)
			require.NoError(t, err)

			s, err := openSigner(keystore, password, cache, filepath.Join(t.TempDir(), "records"), openProvision)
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
