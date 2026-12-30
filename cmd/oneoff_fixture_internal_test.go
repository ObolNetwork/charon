// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// oneOffFixture is a 3-of-4 cluster of n leanXMSS keys laid out as charon dkg writes it at each operator,
// <root>/op<i>/{cluster-lock.json,caches/<0xkey>.ssz,validator_keys/keystore-<v>.{json,txt}}, with the v1 BLS lock of
// the cluster's validators at <root>/bls-cluster-lock.json for charon create registration to pair with.
type oneOffFixture struct {
	root    string
	n       int
	keys    []string // leanXMSS public keys, in lock order.
	bls     []string // BLS public keys of the v1 lock, in lock order.
	blsLock string
	dealer  bool
}

// newOneOffV1 returns the v1 BLS lock of a 3-of-4 cluster of n validators and its operator keys, and writes the lock
// into root: its BLS keys and its path.
func newOneOffV1(t *testing.T, root string, n int) (cluster.Lock, []*k1.PrivateKey, []string, string) {
	t.Helper()

	// The BLS lock is on the leanXMSS lock's test network: registration pairs only locks of one network.
	fork := pq.TestNetworkForT(t, 0)
	v1, keys, _ := cluster.NewForT(t, n, 3, 4, 7, rand.New(rand.NewSource(7)), func(d *cluster.Definition) { d.ForkVersion = fork })

	b, err := json.Marshal(v1)
	require.NoError(t, err)

	path := filepath.Join(root, "bls-cluster-lock.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))

	var bls []string
	for _, v := range v1.Validators {
		bls = append(bls, hx(v.PubKey))
	}

	return v1, keys, bls, path
}

// newFakeBatch is a key ceremony's v2 lock of n fake keys, for the fake one-off backend: the keystores hold only the
// public key and the operator index, the caches are stand-ins, and the shares have no one-off records yet.
func newFakeBatch(t *testing.T, n int) oneOffFixture {
	t.Helper()

	f := oneOffFixture{root: t.TempDir(), n: n}

	v1, keys, bls, blsLock := newOneOffV1(t, f.root, n)
	f.bls, f.blsLock = bls, blsLock

	def := pq.V2DefinitionForT(t, v1.Definition, 4, false)

	var vals []pq.LockValidator

	for v := range n {
		key := "0x" + strings.Repeat(fmt.Sprintf("%02x", 0xa0+v), pqdv.PublicKeySize)
		f.keys = append(f.keys, key)

		vals = append(vals, pq.LockValidator{
			XMSSPubKey:  key,
			VRFRoot:     "0x" + strings.Repeat("5"+strconv.Itoa(v), pqreg.VRFRootSize),
			CacheSHA256: "0x" + strings.Repeat("01", 32),
			CacheRoot:   "0x" + strings.Repeat("02", 32),
			CacheSize:   5,
		})
	}

	lock := pq.NewLockForT(t, def, keys, vals)

	for op := range 4 {
		require.NoError(t, os.MkdirAll(filepath.Join(f.dataDir(op), pq.ValidatorKeysDirName), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Join(f.dataDir(op), pq.CachesDirName), 0o700))
		pq.WriteLockForT(t, f.lockPath(op), lock)

		for v := range n {
			ks, err := json.Marshal(map[string]any{"pubkey": strings.TrimPrefix(f.keys[v], "0x"), "index": op})
			require.NoError(t, err)

			keystore, password := pq.KeystoreFiles(filepath.Join(f.dataDir(op), pq.ValidatorKeysDirName), v)
			require.NoError(t, os.WriteFile(keystore, ks, 0o600))
			require.NoError(t, os.WriteFile(password, []byte("pass\n"), 0o600))
			require.NoError(t, os.WriteFile(f.cache(op, v), []byte("cache"), 0o600))
		}
	}

	return f
}

func (f oneOffFixture) dataDir(op int) string { return filepath.Join(f.root, "op"+strconv.Itoa(op)) }

func (f oneOffFixture) lockPath(op int) string {
	return filepath.Join(f.dataDir(op), "cluster-lock.json")
}

func (f oneOffFixture) keystore(op, v int) string {
	keystore, _ := pq.KeystoreFiles(filepath.Join(f.dataDir(op), pq.ValidatorKeysDirName), v)
	return keystore
}

// keystores returns the keystores of operator op for every validator.
func (f oneOffFixture) keystores(op int) string {
	var out []string
	for v := range f.n {
		out = append(out, f.keystore(op, v))
	}

	return strings.Join(out, ",")
}

func (f oneOffFixture) cache(op, v int) string { return pq.CacheFile(f.dataDir(op), f.keys[v]) }

// records is the one-off records directory of operator op's share of validator v.
func (f oneOffFixture) records(op, v int) string {
	return pq.OneOffRecords(pq.OneOffDir(f.keystore(op, v)), op)
}

// rhoFile writes a --rho-file with a value for leaf 0 of every validator (the fake combiner accepts any).
func (f oneOffFixture) rhoFile(t *testing.T) string {
	t.Helper()

	rhos := make(map[string]map[string]string)
	for _, k := range f.keys {
		rhos[k] = map[string]string{strconv.Itoa(int(dvlayout.PoPLeaf)): "0x" + strings.Repeat("33", pqdv.ShareSize)}
	}

	b, err := json.Marshal(rhos)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "one_off_rho.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))

	return path
}

// lockArgs are the lock flags of operator op.
func (f oneOffFixture) lockArgs(op int) []string {
	args := []string{"--json", "--lock-file", f.lockPath(op)}
	if f.dealer {
		args = append(args, "--dealer")
	}

	return args
}

// regArgs are the flags of operator 0's charon create registration.
func (f oneOffFixture) regArgs(extra ...string) []string {
	args := append([]string{"create", "registration"}, f.lockArgs(0)...)
	args = append(args, "--bls-lock-file", f.blsLock)

	return append(args, extra...)
}

// subArgs are the flags of operator op's charon create registration sign, combine or fetch.
func (f oneOffFixture) subArgs(op int, cmd string, extra ...string) []string {
	args := append([]string{"create", "registration", cmd}, f.lockArgs(op)...)
	return append(args, extra...)
}

// config is operator op's charon create registration of every validator with its own shares.
func (f oneOffFixture) config(t *testing.T, op int) pqDepositConfig {
	t.Helper()

	return pqDepositConfig{
		LockFile:    f.lockPath(op),
		Keystores:   strings.Split(f.keystores(op), ","),
		BLSLockFile: f.blsLock,
		Dealer:      f.dealer,
		OutputDir:   t.TempDir(),
		PartialsDir: t.TempDir(),
		now:         func() time.Time { return time.Unix(1_765_000_000, 0) },
	}
}

func (f oneOffFixture) lock(t *testing.T) oneOffLock {
	t.Helper()

	lock, err := loadOneOffLock(f.config(t, 0))
	require.NoError(t, err)

	return lock
}

// requestOf builds the registration request of the lock's validators, as charon create registration --prepare does.
func (f oneOffFixture) requestOf(t *testing.T, cfg pqDepositConfig, lock oneOffLock, idxs []int) (oneOffRequest, error) {
	t.Helper()

	cfg.blsByIdx = make(map[int]string)
	for _, i := range idxs {
		cfg.blsByIdx[i] = f.bls[i]
	}

	return oneOffRequestFromFlags(cfg, lock, idxs)
}
