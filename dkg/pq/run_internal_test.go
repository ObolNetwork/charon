// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/relay"
)

func TestCheckShape(t *testing.T) {
	for _, shape := range [][2]int{{3, 2}, {4, 3}, {5, 3}, {7, 4}, {6, 3}, {6, 4}} {
		require.NoError(t, checkShape(shape[0], shape[1]), "%d-of-%d", shape[1], shape[0])
	}

	err := checkShape(7, 5)
	require.ErrorContains(t, err, "does not support 5-of-7")
	require.ErrorContains(t, err, "supported thresholds for 7 operators: 4")

	err = checkShape(6, 5)
	require.ErrorContains(t, err, "does not support 5-of-6")
	require.ErrorContains(t, err, "3, 4")

	require.ErrorContains(t, checkShape(5, 4), "supported thresholds for 5 operators: 3")
	require.Error(t, checkShape(4, 1))
	require.Error(t, checkShape(32, 16))
}

func TestValidateFlags(t *testing.T) {
	conf := Config{Leaves: 16, CeremonyTimeout: time.Hour}
	require.NoError(t, validateFlags(conf))

	for _, leaves := range []uint32{0, 3, 24} {
		bad := conf
		bad.Leaves = leaves
		require.ErrorContains(t, validateFlags(bad), "power of two")
	}

	bad := conf
	bad.Validators = -1
	require.Error(t, validateFlags(bad))
}

func TestFrameRoundTrip(t *testing.T) {
	words := []uint64{1, 1 << 63, 0xdeadbeef}
	b := encodeFrame(kindTlxmss, 7, 1<<32|5, words)
	require.Len(t, b, frameHeaderLen+8*len(words))

	f, n, err := readFrame(bytes.NewReader(b))
	require.NoError(t, err)
	require.Equal(t, len(b), n)
	require.Equal(t, frame{kind: kindTlxmss, validator: 7, tag: 1<<32 | 5, words: words}, f)

	// Empty frames, as abort frames, have no words.
	f, _, err = readFrame(bytes.NewReader(encodeFrame(kindBye, 0, 0, nil)))
	require.NoError(t, err)
	require.Equal(t, kindBye, f.kind)
	require.Empty(t, f.words)

	// Oversized frames are refused before allocating.
	huge := encodeFrame(kindTlxmss, 0, 0, nil)
	huge[16] = 0xff
	huge[23] = 0xff
	_, _, err = readFrame(bytes.NewReader(huge))
	require.ErrorContains(t, err, "frame too large")
}

func TestLockHash(t *testing.T) {
	lock, _, _ := cluster.NewForT(t, 1, 2, 3, 1, rand.New(rand.NewSource(1)))

	vals := []LockValidator{{
		Scheme: scheme, Threshold: 2, Operators: 3, XMSSPubKey: "0x01", VRFRoot: "0x02", VRFSlots: 16,
		Leaves: LeafRange{First: 0, Last: 15}, CacheSHA256: "0x03",
	}}

	a, err := newLock(lock.Definition, vals)
	require.NoError(t, err)
	require.NoError(t, verifyLock(a))
	require.Equal(t, lockVersion, a.Version)

	path := filepath.Join(t.TempDir(), lockFileName)
	require.NoError(t, writeLock(path, a))

	b, err := readLock(path)
	require.NoError(t, err)
	require.Equal(t, a.LockHash, b.LockHash)

	require.Equal(t, lock.Version, b.Definition.Version)
	require.Equal(t, lock.DefinitionHash, b.Definition.DefinitionHash)
	require.NoError(t, b.Definition.VerifyHashes())

	// The normal lock loading paths refuse a PQ lock, also without verification.
	raw, err := os.ReadFile(path)
	require.NoError(t, err)

	var versions struct {
		Definition struct {
			Version string `json:"version"`
		} `json:"cluster_definition"`
	}
	require.NoError(t, json.Unmarshal(raw, &versions))
	require.Equal(t, lockVersion, versions.Definition.Version)

	var v1 cluster.Lock
	require.Error(t, json.Unmarshal(raw, &v1))

	_, err = cluster.LoadClusterLock(t.Context(), path, true, nil)
	require.Error(t, err)

	vals[0].XMSSPubKey = "0x04"
	c, err := newLock(lock.Definition, vals)
	require.NoError(t, err)
	require.NotEqual(t, a.LockHash, c.LockHash)
}

func TestRunUnsupported(t *testing.T) {
	if Supported {
		t.Skip("built with the pq tag")
	}

	require.ErrorIs(t, Run(t.Context(), Config{}), ErrUnsupported)
}

// fakeEngine runs ceremonies that send a sequence of frames to each peer and check that they arrive in order, so the
// transport is tested without the tlxmss library.
type fakeEngine struct {
	frames int
	// delay is slept after each round of frames.
	delay time.Duration
	// onNew is called when a ceremony starts.
	onNew func(ceremonyParams)
}

type fakeCeremony struct {
	params ceremonyParams
	frames int

	mu       sync.Mutex
	next     map[int]uint64
	failed   error
	done     chan struct{}
	doneOnce sync.Once
	closed   chan struct{}
}

func (e fakeEngine) NewCeremony(params ceremonyParams, send sendFunc) (ceremony, error) {
	if e.onNew != nil {
		e.onNew(params)
	}

	c := &fakeCeremony{
		params: params,
		frames: e.frames,
		next:   make(map[int]uint64),
		done:   make(chan struct{}),
		closed: make(chan struct{}),
	}

	go func() {
		for i := range e.frames {
			for peer := range params.Operators {
				if peer == params.OperatorIdx {
					continue
				}

				tag := uint64(params.Session)<<32 | uint64(i)
				if !send(peer, tag, []uint64{uint64(params.Session), uint64(params.OperatorIdx), uint64(i)}) {
					c.fail(errors.New("peer gone on send"))
					return
				}
			}

			time.Sleep(e.delay)

			if i%16 == 0 {
				time.Sleep(time.Duration(rand.Intn(3)) * time.Millisecond)
			}
		}

		c.check()
	}()

	return c, nil
}

func (c *fakeCeremony) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.failed == nil {
		c.failed = err
	}
}

func (c *fakeCeremony) check() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for peer := range c.params.Operators {
		if peer != c.params.OperatorIdx && c.next[peer] != uint64(c.frames) {
			return
		}
	}

	c.doneOnce.Do(func() { close(c.done) })
}

func (c *fakeCeremony) Deliver(peer int, tag uint64, words []uint64) error {
	c.mu.Lock()
	want := c.next[peer]

	if tag != uint64(c.params.Session)<<32|want || len(words) != 3 || words[0] != uint64(c.params.Session) ||
		words[1] != uint64(peer) || words[2] != want {
		c.mu.Unlock()
		c.fail(errors.New("frame out of order", z.Int("peer", peer), z.U64("tag", tag)))

		return nil
	}

	c.next[peer]++
	c.mu.Unlock()

	c.check()

	return nil
}

func (c *fakeCeremony) PeerGone(int) error {
	c.fail(errors.New("operator aborts"))
	return nil
}

func (c *fakeCeremony) Wait(timeout time.Duration) (ceremonyResult, bool, error) {
	select {
	case <-c.done:
	case <-time.After(timeout):
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.failed != nil {
		return ceremonyResult{}, false, c.failed
	}

	select {
	case <-c.done:
		return ceremonyResult{PublicKey: sha256.Sum256(fmt.Appendf(nil, "pk%d", c.params.Session))}, true, nil
	default:
		return ceremonyResult{}, false, nil
	}
}

func (c *fakeCeremony) Stats() (ceremonyStats, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var got uint64
	for _, n := range c.next {
		got += n
	}

	return ceremonyStats{BatchesDone: got, BatchesTotal: uint64(c.frames * (c.params.Operators - 1)), Rounds: 1}, nil
}

func (c *fakeCeremony) Close() {}

func (fakeEngine) Export(params exportParams) ([32]byte, error) {
	session := filepath.Base(filepath.Dir(params.Dir)) // validator_<i>
	pubkey := sha256.Sum256(fmt.Appendf(nil, "pk%d", mustValidator(session)+1))

	if err := os.WriteFile(params.Keystore, []byte(params.Password), 0o600); err != nil {
		return pubkey, errors.Wrap(err, "write keystore")
	}

	if err := os.WriteFile(params.Cache, []byte(session), 0o600); err != nil {
		return pubkey, errors.Wrap(err, "write cache")
	}

	return pubkey, nil
}

func (fakeEngine) CheckKeystore(_, _, cache string) ([32]byte, error) {
	b, err := os.ReadFile(cache)
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "read cache")
	}

	return sha256.Sum256(fmt.Appendf(nil, "pk%d", mustValidator(string(b))+1)), nil
}

func mustValidator(name string) int {
	var v int
	if _, err := fmt.Sscanf(name, "validator_%d", &v); err != nil {
		panic(err)
	}

	return v
}

// runCluster runs the PQ DKG of all operators of the definition over libp2p on localhost and returns their data dirs.
func runCluster(t *testing.T, def cluster.Definition, keys []*k1.PrivateKey, eng engine, mutate func(i int, conf *Config)) []string {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	relayAddr := relay.StartRelay(ctx, t)

	var (
		eg   errgroup.Group
		dirs []string
	)

	for i := range def.Operators {
		dir := filepath.Join(t.TempDir(), fmt.Sprintf("node%d", i))
		require.NoError(t, os.MkdirAll(dir, 0o700))

		dirs = append(dirs, dir)

		defCopy := def
		conf := Config{
			DataDir:          dir,
			P2P:              p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Log:              log.DefaultConfig(),
			Leaves:           16,
			CeremonyTimeout:  10 * time.Minute,
			ProgressInterval: time.Second,
			ReportFile:       filepath.Join(dir, "report.json"),
			TestConfig: TestConfig{
				Def:     &defCopy,
				P2PKey:  keys[i],
				FastKDF: true,
				engine:  eng,
			},
		}

		if mutate != nil {
			mutate(i, &conf)
		}

		eg.Go(func() error {
			err := Run(log.WithCtx(ctx, z.Int("peer_index", i)), conf)
			if err != nil {
				cancel()
			}

			return err
		})
	}

	err := eg.Wait()
	testutil.SkipIfBindErr(t, err)
	require.NoError(t, err)

	return dirs
}

// requireSameLocks checks that all operators wrote the same lock and returns it.
func requireSameLocks(t *testing.T, dirs []string, validators int) Lock {
	t.Helper()

	first, err := os.ReadFile(filepath.Join(dirs[0], pqDirName, lockFileName))
	require.NoError(t, err)

	for _, dir := range dirs[1:] {
		b, err := os.ReadFile(filepath.Join(dir, pqDirName, lockFileName))
		require.NoError(t, err)
		require.Equal(t, string(first), string(b), "locks differ")
	}

	lock, err := readLock(filepath.Join(dirs[0], pqDirName, lockFileName))
	require.NoError(t, err)
	require.Len(t, lock.Validators, validators)

	for i, dir := range dirs {
		var report Report

		b, err := os.ReadFile(filepath.Join(dir, "report.json"))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, &report))
		require.True(t, report.Success, report.Error)
		require.Equal(t, i, report.OperatorIndex)
		require.Equal(t, lock.LockHash, report.LockHash)
		require.Len(t, report.Validators, validators)
		require.Len(t, report.Peers, len(dirs)-1)

		for _, peer := range report.Peers {
			require.NotEmpty(t, peer.RTTMillis)
			require.NotZero(t, peer.SentBytes)
			require.NotZero(t, peer.ReceivedBytes)
			require.Contains(t, []string{"direct", "relay"}, peer.Connection)
		}

		for v := range validators {
			_, err := os.Stat(filepath.Join(dir, pqDirName, fmt.Sprintf("validator_%d", v), "share"))
			require.True(t, os.IsNotExist(err), "the unencrypted share is removed")
		}
	}

	return lock
}

func TestRunFakeEngine(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 3, 2, 3, 0, rand.New(rand.NewSource(0)))

	dirs := runCluster(t, lock.Definition, keys, fakeEngine{frames: 500}, nil)
	pqLock := requireSameLocks(t, dirs, 3)

	for v, val := range pqLock.Validators {
		require.Equal(t, scheme, val.Scheme)
		require.Equal(t, LeafRange{First: 0, Last: 15}, val.Leaves)
		require.Equal(t, 2, val.Threshold)
		require.Equal(t, 3, val.Operators)

		pk := sha256.Sum256(fmt.Appendf(nil, "pk%d", v+1))
		require.Equal(t, fmt.Sprintf("%#x", pk), val.XMSSPubKey)
	}
}

func TestRunMismatchedParams(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 1, 2, 3, 0, rand.New(rand.NewSource(0)))

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	relayAddr := relay.StartRelay(ctx, t)

	var eg errgroup.Group

	for i := range lock.Operators {
		def := lock.Definition
		conf := Config{
			DataDir:          t.TempDir(),
			P2P:              p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Log:              log.DefaultConfig(),
			Leaves:           16,
			CeremonyTimeout:  time.Minute,
			ProgressInterval: time.Second,
			TestConfig:       TestConfig{Def: &def, P2PKey: keys[i], engine: fakeEngine{frames: 1}},
		}

		if i == 2 {
			conf.Leaves = 32
		}

		eg.Go(func() error {
			err := Run(ctx, conf)
			if err != nil {
				cancel()
			}

			return err
		})
	}

	err := eg.Wait()
	testutil.SkipIfBindErr(t, err)
	require.Error(t, err)
}

// TestRunPeerGone stops operator 2 mid-ceremony: its stream resets and the others fail with peer_gone.
func TestRunPeerGone(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 1, 2, 3, 0, rand.New(rand.NewSource(0)))

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	relayAddr := relay.StartRelay(ctx, t)

	ctx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()

	eng := fakeEngine{frames: 1 << 20, delay: time.Millisecond, onNew: func(params ceremonyParams) {
		if params.OperatorIdx == 2 {
			time.AfterFunc(500*time.Millisecond, cancel2)
		}
	}}

	var (
		eg      errgroup.Group
		reports []string
	)

	for i := range lock.Operators {
		def := lock.Definition
		dir := t.TempDir()
		reports = append(reports, filepath.Join(dir, "report.json"))

		nodeCtx := ctx
		if i == 2 {
			nodeCtx = ctx2
		}

		conf := Config{
			DataDir:          dir,
			P2P:              p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Log:              log.DefaultConfig(),
			Leaves:           16,
			CeremonyTimeout:  time.Minute,
			ProgressInterval: time.Second,
			ReportFile:       reports[i],
			TestConfig:       TestConfig{Def: &def, P2PKey: keys[i], engine: eng},
		}

		eg.Go(func() error {
			err := Run(nodeCtx, conf)
			require.Error(t, err)

			return nil
		})
	}

	require.NoError(t, eg.Wait())

	for i := range 2 {
		var report Report

		b, err := os.ReadFile(reports[i])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, &report))
		require.False(t, report.Success)
		require.Equal(t, reasonPeerGone, report.FailureReason, report.Error)
		require.Contains(t, report.Error, "peer disconnected")
	}
}
