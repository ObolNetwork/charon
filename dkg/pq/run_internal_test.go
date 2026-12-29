// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio/pbio"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	pb "github.com/obolnetwork/charon/dkg/dkgpb/v1"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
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

	layout := Config{Layout: "gasper-v0", LifetimeEpochs: 8, CeremonyTimeout: time.Hour}
	require.NoError(t, validateFlags(layout))

	for _, role := range []dvlayout.Role{dvlayout.RoleCore, dvlayout.RoleOrbit} {
		orbit := layout
		orbit.Layout, orbit.Role = "orbit-v0", role
		require.NoError(t, validateFlags(orbit))
	}

	bad = layout
	bad.Role = dvlayout.RoleCore
	require.Error(t, validateFlags(bad))

	bad = layout
	bad.Layout = "orbit-v0"
	require.Error(t, validateFlags(bad))

	bad = conf
	bad.Role = dvlayout.RoleCore
	require.ErrorContains(t, validateFlags(bad), "--pq-role")

	bad = layout
	bad.LifetimeEpochs = 0
	require.ErrorContains(t, validateFlags(bad), "lifetime")

	bad = layout
	bad.ClassLeaves = 3
	require.Error(t, validateFlags(bad))

	bad = layout
	bad.Layout = "dv-v1"
	require.ErrorContains(t, validateFlags(bad), "unknown leaf layout")
}

func TestResolveAnchor(t *testing.T) {
	unknown := cluster.Definition{ForkVersion: []byte{0xde, 0xad, 0x00, 0x01}}
	orbit := Config{Layout: "orbit-v0", Role: dvlayout.RoleCore}

	// Without a layout there is no anchor.
	conf, err := resolveAnchor(Config{Leaves: 16}, unknown)
	require.NoError(t, err)
	require.Zero(t, conf.AnchorEpoch)

	// An unknown fork epoch is never defaulted, not even to 0.
	_, err = resolveAnchor(orbit, unknown)
	require.ErrorContains(t, err, "give --pq-fork-epoch")

	given := orbit
	given.AnchorEpoch, given.AnchorEpochSet = 0, true
	conf, err = resolveAnchor(given, unknown)
	require.NoError(t, err)
	require.Zero(t, conf.AnchorEpoch)

	// A network that has scheduled its PQ fork gives the anchor, and a different given value is refused.
	epoch := uint64(4242)
	eth2util.AddTestNetwork(eth2util.Network{
		ChainID: 0x9a9a, Name: "pq-anchor-test", GenesisForkVersionHex: "0x9a9a0001", GenesisTimestamp: 1, PQForkEpoch: &epoch,
	})

	known := cluster.Definition{ForkVersion: []byte{0x9a, 0x9a, 0x00, 0x01}}

	conf, err = resolveAnchor(orbit, known)
	require.NoError(t, err)
	require.Equal(t, epoch, conf.AnchorEpoch)

	given.AnchorEpoch = epoch
	conf, err = resolveAnchor(given, known)
	require.NoError(t, err)
	require.Equal(t, epoch, conf.AnchorEpoch)

	given.AnchorEpoch = epoch + 1
	_, err = resolveAnchor(given, known)
	require.ErrorContains(t, err, "differs from the network's post-quantum fork epoch")
}

func TestKeyRanges(t *testing.T) {
	def := cluster.Definition{ForkVersion: []byte{0, 0, 0, 0}, Timestamp: "2020-12-02T12:00:23Z"}

	ranges, err := keyRanges(Config{Leaves: 16}, def)
	require.NoError(t, err)
	require.Equal(t, []LeafRange{{First: 0, Last: 15}}, ranges)

	// Mainnet genesis 1606824023: one day later is epoch 225.
	ranges, err = keyRanges(Config{Layout: "gasper-v0", LifetimeEpochs: 4, ClassLeaves: 1}, def)
	require.NoError(t, err)
	require.Equal(t, []LeafRange{lr(0, 255), lr(1<<24+225, 1<<24+228), lr(1<<30, 1<<30), lr(1<<30+1<<16, 1<<30+1<<16), lr(1<<30+2<<16, 1<<30+2<<16), lr(1<<30+3<<16, 1<<30+3<<16)}, ranges)

	// orbit-v0: 16 one-off leaves and no aggregate class; both roles have the epoch window and no counted attestation
	// class. The class override covers every class, PTC too; --pq-ptc-leaves then sizes PTC alone.
	for _, role := range []dvlayout.Role{dvlayout.RoleCore, dvlayout.RoleOrbit} {
		ranges, err = keyRanges(Config{Layout: "orbit-v0", Role: role, LifetimeEpochs: 4, ClassLeaves: 1}, def)
		require.NoError(t, err)
		require.Equal(t, []LeafRange{lr(0, 15), lr(1<<24+225, 1<<24+228), lr(1<<30, 1<<30), lr(1<<30+1<<16, 1<<30+1<<16), lr(1<<30+2<<16, 1<<30+2<<16)}, ranges)
	}

	ranges, err = keyRanges(Config{Layout: "orbit-v0", Role: dvlayout.RoleCore, LifetimeEpochs: 4, ClassLeaves: 1, PTCLeaves: 3}, def)
	require.NoError(t, err)
	require.Equal(t, lr(1<<30+2<<16, 1<<30+2<<16+2), ranges[len(ranges)-1])

	// The default devnet orbit-v0 key: PTC at its own size (2,048).
	ranges, err = keyRanges(Config{Layout: "orbit-v0", Role: dvlayout.RoleCore, LifetimeEpochs: dvlayout.DevnetLifetimeEpochs}, def)
	require.NoError(t, err)
	require.EqualValues(t, 16+12_600+2*1_024+2_048, dvlayout.Count(ranges))

	// The devnet lifetime of a gasper-v0 key at the default class leaves of that lifetime (1,024), and at 2^14.
	ranges, err = keyRanges(Config{Layout: "gasper-v0", LifetimeEpochs: dvlayout.DevnetLifetimeEpochs}, def)
	require.NoError(t, err)
	require.EqualValues(t, 256+12_600+4*1_024, dvlayout.Count(ranges))

	ranges, err = keyRanges(Config{Layout: "gasper-v0", LifetimeEpochs: dvlayout.DevnetLifetimeEpochs, ClassLeaves: 1 << 14}, def)
	require.NoError(t, err)
	require.EqualValues(t, 78_392, dvlayout.Count(ranges))

	// The anchor bounds the derived start.
	ranges, err = keyRanges(Config{Layout: "gasper-v0", AnchorEpoch: 1000, LifetimeEpochs: 4, ClassLeaves: 1}, def)
	require.NoError(t, err)
	require.Equal(t, LeafRange{First: 1 << 24, Last: 1<<24 + 3}, ranges[1])

	ranges, err = keyRanges(Config{Layout: "gasper-v0", StartEpoch: 7, LifetimeEpochs: 4, ClassLeaves: 1}, def)
	require.NoError(t, err)
	require.Equal(t, LeafRange{First: 1<<24 + 7, Last: 1<<24 + 10}, ranges[1])

	// A given start of 0 is epoch 0 (a PQ fork at genesis), not the definition's epoch.
	ranges, err = keyRanges(Config{Layout: "gasper-v0", LifetimeEpochs: 4, ClassLeaves: 1}, def)
	require.NoError(t, err)
	require.Greater(t, ranges[1].First, uint32(1<<24))

	ranges, err = keyRanges(Config{Layout: "gasper-v0", StartEpochSet: true, LifetimeEpochs: 4, ClassLeaves: 1}, def)
	require.NoError(t, err)
	require.Equal(t, LeafRange{First: 1 << 24, Last: 1<<24 + 3}, ranges[1])
}

func TestFrameRoundTrip(t *testing.T) {
	words := []uint64{1, 1 << 63, 0xdeadbeef}
	b := encodeFrame(7, 1<<32|5, words, false)

	// The wire format is a varint length-delimited TlxmssFrame, as charon's pbio protocols use.
	var msg pb.TlxmssFrame
	require.NoError(t, pbio.NewDelimitedReader(bytes.NewReader(b), maxFrameSize).ReadMsg(&msg))
	require.Equal(t, uint32(7), msg.GetValidator())
	require.Equal(t, uint64(1<<32|5), msg.GetTag())
	require.Len(t, msg.GetPayload(), 8*len(words))

	f, n, err := readFrame(newFrameReader(bytes.NewReader(b)))
	require.NoError(t, err)
	require.Equal(t, len(b), n)
	require.Equal(t, frame{validator: 7, tag: 1<<32 | 5, words: words}, f)

	// Empty frames, as abort frames and the done frame, have no words.
	f, _, err = readFrame(newFrameReader(bytes.NewReader(encodeFrame(0, 0, nil, true))))
	require.NoError(t, err)
	require.True(t, f.done)
	require.Empty(t, f.words)

	// A payload that is not whole words is refused.
	var buf bytes.Buffer
	require.NoError(t, pbio.NewDelimitedWriter(&buf).WriteMsg(&pb.TlxmssFrame{Payload: []byte{1, 2, 3}}))
	_, _, err = readFrame(newFrameReader(&buf))
	require.ErrorContains(t, err, "malformed frame payload")

	// Oversized frames are refused before allocating.
	huge := protowire.AppendVarint(nil, maxFrameSize+1)
	_, _, err = readFrame(newFrameReader(bytes.NewReader(append(huge, make([]byte, 16)...))))
	require.Error(t, err)
}

// signedLock returns a lock of the validators signed by all operator keys.
func signedLock(t *testing.T, def cluster.Definition, keys []*k1.PrivateKey, vals []LockValidator) Lock {
	t.Helper()

	lock, err := newLock(def, vals)
	require.NoError(t, err)

	hash, err := hashLock(lock)
	require.NoError(t, err)

	var sigs [][]byte

	for _, key := range keys {
		sig, err := k1util.Sign(key, hash[:])
		require.NoError(t, err)

		sigs = append(sigs, sig)
	}

	return setNodeSigs(lock, sigs)
}

func TestLockHash(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 1, 2, 3, 1, rand.New(rand.NewSource(1)))

	vals := []LockValidator{{
		Scheme: scheme, Threshold: 2, Operators: 3, XMSSPubKey: "0x01", VRFRoot: "0x02", VRFSlots: 16,
		Leaves: []LeafRange{{First: 0, Last: 15}}, CacheSHA256: "0x03", CacheRoot: "0x05",
	}}

	a := signedLock(t, lock.Definition, keys, vals)
	require.NoError(t, verifyLock(a))
	require.Equal(t, lockVersion, a.Version)
	require.Len(t, a.NodeSigs, 3)

	path := filepath.Join(t.TempDir(), lockFileName)
	require.NoError(t, writeLock(path, a))

	b, err := readLock(path)
	require.NoError(t, err)
	require.Equal(t, a.LockHash, b.LockHash)
	require.Equal(t, a.NodeSigs, b.NodeSigs)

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

	// The cache root is inside the signed hash: another root is another lock, and the signatures of the first do not
	// verify over it.
	vals[0].XMSSPubKey = "0x01"
	vals[0].CacheRoot = "0x06"
	d, err := newLock(lock.Definition, vals)
	require.NoError(t, err)
	require.NotEqual(t, a.LockHash, d.LockHash)

	forged := a
	forged.Validators = slices.Clone(a.Validators)
	forged.Validators[0].CacheRoot = "0x06"
	require.ErrorContains(t, verifyLock(forged), "hash mismatch")
	forged.LockHash = d.LockHash
	require.Error(t, verifyLock(forged))
}

// TestImportMode: import names the mode it expects, DKG by default; a stripped or unsigned lock, the diagnostic file
// of a failed ceremony, a dealer mode and no mode are all refused.
func TestImportMode(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 1, 2, 3, 1, rand.New(rand.NewSource(1)))

	vals := []LockValidator{{
		Scheme: scheme, Threshold: 2, Operators: 3, XMSSPubKey: "0x" + strings.Repeat("01", pqdv.PublicKeySize), VRFSlots: 0,
		Leaves: []LeafRange{{First: 0, Last: 15}}, CacheSHA256: "0x" + strings.Repeat("03", 32), CacheRoot: "0x" + strings.Repeat("05", 32),
	}}

	dir := t.TempDir()
	good := signedLock(t, lock.Definition, keys, vals)
	path := filepath.Join(dir, lockFileName)
	require.NoError(t, writeLock(path, good))

	_, err := ReadLock(path, ImportDKG)
	require.NoError(t, err)
	_, err = ReadLock(path, ImportDealer)
	require.ErrorContains(t, err, "drop --dealer")
	_, err = ReadLock(path, 0)
	require.ErrorContains(t, err, "explicit mode")
	require.Equal(t, ImportDealer, ImportModeOf(true))
	require.Equal(t, ImportDKG, ImportModeOf(false))

	// A dealer's lock: every key of origin dealer, inside the hash and the signatures. It opens only as a dealer's, and
	// its pin carries the origin to tlxmss.
	dealer, err := NewDealerLock(lock.Definition, vals, keys)
	require.NoError(t, err)
	require.Empty(t, vals[0].Origin, "the caller's validators are not changed")
	require.NotEqual(t, good.LockHash, dealer.LockHash)

	dealerPath := filepath.Join(dir, "dealer.json")
	require.NoError(t, WriteLock(dealerPath, dealer))

	_, err = ReadLock(dealerPath, ImportDKG)
	require.ErrorContains(t, err, "give --dealer")

	read, err := ReadLock(dealerPath, ImportDealer)
	require.NoError(t, err)

	pin, err := read.Validators[0].Pin()
	require.NoError(t, err)
	require.Equal(t, pqdv.OriginDealer, pin.Origin)

	pin, err = good.Validators[0].Pin()
	require.NoError(t, err)
	require.Equal(t, pqdv.OriginDKG, pin.Origin)

	// The origin can't be dropped or changed without breaking the hash.
	forged := dealer
	forged.Validators = slices.Clone(dealer.Validators)
	forged.Validators[0].Origin = ""
	require.ErrorContains(t, verifyLock(forged), "hash mismatch")

	_, err = NewDealerLock(lock.Definition, vals, keys[:2])
	require.Error(t, err)

	odd := vals[0]
	odd.Origin = "someone"
	_, err = odd.Pin()
	require.ErrorContains(t, err, "unknown key origin")

	// The same lock with its signatures stripped: its hash still matches, but it is not a completed DKG.
	stripped := good
	stripped.NodeSigs = nil
	strippedPath := filepath.Join(dir, "stripped.json")
	require.NoError(t, writeLock(strippedPath, stripped))
	_, err = ReadLock(strippedPath, ImportDKG)
	require.ErrorContains(t, err, "node signature of each operator")

	// A failed ceremony writes a diagnostic file, never a lock, whatever its unsigned lock holds.
	unsigned, err := newLock(lock.Definition, vals)
	require.NoError(t, err)
	report := filepath.Join(dir, mismatchFileName)
	require.NoError(t, writeMismatch(report, unsigned, []string{"peer"}))
	_, err = ReadLock(report, ImportDKG)
	require.Error(t, err)
}

func TestLockSignatures(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 1, 2, 3, 1, rand.New(rand.NewSource(1)))

	vals := []LockValidator{{
		Scheme: scheme, Threshold: 2, Operators: 3, XMSSPubKey: "0x01", VRFSlots: 0,
		Leaves: []LeafRange{{First: 0, Last: 15}}, CacheSHA256: "0x03", CacheRoot: "0x05",
	}}

	good := signedLock(t, lock.Definition, keys, vals)
	require.NoError(t, verifyLock(good))

	readBack := func(l Lock) error {
		path := filepath.Join(t.TempDir(), lockFileName)
		require.NoError(t, writeLock(path, l))

		_, err := readLock(path)

		return err
	}

	// A tampered signature.
	bad := good
	bad.NodeSigs = append([]string(nil), good.NodeSigs...)
	sig, err := hex.DecodeString(strings.TrimPrefix(good.NodeSigs[1], "0x"))
	require.NoError(t, err)

	sig[10] ^= 1
	bad.NodeSigs[1] = "0x" + hex.EncodeToString(sig)
	require.ErrorContains(t, readBack(bad), "PQ lock node signature")

	// A signature of another operator in the slot of operator 1.
	bad.NodeSigs = append([]string(nil), good.NodeSigs...)
	bad.NodeSigs[1] = good.NodeSigs[2]
	require.ErrorContains(t, readBack(bad), "invalid lock signature")

	// Missing signatures.
	bad.NodeSigs = good.NodeSigs[:2]
	require.ErrorContains(t, readBack(bad), "node signature of each operator")

	// A signature over another lock.
	otherVal := vals[0]
	otherVal.XMSSPubKey = "0x05"
	other := signedLock(t, lock.Definition, keys, []LockValidator{otherVal})

	bad.NodeSigs = append([]string(nil), good.NodeSigs...)
	bad.NodeSigs[0] = other.NodeSigs[0]
	require.ErrorContains(t, readBack(bad), "invalid lock signature")

	// The signatures do not change the lock hash.
	unsigned, err := newLock(lock.Definition, []LockValidator{good.Validators[0]})
	require.NoError(t, err)
	require.Equal(t, unsigned.LockHash, good.LockHash)
	require.ErrorContains(t, readBack(unsigned), "node signature of each operator")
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
	// erasure makes the ceremonies end as with TLXMSS_ERASURE: the key complete, its MPC keys not erased.
	erasure bool
}

type fakeCeremony struct {
	params  ceremonyParams
	erasure bool
	frames  int

	mu       sync.Mutex
	next     map[int]uint64
	failed   error
	sentAll  bool
	done     chan struct{}
	doneOnce sync.Once
	closed   chan struct{}
	// sent is closed when the sending goroutine returns; Close waits for it, as sendFunc is never called after Close.
	sent chan struct{}
}

func (e fakeEngine) NewCeremony(params ceremonyParams, send sendFunc) (ceremony, error) {
	if e.onNew != nil {
		e.onNew(params)
	}

	// Stage a stand-in for the unencrypted share, as tlxmss does, so the tests see it wiped.
	if err := os.WriteFile(filepath.Join(params.StagingDir, "share.bin"), []byte("secret share"), 0o600); err != nil {
		return nil, errors.Wrap(err, "write staged share")
	}

	c := &fakeCeremony{
		params:  params,
		erasure: e.erasure,
		frames:  e.frames,
		next:    make(map[int]uint64),
		done:    make(chan struct{}),
		closed:  make(chan struct{}),
		sent:    make(chan struct{}),
	}

	go func() {
		defer close(c.sent)

		for i := range e.frames {
			select {
			case <-c.closed:
				return
			default:
			}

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

		c.mu.Lock()
		c.sentAll = true
		c.mu.Unlock()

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

// check marks the ceremony done once it sent all its frames and received those of all peers.
func (c *fakeCeremony) check() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.sentAll {
		return
	}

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
		if c.erasure {
			return ceremonyResult{ErasureFailed: true}, true, nil
		}

		return ceremonyResult{PublicKey: fakePubkey(c.params.Session)}, true, nil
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

func (c *fakeCeremony) Close() {
	close(c.closed)
	<-c.sent
}

func (fakeEngine) Export(params exportParams) ([pqdv.PublicKeySize]byte, error) {
	session := filepath.Base(filepath.Dir(params.StagingDir)) // validator_<i>
	pubkey := fakePubkey(mustValidator(session) + 1)

	if _, err := os.Stat(filepath.Join(params.StagingDir, "share.bin")); err != nil {
		return pubkey, errors.Wrap(err, "no staged share")
	}

	// A keystore-shaped file: its crypto section stands in for the encrypted share, sealed with the password.
	ks, err := json.Marshal(map[string]any{"crypto": string(params.Password), "pubkey": hex.EncodeToString(pubkey[:])})
	if err != nil {
		return pubkey, errors.Wrap(err, "marshal keystore")
	}

	if err := os.WriteFile(params.Keystore, ks, 0o600); err != nil {
		return pubkey, errors.Wrap(err, "write keystore")
	}

	if err := os.WriteFile(params.Cache, []byte(session), 0o600); err != nil {
		return pubkey, errors.Wrap(err, "write cache")
	}

	return pubkey, nil
}

// Sizes models the tlxmss sizes: 4,820 bytes a leaf, no nodes, 128-chain batches.
func (fakeEngine) Sizes(ranges []dvlayout.Range, _ int) (ceremonySizes, error) {
	leaves := dvlayout.Count(ranges)

	return ceremonySizes{
		Leaves:            leaves,
		StagedTreeBytes:   4820 * leaves,
		CacheBytes:        4820 * leaves,
		ChainBatches:      (80*leaves + 127) / 128,
		CommitmentBatches: (leaves + 127) / 128,
	}, nil
}

// CleanupStaging wipes the staging dir as tlxmss does: the files go, the directory stays.
func (fakeEngine) CleanupStaging(dir string) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return errors.Wrap(err, "read staging dir")
	}

	for _, e := range entries {
		if err := zeroFile(filepath.Join(dir, e.Name())); err != nil {
			return err
		}

		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return errors.Wrap(err, "remove")
		}
	}

	return nil
}

func (fakeEngine) CheckKeystore(_ string, _ []byte, cache string) ([pqdv.PublicKeySize]byte, [32]byte, error) {
	b, err := os.ReadFile(cache)
	if err != nil {
		return [pqdv.PublicKeySize]byte{}, [32]byte{}, errors.Wrap(err, "read cache")
	}

	return fakePubkey(mustValidator(string(b)) + 1), sha256.Sum256(append([]byte("root/"), b...)), nil
}

// OpenOneOffSigner provisions a stand-in one-off record and returns a fake signer over the gasper-v0-sized region of
// a layout key (4 leaves here), whose round-1 parts XOR to rho.
func (fakeEngine) OpenOneOffSigner(_ string, _ []byte, _, records string, pin pqdv.Pin) (oneOffSigner, error) {
	if err := os.Mkdir(records, 0o700); err != nil {
		return nil, errors.Wrap(err, "provision records") // A directory that exists is refused, as tlxmss does.
	}

	if err := os.WriteFile(filepath.Join(records, "leafguard-0"), pin.PublicKey[:], 0o600); err != nil {
		return nil, errors.Wrap(err, "write record")
	}

	op, err := strconv.Atoi(filepath.Base(records)) // one_off_records/<operator>
	if err != nil {
		return nil, errors.Wrap(err, "records dir of no operator")
	}

	return &fakeOneOffSigner{pubkey: pin.PublicKey, op: op}, nil
}

type fakeOneOffSigner struct {
	pubkey [pqdv.PublicKeySize]byte
	op     int
}

func (*fakeOneOffSigner) OneOffLeaves() ([]uint32, error) { return []uint32{0, 1, 2, 3}, nil }

// Round1Share is the operator's part for the quorum; the XOR of a quorum's parts is the same rho at every operator.
func (s *fakeOneOffSigner) Round1Share(leaf uint32, quorum []int, _ [32]byte) ([pqdv.ShareSize]byte, error) {
	return fakeRound1(s.pubkey, leaf, s.op, quorum), nil
}

func fakeRound1(pubkey [pqdv.PublicKeySize]byte, leaf uint32, op int, quorum []int) [pqdv.ShareSize]byte {
	var resp [pqdv.ShareSize]byte

	sum := sha256.Sum256(fmt.Appendf(nil, "%x/%d/%d/%v", pubkey, leaf, op, quorum))
	copy(resp[:], sum[:])

	return resp
}

func (*fakeOneOffSigner) CombineRound1(_ uint32, _ []int, shares [][pqdv.ShareSize]byte) ([pqdv.ShareSize]byte, error) {
	var rho [pqdv.ShareSize]byte
	for _, share := range shares {
		for i := range rho {
			rho[i] ^= share[i]
		}
	}

	return rho, nil
}

func (s *fakeOneOffSigner) WriteOneOffRho(leaves []uint32, rhos [][pqdv.ShareSize]byte, path string) error {
	m := make(map[string]string)
	for i, leaf := range leaves {
		m[strconv.FormatUint(uint64(leaf), 10)] = fmt.Sprintf("%#x", rhos[i])
	}

	b, err := json.Marshal(map[string]map[string]string{fmt.Sprintf("%#x", s.pubkey): m})
	if err != nil {
		return errors.Wrap(err, "marshal")
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.Wrap(err, "create rho file")
	}
	defer f.Close()

	if _, err := f.Write(b); err != nil {
		return errors.Wrap(err, "write rho file")
	}

	return nil
}

func (*fakeOneOffSigner) Close() {}

// fakePubkey is the public key of the fake engine for a session.
func fakePubkey(session any) [pqdv.PublicKeySize]byte {
	var resp [pqdv.PublicKeySize]byte

	sum := sha256.Sum256(fmt.Appendf(nil, "pk%d", session))
	copy(resp[:], sum[:])

	return resp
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
		mu   sync.Mutex
		hs   []host.Host
	)

	// Connect the p2p nodes directly, as the upgrade from the relay would, so the frames don't run over (and exhaust)
	// a relay circuit.
	connect := func(h host.Host) {
		mu.Lock()
		defer mu.Unlock()

		for _, o := range hs {
			o.Peerstore().AddAddrs(h.ID(), h.Addrs(), time.Hour)
			h.Peerstore().AddAddrs(o.ID(), o.Addrs(), time.Hour)

			go func() { _ = h.Connect(ctx, peer.AddrInfo{ID: o.ID(), Addrs: o.Addrs()}) }()
		}

		hs = append(hs, h)
	}

	for i := range def.Operators {
		dir := filepath.Join(t.TempDir(), fmt.Sprintf("node%d", i))
		require.NoError(t, os.MkdirAll(dir, 0o700))

		dirs = append(dirs, dir)

		defCopy := def
		conf := Config{
			DataDir:          dir,
			StagingDir:       t.TempDir(),
			P2P:              p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Log:              log.DefaultConfig(),
			Leaves:           16,
			CeremonyTimeout:  10 * time.Minute,
			ProgressInterval: time.Second,
			ReportFile:       filepath.Join(dir, "report.json"),
			TestConfig: TestConfig{
				Def:             &defCopy,
				P2PKey:          keys[i],
				FastKDF:         true,
				engine:          eng,
				P2PNodeCallback: connect,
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
	require.Len(t, lock.NodeSigs, len(dirs), "a node signature per operator")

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
		requireStagingWiped(t, report)

		for _, val := range report.Validators {
			require.True(t, val.StagingWiped, val.StagingError)
		}

		for _, peer := range report.Peers {
			require.True(t, peer.Hybrid, "frame streams run over the hybrid transport")
			require.Contains(t, []string{"/tls/1.0.0", "p2p-circuit"}, peer.Security)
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
		require.Equal(t, []LeafRange{{First: 0, Last: 15}}, val.Leaves)
		require.Equal(t, 2, val.Threshold)
		require.Equal(t, 3, val.Operators)

		pk := fakePubkey(v + 1)
		require.Equal(t, fmt.Sprintf("%#x", pk), val.XMSSPubKey)
	}
}

// TestRunFakeEngineOneOffs runs a 2-of-3 ceremony of layout keys: after the ceremonies each operator provisions its
// one-off records, the first two operators broadcast their round-1 parts, and every operator writes the same
// one_off_rho.json and a sidecar bound to the final lock.
func TestRunFakeEngineOneOffs(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 2, 2, 3, 0, rand.New(rand.NewSource(0)))

	dirs := runCluster(t, lock.Definition, keys, fakeEngine{frames: 10}, func(_ int, conf *Config) {
		conf.Layout = dvlayout.GasperV0
		conf.AnchorEpochSet = true // Anchor epoch 0, a PQ fork at genesis.
		conf.LifetimeEpochs = 4
		conf.ClassLeaves = 1
	})
	pqLock := requireSameLocks(t, dirs, 2)

	for v, val := range pqLock.Validators {
		pubkey := fakePubkey(v + 1)
		rho := make(map[string]string)

		for _, leaf := range []uint32{0, 1, 2, 3} {
			var r [pqdv.ShareSize]byte

			for _, j := range []int{0, 1} {
				part := fakeRound1(pubkey, leaf, j, []int{0, 1})
				for i := range r {
					r[i] ^= part[i]
				}
			}

			rho[strconv.FormatUint(uint64(leaf), 10)] = fmt.Sprintf("%#x", r)
		}

		want, err := json.Marshal(map[string]map[string]string{val.XMSSPubKey: rho})
		require.NoError(t, err)

		for i, dir := range dirs {
			vdir := filepath.Join(dir, ValidatorKeysDirName, fmt.Sprintf("validator_%d", v))

			got, err := os.ReadFile(filepath.Join(vdir, OneOffRhoFile))
			require.NoError(t, err)
			require.JSONEq(t, string(want), string(got))

			records := OneOffRecords(vdir, i)
			require.FileExists(t, filepath.Join(records, "leafguard-0"))

			var sc OneOffSidecar

			b, err := os.ReadFile(filepath.Join(records, OneOffSidecarFile))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(b, &sc))
			require.Equal(t, OneOffSidecar{
				Version:     OneOffSidecarVersion,
				XMSSPubkey:  val.XMSSPubKey,
				Operator:    i,
				LockHash:    pqLock.LockHash,
				ForkVersion: fmt.Sprintf("%#x", lock.ForkVersion),
				Signed:      map[string]string{},
			}, sc)
		}
	}
}

// TestRunMismatchedParams runs operator 2 with other --pq-leaves: the sync protocol refuses it before any frame.
func TestRunMismatchedParams(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 1, 2, 3, 0, rand.New(rand.NewSource(0)))

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	relayAddr := relay.StartRelay(ctx, t)

	var (
		eg      errgroup.Group
		reports []string
		started sync.Map
	)

	eng := fakeEngine{frames: 1, onNew: func(params ceremonyParams) { started.Store(params.OperatorIdx, true) }}

	for i := range lock.Operators {
		def := lock.Definition
		dir := t.TempDir()
		reports = append(reports, filepath.Join(dir, "report.json"))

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

		if i == 2 {
			conf.Leaves = 32
		}

		eg.Go(func() error {
			err := Run(ctx, conf)
			testutil.SkipIfBindErr(t, err)
			require.Error(t, err)

			return nil
		})
	}

	require.NoError(t, eg.Wait())

	// The operators that meet the odd one fail at sync with a config error. One that meets it only after it left
	// waits for it, as for any absent peer, until the timeout.
	var refused int

	for _, path := range reports {
		var report Report

		b, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, &report))
		require.False(t, report.Success)

		if report.FailureReason == reasonConfig {
			require.Contains(t, report.Error, errMismatch)

			refused++
		}
	}

	require.GreaterOrEqual(t, refused, 2)

	started.Range(func(k, _ any) bool {
		t.Errorf("operator %v started a ceremony", k)
		return true
	})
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
		dirs    []string
	)

	for i := range lock.Operators {
		def := lock.Definition
		dir := t.TempDir()
		reports = append(reports, filepath.Join(dir, "report.json"))
		dirs = append(dirs, dir)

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
		requireStagingWiped(t, report)
		require.Len(t, report.Validators, 1)
		require.True(t, report.Validators[0].StagingWiped, "a failed ceremony reports its staging wipe")
	}

	// A failed ceremony publishes nothing a validator client could activate.
	for _, dir := range dirs {
		require.NoDirExists(t, filepath.Join(dir, ValidatorKeysDirName))
	}
}

// requireStagingWiped checks that the run reports its staging dir as wiped, and that it is gone.
func requireStagingWiped(t *testing.T, report Report) {
	t.Helper()

	require.NotNil(t, report.Staging)
	require.True(t, report.Staging.Wiped, report.Staging.Error)
	require.Empty(t, report.Staging.Error)

	_, err := os.Stat(report.Staging.Dir)
	require.True(t, os.IsNotExist(err), "staging dir removed")
}

// TestRunErasure ends the ceremonies as with TLXMSS_ERASURE: the keys are exported from RAM-backed staging and the
// report says so, and abandoned from staging that is not RAM-backed.
func TestRunErasure(t *testing.T) {
	if !ramBacked(stagingBase("")) {
		t.Skip("no RAM-backed staging")
	}

	lock, keys, _ := cluster.NewForT(t, 1, 2, 3, 0, rand.New(rand.NewSource(0)))

	dirs := runCluster(t, lock.Definition, keys, fakeEngine{frames: 10, erasure: true}, func(_ int, conf *Config) {
		conf.StagingDir = "" // The default: RAM-backed.
	})

	requireSameLocks(t, dirs, 1)

	for _, dir := range dirs {
		var report Report

		b, err := os.ReadFile(filepath.Join(dir, "report.json"))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, &report))
		require.True(t, report.Validators[0].ErasureFailed)
	}
}

func TestRunErasureOnDisk(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 1, 2, 3, 0, rand.New(rand.NewSource(0)))
	def := lock.Definition

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	relayAddr := relay.StartRelay(ctx, t)

	var (
		eg      errgroup.Group
		reports []string
	)

	for i := range lock.Operators {
		dir := t.TempDir()
		reports = append(reports, filepath.Join(dir, "report.json"))

		conf := Config{
			DataDir:          dir,
			StagingDir:       t.TempDir(), // Not RAM-backed.
			P2P:              p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Log:              log.DefaultConfig(),
			Leaves:           16,
			CeremonyTimeout:  time.Minute,
			ProgressInterval: time.Second,
			ReportFile:       reports[i],
			TestConfig:       TestConfig{Def: &def, P2PKey: keys[i], engine: fakeEngine{frames: 10, erasure: true}},
		}

		eg.Go(func() error {
			err := Run(ctx, conf)
			testutil.SkipIfBindErr(t, err)
			require.Error(t, err)

			return nil
		})
	}

	require.NoError(t, eg.Wait())

	var erasure int

	for _, path := range reports {
		var report Report

		b, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, &report))
		require.False(t, report.Success)
		requireStagingWiped(t, report)

		if report.FailureReason == reasonErasure {
			require.True(t, report.Validators[0].ErasureFailed)
			require.True(t, report.Validators[0].StagingWiped)
			require.Contains(t, report.Error, "key is abandoned")

			erasure++
		}
	}

	require.Positive(t, erasure)
}

func lr(first, last uint32) LeafRange {
	return LeafRange{First: first, Last: last}
}
