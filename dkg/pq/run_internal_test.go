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
	for _, shape := range [][2]int{{3, 2}, {4, 3}, {6, 4}, {7, 5}} {
		require.NoError(t, checkShape(shape[0], shape[1]), "%d-of-%d", shape[1], shape[0])
	}

	// Shapes the library accepts but charon doesn't offer.
	for _, shape := range [][2]int{{5, 3}, {7, 4}, {6, 3}} {
		require.Error(t, checkShape(shape[0], shape[1]), "%d-of-%d", shape[1], shape[0])
	}

	err := checkShape(7, 6)
	require.ErrorContains(t, err, "does not support 6-of-7")
	require.ErrorContains(t, err, "supported thresholds for 7 operators: 5")

	require.ErrorContains(t, checkShape(5, 4), "supported thresholds for 5 operators: none")
	require.Error(t, checkShape(4, 1))
	require.Error(t, checkShape(32, 16))
}

func TestValidateFlags(t *testing.T) {
	conf := Config{CeremonyTimeout: time.Hour}
	require.NoError(t, validateFlags(conf))

	bad := conf
	bad.Threads = -1
	require.Error(t, validateFlags(bad))

	bad = conf
	bad.CeremonyTimeout = 0
	require.ErrorContains(t, validateFlags(bad), "--timeout")
}

// TestKeyPlan: a v2 definition's keys hold the one-off leaves and an attestation window of the lifetime, from the
// later of the network's Izar fork epoch and the definition's epoch; there is nothing to override.
func TestKeyPlan(t *testing.T) {
	lock, _, _ := cluster.NewForT(t, 1, 2, 3, 0, rand.New(rand.NewSource(0)))
	def := V2DefinitionForT(t, lock.Definition, 4, false)

	layout, ranges, err := KeyPlan(def)
	require.NoError(t, err)
	require.Equal(t, dvlayout.OrbitV0, layout.Name)
	require.Zero(t, layout.AnchorEpoch)
	require.Equal(t, withClasses(4, lr(0, 15), lr(1<<24, 1<<24+3)), ranges)

	// A day after genesis is epoch 225: the window starts there.
	later := def
	later.Timestamp = testGenesis.Add(24 * time.Hour).Format(time.RFC3339)
	_, ranges, err = KeyPlan(later)
	require.NoError(t, err)
	require.Equal(t, lr(1<<24+225, 1<<24+228), ranges[1])

	// Izar later than the definition, or not scheduled yet (a migration at Heze): the window starts at leaf A, the same
	// ranges whatever the epoch turns out to be.
	future := later
	future.ForkVersion = TestNetworkForT(t, 1000)
	layout, ranges, err = KeyPlan(future)
	require.NoError(t, err)
	require.Equal(t, lr(1<<24, 1<<24+3), ranges[1])
	require.EqualValues(t, 1000, layout.AnchorEpoch)

	// A pre-defined network that hasn't scheduled Izar (mainnet today): the definition epoch stands in as the anchor,
	// so the window starts at leaf A, as above.
	unscheduled := later
	unscheduled.ForkVersion = mustForkVersion(t, eth2util.Mainnet.GenesisForkVersionHex)
	unscheduled.Timestamp = time.Unix(eth2util.Mainnet.GenesisTimestamp, 0).Add(24 * time.Hour).Format(time.RFC3339)
	_, ok := NetworkAnchor(unscheduled.ForkVersion)
	require.False(t, ok)

	layout, unscheduledRanges, err := KeyPlan(unscheduled)
	require.NoError(t, err)
	require.Equal(t, ranges[:2], unscheduledRanges[:2])
	// A pre-defined network's keys get the mainnet-class counted classes; the test networks are devnets.
	require.Equal(t, dvlayout.ProfileMainnet, layout.Profile)
	require.Equal(t, dvlayout.ClassRanges(4, dvlayout.ProfileMainnet, true), unscheduledRanges[2:])
	require.EqualValues(t, 225, layout.AnchorEpoch)

	// The VRF trees cover twice the lifetime from the definition epoch, from slot 0, whatever the network knows.
	vrfSlots, err := VRFSlots(def)
	require.NoError(t, err)
	require.EqualValues(t, 2*4*32, vrfSlots)

	vrfSlots, err = VRFSlots(later)
	require.NoError(t, err)
	require.EqualValues(t, (225+2*4)*32, vrfSlots)

	vrfFuture, err := VRFSlots(future)
	require.NoError(t, err)
	require.Equal(t, vrfSlots, vrfFuture)

	// Only v2 definitions have a key plan.
	_, _, err = KeyPlan(lock.Definition)
	require.ErrorContains(t, err, "not a v2")
}

var registerNoIzar sync.Once

// testNetworkNoIzarForT returns the fork version of a test network that hasn't scheduled Izar.
func testNetworkNoIzarForT(t *testing.T) []byte {
	t.Helper()

	fork := []byte{0x9b, 0x9c, 0xff, 0xff}

	registerNoIzar.Do(func() {
		eth2util.AddTestNetwork(eth2util.Network{
			ChainID: 0x1b9cffff, Name: "leanxmss-test-no-izar", GenesisForkVersionHex: fmt.Sprintf("%#x", fork),
			GenesisTimestamp: testGenesis.Unix(), SlotDuration: 12,
		})
	})

	return fork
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

// testLockVals returns a lock validator with well-formed public data.
func testLockVals(b byte) []LockValidator {
	return []LockValidator{{
		XMSSPubKey:  "0x" + strings.Repeat(fmt.Sprintf("%02x", b), pqdv.PublicKeySize),
		VRFRoot:     "0x" + strings.Repeat("07", vrfRootSize),
		CacheSHA256: "0x" + strings.Repeat("03", 32),
		CacheRoot:   "0x" + strings.Repeat("05", 32),
		CacheSize:   4242,
	}}
}

func TestLockHash(t *testing.T) {
	cl, keys, _ := cluster.NewForT(t, 1, 2, 3, 1, rand.New(rand.NewSource(1)))
	def := V2DefinitionForT(t, cl.Definition, 4, false)

	a := signedLock(t, def, keys, testLockVals(1))
	require.NoError(t, verifyLock(a))
	require.Equal(t, cluster.VersionV2, a.Cluster.Version)
	require.Len(t, a.Cluster.NodeSignatures, 3)

	path := filepath.Join(t.TempDir(), lockFileName)
	require.NoError(t, writeLock(path, a))

	b, err := readLock(path)
	require.NoError(t, err)
	require.Equal(t, a.LockHash, b.LockHash)
	require.Equal(t, a.Cluster.NodeSignatures, b.Cluster.NodeSignatures)
	require.Equal(t, withClasses(4, lr(0, 15), lr(1<<24, 1<<24+3)), b.Validators[0].Leaves)
	require.EqualValues(t, 4242, b.Validators[0].CacheSize)

	// charon's lock loader reads it as a v2 lock.
	loaded, err := cluster.LoadClusterLock(t.Context(), path, true, nil)
	require.NoError(t, err)
	require.True(t, cluster.IsV2(loaded.Version))

	c, err := newLock(def, testLockVals(4))
	require.NoError(t, err)
	require.NotEqual(t, a.LockHash, c.LockHash)

	// The cache root is inside the signed hash: another root is another lock, and the signatures of the first do not
	// verify over it.
	forged := a
	forged.Cluster.Validators = slices.Clone(a.Cluster.Validators)
	forged.Cluster.Validators[0].CacheRoot = bytes.Repeat([]byte{6}, 32)
	require.ErrorContains(t, verifyLock(forged), "invalid lock hash")

	forged.Cluster, err = forged.Cluster.SetLockHash()
	require.NoError(t, err)
	require.ErrorContains(t, verifyLock(forged), "node signature")
}

// TestReadLock: a completed ceremony's lock and a dealer's lock both read, with their ceremony type in the pins; a stripped lock and the diagnostic file of a failed ceremony are refused.
func TestReadLock(t *testing.T) {
	cl, keys, _ := cluster.NewForT(t, 1, 2, 3, 1, rand.New(rand.NewSource(1)))
	def := V2DefinitionForT(t, cl.Definition, 4, false)
	vals := testLockVals(1)

	dir := t.TempDir()
	good := signedLock(t, def, keys, vals)
	path := filepath.Join(dir, lockFileName)
	require.NoError(t, writeLock(path, good))

	_, err := ReadLock(path)
	require.NoError(t, err)

	// A dealer's lock: its definition says dealer/1, inside the hash and the signatures. It reads like any lock, and its
	// pin carries the origin to tlxmss, so a keystore and its lock agree.
	_, err = NewDealerLock(def, vals, keys)
	require.ErrorContains(t, err, "dkg_algorithm")

	dealerDef := V2DefinitionForT(t, cl.Definition, 4, true)
	dealer, err := NewDealerLock(dealerDef, vals, keys)
	require.NoError(t, err)
	require.NotEqual(t, good.LockHash, dealer.LockHash)

	dealerPath := filepath.Join(dir, "dealer.json")
	WriteLockForT(t, dealerPath, dealer)

	read, err := ReadLock(dealerPath)
	require.NoError(t, err)

	pin, err := read.Validators[0].Pin()
	require.NoError(t, err)
	require.Equal(t, pqdv.OriginDealer, pin.Origin)

	pin, err = good.Validators[0].Pin()
	require.NoError(t, err)
	require.Equal(t, pqdv.OriginDKG, pin.Origin)

	_, err = NewDealerLock(dealerDef, vals, keys[:2])
	require.Error(t, err)

	odd := good.Validators[0]
	odd.Origin = "someone"
	_, err = odd.Pin()
	require.ErrorContains(t, err, "unknown key origin")

	// The same lock with its signatures stripped: its hash still matches, but it is not a completed DKG.
	stripped := setNodeSigs(good, nil)
	strippedPath := filepath.Join(dir, "stripped.json")
	require.NoError(t, writeLock(strippedPath, stripped))
	_, err = ReadLock(strippedPath)
	require.ErrorContains(t, err, "node signature")

	// A failed ceremony writes a diagnostic file, never a lock, whatever its unsigned lock holds.
	unsigned, err := newLock(def, vals)
	require.NoError(t, err)

	report := filepath.Join(dir, mismatchFileName)
	require.NoError(t, writeMismatch(report, unsigned, []string{"peer"}))
	_, err = ReadLock(report)
	require.Error(t, err)
}

func TestLockSignatures(t *testing.T) {
	cl, keys, _ := cluster.NewForT(t, 1, 2, 3, 1, rand.New(rand.NewSource(1)))
	def := V2DefinitionForT(t, cl.Definition, 4, false)

	good := signedLock(t, def, keys, testLockVals(1))
	require.NoError(t, verifyLock(good))

	readBack := func(l Lock) error {
		path := filepath.Join(t.TempDir(), lockFileName)
		require.NoError(t, writeLock(path, l))

		_, err := readLock(path)

		return err
	}

	sigs := good.Cluster.NodeSignatures

	// A tampered signature.
	tampered := slices.Clone(sigs)
	tampered[1] = slices.Clone(sigs[1])
	tampered[1][10] ^= 1
	require.ErrorContains(t, readBack(setNodeSigs(good, tampered)), "node signature")

	// A signature of another operator in the slot of operator 1.
	swapped := slices.Clone(sigs)
	swapped[1] = sigs[2]
	require.ErrorContains(t, readBack(setNodeSigs(good, swapped)), "invalid node signature")

	// Missing signatures.
	require.ErrorContains(t, readBack(setNodeSigs(good, sigs[:2])), "node signature count")

	// A signature over another lock.
	other := signedLock(t, def, keys, testLockVals(5))
	mixed := slices.Clone(sigs)
	mixed[0] = other.Cluster.NodeSignatures[0]
	require.ErrorContains(t, readBack(setNodeSigs(good, mixed)), "invalid node signature")

	// The signatures do not change the lock hash.
	unsigned, err := newLock(def, testLockVals(1))
	require.NoError(t, err)
	require.Equal(t, unsigned.LockHash, good.LockHash)
	require.ErrorContains(t, readBack(unsigned), "node signature")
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
	ks, err := json.Marshal(map[string]any{
		"crypto": string(params.Password), "pubkey": hex.EncodeToString(pubkey[:]),
		"vrf": map[string]any{"root": hex.EncodeToString(fakeVRFRoot(pubkey))},
	})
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

	if !cluster.IsV2(def.Version) {
		def = V2DefinitionForT(t, def, 1, false)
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

	first, err := os.ReadFile(filepath.Join(dirs[0], lockFileName))
	require.NoError(t, err)

	for _, dir := range dirs[1:] {
		b, err := os.ReadFile(filepath.Join(dir, lockFileName))
		require.NoError(t, err)
		require.Equal(t, string(first), string(b), "locks differ")
	}

	lock, err := readLock(filepath.Join(dirs[0], lockFileName))
	require.NoError(t, err)
	require.Len(t, lock.Validators, validators)
	require.Len(t, lock.Cluster.NodeSignatures, len(dirs), "a node signature per operator")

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

		// The working dir is gone; charon's files and the VC's tree are in place.
		_, err = os.Stat(filepath.Join(dir, workDirName))
		require.True(t, os.IsNotExist(err), "the working dir is removed")
		require.FileExists(t, filepath.Join(dir, "participation.json"))

		for v, val := range lock.Validators {
			require.FileExists(t, CacheFile(dir, val.XMSSPubKey))

			keystore, password := KeystoreFiles(filepath.Join(dir, ValidatorKeysDirName), v)
			require.FileExists(t, keystore)
			require.FileExists(t, password)

			// The provisioned one-off record and the precomputed round 1, bound to the lock by the sidecar.
			sc, err := os.ReadFile(filepath.Join(OneOffRecords(OneOffDir(keystore), i), OneOffSidecarFile))
			require.NoError(t, err)
			require.Contains(t, string(sc), lock.LockHash)
			require.FileExists(t, filepath.Join(OneOffDir(keystore), OneOffRhoFile))
		}

		require.NoError(t, CheckNoSecrets(filepath.Join(dir, CachesDirName)))
		require.Error(t, CheckNoSecrets(dir), "the VC's tree is under the data dir")
	}

	return lock
}

func TestRunFakeEngine(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 3, 2, 3, 0, rand.New(rand.NewSource(0)))

	dirs := runCluster(t, lock.Definition, keys, fakeEngine{frames: 500}, nil)
	pqLock := requireSameLocks(t, dirs, 3)

	for v, val := range pqLock.Validators {
		require.Equal(t, scheme, val.Scheme)
		require.Equal(t, withClasses(1, lr(0, 15), lr(1<<24, 1<<24)), val.Leaves)
		require.Equal(t, 2, val.Threshold)
		require.Equal(t, 3, val.Operators)

		pk := fakePubkey(v + 1)
		require.Equal(t, fmt.Sprintf("%#x", pk), val.XMSSPubKey)
	}
}

// TestRunMismatchedParams runs operator 2 with other ceremony parameters: the sync protocol refuses it before any frame.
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

	v2 := V2DefinitionForT(t, lock.Definition, 1, false)

	for i := range lock.Operators {
		def := v2
		dir := t.TempDir()
		reports = append(reports, filepath.Join(dir, "report.json"))

		conf := Config{
			DataDir:          dir,
			P2P:              p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Log:              log.DefaultConfig(),
			CeremonyTimeout:  time.Minute,
			ProgressInterval: time.Second,
			ReportFile:       reports[i],
			TestConfig:       TestConfig{Def: &def, P2PKey: keys[i], engine: eng},
		}

		if i == 2 {
			conf.TestConfig.BatchSize = 64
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
		def := V2DefinitionForT(t, lock.Definition, 1, false)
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
	def := V2DefinitionForT(t, lock.Definition, 1, false)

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

// withClasses returns the ranges followed by the class ranges of a key of the lifetime (dvlayout.ClassRanges).
func withClasses(lifetime uint64, ranges ...LeafRange) []LeafRange {
	return append(ranges, dvlayout.ClassRanges(lifetime, dvlayout.ProfileDevnet, true)...)
}

// fakeVRFRoot is the fake engine's VRF root of a key.
func fakeVRFRoot(pubkey [pqdv.PublicKeySize]byte) []byte {
	return pubkey[:vrfRootSize]
}

// TestKeyPlanCustomNetworkAfterGenesis: a custom network (the --testnet-* flags, no Izar epoch known to charon) has
// Izar at genesis. A cluster made after genesis anchors at epoch 0 and starts at its definition epoch, so its
// attestation ranges are those of tlxmss's Layout::orbit_v0(0, …) from that epoch: the signers, which anchor at the
// network's IZAR_FORK_EPOCH (0), map each epoch to the same leaf.
func TestKeyPlanCustomNetworkAfterGenesis(t *testing.T) {
	lock, _, _ := cluster.NewForT(t, 1, 2, 3, 0, rand.New(rand.NewSource(0)))
	def := V2DefinitionForT(t, lock.Definition, 4, false)
	def.ForkVersion = testNetworkNoIzarForT(t)
	require.False(t, eth2util.IsBuiltinNetwork(def.ForkVersion))

	// A day after genesis is epoch 225.
	def.Timestamp = testGenesis.Add(24 * time.Hour).Format(time.RFC3339)

	layout, ranges, err := KeyPlan(def)
	require.NoError(t, err)
	require.Zero(t, layout.AnchorEpoch)
	require.Equal(t, withClasses(4, lr(0, 15), lr(1<<24+225, 1<<24+228)), ranges)

	// The signer's layout: orbit-v0 anchored at the network's Izar epoch, 0.
	signer, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, 0)
	require.NoError(t, err)

	for epoch := uint64(225); epoch < 229; epoch++ {
		leaf, err := signer.AttestationLeaf(epoch)
		require.NoError(t, err)
		require.GreaterOrEqual(t, uint64(leaf), uint64(ranges[1].First))
		require.LessOrEqual(t, uint64(leaf), uint64(ranges[1].Last))
		require.EqualValues(t, 1<<24+epoch, leaf)

		own, err := layout.AttestationLeaf(epoch)
		require.NoError(t, err)
		require.Equal(t, leaf, own)
	}

	// The epoch before the definition has a leaf in the layout, but the key doesn't hold it.
	before, err := signer.AttestationLeaf(224)
	require.NoError(t, err)
	require.Less(t, uint64(before), uint64(ranges[1].First))
}

func mustForkVersion(t *testing.T, hexVersion string) []byte {
	t.Helper()

	b, err := hex.DecodeString(strings.TrimPrefix(hexVersion, "0x"))
	require.NoError(t, err)

	return b
}
