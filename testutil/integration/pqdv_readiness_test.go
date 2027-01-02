// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package integration_test

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"maps"
	"math/rand"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2http "github.com/attestantio/go-eth2-client/http"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/leanxmss"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/qbft"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/core/fetcher"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/core/validatorapi"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	"github.com/obolnetwork/charon/eth2util/enr"
	"github.com/obolnetwork/charon/eth2util/signing"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
	"github.com/obolnetwork/charon/testutil/relay"
	"github.com/obolnetwork/charon/testutil/validatormock"
)

// pqSlotDuration is the slot duration of the readiness test, whole seconds (SECONDS_PER_SLOT). A slot whose round-1
// leader is offline decides in round 2, 1 s after the 2500 bps due time, since the gloas attester round timer is not
// scaled to the slot, while the release cutoff is 11/20 of the slot minus 600 ms: 3.0 s against 3.8 s at 8 s slots,
// 2.5 s against 2.7 s at 6 s, and too late below.
var pqSlotDuration = flag.Duration("pq-slot-duration", 8*time.Second, "Slot duration of the PQ DV readiness test")

const (
	pqOperators     = 4
	pqThreshold     = 3
	pqSlotsPerEpoch = 32
	pqValidators    = 32
	pqRounds        = 3
	pqAnchorEpoch   = 1
	pqLifetime      = 8 // Attestation epochs of each key from the anchor.
	pqOrbitSize     = 8 // Of the 16 orbit candidates, each epoch.
	pqFirstIndex    = 1000
	pqBlockDelay    = 12 // The head event arrives 1/12 of the slot after its start (1 s at 12 s).
)

// TestPQDVReadiness runs a 3-of-4 PQ DV cluster (orbit-v0 keys of 32 validators from the PQ DKG, 16 core and 16 orbit
// candidates of which 8 attest per epoch, the Izar attesting set of consensus-specs v1.7.3) through full 32-slot epochs on the wall clock with gloas timing, each node with charon's fetcher, QBFT
// consensus with PQ randomness shares on COMMIT, dutydb, parsigex and the PQ validator API, and a mock PQ VC
// (validatormock.RunPQAttester) holding the operator's tlxmss shares:
//
//   - the tail of the anchor epoch warms up;
//   - in the next epoch, a node crashes right after it voted in a slot and restarts 0.5 s later: the restarted node only
//     observes that slot (the persisted participation fence) and votes again from the next;
//   - in the epoch after, another node is offline, the round-1 leader of some of its duties.
//
// Every attestation of the beacon node's duties in those two epochs combines and verifies with tlxmss before its
// deadline at every node that was up for the whole duty, every (key, leaf) opens one signing root cluster-wide, and
// the restarted node sends no message in the instance it fenced.
func TestPQDVReadiness(t *testing.T) {
	skipIfDisabled(t)

	if testing.Short() {
		t.Skip("minutes of wall clock")
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	h, firstEpoch := newPQCluster(t, ctx)

	restartSlot := h.firstDutySlot(t, firstEpoch*pqSlotsPerEpoch+4)
	// The offline node leads round 1 of the first duty slot of its epoch, so that slot decides in round 2.
	offline := pqLeader(h.firstDutySlot(t, (firstEpoch+1)*pqSlotsPerEpoch), 1)
	restarting := (offline + 2) % pqOperators

	// The peers hold their COMMITs of the restart slot until the restarted process runs the slot's instance, so the
	// instance is still undecided when the node comes back.
	h.hold = pqHold{slot: restartSlot, node: restarting, release: make(chan struct{}), observing: make(chan struct{}), once: new(sync.Once)}
	defer h.hold.releaseOnce()

	startPQCluster(t, h)

	// The restart: crash 50 ms after the node's first message in the slot's instance (its PREPARE, then its round-1
	// COMMIT with randomness shares), stay down 0.5 s, restart with the same data directory.
	h.waitParticipating(t, restarting, restartSlot)
	time.Sleep(50 * time.Millisecond)

	_, err := os.Stat(filepath.Join(h.dataDir[restarting], pqdv.ParticipationFile))
	require.NoError(t, err, "no participation fence on disk before the crash")
	h.stop(restarting)
	time.Sleep(500 * time.Millisecond)
	h.start(t, restarting)

	// Both fences cover the slot: the persisted participation mark, and the clock (its instance can start 1 s before
	// the slot). TestAttesterRestart in core/pqdv isolates the persisted one.
	require.True(t, h.node(restarting).comp.Observer(core.NewAttesterDuty(restartSlot)), "restarted node not fenced in the slot it voted in")

	select {
	case <-h.hold.observing:
	case <-time.After(time.Until(h.deadline(restartSlot))):
		t.Fatal("the restarted node did not run the restart slot's instance")
	}

	h.hold.releaseOnce()

	// The offline node: down for the whole next epoch.
	h.sleepUntil(t, h.slotStart((firstEpoch+1)*pqSlotsPerEpoch))
	h.stop(offline)

	lastSlot := (firstEpoch+2)*pqSlotsPerEpoch - 1
	h.sleepUntil(t, h.slotStart(lastSlot+1).Add(h.slotDuration))

	h.report(t, firstEpoch*pqSlotsPerEpoch, lastSlot, restarting, restartSlot, offline)
	h.ptcReport(t, firstEpoch*pqSlotsPerEpoch, lastSlot, offline, lastSlot/pqSlotsPerEpoch, restarting, restartSlot)

	if h.silver != nil && h.silver.dvtees != nil {
		h.silver.dvtees.report(t)
	}
}

// newPQCluster makes the readiness test's cluster: the PQ DKG of its keys, the beacon mock and the harness, with the
// nodes not yet started. It returns the first measured epoch.
func newPQCluster(t *testing.T, ctx context.Context) (*pqHarness, uint64) {
	t.Helper()

	slotDuration := pqSlotDuration.Truncate(time.Second)
	require.GreaterOrEqual(t, slotDuration, 2*time.Second)
	require.True(t, *pqSilverSigner == "" || *pqSilverVC != "", "-pq-silver-remote-signer needs -pq-silver-vc")

	random := rand.New(rand.NewSource(1))
	lock, p2pKeys, _ := cluster.NewForT(t, pqValidators, pqThreshold, pqOperators, 1, random)

	start := time.Now()
	// A real silver-vc needs an Izar genesis (anchor 0); the mock VC runs the fork one epoch in.
	anchor := uint64(pqAnchorEpoch)
	if *pqSilverVC != "" {
		anchor = 0
	}

	keys := pqKeys(t, lock.Definition, p2pKeys, anchor)
	t.Logf("PQ DKG of %d orbit-v0 keys: %s", pqValidators, time.Since(start).Round(time.Millisecond))

	// Start 3 slots before slot 20 of the anchor epoch, the VCs' epoch-ahead post.
	// Whole seconds, as the beacon API's genesis_time: charon's timers and the harness share one clock.
	genesis := time.Now().Truncate(time.Second).Add(-time.Duration(anchor*pqSlotsPerEpoch+17) * slotDuration)

	set := beaconmock.PQOrbitSet{OrbitSize: pqOrbitSize}

	// The Izar registry: the VCs look up their indices and duties over the beacon API, with 40-byte keys.
	var registry []beaconmock.IzarValidator

	for v := range pqValidators {
		if v < pqValidators/2 {
			set.Core = append(set.Core, eth2p0.ValidatorIndex(pqFirstIndex+v))
		} else {
			set.Candidates = append(set.Candidates, eth2p0.ValidatorIndex(pqFirstIndex+v))
		}

		registry = append(registry, beaconmock.IzarValidator{
			Index:  eth2p0.ValidatorIndex(pqFirstIndex + v),
			PubKey: keys[v][0].pin.PublicKey,
		})
	}

	opts := []beaconmock.Option{
		beaconmock.WithGenesisTime(genesis),
		beaconmock.WithSlotDuration(slotDuration),
		beaconmock.WithSlotsPerEpoch(pqSlotsPerEpoch),
		// Every fork before Izar at genesis, in the spec and in the fork schedule alike: charon's signing domains
		// follow the fork schedule, and a VC's follow its chain config, so the two must agree.
		beaconmock.WithSpecOverride("ELECTRA_FORK_EPOCH", "0"),
		beaconmock.WithSpecOverride("FULU_FORK_EPOCH", "0"),
		beaconmock.WithSpecOverride("GLOAS_FORK_VERSION", pqGloasForkVersion),
		beaconmock.WithSpecOverride("GLOAS_FORK_EPOCH", "0"),
		beaconmock.WithEndpoint("/eth/v1/config/fork_schedule", pqForkSchedule(anchor)),
		// Izar (consensus-specs v1.7.3) from the anchor epoch, with orbit in it as on orb-devnet-1 (no separate
		// pq-orbit fork): the attesting set below follows its core and orbit (CORE_SIZE and ORBIT_SIZE scaled down).
		beaconmock.WithSpecOverride("IZAR_FORK_VERSION", pqIzarForkVersion),
		beaconmock.WithSpecOverride("IZAR_FORK_EPOCH", strconv.FormatUint(anchor, 10)),
		beaconmock.WithSpecOverride("CORE_SIZE", strconv.Itoa(pqValidators/2)),
		beaconmock.WithSpecOverride("ORBIT_SIZE", strconv.Itoa(pqOrbitSize)),
		beaconmock.WithPQOrbitAttesterDuties(set),
		beaconmock.WithIzarHTTP(beaconmock.IzarHTTPConfig{Validators: registry, HeadDelay: slotDuration / pqBlockDelay}),
		beaconmock.WithAttestationDataLatency(func(slot eth2p0.Slot) time.Duration {
			return 20*time.Millisecond + time.Duration(uint64(slot)%5)*10*time.Millisecond
		}),
	}
	if *pqSilverSigner != "" {
		// The beaconmock's static genesis validators root is Hoodi's, which DVTEE takes for the public network.
		opts = append(opts, beaconmock.WithGenesisValidatorsRoot(pqDVTEEGenesisValidatorsRoot))
	}

	bmock, err := beaconmock.New(ctx, opts...)
	require.NoError(t, err)

	h := newPQHarness(t, ctx, bmock, lock, p2pKeys, keys, genesis, slotDuration, set, anchor)
	h.bmockOpts = opts

	firstEpoch := anchor + 1
	if *pqSilverSigner != "" {
		// Keyless silver-vcs sign through DVTEEs, which first sign pqDVTEEFence epochs past their boot epoch.
		firstEpoch = anchor + pqDVTEEFence
	}

	if *pqSilverVC != "" {
		h.silver = newPQSilver(t, h, firstEpoch)
	}

	return h, firstEpoch
}

// startPQCluster starts every node and its VC (the mock, or silver-vc where it runs).
func startPQCluster(t *testing.T, h *pqHarness) {
	t.Helper()

	for i := range pqOperators {
		h.start(t, i)

		if h.silver != nil && h.silver.runs(i) {
			h.silver.start(t, i)
		} else {
			h.startVC(t, i)
		}
	}

	if h.silver != nil {
		h.silver.checkEvents(t)
	}
}

// pqLeader is the QBFT leader of a round of the attester duty of a slot (core/consensus/qbft).
func pqLeader(slot uint64, round int64) int {
	return pqDutyLeader(core.DutyAttester, slot, round)
}

// pqDutyLeader returns the QBFT leader of a round of a duty's instance: (slot + duty type + round) mod n.
func pqDutyLeader(typ core.DutyType, slot uint64, round int64) int {
	return int((int64(slot) + int64(typ) + round) % pqOperators)
}

// pqKeyFiles are the PQ key files of one operator and validator, and the validator of the lock.
type pqKeyFiles struct {
	keystore, cache string
	password        []byte
	pin             pqdv.Pin
	val             pq.LockValidator
}

// pqKeys runs the leanXMSS key ceremony of the cluster's v2 definition: orbit-v0 keys with the one-off leaves and
// pqLifetime attestation epochs from the anchor. It returns the files by validator, then operator.
func pqKeys(t *testing.T, def cluster.Definition, p2pKeys []*k1.PrivateKey, anchor uint64) [][]pqKeyFiles {
	t.Helper()

	root := t.TempDir()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	relayAddr := relay.StartRelay(ctx, t)

	def = pq.V2DefinitionAtForT(t, def, pqLifetime, false, anchor)

	var (
		eg   errgroup.Group
		mu   sync.Mutex
		hs   []host.Host
		dirs []string
	)

	connect := func(h host.Host) {
		mu.Lock()
		defer mu.Unlock()

		for _, o := range hs {
			go func() { _ = h.Connect(ctx, peer.AddrInfo{ID: o.ID(), Addrs: o.Addrs()}) }()
		}

		hs = append(hs, h)
	}

	for i := range def.Operators {
		dir := filepath.Join(root, fmt.Sprintf("node%d", i))
		require.NoError(t, os.MkdirAll(dir, 0o700))

		dirs = append(dirs, dir)
		defCopy := def

		conf := pq.Config{
			DataDir:          dir,
			P2P:              p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Log:              log.DefaultConfig(),
			Threads:          2,
			CeremonyTimeout:  10 * time.Minute,
			ProgressInterval: time.Minute,
			TestConfig: pq.TestConfig{
				Def:             &defCopy,
				P2PKey:          p2pKeys[i],
				FastKDF:         true,
				P2PNodeCallback: connect,
			},
		}

		eg.Go(func() error {
			err := pq.Run(ctx, conf)
			if err != nil {
				cancel()
			}

			return err
		})
	}

	err := eg.Wait()
	testutil.SkipIfBindErr(t, err)
	require.NoError(t, err)

	resp := make([][]pqKeyFiles, pqValidators)

	for _, dir := range dirs {
		lock, err := pq.ReadLock(filepath.Join(dir, "cluster-lock.json"))
		require.NoError(t, err)
		require.Len(t, lock.Validators, pqValidators)

		// charon's files are public; the VC's tree holds the shares and their passwords.
		require.NoError(t, pq.CheckNoSecrets(filepath.Join(dir, pq.CachesDirName)))
		require.FileExists(t, filepath.Join(dir, pqdv.ParticipationFile))

		for v := range pqValidators {
			keystore, passwordFile := pq.KeystoreFiles(filepath.Join(dir, pq.ValidatorKeysDirName), v)

			password, err := os.ReadFile(passwordFile)
			require.NoError(t, err)

			pin, err := lock.Validators[v].Pin()
			require.NoError(t, err)

			resp[v] = append(resp[v], pqKeyFiles{
				keystore: keystore,
				password: password,
				cache:    pq.CacheFile(dir, lock.Validators[v].XMSSPubKey),
				pin:      pin,
				val:      lock.Validators[v],
			})
		}
	}

	return resp
}

// pqValidator is a DV of the cluster.
type pqValidator struct {
	index  eth2p0.ValidatorIndex
	pubkey core.PubKey
	xmss   [pqdv.PublicKeySize]byte
	files  []pqKeyFiles // By operator.
}

// pqHarness runs the in-process cluster on the wall clock.
type pqHarness struct {
	t            *testing.T
	ctx          context.Context
	bmock        beaconmock.Mock
	forks        eth2wrap.ForkForkSchedule
	slotOffset   core.SlotOffsetFunc
	genesis      time.Time
	slotDuration time.Duration
	layout       dvlayout.Layout
	set          beaconmock.PQOrbitSet
	vals         []pqValidator
	// silver runs a real silver-vc per node in place of the mock VC (-pq-silver-vc), nil otherwise.
	silver *pqSilver

	p2pKeys []*k1.PrivateKey
	peers   []p2p.Peer
	peerIDs []peer.ID
	peerMap map[peer.ID]cluster.NodeIdx
	addrs   []multiaddr.Multiaddr
	dataDir []string // The fence file's directory of each node, kept across restarts.

	// hold is set before the nodes start, and read only after.
	hold pqHold
	// commitDelay, set before the nodes start, delays a node's COMMITs of a slot (nil: none).
	commitDelay func(node int, slot uint64) time.Duration
	// bmockOpts are the beacon mock's options, for another mock of the same chain.
	bmockOpts []beaconmock.Option
	anchor    uint64

	mu      sync.Mutex
	nodes   []*pqNode // nil while down.
	started map[int]bool
	urls    []atomic.Value
	starts  []atomic.Uint64 // Each node's start count: a VC reposts its round-1 shares when it changes.
	// participating is closed before each node's first message of a slot, by (node, slot).
	participating map[[2]uint64]chan struct{}
	// messages counts the messages of each node process by (node, boot time in ns, slot).
	messages map[[3]int64]int

	evMu      sync.Mutex
	decided   map[[2]uint64]time.Time         // (node, slot) → decision time.
	rounds    map[[2]uint64]int64             // (node, slot) → decided round.
	combined  map[pqDutyKey]map[int]pqCombine // Per node.
	vcReports []validatormock.PQReport
	// ptcCombined, ptcReports and ptcDuties are the PTC votes' combined signatures per node, the VCs' PTC reports and
	// the PTC duties the VCs were served.
	ptcCombined map[pqDutyKey]map[int]pqCombine
	ptcReports  []validatormock.PQReport
	ptcDuties   map[pqDutyKey]bool
	ptcDecided  map[[2]uint64]time.Time // (node, slot) → PTC decision time.
	vcPosts     []validatormock.PQPost
	instances   []*pbv1.SniffedConsensusInstance
	downs       map[int][]pqWindow // When each node was down.
}

type pqDutyKey struct {
	slot      uint64
	validator eth2p0.ValidatorIndex
}

type pqCombine struct {
	at   time.Time
	leaf uint32
	root [32]byte
	sig  [pqdv.SignatureSize]byte
}

type pqWindow struct{ from, to time.Time }

// pqNode is a running charon process of the cluster.
type pqNode struct {
	idx    int
	cancel context.CancelFunc
	host   host.Host
	node   *leanxmss.Node
	comp   *pqdv.Component
	server *httptest.Server
	booted time.Time
}

func newPQHarness(t *testing.T, ctx context.Context, bmock beaconmock.Mock, lock cluster.Lock, p2pKeys []*k1.PrivateKey,
	keys [][]pqKeyFiles, genesis time.Time, slotDuration time.Duration, set beaconmock.PQOrbitSet, anchor uint64,
) *pqHarness {
	t.Helper()

	bnGenesis, err := eth2wrap.FetchGenesisTime(ctx, bmock)
	require.NoError(t, err)
	require.True(t, bnGenesis.Equal(genesis), "beacon node genesis %s, harness %s", bnGenesis, genesis)

	forks, err := eth2wrap.FetchForkConfig(ctx, bmock)
	require.NoError(t, err)
	require.True(t, forks.Active(eth2wrap.Gloas, 0))
	require.Equal(t, "izar", forks.ConsensusVersion(eth2p0.Epoch(anchor)))

	slotOffset, err := core.NewSlotOffsetFunc(ctx, bmock, func() eth2wrap.ForkForkSchedule { return forks })
	require.NoError(t, err)

	layout, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor)
	require.NoError(t, err)

	h := &pqHarness{
		t: t, ctx: ctx, bmock: bmock, forks: forks, slotOffset: slotOffset, genesis: genesis, slotDuration: slotDuration,
		layout: layout, set: set, p2pKeys: p2pKeys, anchor: anchor,
		nodes:         make([]*pqNode, pqOperators),
		started:       make(map[int]bool),
		urls:          make([]atomic.Value, pqOperators),
		starts:        make([]atomic.Uint64, pqOperators),
		participating: make(map[[2]uint64]chan struct{}),
		messages:      make(map[[3]int64]int),
		decided:       make(map[[2]uint64]time.Time),
		rounds:        make(map[[2]uint64]int64),
		combined:      make(map[pqDutyKey]map[int]pqCombine),
		ptcCombined:   make(map[pqDutyKey]map[int]pqCombine),
		ptcDuties:     make(map[pqDutyKey]bool),
		ptcDecided:    make(map[[2]uint64]time.Time),
		downs:         make(map[int][]pqWindow),
		peerMap:       make(map[peer.ID]cluster.NodeIdx),
	}

	for v, files := range keys {
		c, err := pq.OpenCombiner(files[0].val, files[0].cache)
		require.NoError(t, err)

		xmss := c.PublicKey()
		c.Close()

		h.vals = append(h.vals, pqValidator{
			index:  eth2p0.ValidatorIndex(pqFirstIndex + v),
			pubkey: core.PubKeyFromXMSS(izar.XMSSPubKey(xmss)),
			xmss:   xmss,
			files:  files,
		})
	}

	for i := range pqOperators {
		record, err := enr.Parse(lock.Operators[i].ENR)
		require.NoError(t, err)

		p, err := p2p.NewPeerFromENR(record, i)
		require.NoError(t, err)

		h.peers = append(h.peers, p)
		h.peerIDs = append(h.peerIDs, p.ID)
		h.peerMap[p.ID] = cluster.NodeIdx{PeerIdx: i, ShareIdx: i + 1}

		addr := testutil.AvailableAddr(t)
		maddr, err := multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%d", addr.IP, addr.Port))
		require.NoError(t, err)

		h.addrs = append(h.addrs, maddr)
		h.dataDir = append(h.dataDir, t.TempDir())
		h.urls[i].Store("http://127.0.0.1:1") // Refused until the node starts.
	}

	t.Cleanup(func() {
		for i := range pqOperators {
			h.stop(i)
		}
	})

	return h
}

func (h *pqHarness) slotStart(slot uint64) time.Time {
	return h.genesis.Add(time.Duration(slot) * h.slotDuration)
}

func (h *pqHarness) currentSlot() uint64 {
	return uint64(time.Since(h.genesis) / h.slotDuration)
}

func (h *pqHarness) deadline(slot uint64) time.Time {
	return pqdv.DeadlineFunc(h.genesis, h.slotDuration)(core.NewAttesterDuty(slot))
}

func (h *pqHarness) sleepUntil(t *testing.T, at time.Time) {
	t.Helper()

	select {
	case <-h.ctx.Done():
		t.Fatal("context cancelled")
	case <-time.After(time.Until(at)):
	}
}

func (h *pqHarness) node(i int) *pqNode {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.nodes[i]
}

// duties returns the beacon node's attester duties of the cluster's validators at a slot.
func (h *pqHarness) duties(slot uint64) []*eth2v1.AttesterDuty {
	var indices []eth2p0.ValidatorIndex
	for _, v := range h.vals {
		indices = append(indices, v.index)
	}

	var resp []*eth2v1.AttesterDuty

	for _, d := range h.set.Duties(eth2p0.Epoch(slot/pqSlotsPerEpoch), pqSlotsPerEpoch, indices) {
		if uint64(d.Slot) == slot {
			resp = append(resp, d)
		}
	}

	return resp
}

// firstDutySlot returns the first slot from slot with a duty.
func (h *pqHarness) firstDutySlot(t *testing.T, slot uint64) uint64 {
	t.Helper()

	for s := slot; s < slot+pqSlotsPerEpoch; s++ {
		if len(h.duties(s)) > 0 {
			return s
		}
	}

	t.Fatal("no duty slot")

	return 0
}

func (h *pqHarness) validator(idx eth2p0.ValidatorIndex) pqValidator {
	return h.vals[int(idx)-pqFirstIndex]
}

// ptcSigningRoot returns the signing root of payload attestation data (DOMAIN_PTC_ATTESTER).
func (h *pqHarness) ptcSigningRoot(ctx context.Context, data gloas.PayloadAttestationData) ([32]byte, error) {
	root, err := data.HashTreeRoot()
	if err != nil {
		return [32]byte{}, err
	}

	return signing.GetDataRoot(ctx, h.bmock, signing.DomainPTCAttester, eth2p0.Epoch(uint64(data.Slot)/pqSlotsPerEpoch), root)
}

// ptcDeadline is the PTC vote's deadline of a slot.
func (h *pqHarness) ptcDeadline(slot uint64) time.Time {
	return pqdv.DeadlineFunc(h.genesis, h.slotDuration)(core.NewPayloadAttestationDuty(slot))
}

// v2Lock returns the nodes' v2 lock, written by the key ceremony next to the caches.
func (h *pqHarness) v2Lock(t *testing.T) pq.Lock {
	t.Helper()

	lock, err := pq.ReadLock(filepath.Join(filepath.Dir(filepath.Dir(h.vals[0].files[0].cache)), "cluster-lock.json"))
	require.NoError(t, err)

	return lock
}

// keyStart returns the keys' first epoch, from the lock's key plan (the attestation window's first leaf).
func (h *pqHarness) keyStart(t *testing.T) uint64 {
	t.Helper()

	_, ranges, err := pq.KeyPlan(h.v2Lock(t).Definition)
	require.NoError(t, err)

	for _, r := range ranges {
		if r.First >= dvlayout.AttestationBase && r.First < dvlayout.RareBase {
			return h.layout.AnchorEpoch + uint64(r.First-dvlayout.AttestationBase)
		}
	}

	t.Fatal("no attestation window")

	return 0
}

func (h *pqHarness) signingRoot(ctx context.Context, data eth2p0.AttestationData) ([32]byte, error) {
	root, err := data.HashTreeRoot()
	if err != nil {
		return [32]byte{}, err
	}

	return signing.GetDataRoot(ctx, h.bmock, signing.DomainBeaconAttester, data.Target.Epoch, root)
}

// waitParticipating waits for node i's first consensus message of a slot.
func (h *pqHarness) waitParticipating(t *testing.T, i int, slot uint64) {
	t.Helper()

	select {
	case <-h.participated(i, slot):
	case <-time.After(time.Until(h.deadline(slot))):
		t.Fatalf("node %d did not take part in slot %d", i, slot)
	}
}

func (h *pqHarness) participated(i int, slot uint64) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()

	k := [2]uint64{uint64(i), slot}
	if _, ok := h.participating[k]; !ok {
		h.participating[k] = make(chan struct{})
	}

	return h.participating[k]
}

// pqHold holds the peers' COMMITs of a slot until a restarted node runs the slot's instance as an observer.
type pqHold struct {
	slot      uint64
	node      int
	release   chan struct{}
	observing chan struct{}
	once      *sync.Once
}

func (p *pqHold) releaseOnce() {
	if p.release != nil {
		p.once.Do(func() { close(p.release) })
	}
}

// pqAttachment counts the messages of a node process and signals its first of each slot. The consensus calls Participating
// before every message, after the Observer check, so a fenced instance counts none. It also applies the harness's
// hold.
type pqAttachment struct {
	*pqdv.Component

	h         *pqHarness
	idx       int
	booted    time.Time
	restarted bool
}

func (k pqAttachment) CommitShares(ctx context.Context, duty core.Duty, round int64, value proto.Message) ([]*pbv1.QBFTPQRound1, error) {
	if k.h.commitDelay != nil {
		if d := k.h.commitDelay(k.idx, duty.Slot); d > 0 {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}

	if hold := k.h.hold; hold.release != nil && duty.Slot == hold.slot && k.idx != hold.node {
		select {
		case <-hold.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	return k.Component.CommitShares(ctx, duty, round, value)
}

func (k pqAttachment) Observer(duty core.Duty) bool {
	resp := k.Component.Observer(duty)

	if hold := k.h.hold; hold.release != nil && duty.Slot == hold.slot && k.idx == hold.node && resp && k.restarted {
		k.h.mu.Lock()
		select {
		case <-hold.observing:
		default:
			close(hold.observing)
		}
		k.h.mu.Unlock()
	}

	return resp
}

func (k pqAttachment) Participating(ctx context.Context, duty core.Duty) error {
	if err := k.Component.Participating(ctx, duty); err != nil {
		return err
	}

	ch := k.h.participated(k.idx, duty.Slot)

	k.h.mu.Lock()
	defer k.h.mu.Unlock()

	k.h.messages[[3]int64{int64(k.idx), k.booted.UnixNano(), int64(duty.Slot)}]++

	select {
	case <-ch:
	default:
		close(ch)
	}

	return nil
}

// start starts node i as a new process: a new host on its address and key, component, consensus, dutydb, parsigex,
// fetcher, validator API and slot ticker. Its fence file persists across restarts.
func (h *pqHarness) start(t *testing.T, i int) {
	t.Helper()

	ctx, cancel := context.WithCancel(h.ctx)
	n := &pqNode{idx: i, cancel: cancel, booted: time.Now()}

	hst, err := libp2p.New(libp2p.Identity((*libp2pcrypto.Secp256k1PrivateKey)(h.p2pKeys[i])), libp2p.ListenAddrs(h.addrs[i]))
	testutil.SkipIfBindErr(t, err)
	require.NoError(t, err)

	n.host = hst

	h.mu.Lock()
	for j, o := range h.nodes {
		if o != nil && j != i {
			go func() { _ = hst.Connect(ctx, peer.AddrInfo{ID: o.host.ID(), Addrs: o.host.Addrs()}) }()
		}
	}
	h.mu.Unlock()

	// The node's data directory starts with the key ceremony's fresh participation mark, as charon run's does, so the
	// restart barrier resumes at once (FenceAuto); a later start resumes from the mark this process records.
	fencePath := filepath.Join(h.dataDir[i], pqdv.ParticipationFile)
	if _, err := os.Stat(fencePath); errors.Is(err, os.ErrNotExist) {
		dkgDir := filepath.Dir(filepath.Dir(h.vals[0].files[i].cache))
		b, err := os.ReadFile(filepath.Join(dkgDir, pqdv.ParticipationFile))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(fencePath, b, 0o600))
	}

	forks := func() eth2wrap.ForkForkSchedule { return h.forks }

	h.mu.Lock()
	restarted := h.started[i]
	h.started[i] = true
	h.mu.Unlock()

	// charon run's assembly of a leanXMSS node (app/leanxmss), from the node's lock and caches, with the harness's
	// fault hooks on the commit attachment.
	dkgDir := filepath.Dir(filepath.Dir(h.vals[0].files[i].cache))

	lock, err := pq.ReadLock(filepath.Join(dkgDir, "cluster-lock.json"))
	require.NoError(t, err)

	node, err := leanxmss.Wire(ctx, leanxmss.Config{
		Lock:         lock,
		LockDir:      dkgDir,
		DataDir:      h.dataDir[i],
		PeerIdx:      i,
		Host:         hst,
		Sender:       new(p2p.Sender),
		P2PKey:       h.p2pKeys[i],
		Eth2Cl:       h.bmock,
		SubmitEth2Cl: h.bmock,
		ForkSchedule: forks,
		Gater:        func(core.Duty) bool { return true },
		Attachment: func(c *pqdv.Component) qbft.CommitAttachment {
			return pqAttachment{Component: c, h: h, idx: i, booted: n.booted, restarted: restarted}
		},
		Sniffer: h.sniff,
	})
	require.NoError(t, err)

	n.node, n.comp = node, node.Component

	n.comp.Subscribe(func(_ context.Context, s pqdv.Signed) {
		h.onCombined(i, s)
	})

	node.Consensus.SubscribeDecided(func(_ context.Context, duty core.Duty, round int64, _ int64) {
		h.evMu.Lock()
		defer h.evMu.Unlock()

		h.rounds[[2]uint64{uint64(i), duty.Slot}] = round
	})
	node.Consensus.Subscribe(func(_ context.Context, duty core.Duty, _ core.UnsignedDataSet) error {
		h.evMu.Lock()
		defer h.evMu.Unlock()

		if duty.Type == core.DutyPayloadAttestation {
			h.ptcDecided[[2]uint64{uint64(i), duty.Slot}] = time.Now()
			return nil
		}

		h.decided[[2]uint64{uint64(i), duty.Slot}] = time.Now()

		return nil
	})

	n.server = h.serve(t, i, node.Router)

	h.mu.Lock()
	h.nodes[i] = n
	h.mu.Unlock()
	h.urls[i].Store(n.server.URL)
	h.starts[i].Add(1)

	h.evMu.Lock()
	if w := h.downs[i]; len(w) > 0 && w[len(w)-1].to.IsZero() {
		w[len(w)-1].to = time.Now()
	}
	h.evMu.Unlock()

	node.Start(ctx)
	go h.headEvents(ctx, node.Fetcher)
}

// headEvents stands in for the beacon node's event stream: at 1/pqBlockDelay of each slot, as the block arrives, it
// sends the fetcher the slot's head event, which releases the slot's attestation data from gloas.
func (h *pqHarness) headEvents(ctx context.Context, fetch *fetcher.Fetcher) {
	for slot := h.currentSlot(); ; slot++ {
		head := h.slotStart(slot).Add(h.slotDuration / pqBlockDelay)
		if time.Now().After(head) {
			continue
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(head)):
		}

		root, err := eth2util.SlotHashRoot(eth2p0.Slot(slot))
		if err != nil {
			return
		}

		fetch.HandleHeadEvent(ctx, eth2p0.Slot(slot), root, "bmock")
	}
}

// stop stops node i, as a crash: its context, validator API, combines and host.
func (h *pqHarness) stop(i int) {
	h.mu.Lock()
	n := h.nodes[i]
	h.nodes[i] = nil
	h.mu.Unlock()

	if n == nil {
		return
	}

	h.urls[i].Store("http://127.0.0.1:1")
	n.cancel()
	// A VC's event stream never completes, and Close waits for every request in flight.
	n.server.CloseClientConnections()
	n.server.Close()
	_ = n.host.Close()
	n.node.Stop()

	h.evMu.Lock()
	h.downs[i] = append(h.downs[i], pqWindow{from: time.Now()})
	h.evMu.Unlock()
}

// startVC starts operator i's mock PQ VC with its shares of every key: fresh leaf records, no cache (commitments by
// proof), pointed at the node's validator API across restarts. It looks up its validators' indices and duties at the
// node's Izar routes (charon's PQ router, which asks the beacon node and keeps the cluster's validators), as a PQ VC
// does with 40-byte keys, and checks each duty's key and index.
func (h *pqHarness) startVC(t *testing.T, i int) {
	t.Helper()

	// charon returns a typed beacon API client of the node's current address (a restarted node has a new one), one per
	// address.
	var clients sync.Map

	charon := func() (validatorapi.PQBeaconClient, error) {
		url := h.urls[i].Load().(string)
		if cl, ok := clients.Load(url); ok {
			return cl.(validatorapi.PQBeaconClient), nil
		}

		cl, err := eth2http.New(h.ctx, eth2http.WithAddress(url), eth2http.WithTimeout(5*time.Second), eth2http.WithLogLevel(zerolog.Disabled))
		if err != nil {
			return nil, err
		}

		bn, ok := cl.(validatorapi.PQBeaconClient)
		if !ok {
			return nil, errors.New("no typed Izar routes")
		}

		clients.Store(url, bn)

		return bn, nil
	}

	xmssKeys := make([]izar.XMSSPubKey, 0, len(h.vals))
	for _, v := range h.vals {
		xmssKeys = append(xmssKeys, izar.XMSSPubKey(v.xmss))
	}

	cl, err := charon()
	require.NoError(t, err)

	resolved, err := cl.IzarValidators(h.ctx, &eth2api.IzarValidatorsOpts{State: "head", PubKeys: xmssKeys})
	require.NoError(t, err)
	require.Len(t, resolved.Data, len(h.vals))

	xmssOf := make(map[eth2p0.ValidatorIndex]izar.XMSSPubKey)

	for idx, r := range resolved.Data {
		require.Equal(t, h.validator(idx).xmss, [pqdv.PublicKeySize]byte(r.Validator.PublicKey), "validator %d", idx)
		xmssOf[idx] = r.Validator.PublicKey
	}

	keyStart := h.keyStart(t)

	var keys []validatormock.PQKey

	for _, v := range h.vals {
		signer, err := pqdv.OpenProvedSigner(v.files[i].keystore, v.files[i].password, t.TempDir(), pqdv.OpenProvision, v.files[i].pin)
		require.NoError(t, err)
		t.Cleanup(signer.Close)

		keys = append(keys, validatormock.PQKey{Index: v.index, Context: v.xmss, Signer: signer})
	}

	vcCtx, cancel := context.WithCancel(h.ctx)

	var wg sync.WaitGroup

	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})

	wg.Go(func() {
		validatormock.RunPQAttester(vcCtx, validatormock.PQAttesterConfig{
			URL:     func() string { return h.urls[i].Load().(string) },
			Started: h.starts[i].Load,
			Duties: func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.AttesterDuty, error) {
				cl, err := charon()
				if err != nil {
					return nil, err
				}

				resp, err := cl.IzarAttesterDuties(ctx, &eth2api.AttesterDutiesOpts{Epoch: epoch, Indices: indices})
				if err != nil {
					return nil, err
				}

				duties := make([]*eth2v1.AttesterDuty, 0, len(resp.Data))
				for _, d := range resp.Data {
					// A duty is kept only if its key and index both match a local key, as Silver's VC does.
					if key, ok := xmssOf[d.ValidatorIndex]; !ok || key != d.PubKey {
						return nil, errors.New("attester duty for an unknown key or index", z.U64("validator_index", uint64(d.ValidatorIndex)))
					}

					duties = append(duties, &eth2v1.AttesterDuty{
						Slot:                    d.Slot,
						ValidatorIndex:          d.ValidatorIndex,
						CommitteeIndex:          d.CommitteeIndex,
						CommitteeLength:         d.CommitteeLength,
						CommitteesAtSlot:        d.CommitteesAtSlot,
						ValidatorCommitteeIndex: d.ValidatorCommitteeIndex,
					})
				}

				return duties, nil
			},
			SigningRoot:   h.signingRoot,
			Keys:          keys,
			Layout:        h.layout,
			Operators:     pqOperators,
			Threshold:     pqThreshold,
			Rounds:        pqRounds,
			Genesis:       h.genesis,
			SlotDuration:  h.slotDuration,
			SlotsPerEpoch: pqSlotsPerEpoch,
			AskOffset: func(slot uint64) time.Duration {
				return h.slotOffset(core.NewAttesterDuty(slot))
			},
			Deadline: h.deadline,
			Report: func(r validatormock.PQReport) {
				h.evMu.Lock()
				defer h.evMu.Unlock()

				if r.PTC {
					h.ptcReports = append(h.ptcReports, r)
					return
				}

				h.vcReports = append(h.vcReports, r)
			},
			PTCDuties: func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.PTCDuty, error) {
				cl, err := charon()
				if err != nil {
					return nil, err
				}

				resp, err := cl.IzarPTCDuties(ctx, &eth2api.PTCDutiesOpts{Epoch: epoch, Indices: indices})
				if err != nil {
					return nil, err
				}

				duties := make([]*eth2v1.PTCDuty, 0, len(resp.Data))
				for _, d := range resp.Data {
					if key, ok := xmssOf[d.ValidatorIndex]; !ok || key != d.PubKey {
						return nil, errors.New("ptc duty for an unknown key or index", z.U64("validator_index", uint64(d.ValidatorIndex)))
					}

					duties = append(duties, &eth2v1.PTCDuty{Slot: d.Slot, ValidatorIndex: d.ValidatorIndex})
				}

				h.evMu.Lock()
				for _, d := range duties {
					h.ptcDuties[pqDutyKey{slot: uint64(d.Slot), validator: d.ValidatorIndex}] = true
				}
				h.evMu.Unlock()

				return duties, nil
			},
			PTCSigningRoot: h.ptcSigningRoot,
			PTCAskOffset: func(slot uint64) time.Duration {
				return h.slotOffset(core.Duty{Slot: slot, Type: core.DutyExecutionPayloadEnvelope})
			},
			PTCDeadline:    h.ptcDeadline,
			StartEpoch:     keyStart,
			LifetimeEpochs: h.v2Lock(t).Definition.LifetimeEpochs,
			Post: func(p validatormock.PQPost) {
				h.evMu.Lock()
				defer h.evMu.Unlock()

				h.vcPosts = append(h.vcPosts, p)
			},
			ConsensusVersion: func(epoch uint64) string { return h.forks.ConsensusVersion(eth2p0.Epoch(epoch)) },
		})
	})
}

func (h *pqHarness) sniff(inst *pbv1.SniffedConsensusInstance) {
	h.evMu.Lock()
	defer h.evMu.Unlock()

	h.instances = append(h.instances, inst)
}

func (h *pqHarness) onCombined(i int, s pqdv.Signed) {
	now := time.Now()

	h.evMu.Lock()
	defer h.evMu.Unlock()

	idx := eth2p0.ValidatorIndex(0)

	for _, v := range h.vals {
		if v.pubkey == s.PubKey {
			idx = v.index
		}
	}

	k := pqDutyKey{slot: s.Duty.Slot, validator: idx}

	combined := h.combined
	if s.Duty.Type == core.DutyPayloadAttestation {
		combined = h.ptcCombined
	}

	if combined[k] == nil {
		combined[k] = make(map[int]pqCombine)
	}

	combined[k][i] = pqCombine{at: now, leaf: s.Leaf, root: s.Root, sig: s.Signature}
}

// upThrough returns true if node i was up from the slot's start until its deadline.
func (h *pqHarness) upThrough(i int, slot uint64) bool {
	from, to := h.slotStart(slot), h.deadline(slot)

	for _, w := range h.downs[i] {
		end := w.to
		if end.IsZero() {
			end = to.Add(time.Hour)
		}

		if w.from.Before(to) && end.After(from) {
			return false
		}
	}

	return true
}

// report asserts the outcome of the slots first..last and logs the latencies.
func (h *pqHarness) report(t *testing.T, first, last uint64, restarting int, restartSlot uint64, offline int) {
	t.Helper()

	submitted := h.bmock.IzarAttestations()

	restarted := h.node(restarting)
	require.NotNil(t, restarted)

	// The crashed process voted in the restart slot; the restarted process sent no message in it.
	h.mu.Lock()

	var oldVotes, newVotes int

	for k, n := range h.messages {
		if k[0] != int64(restarting) || k[2] != int64(restartSlot) {
			continue
		}

		if k[1] == restarted.booted.UnixNano() {
			newVotes += n
		} else {
			oldVotes += n
		}
	}
	h.mu.Unlock()

	require.Positive(t, oldVotes, "the crashed process did not vote in slot %d", restartSlot)
	require.Zero(t, newVotes, "the restarted process sent %d messages in the fenced slot %d", newVotes, restartSlot)

	h.evMu.Lock()
	defer h.evMu.Unlock()

	var (
		expected   int
		decideLat  []time.Duration
		laterLat   []time.Duration // Decisions after round 1.
		offlineLed int
		combLat    []time.Duration
		// combKick and laterKick are combined signatures from the attestation kickoff, the due time at which a normal
		// VC signs (the fork's attestation due bps of the slot): all of them, and in slots decided after round 1.
		combKick  []time.Duration
		laterKick []time.Duration
		servedLat []time.Duration
		submitLat []time.Duration
		roots     = make(map[[2]uint64]map[[32]byte]bool) // (validator, leaf) → roots opened by any VC.
		rows      []string
	)

	for _, r := range h.vcReports {
		if r.Root != ([32]byte{}) {
			k := [2]uint64{uint64(r.Validator), uint64(r.Leaf)}
			if roots[k] == nil {
				roots[k] = make(map[[32]byte]bool)
			}

			roots[k][r.Root] = true
		}

		if r.Slot >= first && r.Slot <= last && r.Err == nil {
			servedLat = append(servedLat, r.Served)
			submitLat = append(submitLat, r.Submitted)
		}
	}

	for k, rs := range roots {
		require.Len(t, rs, 1, "validator %d leaf %d opened for %d roots", k[0], k[1], len(rs))
	}

	for slot := first; slot <= last; slot++ {
		duties := h.duties(slot)
		if len(duties) == 0 {
			continue
		}

		start := h.slotStart(slot)
		deadline := h.deadline(slot)
		kickoff := start.Add(h.slotOffset(core.NewAttesterDuty(slot)))

		var round int64

		for i := range pqOperators {
			if at, ok := h.decided[[2]uint64{uint64(i), slot}]; ok && h.upThrough(i, slot) {
				decideLat = append(decideLat, at.Sub(start))
				round = max(round, h.rounds[[2]uint64{uint64(i), slot}])

				if h.rounds[[2]uint64{uint64(i), slot}] > 1 {
					laterLat = append(laterLat, at.Sub(start))
				}
			}
		}

		if pqLeader(slot, 1) == offline && slot/pqSlotsPerEpoch == last/pqSlotsPerEpoch {
			offlineLed++

			require.Greater(t, round, int64(1), "slot %d led by the offline node decided in round 1", slot)
		}

		for _, d := range duties {
			expected++
			v := h.validator(d.ValidatorIndex)
			got := h.combined[pqDutyKey{slot: slot, validator: d.ValidatorIndex}]

			leaf, err := h.layout.AttestationLeaf(slot / pqSlotsPerEpoch)
			require.NoError(t, err)

			var (
				nodes []string
				sig   *[pqdv.SignatureSize]byte
			)

			for i := range pqOperators {
				c, ok := got[i]
				if !ok {
					require.False(t, h.upThrough(i, slot), "slot %d validator %d: node %d up but no signature; combined at %v, decided rounds %v, VC reports %v",
						slot, d.ValidatorIndex, i, slices.Collect(maps.Keys(got)), h.slotRounds(slot), h.slotReports(slot, d.ValidatorIndex))

					continue
				}

				require.True(t, c.at.Before(deadline), "slot %d validator %d node %d combined %s after the deadline", slot, d.ValidatorIndex, i, c.at.Sub(deadline))
				require.Equal(t, leaf, c.leaf)
				require.True(t, pqdv.Verify(v.xmss, pqdv.PadRoot(c.root), c.sig[:]), "slot %d validator %d node %d", slot, d.ValidatorIndex, i)
				require.Equal(t, c.leaf, binary.BigEndian.Uint32(c.sig[:4]))

				if sig == nil {
					sig = &c.sig
				} else {
					require.Equal(t, *sig, c.sig, "one signature per (leaf, root)")
				}

				combLat = append(combLat, c.at.Sub(start))
				combKick = append(combKick, c.at.Sub(kickoff))

				if round > 1 {
					laterKick = append(laterKick, c.at.Sub(kickoff))
				}
				nodes = append(nodes, fmt.Sprintf("%d:%dms", i, c.at.Sub(start).Milliseconds()))
			}

			require.NotEmpty(t, nodes, "slot %d validator %d not signed", slot, d.ValidatorIndex)

			// bcast submitted it to the beacon node as an Izar single attestation.
			require.True(t, slices.ContainsFunc(submitted, func(a beaconmock.IzarAttestation) bool {
				return uint64(a.Data.Slot) == slot && a.AttesterIndex == uint64(d.ValidatorIndex) && a.Signature == izar.XMSSSignature(*sig)
			}), "slot %d validator %d not submitted to the beacon node", slot, d.ValidatorIndex)

			rows = append(rows, fmt.Sprintf("slot %d (epoch %d +%2d) round %d val %d: combined %s", slot, slot/pqSlotsPerEpoch, slot%pqSlotsPerEpoch,
				round, d.ValidatorIndex, strings.Join(nodes, " ")))
		}
	}

	// The peers saw only the crashed process's votes of the restart slot, none from the restarted one, and decided it
	// after the restarted node came back; so did the restarted node, as an observer.
	var peerInstances int

	for _, inst := range h.instances {
		if inst.GetPeerIdx() == int64(restarting) {
			continue
		}

		var (
			slot uint64
			typ  int32
		)

		var fromRestarting int

		for _, m := range inst.GetMsgs() {
			msg := m.GetMsg().GetMsg()
			slot, typ = msg.GetDuty().GetSlot(), msg.GetDuty().GetType()

			if msg.GetPeerIdx() == int64(restarting) {
				fromRestarting++
			}
		}

		if slot != restartSlot || typ != int32(core.DutyAttester) {
			continue // The slot's PTC instance is checked in ptcReport.
		}

		peerInstances++

		require.LessOrEqual(t, fromRestarting, oldVotes, "peer %d got more messages from node %d in slot %d than its crashed process sent", inst.GetPeerIdx(), restarting, restartSlot)
	}

	require.Equal(t, pqOperators-1, peerInstances, "the peers' instances of the restart slot")

	for i := range pqOperators {
		at, ok := h.decided[[2]uint64{uint64(i), restartSlot}]
		require.True(t, ok, "node %d did not decide the restart slot", i)
		require.True(t, at.After(restarted.booted), "node %d decided the restart slot before the restart", i)
	}

	require.Positive(t, offlineLed, "no duty slot led by the offline node")

	for _, r := range rows {
		t.Log(r)
	}

	var (
		failed []string
		missed int // VC reports without a selection (no rho after charon's wait): duties missed at that node.
	)

	for _, r := range h.vcReports {
		if r.Err != nil && r.Slot >= first && r.Slot <= last {
			failed = append(failed, fmt.Sprintf("slot %d val %d: %v", r.Slot, r.Validator, r.Err))

			if errors.Is(r.Err, validatormock.ErrNoSelection) {
				missed++
			}
		}
	}

	sort.Strings(failed)

	t.Logf("slot %s, epochs %d-%d: %d attestations expected, all combined; restart of node %d in slot %d (the crashed process sent %d messages, decided at all nodes after the restart), node %d offline in epoch %d",
		h.slotDuration, first/pqSlotsPerEpoch, last/pqSlotsPerEpoch, expected, restarting, restartSlot, oldVotes, offline, last/pqSlotsPerEpoch)
	t.Logf("combined after kickoff (%s into the slot) p50/p95/max: %s (slots decided after round 1, %d led by the offline node: %s)",
		h.slotOffset(core.NewAttesterDuty(first)), pqKickStats(combKick), offlineLed, pqKickStats(laterKick))
	t.Logf("latency from slot start, p50/p95/max: decided %s, VC served %s, VC submitted %s, combined %s (deadline %s); "+
		"decided after round 1 (%d slots led by the offline node): %s",
		pqStats(decideLat), pqStats(servedLat), pqStats(submitLat), pqStats(combLat), h.deadline(0).Sub(h.genesis),
		offlineLed, pqStats(laterLat))
	t.Logf("VC duty failures (down or fenced nodes only): %d, of which without a selection (no rho): %d", len(failed), missed)

	for _, f := range failed {
		t.Log("  " + f)
	}

	var reposts int

	for _, p := range h.vcPosts {
		switch {
		case p.Repost && p.Err == nil:
			reposts += p.Entries
		case p.Repost:
			t.Logf("round-1 repost of epoch %d to a restarted charon failed: %v", p.Epoch, p.Err)
		case p.Err != nil:
			t.Logf("round-1 post of epoch %d failed: %v", p.Epoch, p.Err)
		}
	}

	t.Logf("round-1 entries posted again to restarted charons: %d", reposts)
}

// slotRounds returns the decided round of a slot by node. The caller holds evMu.
func (h *pqHarness) slotRounds(slot uint64) map[int]int64 {
	resp := make(map[int]int64)

	for i := range pqOperators {
		if r, ok := h.rounds[[2]uint64{uint64(i), slot}]; ok {
			resp[i] = r
		}
	}

	return resp
}

// slotReports returns the VC reports of a validator's duty at a slot. The caller holds evMu.
func (h *pqHarness) slotReports(slot uint64, idx eth2p0.ValidatorIndex) []string {
	var resp []string

	for _, r := range h.vcReports {
		if r.Slot == slot && r.Validator == idx {
			resp = append(resp, fmt.Sprintf("{served %s submitted %s quorums %d err %v}", r.Served, r.Submitted, r.Quorums, r.Err))
		}
	}

	return resp
}

// pqKickStats returns p50/p95/max of latencies from the attestation kickoff, a negative one as "X before kickoff".
// ptcReport asserts the PTC votes of the slots first..last: every PTC duty the VCs were served combines at some node
// before the PTC deadline, verifies, opens one root per (validator, leaf) cluster-wide, and reaches the beacon node.
// Keyless or embedded silver-vc nodes sign no PTC votes, so a run with more than pqOperators-pqThreshold of them
// can't combine any: it is skipped.
func (h *pqHarness) ptcReport(t *testing.T, first, last uint64, offline int, offlineEpoch uint64, restarting int, restartSlot uint64) {
	t.Helper()

	if h.silver != nil && h.silver.nodes > pqOperators-pqThreshold {
		t.Logf("PTC votes not checked: %d silver-vc nodes sign none", h.silver.nodes)
		return
	}

	submitted := h.bmock.IzarPayloadAttestations()

	h.evMu.Lock()
	defer h.evMu.Unlock()

	var (
		expected int
		afterDue []time.Duration // From the trigger, the payload due time.
		intoSlot []time.Duration
		roots    = make(map[[2]uint64]map[[32]byte]bool)
		dutyKeys []pqDutyKey
	)

	for k := range h.ptcDuties {
		if k.slot >= first && k.slot <= last {
			dutyKeys = append(dutyKeys, k)
		}
	}

	sort.Slice(dutyKeys, func(i, j int) bool {
		if dutyKeys[i].slot != dutyKeys[j].slot {
			return dutyKeys[i].slot < dutyKeys[j].slot
		}

		return dutyKeys[i].validator < dutyKeys[j].validator
	})

	var offlineLed, fencedLed int

	for _, k := range dutyKeys {
		// K = 1 for PTC votes (design logs 48, 50): the round timer ends round 1 after the PTC deadline, so an instance
		// whose round-1 leader is down can't decide in time and its votes are missed; checked to have released nothing.
		if k.slot/pqSlotsPerEpoch == offlineEpoch && pqDutyLeader(core.DutyPayloadAttestation, k.slot, 1) == offline {
			offlineLed++

			require.Empty(t, h.ptcCombined[k], "PTC vote of slot %d led by the offline node combined", k.slot)

			continue
		}

		// The restarted node observes every instance of the slot its participation mark covers, so a PTC vote of that
		// slot whose round-1 leader it is misses the same way (design log 51).
		if k.slot == restartSlot && pqDutyLeader(core.DutyPayloadAttestation, k.slot, 1) == restarting {
			fencedLed++

			require.Empty(t, h.ptcCombined[k], "PTC vote of slot %d led by the fenced restarted node combined", k.slot)

			continue
		}

		expected++

		v := h.validator(k.validator)
		start := h.slotStart(k.slot)
		due := start.Add(h.slotOffset(core.Duty{Slot: k.slot, Type: core.DutyExecutionPayloadEnvelope}))

		got := h.ptcCombined[k]
		if len(got) == 0 {
			var why []string

			for _, r := range h.ptcReports {
				if r.Slot == k.slot && r.Validator == k.validator {
					why = append(why, fmt.Sprintf("%+v", r))
				}
			}

			for _, p := range h.vcPosts {
				if p.Err != nil {
					why = append(why, "post: "+p.Err.Error())
				}
			}

			require.Fail(t, "PTC vote combined at no node", "slot %d validator %d; VC reports and post errors: %v", k.slot, k.validator, why)
		}

		first := time.Time{}

		for i, c := range got {
			require.True(t, pqdv.Verify(v.xmss, pqdv.PadRoot(c.root), c.sig[:]), "PTC slot %d validator %d node %d", k.slot, k.validator, i)
			require.True(t, c.at.Before(h.ptcDeadline(k.slot)), "PTC slot %d validator %d node %d combined past the deadline", k.slot, k.validator, i)

			rk := [2]uint64{uint64(k.validator), uint64(c.leaf)}
			if roots[rk] == nil {
				roots[rk] = make(map[[32]byte]bool)
			}

			roots[rk][c.root] = true
			require.Len(t, roots[rk], 1, "PTC leaf %d of validator %d opened for two roots", c.leaf, k.validator)

			if first.IsZero() || c.at.Before(first) {
				first = c.at
			}
		}

		afterDue = append(afterDue, first.Sub(due))
		intoSlot = append(intoSlot, first.Sub(start))

		var atBN bool

		for _, m := range submitted {
			if m.ValidatorIndex == uint64(k.validator) && uint64(m.Data.Slot) == k.slot {
				root, err := h.ptcSigningRoot(h.ctx, m.Data)
				require.NoError(t, err)
				require.True(t, pqdv.Verify(v.xmss, pqdv.PadRoot(root), m.Signature[:]), "PTC slot %d validator %d at the beacon node", k.slot, k.validator)
				require.Equal(t, "izar", m.ConsensusVersion)

				atBN = true
			}
		}

		require.True(t, atBN, "PTC vote of slot %d validator %d never reached the beacon node", k.slot, k.validator)
	}

	var failed int

	for _, r := range h.ptcReports {
		if r.Slot >= first && r.Slot <= last && r.Err != nil {
			failed++
		}
	}

	t.Logf("PTC votes, epochs %d-%d: %d expected, all combined, verified and at the beacon node (missed, K = 1: %d of the offline epoch led by the offline node in round 1, %d of the restart slot led by the fenced node); "+
		"combined after the payload due time (%s into the slot) p50/p95/max: %s; into the slot: %s (PTC deadline %s); VC PTC failures (down or fenced nodes): %d",
		first/pqSlotsPerEpoch, last/pqSlotsPerEpoch, expected, offlineLed, fencedLed,
		h.slotOffset(core.Duty{Slot: first, Type: core.DutyExecutionPayloadEnvelope}), pqKickStats(afterDue), pqStats(intoSlot),
		h.ptcDeadline(0).Sub(h.genesis), failed)
}

func pqKickStats(d []time.Duration) string {
	if len(d) == 0 {
		return "-"
	}

	d = slices.Clone(d)
	slices.Sort(d)

	f := func(v time.Duration) string {
		v = v.Round(time.Millisecond)
		if v < 0 {
			return (-v).String() + " before kickoff"
		}

		return v.String()
	}

	return fmt.Sprintf("%s/%s/%s", f(d[int(0.5*float64(len(d)-1))]), f(d[int(0.95*float64(len(d)-1))]), f(d[len(d)-1]))
}

func pqStats(d []time.Duration) string {
	if len(d) == 0 {
		return "-"
	}

	d = slices.Clone(d)
	slices.Sort(d)

	q := func(p float64) time.Duration { return d[int(p*float64(len(d)-1))].Round(time.Millisecond) }

	return fmt.Sprintf("%s/%s/%s", q(0.5), q(0.95), d[len(d)-1].Round(time.Millisecond))
}
