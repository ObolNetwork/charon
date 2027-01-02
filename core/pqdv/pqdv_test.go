// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package pqdv_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/qbft"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/core/dutydb"
	coremocks "github.com/obolnetwork/charon/core/mocks"
	"github.com/obolnetwork/charon/core/parsigex"
	"github.com/obolnetwork/charon/core/pqdv"
	qbftcore "github.com/obolnetwork/charon/core/qbft"
	"github.com/obolnetwork/charon/core/validatorapi"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	"github.com/obolnetwork/charon/eth2util/enr"
	"github.com/obolnetwork/charon/eth2util/signing"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
	"github.com/obolnetwork/charon/testutil/relay"
)

const (
	threshold     = 3
	operators     = 4
	anchorEpoch   = 1 // Not 0, to cover a network whose Izar fork is after genesis.
	lifetime      = 8
	maxRound      = 3
	slotsPerEpoch = 16 // The beaconmock default.
	valIdx        = 42
)

// orbitLayout returns the v2.0 layout of the test keys: orbit-v0 anchored at anchorEpoch, without rare-duty classes.
func orbitLayout() dvlayout.Layout {
	layout, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchorEpoch)
	if err != nil {
		panic(err)
	}

	return layout
}

// keyFiles are the PQ key files of one operator: public is the keystore without its crypto section, all that
// charon's combiner gets.
type keyFiles struct {
	keystore, cache, public string
	password                []byte
	// pin is the key's entry of the operator-signed PQ cluster lock, read back and verified.
	pin pqdv.Pin
}

// sharedKeys caches the DKG output across the tests of the package: one ceremony is minutes under -race.
var sharedKeys struct {
	sync.Mutex
	dir    string
	files  []keyFiles
	pubkey [pqdv.PublicKeySize]byte
}

func TestMain(m *testing.M) {
	code := m.Run()

	if sharedKeys.dir != "" {
		_ = os.RemoveAll(sharedKeys.dir)
	}

	os.Exit(code)
}

// keys returns the keys of the cluster, running the DKG once per package.
func keys(t *testing.T, def cluster.Definition, p2pKeys []*k1.PrivateKey) ([]keyFiles, [pqdv.PublicKeySize]byte) {
	t.Helper()

	sharedKeys.Lock()
	defer sharedKeys.Unlock()

	if sharedKeys.files == nil {
		dir, err := os.MkdirTemp("", "pqdv-keys")
		require.NoError(t, err)

		sharedKeys.dir = dir
		sharedKeys.files, sharedKeys.pubkey = generateKeys(t, dir, def, p2pKeys)
	}

	return sharedKeys.files, sharedKeys.pubkey
}

// generateKeys runs the leanXMSS key ceremony (charon dkg of a v2 definition) of a 3-of-4 cluster with one tiny
// orbit-v0 key: the one-off leaves and 8 attestation epochs from the anchor.
func generateKeys(t *testing.T, root string, def cluster.Definition, p2pKeys []*k1.PrivateKey) ([]keyFiles, [pqdv.PublicKeySize]byte) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	relayAddr := relay.StartRelay(ctx, t)

	def = pq.V2DefinitionAtForT(t, def, lifetime, false, anchorEpoch)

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

	var (
		files  []keyFiles
		pubkey [pqdv.PublicKeySize]byte
	)

	for _, dir := range dirs {
		keystore, passwordFile := pq.KeystoreFiles(filepath.Join(dir, pq.ValidatorKeysDirName), 0)
		password, err := os.ReadFile(passwordFile)
		require.NoError(t, err)

		// The pin comes from the operator-signed lock, verified on read.
		lock, err := pq.ReadLock(filepath.Join(dir, "cluster-lock.json"))
		require.NoError(t, err)

		pin, err := lock.Validators[0].Pin()
		require.NoError(t, err)

		files = append(files, keyFiles{
			keystore: keystore,
			password: password,
			cache:    pq.CacheFile(dir, lock.Validators[0].XMSSPubKey),
			public:   publicKeystore(t, keystore),
			pin:      pin,
		})
	}

	c, err := pqdv.OpenCombiner(files[0].public, files[0].cache, files[0].pin)
	require.NoError(t, err)

	pubkey = c.PublicKey()
	c.Close()

	return files, pubkey
}

// publicKeystore writes the keystore with its crypto section removed next to it and returns its path.
func publicKeystore(t *testing.T, keystore string) string {
	t.Helper()

	b, err := os.ReadFile(keystore)
	require.NoError(t, err)

	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &fields))
	require.Contains(t, fields, "crypto")
	delete(fields, "crypto")

	b, err = json.Marshal(fields)
	require.NoError(t, err)

	public := filepath.Join(filepath.Dir(keystore), "keystore-public.json")
	require.NoError(t, os.WriteFile(public, b, 0o600))

	return public
}

// node is one in-process charon node of the PQ attester path: real QBFT consensus, parsigex and validator API router,
// with the PQ component, and its mock VC.
type node struct {
	idx       int
	consensus *qbft.Consensus
	comp      *pqdv.Component
	combiner  pqdv.Key
	db        *dutydb.MemDB
	server    *httptest.Server
	vc        *mockVC

	mu      sync.Mutex
	signed  map[uint64]pqdv.Signed
	decided map[uint64]int64
}

// cluster is the in-process cluster.
type testCluster struct {
	nodes  []*node // nil for a node that is down
	pubkey core.PubKey
	xmss   [pqdv.PublicKeySize]byte
	eth2Cl eth2wrap.Client
	layout dvlayout.Layout

	currentSlot atomic.Uint64 // The wall clock slot of the share posts, and of a node's boot.
	deadline    time.Time     // The usefulness deadline of every duty: the slots are not on the wall clock.

	// The setup of the nodes, for (re)starts.
	p2pKeys []*k1.PrivateKey
	files   []keyFiles
	hosts   []host.Host
	peers   []p2p.Peer
	peerIDs []peer.ID
	peerMap map[peer.ID]cluster.NodeIdx
	hook    hookFunc
	// fenceDirs hold each node's persisted participation fence, kept across its restarts (its data directory).
	fenceDirs []string

	sniffMu      sync.Mutex
	shareCommits map[int64]int                    // COMMITs with round-1 shares, by QBFT round.
	violations   []string                         // Round-1 shares seen outside a COMMIT.
	instances    []*pbv1.SniffedConsensusInstance // Every sniffed instance, in the order they ended.
}

// sniff checks every QBFT message of an instance (and its justifications) a node saw: round-1 shares only on COMMITs.
func (tc *testCluster) sniff(inst *pbv1.SniffedConsensusInstance) {
	tc.sniffMu.Lock()
	defer tc.sniffMu.Unlock()

	tc.instances = append(tc.instances, inst)

	check := func(m *pbv1.QBFTMsg, nested bool) {
		if len(m.GetPqRound1()) == 0 {
			return
		}

		if qbftcore.MsgType(m.GetType()) != qbftcore.MsgCommit {
			tc.violations = append(tc.violations, qbftcore.MsgType(m.GetType()).String())
		} else if !nested {
			tc.shareCommits[m.GetRound()]++
		}
	}

	for _, sm := range inst.GetMsgs() {
		check(sm.GetMsg().GetMsg(), false)

		for _, j := range sm.GetMsg().GetJustification() {
			check(j, true)
		}
	}
}

// hookFunc returns the PQ hook a node registers with its consensus: the component itself, or a faulty wrapper.
type hookFunc func(idx int, comp *pqdv.Component) qbft.CommitAttachment

func startCluster(t *testing.T, ctx context.Context, down map[int]bool, hook hookFunc) *testCluster {
	t.Helper()

	random := rand.New(rand.NewSource(1))
	lock, p2pKeys, _ := cluster.NewForT(t, 1, threshold, operators, 1, random)

	files, xmss := keys(t, lock.Definition, p2pKeys)

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithGenesisTime(time.Time{}))
	require.NoError(t, err)

	layout := orbitLayout()

	tc := &testCluster{
		pubkey: core.PubKeyFromXMSS(izar.XMSSPubKey(xmss)),
		xmss:   xmss,
		eth2Cl: bmock,
		layout: layout,

		shareCommits: make(map[int64]int),
		deadline:     time.Now().Add(time.Hour),
	}

	var (
		peers   []p2p.Peer
		peerIDs []peer.ID
		hosts   = make([]host.Host, operators)
		infos   = make([]peer.AddrInfo, operators)
	)

	for i := range operators {
		record, err := enr.Parse(lock.Operators[i].ENR)
		require.NoError(t, err)

		p, err := p2p.NewPeerFromENR(record, i)
		require.NoError(t, err)

		peers = append(peers, p)
		peerIDs = append(peerIDs, p.ID)

		if down[i] {
			continue
		}

		addr := testutil.AvailableAddr(t)
		mAddr, err := multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%d", addr.IP, addr.Port))
		require.NoError(t, err)

		h, err := libp2p.New(libp2p.Identity((*libp2pcrypto.Secp256k1PrivateKey)(p2pKeys[i])), libp2p.ListenAddrs(mAddr))
		testutil.SkipIfBindErr(t, err)
		require.NoError(t, err)

		t.Cleanup(func() { _ = h.Close() })

		hosts[i] = h
		infos[i] = peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()}
	}

	for i := range operators {
		for j := range operators {
			if i != j && hosts[i] != nil && hosts[j] != nil {
				require.NoError(t, hosts[i].Connect(ctx, infos[j]))
			}
		}
	}

	peerMap := make(map[peer.ID]cluster.NodeIdx)
	for i, id := range peerIDs {
		peerMap[id] = cluster.NodeIdx{PeerIdx: i, ShareIdx: i + 1}
	}

	tc.p2pKeys, tc.files, tc.hosts, tc.peers, tc.peerIDs, tc.peerMap, tc.hook = p2pKeys, files, hosts, peers, peerIDs, peerMap, hook

	for range operators {
		tc.fenceDirs = append(tc.fenceDirs, t.TempDir())
	}

	for i := range operators {
		if down[i] {
			tc.nodes = append(tc.nodes, nil)
			continue
		}

		tc.nodes = append(tc.nodes, tc.startNode(t, ctx, i, nil))
	}

	return tc
}

// startNode starts node i on its host: a new component, consensus, dutydb, parsigex and validator API, as a (re)started
// charon process. A restart keeps the host, which the new handlers take over, and the VC (vc), pointed at the new API.
func (tc *testCluster) startNode(t *testing.T, ctx context.Context, i int, vc *mockVC) *node {
	t.Helper()

	n := &node{idx: i, signed: make(map[uint64]pqdv.Signed), decided: make(map[uint64]int64)}

	// charon's combining handle: the public part of the keystore and its public cache, no password, no share.
	combiner, err := pqdv.OpenCombiner(tc.files[i].public, tc.files[i].cache, tc.files[i].pin)
	require.NoError(t, err)

	// Close the host first, then stop the component's combines in flight: a late peer partial must not reach a closed
	// combiner.
	var comp atomic.Pointer[pqdv.Component]

	t.Cleanup(func() {
		_ = tc.hosts[i].Close()

		if c := comp.Load(); c != nil {
			c.Close()
		}

		combiner.Close()
	})

	n.combiner = combiner

	n.comp, err = pqdv.New(tc.config(i, combiner, tc.fencePath(i)))
	require.NoError(t, err)
	comp.Store(n.comp)

	n.comp.Subscribe(func(_ context.Context, s pqdv.Signed) {
		n.mu.Lock()
		defer n.mu.Unlock()

		n.signed[s.Duty.Slot] = s
	})

	deadliner := coremocks.NewDeadliner(t)
	deadliner.On("Add", mock.Anything).Return(core.DeadlineScheduled).Maybe()
	deadliner.On("C").Return((<-chan core.Duty)(make(chan core.Duty))).Maybe()

	gater := func(core.Duty) bool { return true }

	n.consensus, err = qbft.NewConsensus(t.Context(), tc.eth2Cl, func() eth2wrap.ForkForkSchedule { return nil },
		tc.hosts[i], new(p2p.Sender), tc.peers, tc.p2pKeys[i], deadliner, gater, tc.sniff, false)
	require.NoError(t, err)

	n.db = dutydb.NewMemDB(deadliner)

	if tc.hook != nil {
		n.consensus.RegisterCommitAttachment(tc.hook(i, n.comp))
	} else {
		n.consensus.RegisterCommitAttachment(n.comp)
	}

	n.consensus.Subscribe(n.db.Store)
	n.consensus.SubscribeDecided(func(_ context.Context, duty core.Duty, round int64, _ int64) {
		n.mu.Lock()
		defer n.mu.Unlock()

		n.decided[duty.Slot] = round
	})
	n.consensus.Start(ctx)

	psx := parsigex.NewParSigEx(tc.hosts[i], p2p.Send, i, tc.peerIDs,
		func(_ context.Context, sender peer.ID, _ core.Duty, _ core.PubKey, data core.ParSignedData) error {
			if err := parsigex.VerifyPeerShareIdx(tc.peerMap, sender, data); err != nil {
				return err
			}

			return pqdv.VerifyPeerPartial(data)
		}, gater)
	psx.Subscribe(n.comp.HandlePeerPartials)
	n.comp.RegisterBroadcast(psx.Broadcast)

	vapi, err := validatorapi.NewComponentInsecure(t, tc.eth2Cl, i+1)
	require.NoError(t, err)
	vapi.RegisterAwaitAttestation(n.db.AwaitAttestation)

	router, err := validatorapi.NewRouter(vapi, false, validatorapi.WithPQ(n.comp,
		validatorapi.NewPQBeaconDuties(tc.eth2Cl, nil)))
	require.NoError(t, err)

	n.server = httptest.NewServer(router)
	t.Cleanup(n.server.Close)

	if vc != nil {
		vc.url = n.server.URL
		n.vc = vc

		return n
	}

	// The VC's first open after the ceremony: fresh leaf records, and no cache: it takes each commitment by proof from
	// the selections replies.
	signer, err := pqdv.OpenProvedSigner(tc.files[i].keystore, tc.files[i].password, t.TempDir(), pqdv.OpenProvision, tc.files[i].pin)
	require.NoError(t, err)
	t.Cleanup(signer.Close)
	require.True(t, signer.Proved())
	require.Equal(t, tc.files[i].pin.CacheRoot, signer.CacheRoot())

	n.vc = &mockVC{t: t, url: n.server.URL, signer: signer, cluster: tc, refetches: make(map[uint32]int)}

	return n
}

// fencePath is the participation fence file of node i.
func (tc *testCluster) fencePath(i int) string {
	return filepath.Join(tc.fenceDirs[i], "pq-fence.json")
}

// config returns the component config of node i.
func (tc *testCluster) config(i int, combiner pqdv.Key, fencePath string) pqdv.Config {
	// The first start of a node provisions its fence file, a restart resumes it.
	mode := pqdv.FenceProvision
	if _, err := os.Stat(fencePath); err == nil {
		mode = pqdv.FenceResume
	}

	names := make([]string, 0, len(tc.peers))
	for _, p := range tc.peers {
		names = append(names, p.Name)
	}

	return pqdv.Config{
		Operators:     operators,
		Threshold:     threshold,
		Index:         i,
		PeerNames:     names,
		Layout:        tc.layout,
		SlotsPerEpoch: slotsPerEpoch,
		Rounds:        map[core.DutyType]int{core.DutyAttester: maxRound},
		Keys: map[core.PubKey]pqdv.ValidatorKey{
			tc.pubkey: {Key: combiner, Context: tc.xmss},
		},
		Indices:     map[core.PubKey]eth2p0.ValidatorIndex{tc.pubkey: valIdx},
		SigningRoot: tc.signingRoot,
		Verify:      pqdv.Verify,
		RhoWait:     time.Second,
		Deadline:    func(core.Duty) time.Time { return tc.deadline },
		CurrentSlot: func() uint64 { return tc.currentSlot.Load() },
		FencePath:   fencePath,
		FenceMode:   mode,
	}
}

func (tc *testCluster) signingRoot(ctx context.Context, data eth2p0.AttestationData) ([32]byte, error) {
	root, err := data.HashTreeRoot()
	if err != nil {
		return [32]byte{}, err
	}

	return signing.GetDataRoot(ctx, tc.eth2Cl, signing.DomainBeaconAttester, data.Target.Epoch, root)
}

// attestationData returns the duty's unsigned data; seed varies the block root.
func (tc *testCluster) attestationData(slot uint64, seed byte) core.UnsignedDataSet {
	epoch := eth2p0.Epoch(slot / slotsPerEpoch)

	return core.UnsignedDataSet{tc.pubkey: core.AttestationData{
		Data: eth2p0.AttestationData{
			Slot:            eth2p0.Slot(slot),
			BeaconBlockRoot: eth2p0.Root{seed, 1},
			Source:          &eth2p0.Checkpoint{Epoch: epoch - 1, Root: eth2p0.Root{2}},
			Target:          &eth2p0.Checkpoint{Epoch: epoch, Root: eth2p0.Root{3}},
		},
		Duty: eth2v1.AttesterDuty{Slot: eth2p0.Slot(slot), ValidatorIndex: valIdx},
	}}
}

// propose starts the attester consensus of a slot at every running node.
func (tc *testCluster) propose(ctx context.Context, slot uint64, seed byte) {
	for _, n := range tc.nodes {
		if n == nil {
			continue
		}

		go func() {
			_ = n.consensus.Propose(ctx, core.NewAttesterDuty(slot), tc.attestationData(slot, seed))
		}()
	}
}

// leader returns the QBFT leader of a round of the attester duty of a slot (core/consensus/qbft).
func leader(slot uint64, round int64) int {
	return int((int64(slot) + int64(core.DutyAttester) + round) % operators)
}

// mockVC is a PQ DV validator client: it holds the operator's key share via the tlxmss signer.
type mockVC struct {
	t       *testing.T
	url     string
	signer  *pqdv.Signer
	cluster *testCluster
	// withhold drops the proofs of the selections replies, as if charon withheld them.
	withhold atomic.Bool

	mu sync.Mutex
	// refetches counts the proof refetches per leaf (the VC has one key), at most pqdv.ProofRefetchMax.
	refetches map[uint32]int
}

// shares returns the round-1 shares entry of the attestation of a slot.
func (vc *mockVC) shares(slot uint64) pqdv.SharesEntry {
	vc.t.Helper()

	leaf, err := vc.cluster.layout.AttestationLeaf(slot / slotsPerEpoch)
	require.NoError(vc.t, err)

	entry := pqdv.SharesEntry{
		ValidatorIndex: strconv.Itoa(valIdx),
		Duty:           "ATTESTATION",
		Slot:           strconv.FormatUint(slot, 10),
		LeafIndex:      strconv.FormatUint(uint64(leaf), 10),
	}

	// QBFT rounds 1..K, round r at index r-1.
	for r := 1; r <= maxRound; r++ {
		ctx := pqdv.Round1Context(vc.cluster.xmss, pqdv.DutyAttestation, slot, uint32(r))

		var b []byte

		for _, set := range pqdv.Quorums(operators, threshold, vc.signer.Index()) {
			share, err := vc.signer.Round1Share(leaf, pqdv.Members(set), ctx)
			require.NoError(vc.t, err)

			b = append(b, share[:]...)
		}

		entry.RandomnessShares = append(entry.RandomnessShares, "0x"+hex.EncodeToString(b))
	}

	return entry
}

// postShares posts round-1 shares and returns the status and body. It gives its signer the commitment proof of each
// result whose validator and leaf are those of the entry it posted at that position; it ignores any other proof.
func (vc *mockVC) postShares(entries ...pqdv.SharesEntry) (int, string) {
	vc.t.Helper()

	b, err := json.Marshal(entries)
	require.NoError(vc.t, err)

	status, body := vc.post("/eth/v1/validator/distributed_validator_selections", b)
	if status != http.StatusOK && status != http.StatusBadRequest {
		return status, body
	}

	var reply struct {
		Data []pqdv.SharesResult `json:"data"`
	}
	require.NoError(vc.t, json.Unmarshal([]byte(body), &reply), body)
	require.Len(vc.t, reply.Data, len(entries), body)

	if vc.withhold.Load() {
		return status, body
	}

	for i, res := range reply.Data {
		if res.ValidatorIndex != entries[i].ValidatorIndex || res.LeafIndex != entries[i].LeafIndex {
			continue // Not what this call asked for.
		}

		proof, ok, err := res.CommitmentProof()
		require.NoError(vc.t, err)

		if !ok {
			continue
		}

		leaf, err := strconv.ParseUint(res.LeafIndex, 10, 32)
		require.NoError(vc.t, err)

		// A proof for a leaf whose round 1 this signer never computed is refused, as unsolicited.
		if err := vc.signer.AddProof(uint32(leaf), proof); err != nil {
			require.ErrorIs(vc.t, err, pqdv.ErrRefused, "entry %d", i)
		}
	}

	return status, body
}

// round2 returns the round-2 output of a quorum at leaf. Without a verified commitment it refetches the proof by
// posting the duty's entry again, identical, at most pqdv.ProofRefetchMax times per leaf.
func (vc *mockVC) round2(slot uint64, leaf uint32, root [32]byte, set uint16, rho [pqdv.ShareSize]byte) ([]byte, error) {
	for {
		// Round2Shares checks rho against c_e and records (leaf, root) before computing.
		out, err := vc.signer.Round2Shares(leaf, pqdv.PadRoot(root), pqdv.Members(set), rho)
		if !errors.Is(err, pqdv.ErrNoCommitment) {
			return out, err
		}

		vc.mu.Lock()
		n := vc.refetches[leaf]
		vc.refetches[leaf]++
		vc.mu.Unlock()

		if n >= pqdv.ProofRefetchMax {
			return nil, err
		}

		// After the decision charon stores nothing: an identical replay is a DUPLICATE, anything else LATE (a 400), and
		// the result carries the proof either way.
		status, body := vc.postShares(vc.shares(slot))
		require.Contains(vc.t, []int{http.StatusOK, http.StatusBadRequest}, status, body)
	}
}

func (vc *mockVC) post(path string, body []byte) (int, string) {
	vc.t.Helper()

	req, err := http.NewRequestWithContext(vc.t.Context(), http.MethodPost, vc.url+path, bytes.NewReader(body))
	require.NoError(vc.t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Eth-Consensus-Version", "electra")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(vc.t, err)

	defer resp.Body.Close()

	b, err := io.ReadAll(resp.Body)
	require.NoError(vc.t, err)

	return resp.StatusCode, string(b)
}

type headerSelection struct {
	ValidatorIndex string   `json:"validator_index"`
	Leaf           string   `json:"leaf_index"`
	Rho            *string  `json:"rho"`
	Quorums        []string `json:"quorums"`
}

// attestationData fetches the duty data of a slot (blocking until decided) and the selection of the validator.
func (vc *mockVC) attestationData(ctx context.Context, slot uint64) (eth2p0.AttestationData, headerSelection) {
	vc.t.Helper()

	data, sel, ok := vc.attestationDataOpt(ctx, slot)
	require.True(vc.t, ok, "no selection")

	return data, sel
}

// attestationDataOpt fetches the duty data of a slot and the selection of the validator, false if the header has none
// (no rho: the duty is missed, and the VC signs nothing).
func (vc *mockVC) attestationDataOpt(ctx context.Context, slot uint64) (eth2p0.AttestationData, headerSelection, bool) {
	vc.t.Helper()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/eth/v1/validator/attestation_data?slot=%d&committee_index=0", vc.url, slot), nil)
	require.NoError(vc.t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(vc.t, err)

	defer resp.Body.Close()

	require.Equal(vc.t, http.StatusOK, resp.StatusCode)

	var body struct {
		Data eth2p0.AttestationData `json:"data"`
	}

	require.NoError(vc.t, json.NewDecoder(resp.Body).Decode(&body))

	var header struct {
		SigningRoot string            `json:"signing_root"`
		Selections  []headerSelection `json:"selections"`
	}

	require.NoError(vc.t, json.Unmarshal([]byte(resp.Header.Get(pqdv.HeaderSelections)), &header))

	sels := header.Selections
	if len(sels) == 0 {
		return body.Data, headerSelection{}, false
	}

	require.Len(vc.t, sels, 1)
	require.Equal(vc.t, strconv.Itoa(valIdx), sels[0].ValidatorIndex)
	require.NotNil(vc.t, sels[0].Rho, "a listed selection always has rho")

	return body.Data, sels[0], true
}

// selectionHeader returns the raw Eth-DV-Selections header of the attestation_data of a slot.
func (vc *mockVC) selectionHeader(ctx context.Context, slot uint64) string {
	vc.t.Helper()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/eth/v1/validator/attestation_data?slot=%d&committee_index=0", vc.url, slot), nil)
	require.NoError(vc.t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(vc.t, err)

	defer resp.Body.Close()

	require.Equal(vc.t, http.StatusOK, resp.StatusCode)

	return resp.Header.Get(pqdv.HeaderSelections)
}

// partials computes the round-2 partials of the attestation for every listed quorum, in the listed order: as many
// quorums as fit in each partial, the rest in supplementary partials, all sent at once.
func (vc *mockVC) partials(ctx context.Context, data eth2p0.AttestationData, sel headerSelection) ([][]byte, error) {
	vc.t.Helper()

	return vc.partialsOf(ctx, data, sel, func(uint16) bool { return true })
}

// partial computes the first round-2 partial of the attestation for the selection: as many quorums as fit, in order.
func (vc *mockVC) partial(ctx context.Context, data eth2p0.AttestationData, sel headerSelection) ([]byte, error) {
	vc.t.Helper()

	return vc.partialOf(ctx, data, sel, func(uint16) bool { return true })
}

// partialOf computes the first round-2 partial of the attestation for the listed quorums that include accepts.
func (vc *mockVC) partialOf(ctx context.Context, data eth2p0.AttestationData, sel headerSelection, include func(uint16) bool) ([]byte, error) {
	vc.t.Helper()

	all, err := vc.partialsOf(ctx, data, sel, include)
	if err != nil {
		return nil, err
	}

	return all[0], nil
}

// partialsOf computes the round-2 partials of the attestation for the listed quorums that include accepts, in order:
// as many as fit in each partial.
func (vc *mockVC) partialsOf(ctx context.Context, data eth2p0.AttestationData, sel headerSelection, include func(uint16) bool) ([][]byte, error) {
	vc.t.Helper()

	leaf, err := strconv.ParseUint(sel.Leaf, 10, 32)
	require.NoError(vc.t, err)
	require.NotNil(vc.t, sel.Rho)

	rhoBytes, err := hex.DecodeString(strings.TrimPrefix(*sel.Rho, "0x"))
	require.NoError(vc.t, err)

	root, err := vc.cluster.signingRoot(ctx, data)
	require.NoError(vc.t, err)

	var (
		resp [][]byte
		p    = pqdv.Partial{Operator: vc.signer.Index(), Leaf: uint32(leaf)}
	)

	flush := func() error {
		if len(p.Blocks) == 0 {
			return nil
		}

		b, err := pqdv.EncodePartial(p)
		if err != nil {
			return err
		}

		resp = append(resp, b)
		p.Blocks = nil

		return nil
	}

	for _, q := range sel.Quorums {
		set, err := strconv.ParseUint(q, 10, 16)
		require.NoError(vc.t, err)

		if !include(uint16(set)) {
			continue
		}

		out, err := vc.round2(uint64(data.Slot), uint32(leaf), root, uint16(set), [pqdv.ShareSize]byte(rhoBytes))
		if err != nil {
			return nil, err
		}

		p.Chains = len(out) / pqdv.ShareSize
		if len(p.Blocks) == pqdv.PartialCapacity(p.Chains) {
			if err := flush(); err != nil {
				return nil, err
			}
		}

		p.Blocks = append(p.Blocks, pqdv.QuorumBlock{Quorum: uint16(set), Shares: out})
	}

	if err := flush(); err != nil {
		return nil, err
	}

	if len(resp) == 0 {
		return nil, errors.New("no quorum to sign")
	}

	return resp, nil
}

// submit posts the attestation with the partial in its signature field.
func (vc *mockVC) submit(data eth2p0.AttestationData, sig []byte) (int, string) {
	vc.t.Helper()

	dataJSON, err := json.Marshal(&data)
	require.NoError(vc.t, err)

	body := fmt.Sprintf(`[{"committee_index":"0","attester_index":"%d","data":%s,"signature":"0x%s"}]`,
		valIdx, dataJSON, hex.EncodeToString(sig))

	return vc.post("/eth/v2/beacon/pool/attestations", []byte(body))
}

// attest runs a VC's attestation of a slot: duty data and selection, the partials of every listed quorum, submit.
func (vc *mockVC) attest(ctx context.Context, slot uint64) {
	vc.t.Helper()

	data, sel, ok := vc.attestationDataOpt(ctx, slot)
	if !ok {
		return // No selection: the duty is missed, nothing is signed.
	}

	sigs, err := vc.partials(ctx, data, sel)
	require.NoError(vc.t, err)

	// Every listed quorum, at once: the first partial and the supplementary ones.
	for _, sig := range sigs {
		status, body := vc.submit(data, sig)
		require.Equal(vc.t, http.StatusOK, status, body)
	}
}

// requireSigned waits until every running node has the verified signature of the slot, and returns it.
func (tc *testCluster) requireSigned(t *testing.T, slot uint64) pqdv.Signed {
	t.Helper()

	return tc.requireSignedExcept(t, slot, -1)
}

// requireSignedExcept is requireSigned without node skip (-1 for none).
func (tc *testCluster) requireSignedExcept(t *testing.T, slot uint64, skip int) pqdv.Signed {
	t.Helper()

	var first *pqdv.Signed

	for _, n := range tc.nodes {
		if n == nil || n.idx == skip {
			continue
		}

		require.Eventually(t, func() bool {
			n.mu.Lock()
			defer n.mu.Unlock()

			_, ok := n.signed[slot]

			return ok
		}, 20*time.Second, 10*time.Millisecond, "node %d slot %d", n.idx, slot)

		n.mu.Lock()
		s := n.signed[slot]
		n.mu.Unlock()

		// The full leanXMSS signature verifies, and fails for another message.
		// It is a plain 2,264-byte leanXMSS signature of the padded root, starting with its leaf.
		require.Equal(t, 2264, pqdv.SignatureSize)
		require.Equal(t, s.Leaf, binary.BigEndian.Uint32(s.Signature[:4]))
		require.True(t, pqdv.Verify(tc.xmss, pqdv.PadRoot(s.Root), s.Signature[:]))
		require.False(t, pqdv.Verify(tc.xmss, [pqdv.RootSize]byte{}, s.Signature[:]))

		badPad := pqdv.PadRoot(s.Root)
		badPad[pqdv.RootSize-1] = 1
		require.False(t, pqdv.Verify(tc.xmss, badPad, s.Signature[:]))

		leaf, err := tc.layout.AttestationLeaf(slot / slotsPerEpoch)
		require.NoError(t, err)
		require.Equal(t, leaf, s.Leaf)

		if first == nil {
			first = &s
		} else {
			// One signature per (leaf, root), whichever quorum combined it.
			require.Equal(t, first.Signature, s.Signature)
		}
	}

	return *first
}

// requireDecidedRound waits for the decided subscriber, which fires once the instance returns.
func (tc *testCluster) requireDecidedRound(t *testing.T, n *node, slot uint64, round int64) {
	t.Helper()

	require.Eventually(t, func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()

		_, ok := n.decided[slot]

		return ok
	}, 10*time.Second, 10*time.Millisecond)

	n.mu.Lock()
	defer n.mu.Unlock()

	require.Equal(t, round, n.decided[slot])
}

// runEpochs attests the given slots, one per epoch: the VCs post the round-1 shares, the nodes decide, the VCs sign.
func (tc *testCluster) runSlots(t *testing.T, ctx context.Context, slots []uint64) {
	t.Helper()

	tc.runSlotsExcept(t, ctx, slots, -1)
}

// runSlotsExcept is runSlots, waiting for the signature at every node but skip (-1 for none).
func (tc *testCluster) runSlotsExcept(t *testing.T, ctx context.Context, slots []uint64, skip int) {
	t.Helper()

	for _, slot := range slots {
		// The VC posts in the epoch before the duty.
		tc.currentSlot.Store(slot - slotsPerEpoch)

		for _, n := range tc.nodes {
			if n == nil {
				continue
			}

			status, body := n.vc.postShares(n.vc.shares(slot))
			require.Equal(t, http.StatusOK, status, body)

			// A repeat is a benign duplicate.
			status, body = n.vc.postShares(n.vc.shares(slot))
			require.Equal(t, http.StatusOK, status, body)
		}

		tc.propose(ctx, slot, byte(slot))

		var wg sync.WaitGroup

		for _, n := range tc.nodes {
			if n == nil {
				continue
			}

			wg.Go(func() { n.vc.attest(ctx, slot) })
		}

		wg.Wait()

		tc.requireSignedExcept(t, slot, skip)
	}
}

// TestAttesterHappyPath attests 3 epochs with all 4 nodes, decided in QBFT round 1.
func TestAttesterHappyPath(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tc := startCluster(t, ctx, nil, nil)

	slots := []uint64{1*slotsPerEpoch + 3, 2*slotsPerEpoch + 5, 3*slotsPerEpoch + 2}
	tc.runSlots(t, ctx, slots)

	for _, slot := range slots {
		for _, n := range tc.nodes {
			tc.requireDecidedRound(t, n, slot, 1)
		}
	}

	// Every VC verified its proofs from the epoch-ahead replies: none needed a refetch.
	for _, n := range tc.nodes {
		n.vc.mu.Lock()
		require.Empty(t, n.vc.refetches, "operator %d", n.idx)
		n.vc.mu.Unlock()
	}

	tc.requireSharesOnlyOnCommits(t, 1)

	// Invalid share posts are refused per entry.
	vc := tc.nodes[0].vc

	wrongLeaf := vc.shares(5*slotsPerEpoch + 1)
	wrongLeaf.LeafIndex = "7"

	short := vc.shares(5*slotsPerEpoch + 2)
	short.RandomnessShares = short.RandomnessShares[:2] // Not K rounds.

	tc.currentSlot.Store(4 * slotsPerEpoch)

	status, body := vc.postShares(vc.shares(5*slotsPerEpoch+3), wrongLeaf, short, vc.shares(7*slotsPerEpoch))
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, `"index":1,"message":"LEAF_MISMATCH: expected=`)
	require.Contains(t, body, `"index":2,"message":"BAD_SHARES`)
	require.Contains(t, body, `"index":3,"message":"WRONG_EPOCH`)
	require.NotContains(t, body, `"index":0`)

	// The key covers 8 attestation epochs from the anchor: epoch anchor+8 has no leaf. The VC's signer refuses to
	// compute shares there, so post filler shares of the right size.
	tc.currentSlot.Store((anchorEpoch + lifetime) * slotsPerEpoch)
	outside := pqdv.SharesEntry{
		ValidatorIndex: strconv.Itoa(valIdx),
		Duty:           "ATTESTATION",
		Slot:           strconv.FormatUint((anchorEpoch+lifetime)*slotsPerEpoch+1, 10),
		LeafIndex:      strconv.FormatUint(uint64(dvlayout.AttestationBase+lifetime), 10),
	}

	for range maxRound {
		outside.RandomnessShares = append(outside.RandomnessShares, "0x"+strings.Repeat("00", 3*pqdv.ShareSize))
	}

	status, body = vc.postShares(outside)
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, `"index":0,"message":"LEAF_OUT_OF_RANGE`)

	// A BLS attestation body on the PQ router is refused, not passed to the BLS submit handler.
	blsData := tc.attestationData(slots[0], byte(slots[0]))[tc.pubkey].(core.AttestationData).Data
	status, body = vc.submit(blsData, bytes.Repeat([]byte{0xab}, 96))
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, "BAD_PARTIAL")
}

// TestProofWithheld covers the VCs' commitment proofs (they never open the cache): one VC loses the proofs of its
// epoch-ahead post, so its round 2 waits for a refetch (the identical entry again, a duplicate answered with the proof)
// and then
// signs; a VC whose proofs stay withheld stops after pqdv.ProofRefetchMax refetches and opens nothing, while the other
// three sign. A proof the VC did not ask for is refused; the selections header carries no proof.
func TestProofWithheld(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tc := startCluster(t, ctx, nil, nil)
	slot := uint64(1*slotsPerEpoch + 4)
	leaf, err := tc.layout.AttestationLeaf(slot / slotsPerEpoch)
	require.NoError(t, err)

	late, stuck := tc.nodes[1].vc, tc.nodes[2].vc

	// An unsolicited proof, valid and for the next epoch's leaf, which no round 1 asked for: refused, nothing kept.
	next, err := tc.layout.AttestationLeaf(slot/slotsPerEpoch + 1)
	require.NoError(t, err)

	proof, err := tc.nodes[0].combiner.CommitmentProof(next)
	require.NoError(t, err)
	leaves := dvlayout.Count(tc.nodes[0].combiner.Ranges())
	require.Len(t, proof.Bytes(), 52+32*bits.Len64(leaves-1), "52 + 32 ceil(log2 L) bytes")
	require.ErrorIs(t, late.signer.AddProof(next, proof), pqdv.ErrRefused)

	tc.currentSlot.Store(slot - slotsPerEpoch)
	late.withhold.Store(true)
	stuck.withhold.Store(true)

	for _, n := range tc.nodes {
		status, body := n.vc.postShares(n.vc.shares(slot))
		require.Equal(t, http.StatusOK, status, body)
		require.Contains(t, body, `"proof":{"rows_root":"0x`)
	}

	late.withhold.Store(false)
	tc.propose(ctx, slot, byte(slot))

	// The header serves the selection, never a commitment or proof.
	_, sel := late.attestationData(ctx, slot)
	require.NotNil(t, sel.Rho)
	raw := late.selectionHeader(ctx, slot)
	require.NotContains(t, raw, "proof")
	require.NotContains(t, raw, "commitment")

	var wg sync.WaitGroup

	for _, n := range tc.nodes {
		if n.vc == stuck {
			continue
		}

		wg.Go(func() { n.vc.attest(ctx, slot) })
	}

	wg.Wait()

	data, hsel := stuck.attestationData(ctx, slot)
	_, err = stuck.partials(ctx, data, hsel)
	require.ErrorIs(t, err, pqdv.ErrNoCommitment)

	tc.requireSigned(t, slot)

	late.mu.Lock()
	require.Equal(t, 1, late.refetches[leaf])
	late.mu.Unlock()

	stuck.mu.Lock()
	require.Equal(t, pqdv.ProofRefetchMax+1, stuck.refetches[leaf], "two refetches, then it gives up")
	stuck.mu.Unlock()

	// The stuck VC opened nothing: its leaf is still free for the decided root once a proof arrives. Its identical
	// replay after the decision is a DUPLICATE with the proof; nothing late is stored.
	stuck.withhold.Store(false)
	status, body := stuck.postShares(stuck.shares(slot))
	require.Equal(t, http.StatusOK, status, body)
	require.Contains(t, body, `"proof":{"rows_root":"0x`)

	_, err = stuck.partials(ctx, data, hsel)
	require.NoError(t, err)
}

// TestAttesterFaults covers one node down and a re-sign at a used leaf.
func TestAttesterFaults(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Slot 1*16+0: its round-1 leader is the node that is down, so QBFT decides in round 2, from the round-2 COMMITs
	// of the 3 live nodes, which carry the round-2 shares.
	slot := uint64(1 * slotsPerEpoch)
	downIdx := leader(slot, 1)

	tc := startCluster(t, ctx, map[int]bool{downIdx: true}, nil)

	tc.runSlots(t, ctx, []uint64{slot})

	for _, n := range tc.nodes {
		if n != nil {
			tc.requireDecidedRound(t, n, slot, 2)
		}
	}

	signed := tc.requireSigned(t, slot)
	require.Zero(t, signed.Quorum>>downIdx&1, "the quorum excludes the node that is down")

	// The round-1 leader was down: no node prepared in round 1, so only round-2 COMMITs carried shares.
	tc.requireSharesOnlyOnCommits(t, 2)

	// A second duty in the same epoch maps to the same leaf with another root.
	other := slot + 1
	n := tc.nodes[(downIdx+1)%operators]
	vc := n.vc

	// 1. charon refuses shares for another slot at a leaf bound to the signed one.
	status, body := vc.postShares(vc.shares(other))
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, "LEAF_BOUND_ELSEWHERE")

	// 2. The VC's leaf record refuses a different root at the used leaf, even with the right rho.
	sel := tc.selection(t, n, slot)
	otherData := tc.attestationData(other, 99)[tc.pubkey].(core.AttestationData).Data
	otherRoot, err := tc.signingRoot(ctx, otherData)
	require.NoError(t, err)
	require.NotEqual(t, signed.Root, otherRoot)

	_, err = vc.signer.Round2Shares(sel.Leaf, pqdv.PadRoot(otherRoot), pqdv.Members(sel.Quorums[0]), *sel.Rho)
	require.ErrorIs(t, err, pqdv.ErrRefused)

	// 3. charon refuses a partial for data other than the decided data.
	data, hsel := vc.attestationData(ctx, slot)
	sig, err := vc.partial(ctx, data, hsel) // An identical re-sign is allowed by the leaf record.
	require.NoError(t, err)

	status, body = vc.submit(data, sig) // A byte-identical repeat.
	require.Equal(t, http.StatusOK, status, body)

	forged := data
	forged.BeaconBlockRoot = eth2p0.Root{0xee}
	status, body = vc.submit(forged, sig)
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, "ROOT_MISMATCH")
}

// TestAttesterWithholder covers one operator whose VC withholds its partial, with first partials that do not contain
// the completing quorum: every other VC packs first only the quorums that include the withholder (as a large chain
// count m forces when the preferred quorums follow a COMMIT quorum with the withholder). Each VC sends the remaining
// listed quorum at once in a supplementary partial, without waiting for a request, and every node signs with the only
// all-honest quorum.
func TestAttesterWithholder(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	slot := uint64(1*slotsPerEpoch + 6)
	const withholder = 0
	honest := uint16(0b1111 &^ (1 << withholder))

	tc := startCluster(t, ctx, nil, nil)
	tc.currentSlot.Store(slot - slotsPerEpoch)

	for _, n := range tc.nodes {
		status, body := n.vc.postShares(n.vc.shares(slot))
		require.Equal(t, http.StatusOK, status, body)
	}

	tc.propose(ctx, slot, byte(slot))

	var wg sync.WaitGroup

	for _, n := range tc.nodes {
		if n.idx == withholder {
			continue
		}

		data, sel := n.vc.attestationData(ctx, slot)
		require.Contains(t, sel.Quorums, strconv.Itoa(int(honest)))

		wg.Go(func() {
			// The first partial: only the quorums with the withholder.
			first, err := n.vc.partialOf(ctx, data, sel, func(set uint16) bool { return set != honest })
			require.NoError(t, err)

			p, err := pqdv.DecodePartial(first)
			require.NoError(t, err)

			for _, b := range p.Blocks {
				require.NotEqual(t, honest, b.Quorum)
			}

			// Routinely, the remaining listed quorum right after it.
			rest, err := n.vc.partialOf(ctx, data, sel, func(set uint16) bool { return set == honest })
			require.NoError(t, err)

			for _, sig := range [][]byte{first, rest} {
				status, body := n.vc.submit(data, sig)
				require.Equal(t, http.StatusOK, status, body)
			}
		})
	}

	wg.Wait()

	signed := tc.requireSigned(t, slot)
	require.Equal(t, honest, signed.Quorum)
}

// TestAttesterBadFirstBlock covers a VC whose first quorum block is corrupt: the quorum of that block does not
// combine, and since every VC sends every listed quorum at once, another quorum completes without any request.
func TestAttesterBadFirstBlock(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	slot := uint64(1*slotsPerEpoch + 7)
	const faulty = 1

	tc := startCluster(t, ctx, nil, nil)
	tc.currentSlot.Store(slot - slotsPerEpoch)

	for _, n := range tc.nodes {
		status, body := n.vc.postShares(n.vc.shares(slot))
		require.Equal(t, http.StatusOK, status, body)
	}

	tc.propose(ctx, slot, byte(slot))

	var (
		wg  sync.WaitGroup
		bad uint16
	)

	for _, n := range tc.nodes {
		data, sel := n.vc.attestationData(ctx, slot)

		sigs, err := n.vc.partials(ctx, data, sel)
		require.NoError(t, err)

		if n.idx == faulty {
			p, err := pqdv.DecodePartial(sigs[0])
			require.NoError(t, err)

			p.Blocks[0].Shares[0] ^= 0xff
			bad = p.Blocks[0].Quorum

			sigs[0], err = pqdv.EncodePartial(p)
			require.NoError(t, err)
		}

		wg.Go(func() {
			for _, sig := range sigs {
				status, body := n.vc.submit(data, sig)
				require.Equal(t, http.StatusOK, status, body)
			}
		})
	}

	wg.Wait()

	signed := tc.requireSigned(t, slot)
	require.NotEqual(t, bad, signed.Quorum, "the quorum of the corrupt block does not combine")
}

// requireSharesOnlyOnCommits waits for the sniffed instances and checks that shares were only on COMMITs, all of
// the given round.
func (tc *testCluster) requireSharesOnlyOnCommits(t *testing.T, round int64) {
	t.Helper()

	require.Eventually(t, func() bool {
		tc.sniffMu.Lock()
		defer tc.sniffMu.Unlock()

		return tc.shareCommits[round] > 0
	}, 10*time.Second, 10*time.Millisecond)

	tc.sniffMu.Lock()
	defer tc.sniffMu.Unlock()

	require.Empty(t, tc.violations)

	for r := range tc.shareCommits {
		require.Equal(t, round, r)
	}
}

func (tc *testCluster) selection(t *testing.T, n *node, slot uint64) pqdv.Selection {
	t.Helper()

	sels, err := n.comp.Selections(t.Context(), core.NewAttesterDuty(slot))
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.NotNil(t, sels[0].Rho)

	return sels[0]
}

// byzantineHook is a faulty PQ hook. As the bad node it flips a byte of every round-1 share it attaches to its COMMITs
// and records them; as a victim it sees the decided COMMITs of at most two honest nodes plus the bad node's.
type byzantineHook struct {
	*pqdv.Component

	bad    int
	victim bool
	shared *badShares
}

type badShares struct {
	sync.Mutex
	bySlot map[uint64][]*pbv1.QBFTPQRound1
}

func (h byzantineHook) CommitShares(ctx context.Context, duty core.Duty, round int64, value proto.Message) ([]*pbv1.QBFTPQRound1, error) {
	resp, err := h.Component.CommitShares(ctx, duty, round, value)
	if err != nil || h.victim {
		return resp, err
	}

	// Corrupt the share of every quorum.
	for _, e := range resp {
		for i := 0; i < len(e.GetShares()); i += pqdv.ShareSize {
			e.Shares[i] ^= 0xff
		}
	}

	h.shared.Lock()
	h.shared.bySlot[duty.Slot] = resp
	h.shared.Unlock()

	return resp, nil
}

// ObserveCommit drops every COMMIT for the victim, whose view is only its certificate, so it has no honest quorum and
// no rho. TestRhoFromCommitsOutsideCertificate covers the COMMIT seen outside the certificate.
func (h byzantineHook) ObserveCommit(ctx context.Context, duty core.Duty, source int64, round int64, valueHash [32]byte, entries []*pbv1.QBFTPQRound1) {
	if h.victim {
		return
	}

	h.Component.ObserveCommit(ctx, duty, source, round, valueHash, entries)
}

func (h byzantineHook) Decided(ctx context.Context, duty core.Duty, valueHash [32]byte, value proto.Message, round int64, commits map[int64][]*pbv1.QBFTPQRound1) {
	if h.victim {
		view := make(map[int64][]*pbv1.QBFTPQRound1)

		h.shared.Lock()
		view[int64(h.bad)] = h.shared.bySlot[duty.Slot]
		h.shared.Unlock()

		honest := 0

		for source, entries := range commits {
			if source != int64(h.bad) && honest < 2 {
				view[source] = entries
				honest++
			}
		}

		commits = view
	}

	h.Component.Decided(ctx, duty, valueHash, value, round, commits)
}

// TestAttesterByzantineCommitShare covers a node that sends bad round-1 shares on its COMMITs: the duty is still
// signed from a quorum of honest COMMITs. A victim that sees only three COMMITs, the bad one among them, and no
// later COMMIT has no honest quorum in its view: it gets no selection, its VC signs nothing and opens no leaf, and
// the other three sign without it (design log 27).
func TestAttesterByzantineCommitShare(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	slot := uint64(1*slotsPerEpoch + 1)
	bad := leader(slot, 1) // The round-1 leader commits like everyone else; its shares are bad.
	victim := (bad + 1) % operators
	shared := &badShares{bySlot: make(map[uint64][]*pbv1.QBFTPQRound1)}

	tc := startCluster(t, ctx, nil, func(idx int, comp *pqdv.Component) qbft.CommitAttachment {
		switch idx {
		case bad:
			return byzantineHook{Component: comp, bad: bad, shared: shared}
		case victim:
			return byzantineHook{Component: comp, bad: bad, victim: true, shared: shared}
		default:
			return comp
		}
	})

	tc.runSlotsExcept(t, ctx, []uint64{slot}, victim)

	signed := tc.requireSignedExcept(t, slot, victim)
	require.NotZero(t, signed.Signature)

	// The victim has no rho and no selection.
	sels, err := tc.nodes[victim].comp.Selections(ctx, core.NewAttesterDuty(slot))
	require.NoError(t, err)
	require.Empty(t, sels)

	var rho [pqdv.ShareSize]byte

	for _, n := range tc.nodes {
		if n.idx == victim {
			continue
		}

		sel := tc.selection(t, n, slot)
		require.Zero(t, sel.Decided>>bad&1, "node %d: rho from the COMMITs excludes the bad node", n.idx)
		rho = *sel.Rho
	}

	// The victim's VC never ran round 2: its leaf is still unused, so it would sign even another root there.
	leaf, err := tc.layout.AttestationLeaf(slot / slotsPerEpoch)
	require.NoError(t, err)

	quorum := pqdv.Quorums(operators, threshold, victim)[0]
	_, err = tc.nodes[victim].vc.signer.Round2Shares(leaf, pqdv.PadRoot([32]byte{0xee}), pqdv.Members(quorum), rho)
	require.NoError(t, err, "the victim's leaf was unused")

	tc.requireSharesOnlyOnCommits(t, 1)
}

// restartHook wraps a node's component in TestAttesterRestart.
type restartHook struct {
	*pqdv.Component

	slot      uint64
	hold      chan struct{} // Blocks CommitShares of the slot until closed (a live peer).
	committed chan struct{} // Signalled on CommitShares of the slot (the node before its crash).
	stall     bool          // Blocks CommitShares of the slot until the crash, so the COMMIT is never sent.
	decided   chan [32]byte // Gets the decided value hash of the slot (the restarted node).
	// broadcasts counts the node's messages of the slot: the transport runs Participating before each (the node
	// before its crash).
	broadcasts *atomic.Int32
	// prepared is whether the node broadcast a PREPARE before its COMMIT (the node before its crash). QBFT can commit on
	// the peers' PREPAREs before the node takes in the PRE-PREPARE, and then it never prepares.
	prepared *atomic.Bool
}

func (h restartHook) Participating(ctx context.Context, duty core.Duty) error {
	if duty.Slot == h.slot && h.broadcasts != nil {
		h.broadcasts.Add(1)
	}

	return h.Component.Participating(ctx, duty)
}

func (h restartHook) CommitShares(ctx context.Context, duty core.Duty, round int64, value proto.Message) ([]*pbv1.QBFTPQRound1, error) {
	if duty.Slot == h.slot && h.hold != nil {
		select {
		case <-h.hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	resp, err := h.Component.CommitShares(ctx, duty, round, value)

	if duty.Slot == h.slot && h.committed != nil {
		// The COMMIT's own Participating has run: one more means a PREPARE went out first (not the leader, so no
		// PRE-PREPARE).
		h.prepared.Store(h.broadcasts.Load() > 1)

		select {
		case h.committed <- struct{}{}:
		default:
		}

		if h.stall {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}

	return resp, err
}

func (h restartHook) Decided(ctx context.Context, duty core.Duty, valueHash [32]byte, value proto.Message, round int64, commits map[int64][]*pbv1.QBFTPQRound1) {
	if duty.Slot == h.slot && h.decided != nil {
		select {
		case h.decided <- valueHash:
		default:
		}
	}

	h.Component.Decided(ctx, duty, valueHash, value, round, commits)
}

// fromPeer returns the types of the messages of a peer in a sniffed instance (not their justifications).
func fromPeer(inst *pbv1.SniffedConsensusInstance, peerIdx int) []qbftcore.MsgType {
	var resp []qbftcore.MsgType

	for _, m := range inst.GetMsgs() {
		if msg := m.GetMsg().GetMsg(); msg.GetPeerIdx() == int64(peerIdx) {
			resp = append(resp, qbftcore.MsgType(msg.GetType()))
		}
	}

	return resp
}

// TestAttesterRestart covers the persisted participation fence and the restart barrier through the real Propose
// path: a node votes in a duty (a PREPARE, or a PREPARE and its round-1 COMMIT), crashes before it decides, and
// restarts (a new process: new component, consensus and boot time) within the duty. The restart's clock is an epoch
// earlier, so the clock-derived fence does not cover the duty: only the participation mark the crashed process synced
// before its first message does. The restarted node sends no message of the instance; as an observer it learns the
// decision from the other three, which decide with or without its pre-crash COMMIT, and forms rho from their COMMITs.
// Every node signs.
func TestAttesterRestart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		commit bool // Crash after the COMMIT, else after the PREPARE.
	}{
		{name: "after PREPARE", commit: false},
		{name: "after COMMIT", commit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testAttesterRestart(t, tc.commit)
		})
	}
}

func testAttesterRestart(t *testing.T, commit bool) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	slot := uint64(1*slotsPerEpoch + 3)
	duty := core.NewAttesterDuty(slot)
	x := (leader(slot, 1) + 1) % operators // Not the round-1 leader.

	var (
		restarted  atomic.Bool
		broadcasts atomic.Int32
		prepared   atomic.Bool
		hold       = make(chan struct{})
		committed  = make(chan struct{}, 1)
		decided    = make(chan [32]byte, 1)
	)

	tc := startCluster(t, ctx, nil, func(idx int, comp *pqdv.Component) qbft.CommitAttachment {
		switch {
		case idx != x:
			// The peers hold their COMMITs until the node has restarted, so none decides before.
			return restartHook{Component: comp, slot: slot, hold: hold}
		case restarted.Load():
			return restartHook{Component: comp, slot: slot, decided: decided}
		default:
			return restartHook{
				Component: comp, slot: slot, committed: committed, stall: !commit,
				broadcasts: &broadcasts, prepared: &prepared,
			}
		}
	})

	tc.currentSlot.Store(slot - slotsPerEpoch)

	for _, n := range tc.nodes {
		status, body := n.vc.postShares(n.vc.shares(slot))
		require.Equal(t, http.StatusOK, status, body)
	}

	data := tc.attestationData(slot, byte(slot))
	xCtx, crash := context.WithCancel(ctx)

	for _, n := range tc.nodes {
		pctx := ctx
		if n.idx == x {
			pctx = xCtx
		}

		go func() { _ = n.consensus.Propose(pctx, duty, data) }()
	}

	var wg sync.WaitGroup

	for _, n := range tc.nodes {
		if n.idx != x {
			wg.Go(func() { n.vc.attest(ctx, slot) })
		}
	}

	// The node prepared: it sent its PREPARE and is at its round-1 COMMIT. With commit, it sends the COMMIT with its
	// round-1 shares, else it stalls there; it cannot decide (the peers hold their COMMITs). Let its messages reach the
	// peers, then crash it: its instance stops undecided.
	select {
	case <-committed:
	case <-time.After(10 * time.Second):
		t.Fatal("the node did not prepare")
	}

	time.Sleep(100 * time.Millisecond)
	crash()

	sniffedX := func() []*pbv1.SniffedConsensusInstance {
		tc.sniffMu.Lock()
		defer tc.sniffMu.Unlock()

		var resp []*pbv1.SniffedConsensusInstance

		for _, inst := range tc.instances {
			if inst.GetPeerIdx() == int64(x) {
				resp = append(resp, inst)
			}
		}

		return resp
	}

	// The node's votes before the crash: its PREPARE if it sent one, and its COMMIT if it got past CommitShares.
	var voted []qbftcore.MsgType
	if prepared.Load() {
		voted = append(voted, qbftcore.MsgPrepare)
	}

	if commit {
		voted = append(voted, qbftcore.MsgCommit)
	}

	// The crashed instance ended. Its sniff holds the messages its own loop took in, and a node's own vote reaches its
	// loop asynchronously (transport.Broadcast sends to self from a goroutine). After a PREPARE the loop is stalled in
	// CommitShares, so the node's own PREPARE may never reach it before the crash. So the crashed node's own view holds
	// a subset of its votes. What it sent is checked at the end, from the peers' views.
	require.Eventually(t, func() bool { return len(sniffedX()) == 1 }, 5*time.Second, 5*time.Millisecond)
	require.Subset(t, voted, fromPeer(sniffedX()[0], x), "the node's own view of its votes before the crash")

	tc.nodes[x].mu.Lock()
	_, ok := tc.nodes[x].decided[slot]
	tc.nodes[x].mu.Unlock()
	require.False(t, ok, "the node decided before the crash")

	// The crashed process synced the slot before its first message.
	_, err := os.Stat(tc.fencePath(x))
	require.NoError(t, err)

	// Control: the clock alone (an epoch before the duty) does not fence the duty; without the mark, a new process
	// would vote.
	fresh, err := pqdv.New(tc.config(x, tc.nodes[x].combiner, filepath.Join(t.TempDir(), "pq-fence.json")))
	require.NoError(t, err)
	require.False(t, fresh.Observer(duty))

	// Restart within the duty, with the same clock: only the persisted mark puts the instance behind the barrier.
	restarted.Store(true)
	tc.nodes[x] = tc.startNode(t, ctx, x, tc.nodes[x].vc)
	nx := tc.nodes[x]

	require.True(t, nx.comp.Observer(duty))

	// The VC posts its shares again: the restarted node refuses them as LATE (its instance may predate the restart), and
	// attaches none to a COMMIT.
	status, body := nx.vc.postShares(nx.vc.shares(slot))
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Contains(t, body, "LATE")

	value, err := core.UnsignedDataSetToProto(data)
	require.NoError(t, err)

	shares, err := nx.comp.CommitShares(ctx, duty, 1, value)
	require.NoError(t, err)
	require.Empty(t, shares)

	go func() { _ = nx.consensus.Propose(ctx, duty, data) }()

	close(hold)

	wg.Go(func() { nx.vc.attest(ctx, slot) })
	wg.Wait()

	signed := tc.requireSigned(t, slot)
	require.NotZero(t, signed.Signature)

	// The peers decided in round 1, with or without the pre-crash COMMIT; so did the observer, from theirs.
	for _, n := range tc.nodes {
		tc.requireDecidedRound(t, n, slot, 1)
	}

	// The observer decided the value too.
	select {
	case <-decided:
	case <-time.After(10 * time.Second):
		t.Fatal("the restarted node did not decide")
	}

	// Every instance has ended: the node voted only before the crash, never after.
	require.Eventually(t, func() bool {
		tc.sniffMu.Lock()
		defer tc.sniffMu.Unlock()

		return len(tc.instances) == operators+1
	}, 10*time.Second, 10*time.Millisecond)

	tc.sniffMu.Lock()
	instances := slices.Clone(tc.instances)
	tc.sniffMu.Unlock()

	// The crashed node's votes, as the peers took them in. A peer's sniff holds the messages its loop took in before
	// its instance ended, and a vote in flight at the crash (a slow stream under load) can arrive after a peer has
	// decided without it, as at a real crash. So each peer holds a subset of the votes. At least one peer holds all of
	// them, which shows the node sent them before the crash. A node that crashed at its COMMIT without preparing sent
	// nothing.
	var (
		seenX   int
		allSeen bool
	)

	for _, inst := range instances {
		if inst.GetPeerIdx() == int64(x) {
			seenX++
			if seenX == 2 { // The restarted node's instance.
				require.Empty(t, fromPeer(inst, x), "the restarted node sent a message")
			}

			continue
		}

		got := fromPeer(inst, x)
		require.Subset(t, voted, got, "peer %d saw a message the node never sent before the crash", inst.GetPeerIdx())

		if len(got) == len(voted) {
			allSeen = true
		}
	}

	require.Equal(t, 2, seenX)
	require.True(t, allSeen || len(voted) == 0, "no peer saw the node's votes before the crash")
	tc.requireSharesOnlyOnCommits(t, 1)
}

// TestSignerOpenModes covers the open modes of the VC's signer: PROVISION on the first open, RESUME after a restart
// on the same records, and RECOVER after lost records, which refuses both rounds until the boot fence: from boot epoch
// C, the target C + 2 stays refused and C + 3 is the first allowed (BootFenceEpoch).
func TestSignerOpenModes(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	lock, p2pKeys, _ := cluster.NewForT(t, 1, threshold, operators, 1, random)

	files, xmss := keys(t, lock.Definition, p2pKeys)
	f := files[0]

	layout := orbitLayout()

	// The boot epoch C: the epoch of the first trusted upper bound of the time at the RECOVER start.
	const bootEpoch = anchorEpoch

	leaf, err := layout.AttestationLeaf(bootEpoch + 2)
	require.NoError(t, err)

	require.Equal(t, uint64(bootEpoch+3), pqdv.BootFenceEpoch(bootEpoch))
	fence, err := layout.AttestationLeaf(pqdv.BootFenceEpoch(bootEpoch))
	require.NoError(t, err)
	require.Equal(t, leaf+1, fence)

	open := func(records string, mode pqdv.OpenMode) (*pqdv.Signer, error) {
		password := bytes.Clone(f.password)
		defer clear(password)

		return pqdv.OpenSigner(f.keystore, password, f.cache, records, mode, f.pin)
	}

	round1 := func(s *pqdv.Signer, leaf uint32) error {
		_, err := s.Round1Share(leaf, pqdv.Members(pqdv.Quorums(operators, threshold, s.Index())[0]), pqdv.Round1Context(xmss, pqdv.DutyAttestation, 1, 1))
		return err
	}

	records := t.TempDir()

	_, err = open(t.TempDir(), 0)
	require.Error(t, err, "no default mode")

	// PROVISION, then a restart RESUMEs the same records.
	s, err := open(records, pqdv.OpenProvision)
	require.NoError(t, err)
	require.NoError(t, round1(s, leaf))
	s.Close()

	_, err = open(records, pqdv.OpenProvision)
	require.Error(t, err, "provision over existing records")

	s, err = open(records, pqdv.OpenResume)
	require.NoError(t, err)
	require.NoError(t, round1(s, leaf))
	s.Close()

	// RESUME never makes records: a wiped or wrong directory is refused.
	_, err = open(t.TempDir(), pqdv.OpenResume)
	require.Error(t, err)

	// RECOVER: both rounds refused until the fence of each partition.
	recovered := t.TempDir()
	s, err = open(recovered, pqdv.OpenRecover)
	require.NoError(t, err)

	state, err := s.GuardState(leaf)
	require.NoError(t, err)
	require.Equal(t, pqdv.GuardPending, state.Status)
	require.ErrorIs(t, round1(s, leaf), pqdv.ErrRefused)

	// The fence names its partition: the attestation partition, from the leaf of C + 3.
	require.NoError(t, s.RaiseFloor(state.Partition.First, fence))

	state, err = s.GuardState(fence)
	require.NoError(t, err)
	require.Equal(t, pqdv.GuardEnabled, state.Status)
	require.Equal(t, fence, state.Base)
	require.Equal(t, fence, state.Floor)
	require.ErrorIs(t, round1(s, leaf), pqdv.ErrRefused, "target C + 2 is at the fence F, not above it")
	require.NoError(t, round1(s, fence), "target C + 3 is the first above the fence")

	// A cursor at the exclusive end exhausts the one-off partition; a cursor past it is refused.
	parts, err := s.Partitions()
	require.NoError(t, err)
	require.Equal(t, uint32(0), parts[0].First)
	require.ErrorIs(t, s.RaiseFloor(0, parts[0].Last+2), pqdv.ErrRefused)
	require.NoError(t, s.RaiseFloor(0, parts[0].Last+1))

	state, err = s.GuardState(1)
	require.NoError(t, err)
	require.Equal(t, pqdv.GuardExhausted, state.Status)
	require.ErrorIs(t, round1(s, 1), pqdv.ErrRefused)
	s.Close()

	// RESUME with the class partitions still pending opens the signer: the fenced attestation partition signs, the
	// exhausted and the pending partitions refuse their own leaves.
	s, err = open(recovered, pqdv.OpenResume)
	require.NoError(t, err)

	defer s.Close()

	require.NoError(t, round1(s, fence))
	require.ErrorIs(t, round1(s, leaf), pqdv.ErrRefused, "the fence survives the restart")
	require.ErrorIs(t, round1(s, 1), pqdv.ErrRefused)
}

// TestPinnedImport covers the pin from the signed lock: a replaced cache with a keystore rewritten to match it, and
// import metadata that differs from the lock, are refused at import, by the combiner and by the signer.
func TestPinnedImport(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	lock, p2pKeys, _ := cluster.NewForT(t, 1, threshold, operators, 1, random)
	files, _ := keys(t, lock.Definition, p2pKeys)
	f := files[0]

	_, err := pqdv.OpenCombiner(f.public, f.cache, f.pin)
	require.NoError(t, err)

	// Replace the cache (one byte of its commitments) and rewrite the keystore checksum to match: a consistent pair
	// that only the pin from the lock catches.
	b, err := os.ReadFile(f.cache)
	require.NoError(t, err)

	b[len(b)-1] ^= 1
	replaced := filepath.Join(t.TempDir(), "cache.ssz")
	require.NoError(t, os.WriteFile(replaced, b, 0o600))

	var fields map[string]any
	pub, err := os.ReadFile(f.public)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(pub, &fields))

	sum := sha256.Sum256(b)
	cache, ok := fields["cache"].(map[string]any)
	require.True(t, ok, "keystore cache object")

	cache["sha256"] = hex.EncodeToString(sum[:])
	pub, err = json.Marshal(fields)
	require.NoError(t, err)

	rewritten := filepath.Join(t.TempDir(), "keystore-public.json")
	require.NoError(t, os.WriteFile(rewritten, pub, 0o600))

	_, err = pqdv.OpenCombiner(rewritten, replaced, f.pin)
	require.ErrorContains(t, err, "cache.sha256 differs from the pinned one")

	// Inconsistent import metadata, field by field.
	for name, mutate := range map[string]func(*pqdv.Pin){
		"pubkey":               func(p *pqdv.Pin) { p.PublicKey[0] ^= 1 },
		"shape":                func(p *pqdv.Pin) { p.Threshold = 2 },
		"leaves":               func(p *pqdv.Pin) { p.Ranges = p.Ranges[:1] },
		"cache.hash_tree_root": func(p *pqdv.Pin) { p.CacheRoot[0] ^= 1 },
	} {
		pin := f.pin
		pin.Ranges = slices.Clone(f.pin.Ranges)
		mutate(&pin)

		_, err := pqdv.OpenCombiner(f.public, f.cache, pin)
		require.ErrorContains(t, err, name, "combiner")

		_, err = pqdv.OpenSigner(f.keystore, f.password, f.cache, t.TempDir(), pqdv.OpenProvision, pin)
		require.ErrorContains(t, err, name, "signer")

		_, err = pqdv.OpenProvedSigner(f.keystore, f.password, t.TempDir(), pqdv.OpenProvision, pin)
		require.ErrorContains(t, err, name, "signer without the cache")
	}

	// A ceremony's key under a dealer's pin: the origin goes to tlxmss, which refuses it.
	dealerPin := f.pin
	dealerPin.Origin = pqdv.OriginDealer

	_, err = pqdv.OpenCombiner(f.public, f.cache, dealerPin)
	require.ErrorContains(t, err, "not by the expected dealer", "combiner")

	_, err = pqdv.OpenSigner(f.keystore, f.password, f.cache, t.TempDir(), pqdv.OpenProvision, dealerPin)
	require.ErrorContains(t, err, "not by the expected dealer", "signer")

	_, err = pqdv.OpenProvedSigner(f.keystore, f.password, t.TempDir(), pqdv.OpenProvision, dealerPin)
	require.ErrorContains(t, err, "not by the expected dealer", "signer without the cache")

	// The combiner serves the root it computed, the lock's.
	c, err := pqdv.OpenCombiner(f.public, f.cache, f.pin)
	require.NoError(t, err)
	defer c.Close()

	root, err := c.CacheRoot()
	require.NoError(t, err)
	require.Equal(t, f.pin.CacheRoot, root)

	// The keystore checksum covers every clear field: a keystore with cache.hash_tree_root removed no longer opens.
	edited := func(edit func(map[string]any)) string {
		var full map[string]any

		ks, err := os.ReadFile(f.keystore)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(ks, &full))
		edit(full)
		ks, err = json.Marshal(full)
		require.NoError(t, err)

		path := filepath.Join(t.TempDir(), "keystore.json")
		require.NoError(t, os.WriteFile(path, ks, 0o600))

		return path
	}

	rootless := edited(func(m map[string]any) { delete(m["cache"].(map[string]any), "hash_tree_root") })
	_, err = pqdv.OpenSigner(rootless, f.password, f.cache, t.TempDir(), pqdv.OpenProvision, f.pin)
	require.ErrorContains(t, err, "password is wrong or the keystore is damaged")

	// The keystore's chain_id must be the lock's, and its role a validator's (ERC-8519 loading, step 2).
	otherChain := f.pin
	otherChain.ChainID++
	_, err = pqdv.OpenSigner(f.keystore, f.password, f.cache, t.TempDir(), pqdv.OpenProvision, otherChain)
	require.ErrorContains(t, err, "keystore is for another chain")

	_, err = pqdv.OpenProvedSigner(f.keystore, f.password, t.TempDir(), pqdv.OpenProvision, otherChain)
	require.ErrorContains(t, err, "keystore is for another chain")

	noChain := f.pin
	noChain.ChainID = 0
	_, err = pqdv.OpenSigner(f.keystore, f.password, f.cache, t.TempDir(), pqdv.OpenProvision, noChain)
	require.ErrorContains(t, err, "pin without a chain id")

	// A keystore edited to name the pinned chain fails the checksum.
	retagged := edited(func(m map[string]any) { m["chain_id"] = m["chain_id"].(float64) + 1 })
	_, err = pqdv.OpenSigner(retagged, f.password, f.cache, t.TempDir(), pqdv.OpenProvision, otherChain)
	require.ErrorContains(t, err, "password is wrong or the keystore is damaged")

	roleless := edited(func(m map[string]any) { m["role"] = 1 })
	_, err = pqdv.OpenSigner(roleless, f.password, f.cache, t.TempDir(), pqdv.OpenProvision, f.pin)
	require.ErrorContains(t, err, "role is not a validator's")

	// A pinned layout must match the cluster's: its name and anchor epoch.
	require.NoError(t, f.pin.CheckLayout(orbitLayout()))

	later, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchorEpoch+1)
	require.NoError(t, err)
	require.ErrorContains(t, f.pin.CheckLayout(later), "anchor epoch")

	orbit, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleOrbit, anchorEpoch)
	require.NoError(t, err)
	require.ErrorContains(t, f.pin.CheckLayout(orbit), "layout differs")
}
