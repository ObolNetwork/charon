// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft

import (
	"context"
	crand "crypto/rand"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/libp2p/go-libp2p"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/protocols"
	"github.com/obolnetwork/charon/core/consensus/timer"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	coremocks "github.com/obolnetwork/charon/core/mocks"
	"github.com/obolnetwork/charon/eth2util/enr"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

// link models a node's network: a shared upload queue at mbps and a one-way latency to every peer.
type link struct {
	mbps    float64
	latency time.Duration

	mu       sync.Mutex
	nextFree time.Time
	bytes    int64
}

// delay queues size bytes on the upload and returns when the last byte reaches the peer.
func (l *link) delay(size int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()

	start := now
	if l.nextFree.After(now) {
		start = l.nextFree
	}

	done := start.Add(time.Duration(float64(size*8) / (l.mbps * 1e6) * float64(time.Second)))
	l.nextFree = done
	l.bytes += int64(size)

	return done.Add(l.latency).Sub(now)
}

// growTimer ends round 1 at first and each later round r after another r seconds, like charon's linear proposer
// timers: 1.5 s, 3.5 s, 6.5 s, ...
type growTimer struct {
	start time.Time
	first time.Duration
}

func (g growTimer) Timer(r int64) (<-chan time.Time, func()) {
	end := g.first
	for k := int64(2); k <= r; k++ {
		end += time.Duration(k) * time.Second
	}

	tm := time.NewTimer(time.Until(g.start.Add(end)))

	return tm.C, func() { tm.Stop() }
}

func (growTimer) Type() timer.Type { return "test_grow" }

func (growTimer) Extensions() []string { return nil }

// blockValue returns a proposal value whose encoding is at least size bytes: an Electra block padded with 1 KB
// transactions, a stand-in for an Izar block carrying about 1.3 MB of leanXMSS attestation signatures. charon carries
// and hashes one proposal per instance as SSZ, as it would an Izar block.
func blockValue(t *testing.T, size int) core.UnsignedDataSet {
	t.Helper()

	p := testutil.RandomElectraVersionedProposal()
	payload := p.Electra.Block.Body.ExecutionPayload
	payload.Transactions = nil

	for {
		tx := make(bellatrix.Transaction, 1024)
		_, _ = crand.Read(tx)
		payload.Transactions = append(payload.Transactions, tx)

		if len(payload.Transactions)%64 != 0 {
			continue
		}

		value, err := core.NewVersionedProposal(p)
		require.NoError(t, err)

		set := core.UnsignedDataSet{testutil.RandomCorePubKey(t): value}
		pb, err := core.UnsignedDataSetToProto(set)
		require.NoError(t, err)

		if proto.Size(pb) >= size {
			return set
		}
	}
}

// blockRunSeq gives every run its own slot and libp2p identities: hosts of earlier runs must never share a peer ID.
var blockRunSeq uint64 = 1000

type blockRun struct {
	decided time.Duration // to the last live node's decision
	round   int64
	bytes   int64 // sent by all nodes
}

// TestQBFTBlockValues measures charon's QBFT (real consensus, transport, signing and libp2p on localhost) deciding
// block-sized values over modelled links: 35 ms one way and a per-node upload of 1 Gbps or 100 Mbps. Each message
// carries the full value (PRE-PREPARE, PREPARE, COMMIT and ROUND-CHANGE justifications), so upload dominates.
// Run with QBFT_BLOCK_BENCH=1; without it only a 100 KB sanity case runs. QBFT_BLOCK_NOLINK=1 skips the link model
// (charon's own processing only), and QBFT_BLOCK_KB=<n> runs one size, online, for profiling. Results of 01-02 are in
// design log 52.
func TestQBFTBlockValues(t *testing.T) {
	sizes := []int{100 << 10}
	mbpss := []float64{1000}
	runs := 1

	if os.Getenv("QBFT_BLOCK_BENCH") != "" {
		sizes = []int{100 << 10, 500 << 10, 1 << 20, 1536 << 10}
		mbpss = []float64{1000, 100}
		runs = 5
	}

	if kb := os.Getenv("QBFT_BLOCK_KB"); kb != "" { // A single size, online only: for profiling.
		n, err := strconv.Atoi(kb)
		require.NoError(t, err)

		sizes, mbpss, runs = []int{n << 10}, []float64{1000}, 3
	}

	for _, mbps := range mbpss {
		for _, size := range sizes {
			value := blockValue(t, size)

			for _, offlineLeader := range []bool{false, true} {
				if offlineLeader && os.Getenv("QBFT_BLOCK_KB") != "" {
					continue
				}

				var res []blockRun

				for range runs {
					blockRunSeq++
					res = append(res, runBlockValue(t, value, mbps, offlineLeader, blockRunSeq))
				}

				d := make([]time.Duration, 0, len(res))
				for _, r := range res {
					if r.decided < 0 {
						r.decided = time.Hour // No decision: sorts last.
					}

					d = append(d, r.decided)
				}

				slices.Sort(d)
				t.Logf("BLOCKBENCH mbps=%v size=%dKB offline_leader=%v round=%d decided p50=%v p95=%v max=%v wire=%.1fMB",
					mbps, size>>10, offlineLeader, res[0].round, d[len(d)/2].Round(time.Millisecond),
					d[(len(d)*95+99)/100-1].Round(time.Millisecond), d[len(d)-1].Round(time.Millisecond),
					float64(res[0].bytes)/1e6)
			}
		}
	}
}

// runBlockValue runs one 4-node instance for a proposer duty of slot and returns when every live node decided.
func runBlockValue(t *testing.T, value core.UnsignedDataSet, mbps float64, offlineLeader bool, slot uint64) blockRun {
	t.Helper()

	const nodes = 4

	duty := core.NewProposerDuty(slot)

	offline := -1
	if offlineLeader {
		offline = int(leader(duty, 1, nodes))
	}

	random := rand.New(rand.NewSource(int64(slot)))
	lock, p2pkeys, _ := cluster.NewForT(t, 1, 3, nodes, 0, random)

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	var (
		peers []p2p.Peer
		hosts []host.Host
		infos []peer.AddrInfo
	)

	for i := range nodes {
		addr := testutil.AvailableAddr(t)
		mAddr, err := multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%d", addr.IP, addr.Port))
		require.NoError(t, err)

		h, err := libp2p.New(libp2p.Identity((*libp2pcrypto.Secp256k1PrivateKey)(p2pkeys[i])), libp2p.ListenAddrs(mAddr))
		testutil.SkipIfBindErr(t, err)
		require.NoError(t, err)

		defer func() { _ = h.Close() }()

		record, err := enr.Parse(lock.Operators[i].ENR)
		require.NoError(t, err)

		p, err := p2p.NewPeerFromENR(record, i)
		require.NoError(t, err)

		peers = append(peers, p)
		hosts = append(hosts, h)
		infos = append(infos, peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()})
	}

	for i := range nodes {
		for j := range nodes {
			if i != j {
				require.NoError(t, hosts[i].Connect(ctx, infos[j]))
			}
		}
	}

	var (
		start   = time.Now()
		decided = make(chan int64, nodes)
		links   []*link
		started []*Consensus
	)

	for i := range nodes {
		if i == offline {
			continue
		}

		deadliner := coremocks.NewDeadliner(t)
		deadliner.On("Add", mock.Anything).Return(core.DeadlineScheduled)
		deadliner.On("C").Return((<-chan core.Duty)(make(chan core.Duty)))

		// A recent genesis: with the zero time the mock's slot ticker overflows and spins (every next slot is already
		// past), burning a core per mock.
		bmock, err := beaconmock.New(ctx, beaconmock.WithGenesisTime(time.Now().Add(-time.Hour)))
		require.NoError(t, err)

		defer func() { _ = bmock.Close() }()

		sender := new(p2p.Sender)

		c, err := NewConsensus(ctx, bmock, func() eth2wrap.ForkForkSchedule { return nil }, hosts[i], sender,
			peers, p2pkeys[i], deadliner, func(core.Duty) bool { return true },
			func(*pbv1.SniffedConsensusInstance) {}, false)
		require.NoError(t, err)

		// The Gloas proposer round: round 1 ends at 1.5 s, then linearly longer rounds.
		c.timerFunc = func(core.Duty) timer.RoundTimer {
			return growTimer{start: start, first: 1500 * time.Millisecond}
		}

		l := &link{mbps: mbps, latency: 35 * time.Millisecond}
		links = append(links, l)
		h := hosts[i]
		// The modelled send outlives the instance: a node that decides cancels its instance at once, as the real
		// SendAsync has by then already queued the message.
		runCtx := ctx

		sendFunc := func(_ context.Context, id peer.ID, msg *pbv1.QBFTConsensusMsg) error {
			wait := l.delay(proto.Size(msg))

			go func() {
				select {
				case <-runCtx.Done():
				case <-time.After(wait):
					_ = sender.SendAsync(runCtx, h, protocols.QBFTv2ProtocolID, id, msg)
				}
			}()

			return nil
		}
		if os.Getenv("QBFT_BLOCK_NOLINK") == "" {
			c.sendFunc = sendFunc
		}

		c.SubscribeDecided(func(_ context.Context, _ core.Duty, round, _ int64) { decided <- round })
		started = append(started, c)
	}

	// Start every node only once all have registered their QBFT handler, so no early message is refused.
	start = time.Now()

	for _, c := range started {
		c.Start(ctx)

		go func() {
			if err := c.Propose(ctx, duty, value); err != nil && ctx.Err() == nil {
				t.Logf("node propose: %v", err)
			}
		}()
	}

	live := nodes
	if offline >= 0 {
		live--
	}

	var round int64

	for range live {
		select {
		case r := <-decided:
			round = max(round, r)
		case <-ctx.Done():
			return blockRun{decided: -1} // No decision within 20 s.
		}
	}

	res := blockRun{decided: time.Since(start), round: round}

	time.Sleep(200 * time.Millisecond) // Let the last COMMITs leave the modelled uploads.

	for _, l := range links {
		l.mu.Lock()
		res.bytes += l.bytes
		l.mu.Unlock()
	}

	return res
}
