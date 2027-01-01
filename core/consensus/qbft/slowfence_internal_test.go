// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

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
	"github.com/obolnetwork/charon/core/consensus/timer"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	coremocks "github.com/obolnetwork/charon/core/mocks"
	"github.com/obolnetwork/charon/eth2util/enr"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

// absTimer ends round r at start + first + (r-1)*step: absolute deadlines like eager_ahead_split, a long round 1 then
// short rounds.
type absTimer struct {
	start       time.Time
	first, step time.Duration
}

func (a absTimer) Timer(r int64) (<-chan time.Time, func()) {
	tm := time.NewTimer(time.Until(a.start.Add(a.first + time.Duration(r-1)*a.step)))
	return tm.C, func() { tm.Stop() }
}

func (absTimer) Type() timer.Type { return "test_abs" }

func (absTimer) Extensions() []string { return nil }

// slowFenceHook is a commit attachment whose participation fence takes stall on its first call for each slot, like a
// slow fsync, and returns at once afterwards.
type slowFenceHook struct {
	stall time.Duration

	mu   sync.Mutex
	mark map[uint64]bool
}

func (*slowFenceHook) CommitShares(context.Context, core.Duty, int64, proto.Message) ([]*pbv1.QBFTPQRound1, error) {
	return nil, nil
}

func (*slowFenceHook) Decided(context.Context, core.Duty, [32]byte, proto.Message, int64, map[int64][]*pbv1.QBFTPQRound1) {
}

func (*slowFenceHook) ObserveCommit(context.Context, core.Duty, int64, int64, [32]byte, []*pbv1.QBFTPQRound1) {
}

func (*slowFenceHook) Observer(core.Duty) bool { return false }

func (h *slowFenceHook) Participating(_ context.Context, duty core.Duty) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.mark[duty.Slot] {
		return nil
	}

	time.Sleep(h.stall)
	h.mark[duty.Slot] = true

	return nil
}

func (h *slowFenceHook) Starting(ctx context.Context, duty core.Duty) error {
	return h.Participating(ctx, duty)
}

// TestSlowFenceOfflineLeader reproduces job-0006 B1 slot 79: the round-1 leader is offline, so each live node's first
// message is its round-2 ROUND-CHANGE at the round-1 timeout. A participation fence slower than round 2 then loses
// round 2 at every node. The fence must be written before it, so round 2 decides.
func TestSlowFenceOfflineLeader(t *testing.T) {
	for _, stall := range []time.Duration{0, 750 * time.Millisecond} {
		t.Run(fmt.Sprint("stall=", stall), func(t *testing.T) {
			require.Equal(t, []int64{2, 2, 2}, runSlowFence(t, stall))
		})
	}
}

// runSlowFence runs a 4-node instance without its round-1 leader and returns the decided round of each live node.
func runSlowFence(t *testing.T, stall time.Duration) []int64 {
	t.Helper()

	const nodes = 4

	duty := core.NewAttesterDuty(1)
	offline := int(leader(duty, 1, nodes))

	random := rand.New(rand.NewSource(0))
	lock, p2pkeys, _ := cluster.NewForT(t, 1, 3, nodes, 0, random)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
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

		t.Cleanup(func() { _ = h.Close() })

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
		start  = time.Now()
		rounds = make(chan int64, nodes)
		value  = core.UnsignedDataSet{testutil.RandomCorePubKey(t): testutil.RandomCoreAttestationData(t)}
	)

	for i := range nodes {
		if i == offline {
			continue
		}

		deadliner := coremocks.NewDeadliner(t)
		deadliner.On("Add", mock.Anything).Return(core.DeadlineScheduled)
		deadliner.On("C").Return((<-chan core.Duty)(make(chan core.Duty)))

		bmock, err := beaconmock.New(t.Context(), beaconmock.WithGenesisTime(time.Time{}))
		require.NoError(t, err)

		c, err := NewConsensus(t.Context(), bmock, func() eth2wrap.ForkForkSchedule { return nil }, hosts[i], new(p2p.Sender),
			peers, p2pkeys[i], deadliner, func(core.Duty) bool { return true },
			func(*pbv1.SniffedConsensusInstance) {}, false)
		require.NoError(t, err)

		c.timerFunc = func(core.Duty) timer.RoundTimer {
			return absTimer{start: start, first: 2 * time.Second, step: 500 * time.Millisecond}
		}

		c.RegisterCommitAttachment(&slowFenceHook{stall: stall, mark: make(map[uint64]bool)})
		c.SubscribeDecided(func(_ context.Context, _ core.Duty, round, _ int64) { rounds <- round })
		c.Start(ctx)

		go func() { _ = c.Propose(ctx, duty, value) }()
	}

	var resp []int64

	for range nodes - 1 {
		select {
		case r := <-rounds:
			resp = append(resp, r)
		case <-ctx.Done():
			t.Fatal("timeout waiting for decisions")
		}
	}

	return resp
}
