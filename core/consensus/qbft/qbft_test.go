// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft_test

import (
	"context"
	"fmt"
	"math/rand"
	"sync/atomic"
	"testing"
	"time"

	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/libp2p/go-libp2p"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/promauto"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/qbft"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	coremocks "github.com/obolnetwork/charon/core/mocks"
	"github.com/obolnetwork/charon/eth2util/enr"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

func TestQBFTConsensus(t *testing.T) {
	tests := []struct {
		name      string
		threshold int
		nodes     int
	}{
		{
			name:      "2-of-3",
			threshold: 2,
			nodes:     3,
		},
		{
			name:      "3-of-4",
			threshold: 3,
			nodes:     4,
		},
		{
			name:      "4-of-4",
			threshold: 4,
			nodes:     4,
		},
		{
			name:      "4-of-6",
			threshold: 4,
			nodes:     6,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testQBFTConsensus(t, tt.threshold, tt.nodes, core.Duty{Type: core.DutyAttester, Slot: 1},
				func(t *testing.T, pubkey core.PubKey) core.UnsignedDataSet {
					t.Helper()

					return core.UnsignedDataSet{pubkey: testutil.RandomCoreAttestationData(t)}
				})
		})
	}
}

// TestQBFTConsensusNoPayload asserts the cluster agrees on the no payload attestation data,
// the no-block outcome of the duty, like on any other value.
func TestQBFTConsensusNoPayload(t *testing.T) {
	testQBFTConsensus(t, 3, 4, core.Duty{Type: core.DutyPayloadAttestation, Slot: 1},
		func(t *testing.T, pubkey core.PubKey) core.UnsignedDataSet {
			t.Helper()

			data, err := core.NewNoPayloadAttestationData(eth2spec.DataVersionGloas, 1)
			require.NoError(t, err)

			return core.UnsignedDataSet{pubkey: data}
		})
}

// testQBFTConsensus tests a consensus instance with size of threshold-of-nodes proposing the
// value returned by newValue for the duty. Note it only instantiates the minimum amount of
// peers, ie threshold.
func testQBFTConsensus(t *testing.T, threshold, nodes int, duty core.Duty, newValue func(*testing.T, core.PubKey) core.UnsignedDataSet) {
	t.Helper()

	seed := 0
	random := rand.New(rand.NewSource(int64(seed)))
	lock, p2pkeys, _ := cluster.NewForT(t, 1, threshold, nodes, seed, random)

	var (
		peers        []p2p.Peer
		hosts        []host.Host
		hostsInfo    []peer.AddrInfo
		components   []*qbft.Consensus
		results      = make(chan core.UnsignedDataSet, threshold)
		decisions    = make(chan decision, threshold)
		runErrs      = make(chan error, threshold)
		sniffed      = make(chan int, threshold)
		deadlineChan = make(chan core.Duty)
		ctx, cancel  = context.WithCancel(context.Background())
	)
	defer cancel()

	// Add a test timeout to fail fast instead of waiting for CI's 10-minute timeout
	testCtx, testCancel := context.WithTimeout(ctx, 30*time.Second)
	defer testCancel()

	// Create hosts and enrs (only for threshold).
	for i := range threshold {
		addr := testutil.AvailableAddr(t)
		mAddr, err := multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%d", addr.IP, addr.Port))
		require.NoError(t, err)

		priv := (*libp2pcrypto.Secp256k1PrivateKey)(p2pkeys[i])
		h, err := libp2p.New(libp2p.Identity(priv), libp2p.ListenAddrs(mAddr))
		testutil.SkipIfBindErr(t, err)
		require.NoError(t, err)

		record, err := enr.Parse(lock.Operators[i].ENR)
		require.NoError(t, err)

		p, err := p2p.NewPeerFromENR(record, i)
		require.NoError(t, err)

		hostsInfo = append(hostsInfo, peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()})
		peers = append(peers, p)
		hosts = append(hosts, h)
	}

	// Connect each host with its peers (establish actual connections, not just add addresses)
	for i := range threshold {
		for j := range threshold {
			if i == j {
				continue
			}

			err := hosts[i].Connect(ctx, hostsInfo[j])
			require.NoError(t, err)
		}
	}

	// Create consensus components
	for i := range threshold {
		sniffer := func(msgs *pbv1.SniffedConsensusInstance) {
			sniffed <- len(msgs.GetMsgs())
		}

		gaterFunc := func(core.Duty) bool { return true }

		deadliner := coremocks.NewDeadliner(t)
		deadliner.On("Add", mock.Anything).Return(core.DeadlineScheduled)
		deadliner.On("C").Return((<-chan core.Duty)(deadlineChan))

		// Create a mock beacon client for test
		// Use zero genesis time so timer uses relative timing instead of absolute slot-based timing
		bmock, err := beaconmock.New(t.Context(), beaconmock.WithGenesisTime(time.Time{}))
		require.NoError(t, err)

		c, err := qbft.NewConsensus(t.Context(), bmock, func() eth2wrap.ForkForkSchedule { return nil }, hosts[i], new(p2p.Sender), peers, p2pkeys[i], deadliner, gaterFunc, sniffer, false)
		require.NoError(t, err)

		var stored atomic.Bool

		c.Subscribe(func(_ context.Context, _ core.Duty, set core.UnsignedDataSet) error {
			stored.Store(true)

			results <- set

			return nil
		})
		c.SubscribeDecided(func(_ context.Context, decided core.Duty, round int64, firstLeader int64) {
			decisions <- decision{duty: decided, round: round, firstLeader: firstLeader, stored: stored.Load()}
		})
		c.Start(t.Context())

		components = append(components, c)
	}

	pubkey := testutil.RandomCorePubKey(t)
	decidedBefore := decidedTotal(t, duty.Type.String())

	// Start all components.
	for i, c := range components {
		go func(ctx context.Context, i int, c *qbft.Consensus) {
			runErrs <- c.Propose(
				log.WithCtx(ctx, z.Int("node", i), z.Str("peer", p2p.PeerName(hosts[i].ID()))),
				duty,
				newValue(t, pubkey),
			)
		}(ctx, i, c)
	}

	var (
		count  int
		result core.UnsignedDataSet
	)

	for {
		select {
		case <-testCtx.Done():
			t.Fatal("test timed out waiting for consensus")
		case err := <-runErrs:
			testutil.RequireNoError(t, err)
		case res := <-results:
			t.Logf("Got result: %#v", res)

			if count == 0 {
				result = res
			} else {
				require.Equal(t, result, res)
			}

			count++
		}

		if count == threshold {
			break
		}
	}

	// Each node reports its decision once, with the round 1 leader.
	firstLeader := (int64(duty.Slot) + int64(duty.Type) + 1) % int64(threshold)

	for range threshold {
		d := <-decisions
		require.Equal(t, duty, d.duty)
		require.GreaterOrEqual(t, d.round, int64(1))
		require.Equal(t, firstLeader, d.firstLeader)
		require.True(t, d.stored, "decision reported before the value")
	}

	require.Empty(t, decisions)
	require.InDelta(t, float64(threshold), decidedTotal(t, duty.Type.String())-decidedBefore, 0.0001)

	cancel()

	for range threshold {
		require.NotZero(t, <-sniffed)
	}
}

// decision is a decision reported to a decided subscriber.
type decision struct {
	duty        core.Duty
	round       int64
	firstLeader int64
	stored      bool // The value subscriber was called before.
}

// decidedTotal returns the sum of the decided instances counter of the duty type.
func decidedTotal(t *testing.T, dutyType string) float64 {
	t.Helper()

	registry, err := promauto.NewRegistry(prometheus.Labels{})
	require.NoError(t, err)

	mfa, err := registry.Gather()
	require.NoError(t, err)

	var total float64

	for _, mf := range mfa {
		if mf.GetName() != "core_consensus_decided_total" {
			continue
		}

		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "duty" && l.GetValue() == dutyType {
					total += m.GetCounter().GetValue()
				}
			}
		}
	}

	return total
}

// observerHook is a commit attachment that marks every instance as one the node may have voted in before a restart.
type observerHook struct {
	decided chan [32]byte
}

func (observerHook) CommitShares(context.Context, core.Duty, int64, proto.Message) ([]*pbv1.QBFTPQRound1, error) {
	return nil, nil
}

func (h observerHook) Decided(_ context.Context, _ core.Duty, valueHash [32]byte, _ proto.Message, _ int64, _ map[int64][]*pbv1.QBFTPQRound1) {
	h.decided <- valueHash
}

func (observerHook) ObserveCommit(context.Context, core.Duty, int64, int64, [32]byte, []*pbv1.QBFTPQRound1) {
}

func (observerHook) Observer(core.Duty) bool { return true }

func (observerHook) Participating(context.Context, core.Duty) error { return nil }

func (observerHook) Starting(context.Context, core.Duty) error { return nil }

// TestQBFTConsensusObserver runs a 3-of-4 cluster in which one node is behind the restart barrier: it sends no QBFT
// message of the instance, yet learns the decision from the other three, which decide without it.
func TestQBFTConsensusObserver(t *testing.T) {
	const nodes = 4

	duty := core.NewAttesterDuty(1)
	observer := int((int64(duty.Slot)+int64(duty.Type)+1)%nodes+1) % nodes // Not the round-1 leader.

	random := rand.New(rand.NewSource(0))
	lock, p2pkeys, _ := cluster.NewForT(t, 1, 3, nodes, 0, random)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var (
		peers   []p2p.Peer
		hosts   []host.Host
		infos   []peer.AddrInfo
		sniffed = make(chan *pbv1.SniffedConsensusInstance, nodes)
		values  = make(chan core.UnsignedDataSet, nodes)
		hook    = observerHook{decided: make(chan [32]byte, 1)}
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

	observedBefore := counterTotal(t, "core_consensus_restart_skipped_total", duty.Type.String())

	pubkey := testutil.RandomCorePubKey(t)
	value := core.UnsignedDataSet{pubkey: testutil.RandomCoreAttestationData(t)}
	errs := make(chan error, nodes)

	for i := range nodes {
		deadliner := coremocks.NewDeadliner(t)
		deadliner.On("Add", mock.Anything).Return(core.DeadlineScheduled)
		deadliner.On("C").Return((<-chan core.Duty)(make(chan core.Duty)))

		bmock, err := beaconmock.New(t.Context(), beaconmock.WithGenesisTime(time.Time{}))
		require.NoError(t, err)

		c, err := qbft.NewConsensus(t.Context(), bmock, func() eth2wrap.ForkForkSchedule { return nil }, hosts[i], new(p2p.Sender),
			peers, p2pkeys[i], deadliner, func(core.Duty) bool { return true },
			func(inst *pbv1.SniffedConsensusInstance) { sniffed <- inst }, false)
		require.NoError(t, err)

		if i == observer {
			c.RegisterCommitAttachment(hook)
		}

		c.Subscribe(func(_ context.Context, _ core.Duty, set core.UnsignedDataSet) error {
			values <- set
			return nil
		})
		c.Start(ctx)

		go func() { errs <- c.Propose(ctx, duty, value) }()
	}

	// Every node decides the value, the observer from the others' COMMITs, a real certificate.
	for range nodes {
		select {
		case set := <-values:
			require.Equal(t, value, set)
		case <-ctx.Done():
			t.Fatal("timeout waiting for decisions")
		}
	}

	select {
	case <-hook.decided:
	case <-ctx.Done():
		t.Fatal("the observer's hook got no decision")
	}

	for range nodes {
		require.NoError(t, <-errs)
	}

	// No node, the observer included, saw a message from the observer.
	cancel()

	for range nodes {
		inst := <-sniffed
		for _, m := range inst.GetMsgs() {
			require.NotEqual(t, int64(observer), m.GetMsg().GetMsg().GetPeerIdx(), "node %d saw a message of the observer", inst.GetPeerIdx())
		}
	}

	require.InDelta(t, 1, counterTotal(t, "core_consensus_restart_skipped_total", duty.Type.String())-observedBefore, 0.0001)
}

// counterTotal returns the sum of a counter of the duty type.
func counterTotal(t *testing.T, name, dutyType string) float64 {
	t.Helper()

	registry, err := promauto.NewRegistry(prometheus.Labels{})
	require.NoError(t, err)

	mfa, err := registry.Gather()
	require.NoError(t, err)

	var total float64

	for _, mf := range mfa {
		if mf.GetName() != name {
			continue
		}

		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "duty" && l.GetValue() == dutyType {
					total += m.GetCounter().GetValue()
				}
			}
		}
	}

	return total
}
