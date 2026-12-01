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
