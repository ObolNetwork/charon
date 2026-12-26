// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pedersen

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/share"
	"github.com/obolnetwork/charon/tbls"
	"github.com/obolnetwork/charon/testutil"
)

// reshareTestSecrets are a known-good 4-node, threshold-3 sharing of two validators, reused from
// the happy-path reshare test. They let a reshare run end to end without first running a DKG.
var (
	reshareTestSecrets = [4][2]string{
		{
			"698bf874afad4b65057c63e4b75485dd4c08af60b7d32fd7aa5e70bfce619c35",
			"057a6d79a11cb6006dca3f4bdb05c5f4fffa828034d3049eeda012cd5678dd3a",
		},
		{
			"6de2b6df0b0cae8a79dd58bafe3f4e33dfb386bbabf84cf82d5a17f8d93659d0",
			"37a01478c20b44eeceb26e20bb6a99984121455e2781945ccbc1f312a988c50c",
		},
		{
			"1d1ca6859f85b74188be77774318203799cbbd53db4969862f66385791632159",
			"110bbe177f9595b7c8a432449b135fffe84be54941ea4efa14f16dd4cc53368e",
		},
		{
			"5f15160ec053601a989370299922abf321cc9b2f45c33d7fb082d1d9f6e7f2d2",
			"05ab11a9035925a38ed963bf83a1f13149380644840b9075c92e8312bed831c1",
		},
	}
	reshareTestPubKeys = [2]string{
		"b1ff2b0be51638bf0a3f1d7cbebd09b53a19784a452fb006ba1c0984c19dfa64429102c65250866aab70a841fcf84725",
		"9530295879619a9d8cb25276c412f9443e98e4b117643579853a7c126cf98bcf263ccbd39f78786130e41d5b46ab29a1",
	}
)

const (
	reshareNodes     = 4
	reshareVals      = 2
	reshareThreshold = 3
	reshareSlowNode  = reshareNodes - 1

	errReshareKyber   = "pedersen reshare protocol failed"
	errReshareAborted = "justifications are not supported"
	errReshareCollect = "process pedersen reshare key"
)

// gatedHost wraps a libp2p host and blocks or delays outbound streams for one protocol, modelling a
// node whose messages on that protocol never reach, or are late reaching, its peers. It lets a test
// inject a delivery fault without any production hook: all other host behaviour delegates.
type gatedHost struct {
	host.Host

	proto protocol.ID
	to    peer.ID // Gate only streams to this peer, all peers if empty.
	block bool
	delay time.Duration
}

func (h *gatedHost) NewStream(ctx context.Context, p peer.ID, pids ...protocol.ID) (network.Stream, error) {
	if h.to != "" && p != h.to {
		return h.Host.NewStream(ctx, p, pids...)
	}

	for _, pid := range pids {
		if pid != h.proto {
			continue
		}

		if h.block {
			return nil, errors.New("test: outbound stream blocked")
		}

		if h.delay > 0 {
			select {
			case <-time.After(h.delay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}

	return h.Host.NewStream(ctx, p, pids...)
}

// setupReshareCeremony builds reshareNodes connected nodes with reshare-mode boards and a short
// phase duration for fast tests. inject, if non-nil, may replace node hosts before the boards are
// built, which is how a test injects a network fault.
func setupReshareCeremony(t *testing.T, inject func(nodes []*TestNode)) (nodes []*TestNode, oldShares [][]share.Share, pubKeys []tbls.PublicKey) {
	t.Helper()

	var (
		peers   []peer.ID
		peerMap = make(map[peer.ID]cluster.NodeIdx)
		session = testutil.RandomArray32()
	)

	nodes = make([]*TestNode, reshareNodes)
	for i := range reshareNodes {
		nodes[i] = NewTestNode(t, i)
		peerMap[nodes[i].NodeHost.ID()] = nodes[i].NodeIdx
		peers = append(peers, nodes[i].NodeHost.ID())
	}

	if inject != nil {
		inject(nodes)
	}

	ConnectTestNodes(t, nodes)

	for i := range nodes {
		nodes[i].InitBoard(t, reshareThreshold, peers, peerMap, session[:])
		// Shorten the phase so a missing response reaches the justification phase quickly.
		nodes[i].Config.PhaseDuration = time.Second
		nodes[i].Config.Reshare = &ReshareConfig{TotalShares: reshareVals, NewThreshold: reshareThreshold}
	}

	oldShares = make([][]share.Share, reshareNodes)
	for n := range reshareNodes {
		oldShares[n] = make([]share.Share, reshareVals)
		for v := range reshareVals {
			oldShares[n][v] = share.Share{
				SecretShare: tbls.PrivateKey(MustDecodeHex(t, reshareTestSecrets[n][v])),
				PubKey:      tbls.PublicKey(MustDecodeHex(t, reshareTestPubKeys[v])),
			}
		}
	}

	pubKeys = []tbls.PublicKey{
		tbls.PublicKey(MustDecodeHex(t, reshareTestPubKeys[0])),
		tbls.PublicKey(MustDecodeHex(t, reshareTestPubKeys[1])),
	}

	return nodes, oldShares, pubKeys
}

// runReshareCeremony runs the reshare on all nodes concurrently and returns each node's error. Nodes
// are left to fail on their own, a node waiting on a failed peer ends at its collect timeout.
func runReshareCeremony(t *testing.T, nodes []*TestNode, oldShares [][]share.Share, pubKeys []tbls.PublicKey) map[int]error {
	t.Helper()

	type result struct {
		node int
		err  error
	}

	results := make(chan result, len(nodes))

	for n := range nodes {
		go func() {
			shares, err := RunReshareDKG(t.Context(), nodes[n].Config, nodes[n].Board, oldShares[n], pubKeys)

			nodes[n].Shares = shares
			results <- result{node: n, err: err}
		}()
	}

	errs := make(map[int]error, len(nodes))

	for range nodes {
		select {
		case res := <-results:
			errs[res.node] = res.err
		case <-time.After(30 * time.Second):
			t.Fatal("timed out waiting for reshare nodes to return")
		}
	}

	return errs
}

// TestReshareFailsWhenResponseNeverSent runs a full reshare in which one node's response never
// reaches its peers, which takes every other node to the justification phase. The ceremony must
// fail on every node.
func TestReshareFailsWhenResponseNeverSent(t *testing.T) {
	nodes, oldShares, pubKeys := setupReshareCeremony(t, func(nodes []*TestNode) {
		n := nodes[reshareSlowNode]
		n.NodeHost = &gatedHost{Host: n.NodeHost, proto: protocol.ID(respBundleMsg), block: true}
	})

	errs := runReshareCeremony(t, nodes, oldShares, pubKeys)

	assertReshareFailedOnMissingResponse(t, nodes, errs)
}

// TestReshareFailsWhenResponseArrivesLate runs a full reshare in which one node's response is
// delivered only after its peers have passed the response phase, modelling a slow node. The outcome
// must match the silent-node case.
func TestReshareFailsWhenResponseArrivesLate(t *testing.T) {
	nodes, oldShares, pubKeys := setupReshareCeremony(t, func(nodes []*TestNode) {
		n := nodes[reshareSlowNode]
		// Hold the response past the justification phase, which arrives at ~2 phase durations.
		n.NodeHost = &gatedHost{Host: n.NodeHost, proto: protocol.ID(respBundleMsg), delay: 3 * time.Second}
	})

	errs := runReshareCeremony(t, nodes, oldShares, pubKeys)

	assertReshareFailedOnMissingResponse(t, nodes, errs)
}

// TestReshareFailsOnSingleDealerComplaint runs a full reshare in which one node never receives the
// deal of a single dealer and so complains about that dealer only. Kyber completes successfully on
// the dealer, which must still fail the reshare because it reached the justification phase.
func TestReshareFailsOnSingleDealerComplaint(t *testing.T) {
	const dealer, holder = reshareNodes - 1, 0

	nodes, oldShares, pubKeys := setupReshareCeremony(t, func(nodes []*TestNode) {
		n := nodes[dealer]
		n.NodeHost = &gatedHost{Host: n.NodeHost, proto: protocol.ID(dealBundleMsg), to: nodes[holder].NodeHost.ID(), block: true}
	})

	errs := runReshareCeremony(t, nodes, oldShares, pubKeys)

	for n := range nodes {
		require.Empty(t, nodes[n].Shares, "node %d must not produce new shares", n)

		if n == dealer {
			require.ErrorContains(t, errs[n], errReshareAborted)
			require.True(t, nodes[n].Board.JustificationOccurred())

			continue
		}

		// The other nodes complete kyber without the dealer, then never hear from it again.
		require.ErrorContains(t, errs[n], errReshareCollect, "node %d", n)
		require.False(t, nodes[n].Board.JustificationOccurred(), "node %d", n)
	}
}

// assertReshareFailedOnMissingResponse checks that no node produced new shares, that every node
// missing the slow node's response reached the justification phase and failed in kyber, and that
// the slow node failed waiting for its peers.
func assertReshareFailedOnMissingResponse(t *testing.T, nodes []*TestNode, errs map[int]error) {
	t.Helper()

	for n := range nodes {
		require.Empty(t, nodes[n].Shares, "node %d must not produce new shares", n)

		if n == reshareSlowNode {
			require.ErrorContains(t, errs[n], errReshareCollect)
			require.False(t, nodes[n].Board.JustificationOccurred())

			continue
		}

		require.ErrorContains(t, errs[n], errReshareKyber, "node %d", n)
		require.True(t, nodes[n].Board.JustificationOccurred(), "node %d", n)
	}
}
