// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pedersen_test

import (
	"testing"
	"time"

	kdkg "github.com/drand/kyber/share/dkg"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pedersen"
	"github.com/obolnetwork/charon/testutil"
)

// setupReshareBoards creates and connects numNodes test nodes with initialised boards.
func setupReshareBoards(t *testing.T, numNodes, threshold int) ([]*pedersen.TestNode, []byte) {
	t.Helper()

	var (
		peers   []peer.ID
		peerMap = make(map[peer.ID]cluster.NodeIdx)
		nodes   = make([]*pedersen.TestNode, numNodes)
		session = testutil.RandomArray32()
	)

	for i := range numNodes {
		nodes[i] = pedersen.NewTestNode(t, i)
		peerMap[nodes[i].NodeHost.ID()] = nodes[i].NodeIdx
		peers = append(peers, nodes[i].NodeHost.ID())
	}

	pedersen.ConnectTestNodes(t, nodes)

	for i := range nodes {
		nodes[i].InitBoard(t, threshold, peers, peerMap, session[:])
	}

	return nodes, session[:]
}

func justificationBundle(t *testing.T, dealerIndex uint32, session []byte) *kdkg.JustificationBundle {
	t.Helper()

	return &kdkg.JustificationBundle{
		DealerIndex: dealerIndex,
		Justifications: []kdkg.Justification{
			{ShareIndex: 1, Share: pedersen.RandomScalar(t)},
		},
		SessionID: session,
		Signature: []byte{1, 2, 3},
	}
}

// TestReshareBoardDoesNotBroadcastJustification asserts that in a reshare, a board never puts a
// justification on the wire. Charon reshares require every peer and do not use kyber's justification
// mechanism, so the board suppresses any justification and records it, and the ceremony aborts.
func TestReshareBoardDoesNotBroadcastJustification(t *testing.T) {
	const numNodes, threshold = 2, 2

	nodes, session := setupReshareBoards(t, numNodes, threshold)

	// Node 0 is a reshare dealer; node 1 is a plain receiver that would forward anything it gets.
	nodes[0].Config.Reshare = &pedersen.ReshareConfig{TotalShares: 1, NewThreshold: threshold}

	nodes[0].Board.PushJustifications(justificationBundle(t, 0, session))

	// The board must record the justification so the reshare aborts, instead of broadcasting it.
	require.True(t, nodes[0].Board.JustificationOccurred(), "board must record the suppressed justification")

	// The peer must never receive a justification: a reshare does not put them on the wire.
	select {
	case <-nodes[1].Board.IncomingJustification():
		t.Fatal("justification was broadcast to a peer")
	case <-time.After(500 * time.Millisecond):
	}
}

// TestReshareBoardAbortsOnReceivedJustification asserts that a reshare board which receives a
// justification from a peer (an honest board never sends one in a reshare) records it and does not
// forward it into the kyber pipeline, so the ceremony aborts.
func TestReshareBoardAbortsOnReceivedJustification(t *testing.T) {
	const numNodes, threshold = 2, 2

	nodes, session := setupReshareBoards(t, numNodes, threshold)

	// Node 1 is a reshare participant; node 0 is a plain dealer that still broadcasts.
	nodes[1].Config.Reshare = &pedersen.ReshareConfig{TotalShares: 1, NewThreshold: threshold}

	nodes[0].Board.PushJustifications(justificationBundle(t, 0, session))

	// The receiving reshare node must record the justification so the reshare aborts. The bundle
	// arrives over the network, so poll until the handler has processed it.
	require.Eventually(t, nodes[1].Board.JustificationOccurred, 2*time.Second, 20*time.Millisecond,
		"receiver must record the justification it was sent")

	// It must not forward the justification into the kyber pipeline.
	select {
	case <-nodes[1].Board.IncomingJustification():
		t.Fatal("received justification was forwarded into the reshare pipeline")
	case <-time.After(500 * time.Millisecond):
	}
}

// TestReshareBoardIgnoresNonParticipantJustification asserts that a justification from a peer that
// is not part of the ceremony has no effect on a reshare board.
func TestReshareBoardIgnoresNonParticipantJustification(t *testing.T) {
	const numNodes, threshold = 3, 2

	nodes, session := setupReshareBoards(t, numNodes, threshold)

	// Node 1 runs a reshare with node 0 only; node 2 is connected but not a participant.
	peerMap := make(map[peer.ID]cluster.NodeIdx)
	for _, n := range nodes[:2] {
		peerMap[n.NodeHost.ID()] = n.NodeIdx
	}

	nodes[1].Config.PeerMap = peerMap
	nodes[1].Config.Reshare = &pedersen.ReshareConfig{TotalShares: 1, NewThreshold: threshold}

	nodes[2].Board.PushJustifications(justificationBundle(t, 2, session))

	require.Never(t, nodes[1].Board.JustificationOccurred, 500*time.Millisecond, 20*time.Millisecond,
		"justification from a non-participant must be ignored")

	// The same message from a participant is recorded, so the one above was delivered and dropped.
	nodes[0].Board.PushJustifications(justificationBundle(t, 0, session))

	require.Eventually(t, nodes[1].Board.JustificationOccurred, 2*time.Second, 20*time.Millisecond)
}
