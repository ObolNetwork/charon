// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"testing"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
)

func newTestNode(t *testing.T, hybrid bool) host.Host {
	t.Helper()

	key, err := k1.GeneratePrivateKey()
	require.NoError(t, err)

	cfg := p2p.Config{TCPAddrs: []string{testutil.AvailableAddr(t).String()}, MainlineSecurity: !hybrid}

	h, err := p2p.NewNode(t.Context(), cfg, key, p2p.NewOpenGater(), false, p2p.NodeTypeTCP, nil)
	testutil.SkipIfBindErr(t, err)
	require.NoError(t, err)

	t.Cleanup(func() { _ = h.Close() })

	return h
}

// TestTransportRefusesClassical runs the frame transport on a host without hybrid post-quantum security, connected to
// a peer: neither an inbound nor an outbound frame stream carries a frame. (A hybrid host does not connect to a
// classical-only peer at all, see p2p.TestHybridNodeRefusesClassical.)
func TestTransportRefusesClassical(t *testing.T) {
	local, remote := newTestNode(t, false), newTestNode(t, false)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	require.NoError(t, remote.Connect(ctx, peer.AddrInfo{ID: local.ID(), Addrs: local.Addrs()}))

	// Inbound: the peer opens a frame stream and sends a frame.
	tr := newTransport(local, ProtocolID, 0, []peer.ID{local.ID(), remote.ID()})
	tr.listen(ctx)

	// The transport resets the stream at once, which NewStream may already see while it negotiates the protocol.
	if s, err := remote.NewStream(ctx, local.ID(), ProtocolID); err == nil {
		_, _ = s.Write(encodeFrame(0, 1, []uint64{42}, false))
	}

	require.Eventually(t, func() bool { return tr.err() != nil }, 5*time.Second, 10*time.Millisecond)
	require.ErrorContains(t, tr.err(), "without hybrid post-quantum security")

	tr.in[1].mu.Lock()
	require.False(t, tr.in[1].connected)
	require.Empty(t, tr.in[1].pending)
	tr.in[1].mu.Unlock()

	require.Zero(t, tr.recv[1].Load())
	tr.stop()

	// Outbound: the transport opens its frame stream to the peer and must not write to it.
	got := make(chan int, 1)

	remote.SetStreamHandler(ProtocolID, func(s network.Stream) {
		b := make([]byte, 64)
		n, _ := s.Read(b)
		got <- n
	})

	tr = newTransport(local, ProtocolID, 0, []peer.ID{local.ID(), remote.ID()})
	tr.open(ctx)

	tr.out[1].push(encodeFrame(0, 1, []uint64{42}, false))
	require.Eventually(t, func() bool { return tr.err() != nil }, 5*time.Second, 10*time.Millisecond)
	require.ErrorContains(t, tr.err(), "without hybrid post-quantum security")
	require.False(t, tr.out[1].isConnected())
	require.Zero(t, tr.sent[1].Load())

	select {
	case n := <-got:
		require.Zero(t, n, "no frame bytes reached the peer")
	case <-time.After(500 * time.Millisecond):
	}

	reports := tr.peerReports()
	require.Len(t, reports, 1)
	require.False(t, reports[0].Hybrid)
	require.Equal(t, "/tls/1.0.0", reports[0].Security)
}
