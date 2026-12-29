// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package p2p

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"testing"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/testutil"
)

func newTestHybridTLS(t *testing.T, groups ...tls.CurveID) *hybridTLS {
	t.Helper()

	key, _, err := crypto.GenerateSecp256k1Key(rand.Reader)
	require.NoError(t, err)

	tr, err := newHybridTLS(libp2ptls.ID, key, []tptu.StreamMuxer{{ID: yamux.ID}})
	require.NoError(t, err)

	if len(groups) > 0 {
		tr.groups = groups
	}

	return tr
}

// handshake secures both ends of a pipe and returns their results.
func handshake(t *testing.T, client, server *hybridTLS) (sec.SecureConn, error, sec.SecureConn, error) { //nolint:revive // Test helper.
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	c, s := net.Pipe()

	type result struct {
		conn sec.SecureConn
		err  error
	}

	done := make(chan result, 1)

	go func() {
		conn, err := server.SecureInbound(ctx, s, "")
		done <- result{conn, err}
	}()

	cconn, cerr := client.SecureOutbound(ctx, c, server.local)
	if cerr != nil {
		_ = c.Close()
	}

	res := <-done

	return cconn, cerr, res.conn, res.err
}

func TestHybridTLSHandshake(t *testing.T) {
	client, server := newTestHybridTLS(t), newTestHybridTLS(t)

	cconn, cerr, sconn, serr := handshake(t, client, server)
	require.NoError(t, cerr)
	require.NoError(t, serr)

	require.Equal(t, server.local, cconn.RemotePeer())
	require.Equal(t, client.local, sconn.RemotePeer())
	require.Equal(t, tls.X25519MLKEM768, cconn.(*hybridConn).ConnectionState().CurveID)
	require.Equal(t, tls.X25519MLKEM768, sconn.(*hybridConn).ConnectionState().CurveID)
	require.Equal(t, protocol.ID(yamux.ID), cconn.ConnState().StreamMultiplexer)
}

// TestHybridTLSRefusesClassical: a TLS peer that offers only a classical group gets no connection, as client or server.
func TestHybridTLSRefusesClassical(t *testing.T) {
	hybrid, classical := newTestHybridTLS(t), newTestHybridTLS(t, tls.X25519)

	cconn, cerr, sconn, serr := handshake(t, classical, hybrid)
	require.Error(t, serr)
	require.Nil(t, sconn)
	require.Error(t, cerr)
	require.Nil(t, cconn)

	cconn, cerr, sconn, serr = handshake(t, hybrid, classical)
	require.Error(t, cerr)
	require.Nil(t, cconn)
	require.Error(t, serr)
	require.Nil(t, sconn)
}

func newTestNode(t *testing.T, hybrid bool, opts ...libp2p.Option) host.Host {
	t.Helper()

	cfg := Config{TCPAddrs: []string{testutil.AvailableAddr(t).String()}, MainlineSecurity: !hybrid}

	key, err := k1.GeneratePrivateKey()
	require.NoError(t, err)

	h, err := NewNode(t.Context(), cfg, key, NewOpenGater(), false, NodeTypeQUIC, nil, opts...)
	testutil.SkipIfBindErr(t, err)
	require.NoError(t, err)

	t.Cleanup(func() { _ = h.Close() })

	return h
}

func connect(ctx context.Context, a, b host.Host) error {
	return a.Connect(ctx, peer.AddrInfo{ID: b.ID(), Addrs: b.Addrs()})
}

// TestHybridNodes: two hybrid nodes connect with X25519MLKEM768 under /tls/1.0.0, QUIC off, and RequireHybrid accepts
// their streams.
func TestHybridNodes(t *testing.T) {
	a, b := newTestNode(t, true), newTestNode(t, true)
	require.True(t, IsHybridHost(a))

	for _, addr := range a.Addrs() {
		require.NotContains(t, addr.String(), "quic", "a hybrid node has no QUIC")
	}

	require.NoError(t, connect(t.Context(), a, b))

	const proto = "/test/hybrid"

	b.SetStreamHandler(proto, func(s network.Stream) {
		require.NoError(t, RequireHybrid(b, s))
		_ = s.Close()
	})

	s, err := a.NewStream(t.Context(), b.ID(), proto)
	require.NoError(t, err)
	require.Equal(t, libp2ptls.ID, ConnSecurity(s.Conn()))
	require.NoError(t, RequireHybrid(a, s))
	_ = s.Close()
}

// TestHybridNodeRefusesClassical: a hybrid node cannot connect, in either direction, with a node that has only Noise
// or only TLS with a classical group; a mainline node, whose Go TLS offers X25519MLKEM768 by default, can.
func TestHybridNodeRefusesClassical(t *testing.T) {
	hybrid := newTestNode(t, true)

	x25519TLS := func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (*hybridTLS, error) {
		tr, err := newHybridTLS(id, key, muxers)
		if err != nil {
			return nil, err
		}

		tr.groups = []tls.CurveID{tls.X25519}

		return tr, nil
	}

	classical := map[string]host.Host{
		"noise":      newTestNode(t, false, libp2p.Security(noise.ID, noise.New)),
		"tls_x25519": newTestNode(t, false, libp2p.Security(libp2ptls.ID, x25519TLS)),
	}

	for name, c := range classical {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			require.Error(t, connect(ctx, c, hybrid))
			require.Error(t, connect(ctx, hybrid, c))
			require.Empty(t, hybrid.Network().ConnsToPeer(c.ID()))
		})
	}

	// A mainline node negotiates the hybrid group with a hybrid node, but its own streams are not proven hybrid.
	mainline, other := newTestNode(t, false), newTestNode(t, false)
	require.False(t, IsHybridHost(mainline))
	require.NoError(t, connect(t.Context(), mainline, hybrid))
	require.NoError(t, connect(t.Context(), mainline, other))

	other.SetStreamHandler("/test/none", func(s network.Stream) { _ = s.Close() })

	s, err := mainline.NewStream(t.Context(), other.ID(), "/test/none")
	require.NoError(t, err)
	require.ErrorContains(t, RequireHybrid(mainline, s), "without hybrid post-quantum security")
	_ = s.Reset()
}
