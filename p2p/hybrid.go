// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package p2p

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/libp2p/go-libp2p"
	ci "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// Hybrid post-quantum transport security, the security of every charon host (Config.MainlineSecurity, tests only,
// turns it off).
//
// A hybrid host has a single security transport: libp2p TLS 1.3 under its standard ID /tls/1.0.0 and wire format
// (certificate extension, ALPN muxer negotiation), with the key exchange limited to the hybrid group X25519MLKEM768.
// A peer that cannot negotiate that group (Noise only, or a TLS stack without ML-KEM) fails the handshake, and no
// connection is returned unless the negotiated group is X25519MLKEM768. There is no Noise and no classical fallback,
// so the unauthenticated multistream negotiation offers nothing to downgrade to, also inside relay circuits, which
// the host upgrades with the same transport. QUIC is off on a hybrid host: libp2p's QUIC transport builds its own TLS
// config, with no hook to restrict or read the key exchange group.
//
// This gives post-quantum confidentiality only. Authentication stays classical: peer IDs, ENRs and the TLS
// certificates are secp256k1, so an attacker with a quantum computer at handshake time could impersonate a peer.
// Post-quantum identities and ENRs are a later change.
//
// The swarm exposes neither the TLS state of a connection nor the transport behind it (network.Conn.As stops at the
// muxer, and a relay circuit reports no security protocol), so the evidence for a stream is its host: see
// RequireHybrid.

// HybridGroup is the only key exchange of a hybrid host.
const HybridGroup = tls.X25519MLKEM768

// circuitTransport is the transport name of a relayed (circuit v2) connection.
const circuitTransport = "p2p-circuit"

// hybridMarker is the peerstore key of the host's own peer that marks a hybrid host.
const hybridMarker = "charon/hybrid-pq"

// hybridSecurity is the security option of a hybrid host: only the hybrid TLS transport.
func hybridSecurity() libp2p.Option {
	return libp2p.Security(libp2ptls.ID, newHybridTLS)
}

// markHybrid records in the host's peerstore that it was built with hybridSecurity only.
func markHybrid(h host.Host) error {
	if err := h.Peerstore().Put(h.ID(), hybridMarker, true); err != nil {
		return errors.Wrap(err, "mark hybrid host")
	}

	return nil
}

// IsHybridHost returns whether the host was built with only the hybrid security transport: every host but one built
// with Config.MainlineSecurity.
func IsHybridHost(h host.Host) bool {
	v, err := h.Peerstore().Get(h.ID(), hybridMarker)
	if err != nil {
		return false
	}

	ok, _ := v.(bool)

	return ok
}

// ConnSecurity returns the security protocol of a connection: the negotiated protocol ID, p2p-circuit for a relayed
// connection (whose security libp2p does not report), or none.
func ConnSecurity(c network.Conn) string {
	state := c.ConnState()
	if state.Security != "" {
		return string(state.Security)
	} else if state.Transport == circuitTransport {
		return circuitTransport
	}

	return "none"
}

// RequireHybrid returns an error unless the stream runs over a connection with hybrid post-quantum key exchange: the
// host is a hybrid host, so every connection of it, direct or relayed, came from the hybrid TLS transport. Call it
// before sending or reading material that needs post-quantum confidentiality.
func RequireHybrid(h host.Host, s network.Stream) error {
	if !IsHybridHost(h) {
		return errors.New("libp2p host without hybrid post-quantum security (mainline test config), refusing stream",
			z.Str("security", ConnSecurity(s.Conn())))
	}

	switch security := ConnSecurity(s.Conn()); security {
	case libp2ptls.ID, circuitTransport:
		return nil
	default:
		return errors.New("connection is not hybrid post-quantum, refusing stream", z.Str("security", security))
	}
}

// hybridTLS is libp2p's TLS security transport restricted to the hybrid key exchange. It follows libp2p's transport,
// whose connection type is unexported, and checks the negotiated group after each handshake.
type hybridTLS struct {
	identity *libp2ptls.Identity
	local    peer.ID
	muxers   []string
	id       protocol.ID
	// groups are the offered key exchange groups; only tests change them.
	groups []tls.CurveID
}

var _ sec.SecureTransport = (*hybridTLS)(nil)

// newHybridTLS is the libp2p constructor of the transport.
func newHybridTLS(id protocol.ID, key ci.PrivKey, muxers []tptu.StreamMuxer) (*hybridTLS, error) {
	local, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return nil, errors.Wrap(err, "peer id")
	}

	identity, err := libp2ptls.NewIdentity(key)
	if err != nil {
		return nil, errors.Wrap(err, "tls identity")
	}

	var ids []string
	for _, m := range muxers {
		ids = append(ids, string(m.ID))
	}

	return &hybridTLS{identity: identity, local: local, muxers: ids, id: id, groups: []tls.CurveID{HybridGroup}}, nil
}

func (t *hybridTLS) ID() protocol.ID {
	return t.id
}

func (t *hybridTLS) config(p peer.ID) (*tls.Config, <-chan ci.PubKey) {
	conf, keyCh := t.identity.ConfigForPeer(p)
	conf.MinVersion = tls.VersionTLS13
	conf.CurvePreferences = t.groups

	return conf, keyCh
}

// SecureInbound runs the handshake as the server, choosing the client's preferred muxer as libp2p's TLS transport does.
func (t *hybridTLS) SecureInbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	conf, keyCh := t.config(p)

	alpn := conf.NextProtos
	conf.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		for _, proto := range info.SupportedProtos {
			for _, m := range t.muxers {
				if m == proto {
					conf.NextProtos = []string{proto}
					return conf, nil
				}
			}
		}

		return conf, nil
	}
	conf.NextProtos = append(append([]string(nil), t.muxers...), alpn...)

	c, err := t.handshake(ctx, tls.Server(insecure, conf), keyCh)
	if err != nil {
		_ = insecure.Close()
	}

	return c, err
}

// SecureOutbound runs the handshake as the client.
func (t *hybridTLS) SecureOutbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	conf, keyCh := t.config(p)
	conf.NextProtos = append(append([]string(nil), t.muxers...), conf.NextProtos...)

	c, err := t.handshake(ctx, tls.Client(insecure, conf), keyCh)
	if err != nil {
		_ = insecure.Close()
	}

	return c, err
}

func (t *hybridTLS) handshake(ctx context.Context, c *tls.Conn, keyCh <-chan ci.PubKey) (sec.SecureConn, error) {
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, errors.Wrap(err, "hybrid tls handshake")
	}

	state := c.ConnectionState()
	if state.CurveID != HybridGroup {
		return nil, errors.New("tls key exchange is not hybrid post-quantum", z.Str("group", state.CurveID.String()))
	}

	var remoteKey ci.PubKey
	select {
	case remoteKey = <-keyCh:
	default:
	}

	if remoteKey == nil {
		return nil, errors.New("no remote public key after the tls handshake")
	}

	remote, err := peer.IDFromPublicKey(remoteKey)
	if err != nil {
		return nil, errors.Wrap(err, "remote peer id")
	}

	muxer := state.NegotiatedProtocol
	if muxer == "libp2p" { // The ALPN of libp2p TLS without early muxer negotiation.
		muxer = ""
	}

	return &hybridConn{
		Conn:      c,
		local:     t.local,
		remote:    remote,
		remoteKey: remoteKey,
		state: network.ConnectionState{
			StreamMultiplexer:         protocol.ID(muxer),
			UsedEarlyMuxerNegotiation: muxer != "",
		},
	}, nil
}

// hybridConn is a TLS connection whose key exchange is X25519MLKEM768.
type hybridConn struct {
	*tls.Conn

	local     peer.ID
	remote    peer.ID
	remoteKey ci.PubKey
	state     network.ConnectionState
}

var _ sec.SecureConn = (*hybridConn)(nil)

func (c *hybridConn) LocalPeer() peer.ID                 { return c.local }
func (c *hybridConn) RemotePeer() peer.ID                { return c.remote }
func (c *hybridConn) RemotePublicKey() ci.PubKey         { return c.remoteKey }
func (c *hybridConn) ConnState() network.ConnectionState { return c.state }
