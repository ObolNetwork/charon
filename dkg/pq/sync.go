// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"sync/atomic"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/version"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/dkg/sync"
	"github.com/obolnetwork/charon/p2p"
)

// refuseGrace is how long a refusing operator keeps serving sync, so the refused peer learns of it.
const refuseGrace = time.Second

// errMismatch is the hint of a sync refusal: the peers signed another session hash.
const errMismatch = "peer runs another key ceremony: the definition and the charon version must match at all operators"

// newSession returns the session hash that the operators agree on via dkg/sync and that binds the bcast messages: a
// hash of the protocol, the definition hash and the digest of the PQ parameters. The sync protocol checks each peer's
// signature over it, so a peer with another definition or ceremony parameters is refused at connect, without a change to
// the sync wire format.
func newSession(protoID string, defHash []byte, params [32]byte) []byte {
	h := sha256.New()

	for _, field := range [][]byte{[]byte(protoID), defHash, params[:]} {
		_ = binary.Write(h, binary.BigEndian, uint64(len(field)))
		_, _ = h.Write(field)
	}

	return h.Sum(nil)
}

// syncer runs charon's dkg/sync protocol (as the classic DKG does) over the session hash: connection and agreement with
// all peers, step barriers and a soft shutdown.
type syncer struct {
	server          *sync.Server
	clients         []*sync.Client
	peers           []peer.ID
	step            int
	shutdownStarted atomic.Bool
	fatal           atomic.Pointer[error]
	onFatal         func(error)
}

// startSync connects to all peers via the sync protocol and returns once all agreed on the session (step 1), waiting at
// most timeout. The sync clients and server run until ctx ends. It returns the failure reason with an error. onFatal
// is called once with a sync failure after the start, as a peer that left.
func startSync(ctx context.Context, timeout time.Duration, h host.Host, key *k1.PrivateKey, session []byte,
	peerIDs []peer.ID, onFatal func(error),
) (*syncer, string, error) {
	// Note: libp2p signing does another hash of the session.
	hashSig, err := (*libp2pcrypto.Secp256k1PrivateKey)(key).Sign(session)
	if err != nil {
		return nil, reasonConfig, errors.Wrap(err, "sign session hash")
	}

	// DKG compatibility is minor version dependent.
	minorVersion := version.Version.Minor()

	s := &syncer{
		server:  sync.NewServer(h, len(peerIDs)-1, session, minorVersion),
		onFatal: onFatal,
	}
	s.server.Start(ctx)

	for _, pID := range peerIDs {
		if pID == h.ID() {
			continue
		}

		client := sync.NewClient(h, pID, hashSig, minorVersion, "")
		s.clients = append(s.clients, client)
		s.peers = append(s.peers, pID)

		go func() {
			err := client.Run(log.WithCtx(ctx, z.Str("peer", p2p.PeerName(pID))))
			if err != nil && ctx.Err() == nil && !s.shutdownStarted.Load() {
				s.setFatal(errors.Wrap(err, "sync failed with peer", z.Str("peer", p2p.PeerName(pID))))
			}
		}()
	}

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	lastLog := time.Now()

	for {
		if err := s.server.Err(); err != nil {
			// Keep answering for a moment, so the refused peer gets the error too instead of waiting for us.
			select {
			case <-waitCtx.Done():
			case <-time.After(refuseGrace):
			}

			return nil, reasonConfig, errors.Wrap(err, errMismatch)
		}

		if err := s.err(); err != nil {
			if strings.Contains(err.Error(), "peer responded with error") {
				return nil, reasonConfig, errors.Wrap(err, errMismatch)
			}

			return nil, reasonConnect, err
		}

		if waitCtx.Err() != nil {
			return nil, reasonConnect, errors.Wrap(waitCtx.Err(), "connect to peers (a peer without the hybrid "+
				"post-quantum key exchange X25519MLKEM768 never connects: it needs a charon with Go TLS ML-KEM support)")
		}

		var missing []string

		for i, client := range s.clients {
			if !client.IsConnected() {
				missing = append(missing, p2p.PeerName(s.peers[i]))
			}
		}

		if len(missing) == 0 {
			break
		}

		if time.Since(lastLog) >= 10*time.Second {
			log.Info(ctx, "Waiting for peers to connect; peers need the hybrid post-quantum key exchange X25519MLKEM768",
				z.Any("missing", missing))

			lastLog = time.Now()
		}

		time.Sleep(250 * time.Millisecond)
	}

	if err := s.server.AwaitAllConnected(waitCtx); err != nil {
		return nil, reasonConfig, errors.Wrap(err, errMismatch)
	}

	// Report later sync failures, as a peer that restarted mid-ceremony.
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if s.shutdownStarted.Load() {
					return
				}

				if err := s.server.Err(); err != nil {
					s.setFatal(err)
					return
				}
			}
		}
	}()

	// All peers start at step 0; step 1 means all agreed on the session.
	if err := s.nextStep(waitCtx); err != nil {
		if ferr := s.err(); ferr != nil {
			return nil, reasonConnect, ferr
		}

		return nil, reasonConnect, err
	}

	return s, "", nil
}

func (s *syncer) setFatal(err error) {
	if s.fatal.CompareAndSwap(nil, &err) && s.onFatal != nil {
		s.onFatal(err)
	}
}

// err returns the first sync failure.
func (s *syncer) err() error {
	if p := s.fatal.Load(); p != nil {
		return *p
	}

	return nil
}

// nextStep moves to the next step and waits until all peers reached it.
func (s *syncer) nextStep(ctx context.Context) error {
	s.step++

	for _, client := range s.clients {
		client.SetStep(s.step)
	}

	if err := s.server.AwaitAllAtStep(ctx, s.step); err != nil {
		return errors.Wrap(err, "sync step", z.Int("step", s.step))
	}

	return nil
}

// shutdown waits until all peers are at a last step and then stops the sync clients and server.
func (s *syncer) shutdown(ctx context.Context, timeout time.Duration) error {
	s.shutdownStarted.Store(true)

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := s.nextStep(ctx); err != nil {
		return errors.Wrap(err, "sync shutdown step")
	}

	for _, client := range s.clients {
		client.DisableReconnect()
	}

	for _, client := range s.clients {
		if err := client.Shutdown(ctx); err != nil {
			return errors.Wrap(err, "sync client shutdown")
		}
	}

	if err := s.server.AwaitAllShutdown(ctx); err != nil {
		return errors.Wrap(err, "sync server shutdown")
	}

	return nil
}
