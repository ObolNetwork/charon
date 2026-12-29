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

// refuseWait bounds the wait of awaitRefusals, for a peer that never answers.
const refuseWait = 10 * time.Second

// mismatchHint is the hint of a sync refusal for a signature over another session hash.
const mismatchHint = "peer runs another key ceremony: the definition and the leaves must match at all operators"

// withMismatchHint adds the hint to a sync error for a signature over another session hash (the text is that of
// dkg/sync/server.go). Other sync errors, such as another charon version, stay as they are.
func withMismatchHint(err error) error {
	if strings.Contains(err.Error(), "invalid definition hash signature") {
		return errors.Wrap(err, mismatchHint)
	}

	return err
}

// newSession returns the session hash that the operators agree on via dkg/sync: a hash of what the session is for, the
// definition hash and the leaves. The sync protocol checks the signature of each peer over it, so a peer with another
// definition or another number of leaves is refused at connect.
func newSession(purpose string, defHash []byte, leaves int) []byte {
	h := sha256.New()

	for _, field := range [][]byte{[]byte(purpose), defHash, binary.BigEndian.AppendUint64(nil, uint64(leaves))} {
		_ = binary.Write(h, binary.BigEndian, uint64(len(field)))
		_, _ = h.Write(field)
	}

	return h.Sum(nil)
}

// syncer runs the dkg/sync protocol of charon (as the DKG does) over the session hash: connection and agreement with
// all peers, step barriers and a soft shutdown.
type syncer struct {
	server  *sync.Server
	clients []*sync.Client
	peers   []peer.ID
	// step is the step of this operator. It is not safe for concurrent use: one goroutine moves the steps.
	step            int
	shutdownStarted atomic.Bool
	fatal           firstError
	onFatal         func(error)
}

// startSync connects to all peers via the sync protocol and returns once all agreed on the session (step 1). The sync
// clients and server run until ctx ends. onFatal is called once with a sync failure after the start.
func startSync(ctx context.Context, h host.Host, key *k1.PrivateKey, session []byte, peerIDs []peer.ID,
	onFatal func(error),
) (*syncer, error) {
	// Note: libp2p signing does another hash of the session.
	hashSig, err := (*libp2pcrypto.Secp256k1PrivateKey)(key).Sign(session)
	if err != nil {
		return nil, errors.Wrap(err, "sign session hash")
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
				s.setFatal(errors.Wrap(err, "sync failed with peer "+p2p.PeerName(pID)))
			}
		}()
	}

	lastLog := time.Now()

	for {
		if s.refused() {
			return nil, s.awaitRefusals(ctx)
		}

		err := s.err()
		if err != nil {
			return nil, err
		}

		if ctx.Err() != nil {
			return nil, errors.Wrap(ctx.Err(), "connect to peers")
		}

		missing := s.missing()
		if len(missing) == 0 {
			break
		}

		if time.Since(lastLog) >= 10*time.Second {
			log.Info(ctx, "Waiting for peers to connect", z.Any("missing", missing))

			lastLog = time.Now()
		}

		time.Sleep(250 * time.Millisecond)
	}

	err = s.server.AwaitAllConnected(ctx)
	if err != nil {
		if s.refused() {
			return nil, s.awaitRefusals(ctx)
		}

		return nil, errors.Wrap(err, "wait for peers to connect")
	}

	// Report later sync failures, such as a peer that restarted mid-ceremony.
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

				err := s.server.Err()
				if err != nil {
					s.setFatal(err)
					return
				}
			}
		}
	}()

	// All peers start at step 0; step 1 means all agreed on the session.
	err = s.nextStep(ctx)
	if err != nil {
		if s.refused() {
			return nil, s.awaitRefusals(ctx)
		}

		return nil, err
	}

	return s, nil
}

// missing returns the names of the peers that the sync clients are not connected to.
func (s *syncer) missing() []string {
	var resp []string

	for i, client := range s.clients {
		if !client.IsConnected() {
			resp = append(resp, p2p.PeerName(s.peers[i]))
		}
	}

	return resp
}

// refusedByPeer returns true if the error is the refusal of the sync message of this operator by a peer (the text is
// that of dkg/sync/client.go).
func refusedByPeer(err error) bool {
	return err != nil && strings.Contains(err.Error(), "peer responded with error")
}

// refused returns true if this operator refused a peer, or a peer refused it.
func (s *syncer) refused() bool {
	return s.server.Err() != nil || refusedByPeer(s.err())
}

// awaitRefusals waits until this operator refused a peer and a peer refused it, at most refuseWait, and returns the
// refusal with its hint.
//
// A refusal is mutual. An operator that leaves at its first one may close the connection before the peer saw any: the
// peer then takes it for a lost connection and waits for it to come back.
func (s *syncer) awaitRefusals(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, refuseWait)
	defer cancel()

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		refused, refusedBy := s.server.Err(), s.err()
		if refused != nil && refusedByPeer(refusedBy) {
			return withMismatchHint(refused)
		}

		select {
		case <-ctx.Done():
			if refused != nil {
				return withMismatchHint(refused)
			}

			return withMismatchHint(refusedBy)
		case <-ticker.C:
		}
	}
}

func (s *syncer) setFatal(err error) {
	if s.fatal.set(err) {
		s.onFatal(err)
	}
}

// err returns the first sync failure.
func (s *syncer) err() error {
	return s.fatal.get()
}

// nextStep moves to the next step and waits until all peers reached it.
func (s *syncer) nextStep(ctx context.Context) error {
	s.step++
	step := s.step

	for _, client := range s.clients {
		client.SetStep(step)
	}

	// A failed sync never reaches the step: stop waiting for it.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()

		lastLog := time.Now()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}

			// A peer that left makes the wait last until the timeout: tell who is missing.
			if time.Since(lastLog) >= 30*time.Second {
				missing := s.missing()
				if len(missing) > 0 {
					log.Warn(ctx, "Waiting for peers that are disconnected, stop the test if they left", nil,
						z.Any("missing", missing), z.Int("step", step))
				}

				lastLog = time.Now()
			}

			if s.err() != nil {
				cancel()
				return
			}
		}
	}()

	err := s.server.AwaitAllAtStep(ctx, step)

	ferr := s.err()
	if ferr != nil && !s.shutdownStarted.Load() {
		return ferr
	}

	if err != nil {
		return errors.Wrap(err, "sync step", z.Int("step", step))
	}

	return nil
}

// shutdown waits until all peers are at a last step and then stops the sync clients and server.
func (s *syncer) shutdown(ctx context.Context, timeout time.Duration) error {
	s.shutdownStarted.Store(true)

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	err := s.nextStep(ctx)
	if err != nil {
		return errors.Wrap(err, "sync shutdown step")
	}

	for _, client := range s.clients {
		client.DisableReconnect()
	}

	for _, client := range s.clients {
		err := client.Shutdown(ctx)
		if err != nil {
			return errors.Wrap(err, "sync client shutdown")
		}
	}

	err = s.server.AwaitAllShutdown(ctx)
	if err != nil {
		return errors.Wrap(err, "sync server shutdown")
	}

	return nil
}
