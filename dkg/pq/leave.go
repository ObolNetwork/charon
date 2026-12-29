// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	pb "github.com/obolnetwork/charon/dkg/dkgpb/v1"
	"github.com/obolnetwork/charon/p2p"
)

// leaveProtocolID is the libp2p protocol by which an operator that fails tells its peers why it leaves the key
// ceremony. Without it they only see a lost connection, and blame the operator and not what made it fail.
const leaveProtocolID protocol.ID = "/charon/dkg/tlxmss/leave/0.1.0"

const (
	// leaveTimeout bounds the time to tell the peers of a leave, and the wait for the leave of a peer.
	leaveTimeout = 5 * time.Second
	// leaveRetry is the time between two tries to tell a peer.
	leaveRetry = 250 * time.Millisecond
	// maxLeaveReason bounds the reason of a leave.
	maxLeaveReason = 1024
)

// peerFaultError marks an error that a peer caused, such as a lost connection to it: the peer knows the reason.
type peerFaultError struct {
	error
}

func (e peerFaultError) Unwrap() error {
	return e.error
}

// peerFault marks the error as caused by a peer.
func peerFault(err error) error {
	return peerFaultError{err}
}

func isPeerFault(err error) bool {
	var fault peerFaultError

	return errors.As(err, &fault)
}

// peerLeave keeps the first leave of a peer.
type peerLeave struct {
	first   atomic.Pointer[error]
	arrived chan struct{}
	// settled is set once the test of this operator has its outcome: a later leave does not end it.
	settled atomic.Bool
}

// listenLeaves registers the handler of the leaves of the peers. It calls onLeave on the first of them, unless the
// test is settled.
func listenLeaves(p2pNode host.Host, peerIDs []peer.ID, onLeave func()) *peerLeave {
	l := &peerLeave{arrived: make(chan struct{})}

	p2p.RegisterHandler("dkg", p2pNode, leaveProtocolID,
		func() proto.Message { return new(pb.TlxmssLeave) },
		func(_ context.Context, pID peer.ID, req proto.Message) (proto.Message, bool, error) {
			msg, ok := req.(*pb.TlxmssLeave)
			if !ok || !slices.Contains(peerIDs, pID) {
				return nil, false, errors.New("invalid leave message")
			}

			// The peer and its reason are in the message, which the test results show without its fields.
			err := errors.New("peer " + p2p.PeerName(pID) + " left the key ceremony: " + leaveReason(msg.GetReason()))
			if l.first.CompareAndSwap(nil, &err) {
				close(l.arrived)

				if !l.settled.Load() {
					onLeave()
				}
			}

			return new(pb.TlxmssLeave), true, nil
		},
	)

	return l
}

// err returns the first leave of a peer, or nil.
func (l *peerLeave) err() error {
	p := l.first.Load()
	if p == nil {
		return nil
	}

	return *p
}

// await returns the first leave of a peer, waiting for it at most leaveTimeout.
func (l *peerLeave) await() error {
	select {
	case <-l.arrived:
	case <-time.After(leaveTimeout):
	}

	return l.err()
}

// settle returns the error that the test of this operator fails with, and tells the peers if it is its own.
//
// An operator whose failure is its own reports it and tells its peers. An operator that fails as a peer did reports
// the reason of the peer: it waits for it, since the connection may break before the leave arrives. Without a leave,
// such as of a peer that crashed, it reports its own error.
func (l *peerLeave) settle(p2pNode host.Host, self int, peerIDs []peer.ID, err error) error {
	l.settled.Store(true)

	// The leave of a peer ends the test by its context.
	byPeer := isPeerFault(err) || errors.Is(err, context.Canceled)

	if byPeer && l.err() != nil {
		return l.err()
	}

	if isPeerFault(err) {
		left := l.await()
		if left != nil {
			return left
		}
	}

	// A peer that just started may not be connected yet, so the own failure is told with retries. Not after a failure
	// of a peer, which may be gone, and not after an interrupt, which must not take long.
	sendLeave(p2pNode, self, peerIDs, err, !isPeerFault(err) && !errors.Is(err, context.Canceled))

	return err
}

// leaveReason returns a reason that is bounded and valid text.
func leaveReason(reason string) string {
	if len(reason) > maxLeaveReason {
		reason = reason[:maxLeaveReason]
	}

	return strings.ToValidUTF8(reason, "")
}

// sendLeave tells all peers that this operator leaves the key ceremony for the reason, in at most leaveTimeout. With
// retry it tries again a peer that it cannot reach. It does not use the context of the test, which may be done.
func sendLeave(p2pNode host.Host, self int, peerIDs []peer.ID, reason error, retry bool) {
	ctx, cancel := context.WithTimeout(context.Background(), leaveTimeout)
	defer cancel()

	msg := &pb.TlxmssLeave{Reason: leaveReason(reason.Error())}

	var wg sync.WaitGroup

	for i, pID := range peerIDs {
		if i == self {
			continue
		}

		wg.Go(func() {
			ticker := time.NewTicker(leaveRetry)
			defer ticker.Stop()

			for {
				deadline, _ := ctx.Deadline()

				err := p2p.SendReceive(ctx, p2pNode, pID, msg, new(pb.TlxmssLeave), leaveProtocolID,
					p2p.WithSendTimeout(time.Until(deadline)))
				if err == nil {
					return
				}

				if !retry {
					log.Debug(ctx, "Failed to tell peer of leaving the key ceremony", z.Str("peer", p2p.PeerName(pID)), z.Err(err))
					return
				}

				select {
				case <-ctx.Done():
					log.Debug(ctx, "Failed to tell peer of leaving the key ceremony", z.Str("peer", p2p.PeerName(pID)), z.Err(err))
					return
				case <-ticker.C:
				}
			}
		})
	}

	wg.Wait()
}
