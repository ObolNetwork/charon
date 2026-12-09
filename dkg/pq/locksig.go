// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bytes"
	"context"
	"sync"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/dkg/bcast"
	pb "github.com/obolnetwork/charon/dkg/dkgpb/v1"
	"github.com/obolnetwork/charon/p2p"
)

// lockSigMsgID is the bcast message ID of the operator signatures over the PQ lock hash.
const lockSigMsgID = "/charon/dkg/tlxmss/lock_sig"

// lockSigs exchanges the operator (k1, ENR key) signatures over the PQ lock hash via charon's reliable broadcast, as
// the classic DKG does for node_signatures. Each message carries the lock hash, so a peer with another lock is named.
type lockSigs struct {
	peers     []p2p.Peer
	self      int
	bcastFunc bcast.BroadcastFunc

	mu   sync.Mutex
	msgs []*pb.TlxmssLockSig
}

// newLockSigs registers the lock signature message on the bcast component.
func newLockSigs(peers []p2p.Peer, self int, comp *bcast.Component) *lockSigs {
	l := &lockSigs{
		peers:     peers,
		self:      self,
		bcastFunc: comp.Broadcast,
		msgs:      make([]*pb.TlxmssLockSig, len(peers)),
	}

	comp.RegisterMessageIDFuncs(lockSigMsgID, l.callback, checkLockSig)

	return l
}

func checkLockSig(_ context.Context, peerID peer.ID, msgAny *anypb.Any) error {
	var msg pb.TlxmssLockSig
	if err := msgAny.UnmarshalTo(&msg); err != nil {
		return errors.Wrap(err, "lock signature malformed", z.Str("peer", p2p.PeerName(peerID)))
	}

	return nil
}

// callback stores the lock signature of a peer; it is checked once the local lock hash is known.
func (l *lockSigs) callback(_ context.Context, senderID peer.ID, _ string, msg proto.Message) error {
	sig, ok := msg.(*pb.TlxmssLockSig)
	if !ok {
		return errors.New("invalid lock signature type")
	}

	idx := int(sig.GetPeerIndex())
	if idx < 0 || idx >= len(l.peers) || idx == l.self || l.peers[idx].ID != senderID {
		return errors.New("invalid lock signature peer index", z.Str("peer", p2p.PeerName(senderID)))
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.msgs[idx] == nil {
		l.msgs[idx] = sig
	}

	return nil
}

// exchange signs the lock hash, broadcasts it and waits for the signatures of all peers. It returns the signatures in
// operator order, or the peers with another lock hash.
func (l *lockSigs) exchange(ctx context.Context, key *k1.PrivateKey, lockHash [32]byte, timeout time.Duration) ([][]byte, []int, error) {
	sig, err := k1util.Sign(key, lockHash[:])
	if err != nil {
		return nil, nil, errors.Wrap(err, "sign lock hash")
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	msg := &pb.TlxmssLockSig{
		LockHash:  lockHash[:],
		Signature: sig,
		PeerIndex: uint32(l.self),
	}

	if err := l.bcastFunc(ctx, lockSigMsgID, msg); err != nil {
		return nil, nil, errors.Wrap(err, "broadcast lock signature")
	}

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		msgs, missing := l.received()
		if len(missing) == 0 {
			return verifyLockSigs(l.peers, l.self, lockHash, sig, msgs)
		}

		select {
		case <-ctx.Done():
			var names []string
			for _, i := range missing {
				names = append(names, l.peers[i].Name)
			}

			return nil, nil, errors.New("timeout waiting for lock signatures", z.Any("missing", names))
		case <-ticker.C:
		}
	}
}

func (l *lockSigs) received() ([]*pb.TlxmssLockSig, []int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	var missing []int

	for i, msg := range l.msgs {
		if i != l.self && msg == nil {
			missing = append(missing, i)
		}
	}

	return append([]*pb.TlxmssLockSig(nil), l.msgs...), missing
}

// verifyLockSigs returns the signatures in operator order, or the peers whose lock hash differs.
func verifyLockSigs(peers []p2p.Peer, self int, lockHash [32]byte, own []byte, msgs []*pb.TlxmssLockSig) ([][]byte, []int, error) {
	var mismatch []int

	for i, msg := range msgs {
		if i != self && !bytes.Equal(msg.GetLockHash(), lockHash[:]) {
			mismatch = append(mismatch, i)
		}
	}

	if len(mismatch) > 0 {
		return nil, mismatch, nil
	}

	sigs := make([][]byte, len(peers))

	for i, msg := range msgs {
		if i == self {
			sigs[i] = own
			continue
		}

		if err := verifyLockSig(peers[i], lockHash, msg.GetSignature()); err != nil {
			return nil, nil, err
		}

		sigs[i] = msg.GetSignature()
	}

	return sigs, nil, nil
}

func verifyLockSig(p p2p.Peer, lockHash [32]byte, sig []byte) error {
	pubkey, err := p.PublicKey()
	if err != nil {
		return errors.Wrap(err, "peer public key")
	}

	if ok, err := k1util.Verify65(pubkey, lockHash[:], sig); err != nil {
		return errors.Wrap(err, "verify lock signature", z.Str("peer", p.Name))
	} else if !ok {
		return errors.New("invalid lock signature", z.Str("peer", p.Name))
	}

	return nil
}
