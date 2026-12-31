// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft

import (
	"context"
	"maps"
	"sync"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/instance"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/core/qbft"
)

// broadcaster is an interface for broadcasting messages asynchronously.
type broadcaster interface {
	Broadcast(ctx context.Context, msg *pbv1.QBFTConsensusMsg) error
}

// transport encapsulates receiving and broadcasting for a consensus instance/duty.
type transport struct {
	// Immutable state
	broadcaster broadcaster
	privkey     *k1.PrivateKey
	recvBuffer  chan qbft.Msg[core.Duty, [32]byte, proto.Message] // Instance inner receive buffer.
	sniffer     *sniffer
	attachment  CommitAttachment // Optional commit attachment (leanXMSS round-1 shares).
	// observer drops every message this node would send, also to itself: it never votes in the instance, which it may
	// have voted in before a restart (CommitAttachment.Observer).
	observer bool

	// Mutable state
	valueMu sync.Mutex
	valueCh <-chan instance.ValueWithHash // Channel providing the proposed value paired with its precomputed hash.
	values  map[[32]byte]*anypb.Any       // maps any-wrapped proposed values to their hashes
}

// newTransport creates a new qbftTransport.
func newTransport(broadcaster broadcaster, privkey *k1.PrivateKey, valueCh <-chan instance.ValueWithHash,
	recvBuffer chan qbft.Msg[core.Duty, [32]byte, proto.Message], sniffer *sniffer,
) *transport {
	return &transport{
		broadcaster: broadcaster,
		privkey:     privkey,
		recvBuffer:  recvBuffer,
		sniffer:     sniffer,
		valueCh:     valueCh,
		values:      make(map[[32]byte]*anypb.Any),
	}
}

// setValues caches the values and their hashes.
func (t *transport) setValues(msg Msg) {
	t.valueMu.Lock()
	defer t.valueMu.Unlock()

	maps.Copy(t.values, msg.Values())
}

// getValue returns the value by its hash.
func (t *transport) getValue(hash [32]byte) (*anypb.Any, error) {
	t.valueMu.Lock()
	defer t.valueMu.Unlock()

	// First check if we have a new value.
	select {
	case pair := <-t.valueCh:
		anyValue, err := anypb.New(pair.Value)
		if err != nil {
			return nil, errors.Wrap(err, "wrap any value")
		}

		t.values[pair.Hash] = anyValue
	default:
		// No new values
	}

	pb, ok := t.values[hash]
	if !ok {
		return nil, errors.New("unknown value")
	}

	return pb, nil
}

// Broadcast creates a msg and sends it to all peers (including self).
func (t *transport) Broadcast(ctx context.Context, typ qbft.MsgType, duty core.Duty,
	peerIdx int64, round int64, valueHash [32]byte, pr int64, pvHash [32]byte,
	justification []qbft.Msg[core.Duty, [32]byte, proto.Message],
) error {
	if t.observer {
		// Not even to self: its own vote must not count towards a quorum of this node either.
		return nil
	}

	// The persisted participation fence: recorded before the first message of any kind, PRE-PREPARE, PREPARE, COMMIT,
	// ROUND-CHANGE or DECIDED, and before the self-delivery, so no vote exists without the record.
	if t.attachment != nil {
		if err := t.attachment.Participating(ctx, duty); err != nil {
			return errors.Wrap(err, "pq participation fence")
		}
	}

	// Get all hashes
	var hashes [][32]byte

	hashes = append(hashes, valueHash)
	hashes = append(hashes, pvHash)

	for _, just := range justification {
		msg, ok := just.(Msg)
		if !ok {
			return errors.New("invalid justification message")
		}

		hashes = append(hashes, msg.Value())
		hashes = append(hashes, msg.PreparedValue())
	}

	// Get values by their hashes if not zero.
	values := make(map[[32]byte]*anypb.Any)
	for _, hash := range hashes {
		if hash == [32]byte{} || values[hash] != nil {
			continue
		}

		value, err := t.getValue(hash)
		if err != nil {
			return err
		}

		values[hash] = value
	}

	// A COMMIT is broadcast only once this node is prepared on the value in this round: the one place where the PQ
	// round-1 shares of the round are released, under the COMMIT's signature.
	var pqRound1 []*pbv1.QBFTPQRound1

	if typ == qbft.MsgCommit && t.attachment != nil {
		// The prepared value of the COMMIT: the hook releases shares only for the validators it lists.
		prepared, ok := values[valueHash]
		if !ok {
			return errors.New("pq commit without its value")
		}

		value, err := prepared.UnmarshalNew()
		if err != nil {
			return errors.Wrap(err, "unmarshal pq commit value")
		}

		pqRound1, err = t.attachment.CommitShares(ctx, duty, round, value)
		if err != nil {
			return errors.Wrap(err, "pq commit shares")
		}
	}

	// Make the message
	msg, err := createMsg(typ, duty, peerIdx, round, valueHash, pr,
		pvHash, values, justification, t.privkey, pqRound1)
	if err != nil {
		return err
	}

	if len(pqRound1) > 0 {
		t.attachment.ObserveCommit(ctx, duty, peerIdx, round, valueHash, pqRound1)
	}

	// Send to self (async since buffer is blocking).
	go func() {
		select {
		case <-ctx.Done():
		case t.recvBuffer <- msg:
			t.sniffer.Add(msg.ToConsensusMsg())
		}
	}()

	return t.broadcaster.Broadcast(ctx, msg.ToConsensusMsg())
}

// ProcessReceives processes received messages from the outer buffer until the context is closed.
func (t *transport) ProcessReceives(ctx context.Context, outerBuffer chan Msg) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-outerBuffer:
			t.setValues(msg)

			select {
			case <-ctx.Done():
				return
			case t.recvBuffer <- msg:
				t.sniffer.Add(msg.ToConsensusMsg())
			}
		}
	}
}

// SnifferInstance returns the current sniffed consensus instance.
func (t *transport) SnifferInstance() *pbv1.SniffedConsensusInstance {
	return t.sniffer.Instance()
}

// RecvBuffer returns the inner receive buffer.
func (t *transport) RecvBuffer() chan qbft.Msg[core.Duty, [32]byte, proto.Message] {
	return t.recvBuffer
}

// createMsg returns a new message by converting the inputs into a protobuf
// and wrapping that in a msg type.
func createMsg(typ qbft.MsgType, duty core.Duty,
	peerIdx int64, round int64, vHash [32]byte, pr int64, pvHash [32]byte,
	values map[[32]byte]*anypb.Any, justification []qbft.Msg[core.Duty, [32]byte, proto.Message],
	privkey *k1.PrivateKey, pqRound1 []*pbv1.QBFTPQRound1,
) (Msg, error) {
	pbMsg := &pbv1.QBFTMsg{
		Type:              int64(typ),
		Duty:              core.DutyToProto(duty),
		PeerIdx:           peerIdx,
		Round:             round,
		ValueHash:         vHash[:],
		PreparedRound:     pr,
		PreparedValueHash: pvHash[:],
		PqRound1:          pqRound1,
	}

	pbMsg, err := signMsg(pbMsg, privkey)
	if err != nil {
		return Msg{}, err
	}

	// Transform justifications into protobufs
	var justMsgs []*pbv1.QBFTMsg

	for _, j := range justification {
		impl, ok := j.(Msg)
		if !ok {
			return Msg{}, errors.New("invalid justification")
		}

		justMsgs = append(justMsgs, impl.Msg()) // Note nested justifications are ignored.
	}

	return newMsg(pbMsg, justMsgs, values)
}
