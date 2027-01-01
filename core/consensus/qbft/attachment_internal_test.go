// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/core"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/core/qbft"
	"github.com/obolnetwork/charon/testutil"
)

func TestVerifyPQRound1(t *testing.T) {
	entry := &pbv1.QBFTPQRound1{Pubkey: []byte{1}, Shares: make([]byte, 3*pqShareSize)}

	msg := func(typ qbft.MsgType, entries ...*pbv1.QBFTPQRound1) *pbv1.QBFTMsg {
		return &pbv1.QBFTMsg{Type: int64(typ), Round: 1, PqRound1: entries}
	}

	require.NoError(t, verifyPQRound1(msg(qbft.MsgPrepare)))
	require.NoError(t, verifyPQRound1(msg(qbft.MsgCommit, entry)))

	for _, typ := range []qbft.MsgType{qbft.MsgPrePrepare, qbft.MsgPrepare, qbft.MsgRoundChange, qbft.MsgDecided} {
		require.ErrorContains(t, verifyPQRound1(msg(typ, entry)), "non-commit")
	}

	for _, n := range []int{0, 16, 17, 48, pqShareSize*128 + pqShareSize} {
		require.ErrorContains(t, verifyPQRound1(msg(qbft.MsgCommit, &pbv1.QBFTPQRound1{Shares: make([]byte, n)})), "length")
	}
}

// TestPQRound1Signed asserts the COMMIT signature covers the round-1 shares, and that a message without them hashes as
// before the field existed.
func TestPQRound1Signed(t *testing.T) {
	key := testutil.GenerateInsecureK1Key(t, 0)
	duty := core.NewAttesterDuty(1)

	pb := &pbv1.QBFTMsg{Type: int64(qbft.MsgCommit), Duty: core.DutyToProto(duty), Round: 1}

	signed, err := signMsg(pb, key)
	require.NoError(t, err)

	withShares := proto.Clone(signed).(*pbv1.QBFTMsg)
	withShares.PqRound1 = []*pbv1.QBFTPQRound1{{Pubkey: []byte{1}, Shares: make([]byte, pqShareSize)}}

	ok, err := verifyMsgSig(signed, key.PubKey())
	require.NoError(t, err)
	require.True(t, ok)

	// Shares added after signing (stripped or altered by a relay) break the signature.
	ok, err = verifyMsgSig(withShares, key.PubKey())
	require.NoError(t, err)
	require.False(t, ok)

	// An empty field does not change the encoding, so BLS messages hash as before.
	empty := proto.Clone(pb).(*pbv1.QBFTMsg)
	empty.PqRound1 = []*pbv1.QBFTPQRound1{}

	h1, err := hashProto(pb)
	require.NoError(t, err)
	h2, err := hashProto(empty)
	require.NoError(t, err)
	require.Equal(t, h1, h2)
}

// countingBroadcaster counts the messages broadcast to peers.
type countingBroadcaster struct{ n int }

func (b *countingBroadcaster) Broadcast(context.Context, *pbv1.QBFTConsensusMsg) error {
	b.n++
	return nil
}

// TestObserverTransport asserts an observer's transport sends nothing of any message type, neither to the peers nor
// to itself, while a voting node's sends.
func TestObserverTransport(t *testing.T) {
	key := testutil.GenerateInsecureK1Key(t, 0)
	duty := core.NewAttesterDuty(1)

	for _, observer := range []bool{true, false} {
		b := new(countingBroadcaster)
		recv := make(chan qbft.Msg[core.Duty, [32]byte, proto.Message], 8)
		tr := newTransport(b, key, nil, recv, newSniffer(4, 0))
		tr.observer = observer

		for _, typ := range []qbft.MsgType{qbft.MsgPrePrepare, qbft.MsgPrepare, qbft.MsgCommit, qbft.MsgRoundChange, qbft.MsgDecided} {
			require.NoError(t, tr.Broadcast(t.Context(), typ, duty, 0, 1, [32]byte{}, 0, [32]byte{}, nil))
		}

		if observer {
			require.Zero(t, b.n)
			require.Never(t, func() bool { return len(recv) > 0 }, 50*time.Millisecond, 5*time.Millisecond)
			require.Empty(t, tr.SnifferInstance().GetMsgs())
		} else {
			require.Equal(t, 5, b.n)
			require.Eventually(t, func() bool { return len(recv) == 5 }, time.Second, 5*time.Millisecond)
		}
	}
}

// fenceHook is a commit attachment whose participation fence fails or records the duties it was asked for.
type fenceHook struct {
	err   error
	calls *[]core.Duty
}

func (fenceHook) CommitShares(context.Context, core.Duty, int64, proto.Message) ([]*pbv1.QBFTPQRound1, error) {
	return nil, nil
}

func (fenceHook) Decided(context.Context, core.Duty, [32]byte, proto.Message, int64, map[int64][]*pbv1.QBFTPQRound1) {
}

func (fenceHook) ObserveCommit(context.Context, core.Duty, int64, int64, [32]byte, []*pbv1.QBFTPQRound1) {
}

func (fenceHook) Observer(core.Duty) bool { return false }

func (h fenceHook) Participating(_ context.Context, duty core.Duty) error {
	*h.calls = append(*h.calls, duty)
	return h.err
}

func (fenceHook) Starting(context.Context, core.Duty) error { return nil }

// TestParticipationFenceTransport asserts the transport asks the participation fence before every message of any type,
// and that a failed fence sends nothing, neither to the peers nor to itself.
func TestParticipationFenceTransport(t *testing.T) {
	key := testutil.GenerateInsecureK1Key(t, 0)
	duty := core.NewAttesterDuty(1)
	types := []qbft.MsgType{qbft.MsgPrePrepare, qbft.MsgPrepare, qbft.MsgCommit, qbft.MsgRoundChange, qbft.MsgDecided}

	for _, fail := range []bool{true, false} {
		var calls []core.Duty

		b := new(countingBroadcaster)
		recv := make(chan qbft.Msg[core.Duty, [32]byte, proto.Message], 8)
		tr := newTransport(b, key, nil, recv, newSniffer(4, 0))

		hook := fenceHook{calls: &calls}
		if fail {
			hook.err = errors.New("disk full")
		}

		tr.attachment = hook

		value, err := anypb.New(&pbv1.Duty{Slot: 1})
		require.NoError(t, err)

		hash := [32]byte{1}
		tr.values[hash] = value

		for _, typ := range types {
			err := tr.Broadcast(t.Context(), typ, duty, 0, 1, hash, 0, [32]byte{}, nil)
			if fail {
				require.ErrorContains(t, err, "pq participation fence")
			} else {
				require.NoError(t, err)
			}
		}

		require.Len(t, calls, len(types), "the fence is asked before every message")

		if fail {
			require.Zero(t, b.n)
			require.Never(t, func() bool { return len(recv) > 0 }, 50*time.Millisecond, 5*time.Millisecond)
		} else {
			require.Equal(t, len(types), b.n)
		}
	}

	// An observer never reaches the fence: it sends nothing anyway.
	var calls []core.Duty

	tr := newTransport(new(countingBroadcaster), key, nil, make(chan qbft.Msg[core.Duty, [32]byte, proto.Message], 8), newSniffer(4, 0))
	tr.attachment = fenceHook{calls: &calls, err: errors.New("unused")}
	tr.observer = true

	require.NoError(t, tr.Broadcast(t.Context(), qbft.MsgPrepare, duty, 0, 1, [32]byte{}, 0, [32]byte{}, nil))
	require.Empty(t, calls)
}
