// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package p2p

import (
	"context"
	"sync"
	"testing"
	"time"

	fuzz "github.com/google/gofuzz"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
)

func TestSenderAddResult(t *testing.T) {
	sender := new(Sender)
	peerID := peer.ID("test")
	failure := errors.New("failure")
	success := error(nil)

	assertFailing := func(t *testing.T, expect bool) {
		t.Helper()

		sender.mu.Lock()
		defer sender.mu.Unlock()

		state, ok := sender.states[peerID]
		if !ok {
			state = new(peerState)
		}

		require.Equal(t, expect, state.failing)
	}

	add := func(result error) {
		sender.addResult(context.Background(), peerID, result)
	}

	assertFailing(t, false) // Start not failing
	add(failure)
	assertFailing(t, true) // Single failure changes state to failing.
	add(failure)
	assertFailing(t, true) // Still failing.
	add(success)
	assertFailing(t, true) // Still failing.
	add(success)
	assertFailing(t, true) // Still failing.
	add(success)
	assertFailing(t, false) // Hysteresis success changes state to success.
	add(success)
	assertFailing(t, false) // Still success
	add(success)
	assertFailing(t, false) // Still success
	add(failure)
	assertFailing(t, true) // Single failure changes state to failing.
	add(success)
	add(success)
	add(failure)
	add(success)
	add(success)
	assertFailing(t, true) // Failure resets the hysteresis successes.
	add(success)
	assertFailing(t, false) // Hysteresis success changes state to success.

	// INFO P2P sending failing {"peer": "better-week"}
	// INFO P2P sending recovered {"peer": "better-week"}
	// INFO P2P sending failing {"peer": "better-week"}
}

func TestAddResult(t *testing.T) {
	// This test triggers concurrent Sender.addResult() calls for a single peer,
	// mixing failures and successes such that the hysteresis path is exercised.
	// It fails on panics or, when executed with `-race`, on data races.
	ctx := log.WithLogger(context.Background(), zap.NewNop()) // Discard the many state change logs.
	failure := errors.New("failure")

	sender := new(Sender)

	var wg sync.WaitGroup

	concurrencyFactor := 1000

	wg.Add(concurrencyFactor)

	for i := range concurrencyFactor {
		go func() {
			defer wg.Done()

			for j := range 100 {
				var result error
				if (i+j)%5 == 0 {
					result = failure
				}

				sender.addResult(ctx, "test", result)
			}
		}()
	}

	wg.Wait()
}

func TestSenderRetry(t *testing.T) {
	sender := new(Sender)
	ctx := context.Background()

	h := new(testHost)
	err := sender.SendReceive(ctx, h, "", nil, new(pbv1.Duty), "")
	require.ErrorIs(t, err, network.ErrReset)
	require.Equal(t, 2, h.Count())

	h = new(testHost)
	err = sender.SendAsync(ctx, h, "", "", nil)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return h.Count() == 2
	}, time.Second, time.Millisecond)
}

type testHost struct {
	host.Host

	mu    sync.Mutex
	count int
}

func (h *testHost) Count() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.count
}

func (h *testHost) NewStream(context.Context, peer.ID, ...protocol.ID) (network.Stream, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.count++

	return nil, network.ErrReset
}

func TestProtocolPrefix(b *testing.T) {
	require.EqualValues(b, "charon/peer_info/1.0.0", protocolPrefix("charon/peer_info/1.0.0"))
	require.EqualValues(b, "charon/peer_info/1.*", protocolPrefix("charon/peer_info/1.0.0", "charon/peer_info/1.1.0"))
	require.EqualValues(b, "charon/peer_info/*", protocolPrefix("charon/peer_info/1.0.0", "charon/peer_info/2.0.0", "charon/peer_info/3.0.0"))
}

func TestIsZeroProto(t *testing.T) {
	for _, msg := range []proto.Message{
		new(pbv1.Duty),
		new(pbv1.QBFTConsensusMsg),
		new(timestamppb.Timestamp),
	} {
		require.False(t, isZeroProto(nil))
		require.True(t, isZeroProto(msg))
		fuzz.New().NilChance(0).Fuzz(msg)
		require.False(t, isZeroProto(msg))

		anyMsg, err := anypb.New(msg)
		require.NoError(t, err)
		require.False(t, isZeroProto(anyMsg))
	}
}

func TestNonZeroResponse(t *testing.T) {
	ctx := context.Background()
	err := SendReceive(ctx, nil, "", nil, &pbv1.Duty{Slot: 1}, "")
	require.ErrorContains(t, err, "bug: response proto must be zero value")
}

func TestIsCanceledStreamErr(t *testing.T) {
	require.False(t, isCanceledStreamErr(nil))
	require.False(t, isCanceledStreamErr(errors.New("some other error")))
	require.True(t, isCanceledStreamErr(errors.New("close called for canceled stream 4")))
	require.True(t, isCanceledStreamErr(errors.Wrap(errors.New("close called for canceled stream 4"), "close write")))
}
