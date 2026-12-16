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

func TestErrorBufferAddAndSnapshot(t *testing.T) {
	errs := []error{
		errors.New("1"),
		errors.New("2"),
		errors.New("3"),
		errors.New("4"),
		errors.New("5"),
	}

	var (
		buffer   errorBuffer
		snapshot []error
	)

	// Each add returns the latest errors, dropping the oldest ones beyond the buffer capacity.
	for i, err := range errs {
		snapshot = buffer.addAndSnapshot(err)
		require.Equal(t, errs[max(0, i+1-senderBuffer):i+1], snapshot)
	}

	require.Len(t, buffer.store, senderBuffer)

	// The snapshot is a copy, modifying it does not modify the buffer.
	snapshot[0] = nil

	require.Error(t, buffer.store[0])
}

func TestSenderAddResult(t *testing.T) {
	sender := new(Sender)
	peerID := peer.ID("test")
	failure := errors.New("failure")
	success := error(nil)

	assertFailing := func(t *testing.T, expect bool) {
		t.Helper()

		state := &peerState{}
		if val, ok := sender.states.Load(peerID); ok {
			state, ok = val.(*peerState)
			require.True(t, ok)
		}

		require.Equal(t, expect, state.failing.Load())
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

	// INFO P2P sending failing {"peer": "better-week"}
	// INFO P2P sending recovered {"peer": "better-week"}
	// INFO P2P sending failing {"peer": "better-week"}
}

func TestAddResult(t *testing.T) {
	// This test is designed to trigger a race condition on Sender.addResult().
	// It will never fail if:
	//  - it's not executed with `-race`
	//  - it's executed with `-race` and there's no race condition in Sender.addResult().
	ctx := context.Background()

	sender := new(Sender)

	var wg sync.WaitGroup

	concurrencyFactor := 1000

	wg.Add(concurrencyFactor)

	for range concurrencyFactor {
		go func() {
			sender.addResult(ctx, "test", nil)
			wg.Done()
		}()
	}

	wg.Wait()
}

func TestAddResultBufferRace(t *testing.T) {
	// Regression test for the errorBuffer race: concurrent addResult calls share one peerState.
	// One goroutine may observe a full buffer in the hysteresis loop while another trims it.
	ctx := log.WithLogger(context.Background(), zap.NewNop()) // Silence logs of state transitions.

	sender := new(Sender)
	peerID := peer.ID("test")
	failure := errors.New("failure")

	const (
		goroutines = 16
		iterations = 200
	)

	var wg sync.WaitGroup

	for g := range goroutines {
		wg.Go(func() {
			for i := range iterations {
				// Fail once every four results so the hysteresis loop runs often.
				var err error
				if (g+i)%4 == 0 {
					err = failure
				}

				sender.addResult(ctx, peerID, err)
			}
		})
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
