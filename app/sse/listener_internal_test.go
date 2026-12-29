// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package sse

import (
	"context"
	"fmt"
	"testing"
	"time"

	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

func TestHandleEvents(t *testing.T) {
	tests := []struct {
		name  string
		event *event
		err   error
	}{
		{
			name: "head happy path",
			event: &event{
				Event:     sseHeadEvent,
				Data:      []byte(`{"slot":"10", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch_transition":false, "previous_duty_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "current_duty_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: nil,
		},
		{
			name: "head incompatible data payload",
			event: &event{
				Event:     sseHeadEvent,
				Data:      []byte(`"error"`),
				Timestamp: time.Now(),
			},
			err: errors.New("unmarshal SSE head event"),
		},
		{
			name: "head parse slot",
			event: &event{
				Event:     sseHeadEvent,
				Data:      []byte(`{"slot":"ten", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch_transition":false, "previous_duty_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "current_duty_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: errors.New("parse slot to uint64"),
		},
		{
			name: "head without dependent roots",
			event: &event{
				Event:     sseHeadEvent,
				Data:      []byte(`{"slot":"10", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch_transition":false, "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: nil,
		},
		{
			name: "head malformed dependent root",
			event: &event{
				Event:     sseHeadEvent,
				Data:      []byte(`{"slot":"10", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch_transition":false, "previous_duty_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "current_duty_dependent_root":"0x12", "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: errors.New("parse head current duty dependent root"),
		},
		{
			name: "chain_reorg happy path",
			event: &event{
				Event:     sseChainReorgEvent,
				Data:      []byte(`{"slot":"200", "depth":"50", "old_head_block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "new_head_block":"0x76262e91970d375a19bfe8a867288d7b9cde43c8635f598d93d39d041706fc76", "old_head_state":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "new_head_state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch":"2", "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: nil,
		},
		{
			name: "chain_reorg incompatible data payload",
			event: &event{
				Event:     sseChainReorgEvent,
				Data:      []byte(`"error"`),
				Timestamp: time.Now(),
			},
			err: errors.New("unmarshal SSE chain_reorg event"),
		},
		{
			name: "chain_reorg parse slot",
			event: &event{
				Event:     sseChainReorgEvent,
				Data:      []byte(`{"slot":"ten", "depth":"50", "old_head_block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "new_head_block":"0x76262e91970d375a19bfe8a867288d7b9cde43c8635f598d93d39d041706fc76", "old_head_state":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "new_head_state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch":"2", "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: errors.New("parse slot to uint64"),
		},
		{
			name: "chain_reorg parse depth",
			event: &event{
				Event:     sseChainReorgEvent,
				Data:      []byte(`{"slot":"1", "depth":"x50", "old_head_block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "new_head_block":"0x76262e91970d375a19bfe8a867288d7b9cde43c8635f598d93d39d041706fc76", "old_head_state":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "new_head_state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch":"2", "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: errors.New("parse depth to uint64"),
		},
		{
			name: "block event happy path",
			event: &event{
				Event:     sseBlockEvent,
				Data:      []byte(`{"slot":"42", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: nil,
		},
		{
			name: "block event incompatible data payload",
			event: &event{
				Event:     sseBlockEvent,
				Data:      []byte(`"error"`),
				Timestamp: time.Now(),
			},
			err: errors.New("unmarshal SSE block event"),
		},
		{
			name: "block event parse slot",
			event: &event{
				Event:     sseBlockEvent,
				Data:      []byte(`{"slot":"invalid", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "execution_optimistic": false}`),
				Timestamp: time.Now(),
			},
			err: errors.New("parse slot to uint64"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			l := &listener{
				chainReorgSubs: make([]ChainReorgEventHandlerFunc, 0),
				headSubs:       make([]HeadEventHandlerFunc, 0),
				slotDuration:   12 * time.Second,
				slotsPerEpoch:  32,
				genesisTime:    time.Date(2020, 12, 1, 12, 0, 23, 0, time.UTC),
				slotOffsetFunc: func(core.Duty) time.Duration { return 4 * time.Second },
			}
			l.SetDutiesDependentRootFunc(func(eth2p0.Epoch) (eth2p0.Root, bool) {
				return eth2p0.Root{}, false
			})

			err := l.eventHandler(t.Context(), test.event, "test")
			if test.err != nil {
				require.ErrorContains(t, err, test.err.Error())
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestStartListener(t *testing.T) {
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	_, err = StartListener(t.Context(), bmock, func() eth2wrap.ForkForkSchedule { return nil }, []string{bmock.Address()}, []string{})
	require.NoError(t, err)
}

func TestSubscribeNotifyChainReorg(t *testing.T) {
	ctx := t.Context()
	l := &listener{
		chainReorgSubs: make([]ChainReorgEventHandlerFunc, 0),
	}

	reportedEpochs := make([]eth2p0.Epoch, 0)

	l.SubscribeChainReorgEvent(func(_ context.Context, epoch eth2p0.Epoch) {
		reportedEpochs = append(reportedEpochs, epoch)
	})

	l.notifyChainReorg(ctx, eth2p0.Epoch(5), true)
	l.notifyChainReorg(ctx, eth2p0.Epoch(5), true) // Duplicate should not be reported again
	l.notifyChainReorg(ctx, eth2p0.Epoch(10), true)

	require.Len(t, reportedEpochs, 2)
	require.Equal(t, eth2p0.Epoch(5), reportedEpochs[0])
	require.Equal(t, eth2p0.Epoch(10), reportedEpochs[1])
}

func TestSubscribeNotifyHeadEvent(t *testing.T) {
	ctx := t.Context()
	l := &listener{
		headSubs: make([]HeadEventHandlerFunc, 0),
	}

	reportedSlots := make([]eth2p0.Slot, 0)

	l.SubscribeHeadEvent(func(_ context.Context, slot eth2p0.Slot, _ eth2p0.Root, bnAddr string) {
		reportedSlots = append(reportedSlots, slot)
	})

	root := eth2p0.Root{0x01}
	l.notifyHeadEvent(ctx, eth2p0.Slot(100), root, "http://test-bn:5052")
	l.notifyHeadEvent(ctx, eth2p0.Slot(100), root, "http://test-bn:5052") // Duplicate should be reported (no dedup for head events)
	l.notifyHeadEvent(ctx, eth2p0.Slot(101), root, "http://test-bn:5052")

	require.Len(t, reportedSlots, 3)
	require.Equal(t, eth2p0.Slot(100), reportedSlots[0])
	require.Equal(t, eth2p0.Slot(100), reportedSlots[1])
	require.Equal(t, eth2p0.Slot(101), reportedSlots[2])
}

func TestHeadEventDependentRootMismatch(t *testing.T) {
	const slotsPerEpoch = 32

	var (
		rootA = eth2p0.Root{0x0a}
		rootB = eth2p0.Root{0x0b}
	)

	// headEvent builds a head event at slot with the given duty dependent roots.
	headEvent := func(slot uint64, previous, current eth2p0.Root) *event {
		return &event{
			Event: sseHeadEvent,
			Data: []byte(fmt.Sprintf(`{"slot":"%d", "block":"%#x", "state":"%#x", "epoch_transition":false, "previous_duty_dependent_root":"%#x", "current_duty_dependent_root":"%#x", "execution_optimistic": false}`,
				slot, eth2p0.Root{0x01}, eth2p0.Root{0x02}, previous, current)),
			Timestamp: time.Now(),
		}
	}

	tests := []struct {
		name   string
		cached map[eth2p0.Epoch]eth2p0.Root // Attester duties dependent roots recorded by the cache.
		events []*event
		want   []eth2p0.Epoch // Epochs notified to chain reorg subscribers.
	}{
		{
			name:   "current root mismatch notifies head epoch",
			cached: map[eth2p0.Epoch]eth2p0.Root{11: rootA},
			events: []*event{headEvent(10*slotsPerEpoch+3, rootA, rootB)},
			want:   []eth2p0.Epoch{10},
		},
		{
			name:   "previous root mismatch notifies epoch before head",
			cached: map[eth2p0.Epoch]eth2p0.Root{10: rootA},
			events: []*event{headEvent(10*slotsPerEpoch+3, rootB, rootA)},
			want:   []eth2p0.Epoch{9},
		},
		{
			name:   "both roots mismatch notifies both epochs",
			cached: map[eth2p0.Epoch]eth2p0.Root{10: rootA, 11: rootA},
			events: []*event{headEvent(10*slotsPerEpoch+3, rootB, rootB)},
			want:   []eth2p0.Epoch{9, 10},
		},
		{
			name:   "matching roots keep duties",
			cached: map[eth2p0.Epoch]eth2p0.Root{10: rootA, 11: rootB},
			events: []*event{headEvent(10*slotsPerEpoch+3, rootA, rootB)},
			want:   nil,
		},
		{
			name:   "unknown cached roots keep duties",
			cached: map[eth2p0.Epoch]eth2p0.Root{},
			events: []*event{headEvent(10*slotsPerEpoch+3, rootA, rootB)},
			want:   nil,
		},
		{
			name:   "genesis epoch head skips previous root",
			cached: map[eth2p0.Epoch]eth2p0.Root{0: rootA, 1: rootB},
			events: []*event{headEvent(3, rootB, rootB)},
			want:   nil,
		},
		{
			name:   "repeated mismatch notifies again despite reorg dedupe",
			cached: map[eth2p0.Epoch]eth2p0.Root{11: rootA},
			events: []*event{
				headEvent(10*slotsPerEpoch+3, rootA, rootB),
				headEvent(10*slotsPerEpoch+4, rootA, rootB), // Refetch answered by the lagging node again.
			},
			want: []eth2p0.Epoch{10, 10},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			l := &listener{
				chainReorgSubs: make([]ChainReorgEventHandlerFunc, 0),
				headSubs:       make([]HeadEventHandlerFunc, 0),
				slotDuration:   12 * time.Second,
				slotsPerEpoch:  slotsPerEpoch,
				genesisTime:    time.Date(2020, 12, 1, 12, 0, 23, 0, time.UTC),
			}

			var notified []eth2p0.Epoch

			l.SubscribeChainReorgEvent(func(_ context.Context, epoch eth2p0.Epoch) {
				notified = append(notified, epoch)
			})
			l.SetDutiesDependentRootFunc(func(epoch eth2p0.Epoch) (eth2p0.Root, bool) {
				root, ok := test.cached[epoch]
				return root, ok
			})

			for _, e := range test.events {
				require.NoError(t, l.eventHandler(t.Context(), e, "http://test-bn:5052"))
			}

			require.Equal(t, test.want, notified)
		})
	}

	t.Run("invalidation precedes head notification", func(t *testing.T) {
		// Head subscribers start early fetches from the scheduler's duties, so the stale ones must be trimmed first.
		l := &listener{
			chainReorgSubs: make([]ChainReorgEventHandlerFunc, 0),
			headSubs:       make([]HeadEventHandlerFunc, 0),
			slotDuration:   12 * time.Second,
			slotsPerEpoch:  slotsPerEpoch,
			genesisTime:    time.Date(2020, 12, 1, 12, 0, 23, 0, time.UTC),
		}

		var order []string

		l.SubscribeChainReorgEvent(func(context.Context, eth2p0.Epoch) { order = append(order, "reorg") })
		l.SubscribeHeadEvent(func(context.Context, eth2p0.Slot, eth2p0.Root, string) { order = append(order, "head") })
		l.SetDutiesDependentRootFunc(func(eth2p0.Epoch) (eth2p0.Root, bool) { return rootA, true })

		require.NoError(t, l.eventHandler(t.Context(), headEvent(10*slotsPerEpoch+3, rootB, rootB), "http://test-bn:5052"))
		require.Equal(t, []string{"reorg", "reorg", "head"}, order)
	})

	t.Run("no root func set", func(t *testing.T) {
		l := &listener{
			chainReorgSubs: make([]ChainReorgEventHandlerFunc, 0),
			slotDuration:   12 * time.Second,
			slotsPerEpoch:  slotsPerEpoch,
			genesisTime:    time.Date(2020, 12, 1, 12, 0, 23, 0, time.UTC),
		}

		l.SubscribeChainReorgEvent(func(context.Context, eth2p0.Epoch) {
			t.Fatal("unexpected chain reorg notification")
		})

		require.NoError(t, l.eventHandler(t.Context(), headEvent(10*slotsPerEpoch+3, rootA, rootB), "http://test-bn:5052"))
	})
}

func TestAttestationOffset(t *testing.T) {
	// Schedule gloas at epoch 2, so with 16 slots per epoch the threshold migrates at slot 32.
	bmock, err := beaconmock.New(t.Context(),
		beaconmock.WithSlotsPerEpoch(16),
		beaconmock.WithSpecOverride("GLOAS_FORK_VERSION", "0x07000000"),
		beaconmock.WithSpecOverride("GLOAS_FORK_EPOCH", "2"),
	)
	require.NoError(t, err)

	forkSchedule, err := eth2wrap.FetchForkConfig(t.Context(), bmock)
	require.NoError(t, err)

	slotOffsetFunc, err := core.NewSlotOffsetFunc(t.Context(), bmock, func() eth2wrap.ForkForkSchedule { return forkSchedule })
	require.NoError(t, err)

	slotDuration, _, err := eth2wrap.FetchSlotsConfig(t.Context(), bmock)
	require.NoError(t, err)

	l := &listener{slotOffsetFunc: slotOffsetFunc}

	// A third of the slot pre-gloas, a quarter from the fork onwards.
	require.Equal(t, slotDuration/3, l.attestationOffset(31))
	require.Equal(t, slotDuration/4, l.attestationOffset(32))
}

func TestComputeDelay(t *testing.T) {
	genesisTimeString := "2020-12-01T12:00:23+00:00"
	genesisTime, err := time.Parse(time.RFC3339, genesisTimeString)
	require.NoError(t, err)

	slotDuration := 12 * time.Second

	tests := []struct {
		name       string
		slot       uint64
		eventTS    time.Time
		expected   time.Duration
		expectedOk bool
	}{
		{
			name:       "happy path",
			slot:       1,
			eventTS:    genesisTime.Add(slotDuration + 2*slotDuration/3), // 2/3 into slot 1
			expected:   2 * slotDuration / 3,
			expectedOk: true,
		},
		{
			name:       "happy path, not ok",
			slot:       1,
			eventTS:    genesisTime.Add(2*slotDuration + time.Second), // 1 second into slot 2
			expected:   slotDuration + time.Second,
			expectedOk: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			l := &listener{
				genesisTime:   genesisTime,
				slotDuration:  slotDuration,
				slotsPerEpoch: 32,
			}

			res, ok := l.computeDelay(test.slot, test.eventTS, func(delay time.Duration) bool {
				return delay < slotDuration
			})
			require.Equal(t, test.expected, res)
			require.Equal(t, test.expectedOk, ok)
		})
	}
}

func TestBlockProcessingTime(t *testing.T) {
	l := &listener{
		blockGossipTimes: make(map[uint64]map[string]time.Time),
		genesisTime:      time.Now().Add(-10 * 12 * time.Second),
		slotDuration:     12 * time.Second,
		slotsPerEpoch:    32,
	}

	addr := "test-beacon-node"
	slot := uint64(10)

	// Simulate block gossip event
	gossipTime := time.Now()
	l.storeBlockGossipTime(slot, addr, gossipTime)

	// Verify the timestamp was stored
	addrMap, found := l.blockGossipTimes[slot]
	require.True(t, found)
	storedTime, found := addrMap[addr]
	require.True(t, found)
	require.Equal(t, gossipTime, storedTime)

	// Simulate head event 400ms later
	headTime := gossipTime.Add(400 * time.Millisecond)
	l.recordBlockProcessingTime(slot, addr, headTime)

	// Verify the entry was cleaned up after recording
	_, found = l.blockGossipTimes[slot]
	require.False(t, found)
}

func TestBlockProcessingTimeCleanup(t *testing.T) {
	l := &listener{
		blockGossipTimes: make(map[uint64]map[string]time.Time),
		genesisTime:      time.Now().Add(-200 * 12 * time.Second),
		slotDuration:     12 * time.Second,
		slotsPerEpoch:    32,
	}

	addr := "test-addr"
	baseTime := time.Now()

	// Add entries for 150 slots and process them to trigger cleanup
	for i := uint64(1); i <= 150; i++ {
		gossipTime := baseTime.Add(time.Duration(i) * time.Millisecond)
		l.storeBlockGossipTime(i, addr, gossipTime)

		// Process every other slot to trigger cleanup
		if i%2 == 0 {
			headTime := gossipTime.Add(100 * time.Millisecond)
			l.recordBlockProcessingTime(i, addr, headTime)
		}
	}

	// Cleanup happens on every record call and removes entries older than 1 epoch
	// After processing slot 150, entries older than (150 - 32) = 118 are removed
	// Remaining entries: odd slots from 119-149 (never processed) = 16 entries
	// Even slots are immediately deleted after processing
	require.Len(t, l.blockGossipTimes, 16)

	// Verify recent unprocessed entries are still there (odd slots from end)
	addrMap, found := l.blockGossipTimes[149]
	require.True(t, found)
	_, found = addrMap[addr]
	require.True(t, found)

	// Verify old entries were cleaned up
	_, found = l.blockGossipTimes[1]
	require.False(t, found)

	// Verify processed entries were immediately cleaned up
	_, found = l.blockGossipTimes[150]
	require.False(t, found)
}

// TestListenerIzarHeadEvents: against a beacon node that refuses topics it doesn't serve (the Izar beaconmock, as
// Silver), the listener still delivers head events, from a subscription narrowed to the topics the node serves.
func TestListenerIzarHeadEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	const slotsPerEpoch = 8

	genesis := time.Now().Truncate(time.Second).Add(-2 * slotsPerEpoch * time.Second)

	bmock, err := beaconmock.New(ctx,
		beaconmock.WithGenesisTime(genesis),
		beaconmock.WithSlotDuration(time.Second),
		beaconmock.WithSlotsPerEpoch(slotsPerEpoch),
		beaconmock.WithPQOrbitAttesterDuties(beaconmock.PQOrbitSet{Core: []eth2p0.ValidatorIndex{1}}),
		beaconmock.WithIzarHTTP(beaconmock.IzarHTTPConfig{
			Validators: []beaconmock.IzarValidator{{Index: 1}},
			HeadDelay:  50 * time.Millisecond,
		}),
	)
	require.NoError(t, err)

	l, err := StartListener(ctx, bmock, func() eth2wrap.ForkForkSchedule { return nil }, []string{bmock.Address()}, nil)
	require.NoError(t, err)

	heads := make(chan eth2p0.Slot, 8)

	l.SubscribeHeadEvent(func(_ context.Context, slot eth2p0.Slot, _ eth2p0.Root, _ string) {
		select {
		case heads <- slot:
		default:
		}
	})

	select {
	case slot := <-heads:
		require.Positive(t, uint64(slot))
	case <-time.After(5 * time.Second):
		require.Fail(t, "no head event from the Izar beacon node")
	}
}
