// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core_test

import (
	"context"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

//go:generate go test .

func TestDeadliner(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	expiredDuties, nonExpiredDuties, voluntaryExits, dutyExpired := setupData(t)
	clock := clockwork.NewFakeClock()

	deadlineFuncProvider := func() func(duty core.Duty) (time.Time, bool) {
		startTime := clock.Now()

		return func(duty core.Duty) (time.Time, bool) {
			if duty.Type == core.DutyExit {
				return startTime.Add(time.Hour), true
			}

			if dutyExpired(duty) {
				return startTime.Add(-1 * time.Hour), true
			}

			return startTime.Add(time.Duration(duty.Slot) * time.Second), true
		}
	}

	deadliner := core.NewDeadlinerForT(ctx, t, deadlineFuncProvider(), clock)

	wg := &sync.WaitGroup{}

	// Add our duties to the deadliner.
	expectedExpiredCh := make(chan core.DeadlineStatus, len(expiredDuties))
	expectedScheduledCh := make(chan core.DeadlineStatus, len(nonExpiredDuties)+len(voluntaryExits))

	addDuties(t, wg, expiredDuties, expectedExpiredCh, deadliner)
	addDuties(t, wg, nonExpiredDuties, expectedScheduledCh, deadliner)
	addDuties(t, wg, voluntaryExits, expectedScheduledCh, deadliner)

	// Wait till all the duties are added to the deadliner.
	wg.Wait()

	for range len(expiredDuties) {
		require.Equal(t, core.DeadlineExpired, <-expectedExpiredCh)
	}

	for range len(nonExpiredDuties) + len(voluntaryExits) {
		require.Equal(t, core.DeadlineScheduled, <-expectedScheduledCh)
	}

	var maxSlot uint64
	for _, duty := range nonExpiredDuties {
		if maxSlot < duty.Slot {
			maxSlot = duty.Slot
		}
	}

	// Advance clock to trigger deadline of all non-expired duties.
	clock.Advance(time.Duration(maxSlot) * time.Second)

	var actualDuties []core.Duty
	for range len(nonExpiredDuties) {
		actualDuties = append(actualDuties, <-deadliner.C())
	}

	sort.Slice(actualDuties, func(i, j int) bool {
		return actualDuties[i].Slot < actualDuties[j].Slot
	})

	require.Equal(t, nonExpiredDuties, actualDuties)
}

// TestDeadlinerExempt verifies that a duty whose deadline func reports it as never-expiring
// returns DeadlineExempt from Add and is never emitted on C().
func TestDeadlinerExempt(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	clock := clockwork.NewFakeClock()
	neverExpires := func(core.Duty) (time.Time, bool) {
		return time.Time{}, false
	}

	deadliner := core.NewDeadlinerForT(ctx, t, neverExpires, clock)

	require.Equal(t, core.DeadlineExempt, deadliner.Add(core.NewVoluntaryExit(123)))

	// Advance the clock well beyond any deadline; exempt duties must never be emitted on C().
	clock.Advance(time.Hour)

	select {
	case got := <-deadliner.C():
		require.Failf(t, "exempt duty must not be emitted on C()", "got duty %v", got)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestNewDutyDeadlineFunc(t *testing.T) {
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	genesisTime, err := eth2wrap.FetchGenesisTime(t.Context(), bmock)
	require.NoError(t, err)

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(t.Context(), bmock)
	require.NoError(t, err)

	margin := slotDuration / 12
	oneEpoch := time.Duration(slotsPerEpoch) * slotDuration
	twoEpochs := 2 * oneEpoch
	currentSlot := uint64(time.Since(genesisTime) / slotDuration)
	now := genesisTime.Add(time.Duration(currentSlot) * slotDuration)

	forkSchedule, err := eth2wrap.FetchForkConfig(t.Context(), bmock)
	require.NoError(t, err)

	deadlineFunc, err := core.NewDutyDeadlineFunc(t.Context(), bmock, func() eth2wrap.ForkForkSchedule { return forkSchedule })
	require.NoError(t, err)

	t.Run("never expire", func(t *testing.T) {
		t.Run("exit", func(t *testing.T) {
			duty := core.NewVoluntaryExit(currentSlot)
			_, ok := deadlineFunc(duty)
			require.False(t, ok)
		})

		t.Run("builder registration", func(t *testing.T) {
			duty := core.NewBuilderRegistrationDuty(currentSlot)
			_, ok := deadlineFunc(duty)
			require.False(t, ok)
		})
	})

	tests := []struct {
		duty             core.Duty
		expectedDuration time.Duration
	}{
		{
			duty:             core.NewProposerDuty(currentSlot),
			expectedDuration: slotDuration/3 + margin,
		},
		{
			duty:             core.NewAttesterDuty(currentSlot),
			expectedDuration: oneEpoch + margin,
		},
		{
			duty:             core.NewAggregatorDuty(currentSlot),
			expectedDuration: oneEpoch + margin,
		},
		{
			duty:             core.NewPrepareAggregatorDuty(currentSlot),
			expectedDuration: twoEpochs + margin,
		},
		{
			duty:             core.NewSyncMessageDuty(currentSlot),
			expectedDuration: slotDuration + margin,
		},
		{
			duty:             core.NewSyncContributionDuty(currentSlot),
			expectedDuration: slotDuration + margin,
		},
		{
			duty:             core.NewRandaoDuty(currentSlot),
			expectedDuration: slotDuration/3 + margin,
		},
		{
			duty:             core.NewInfoSyncDuty(currentSlot),
			expectedDuration: slotDuration + margin,
		},
		{
			duty:             core.NewPrepareSyncContributionDuty(currentSlot),
			expectedDuration: twoEpochs + margin,
		},
		{
			duty:             core.NewExecutionPayloadEnvelopeDuty(currentSlot),
			expectedDuration: slotDuration + margin,
		},
	}

	for _, tt := range tests {
		t.Run(tt.duty.Type.String(), func(t *testing.T) {
			now := now.Add(tt.expectedDuration - time.Millisecond)
			end, ok := deadlineFunc(tt.duty)
			require.True(t, ok, "duty should have a deadline")
			require.True(t, now.Before(end), "wrong duty deadline")
			require.Equal(t, time.Millisecond, end.Sub(now))
		})
	}

	t.Run("retention", func(t *testing.T) {
		retentionFunc, err := core.NewDutyRetentionFunc(t.Context(), bmock, func() eth2wrap.ForkForkSchedule { return forkSchedule })
		require.NoError(t, err)

		// An agreed proposal is retained until the end of the slot, past its submission deadline.
		end, ok := retentionFunc(core.NewProposerDuty(currentSlot))
		require.True(t, ok)
		require.Equal(t, now.Add(slotDuration+margin), end)

		// Every other duty is retained until its submission deadline.
		for _, duty := range []core.Duty{
			core.NewRandaoDuty(currentSlot),
			core.NewAttesterDuty(currentSlot),
			core.NewAggregatorDuty(currentSlot),
			core.NewSyncContributionDuty(currentSlot),
			core.NewPayloadAttestationDuty(currentSlot),
			core.NewExecutionPayloadEnvelopeDuty(currentSlot),
			core.NewVoluntaryExit(currentSlot),
		} {
			retained, retainedOK := retentionFunc(duty)
			deadline, deadlineOK := deadlineFunc(duty)
			require.Equal(t, deadlineOK, retainedOK, duty.String())
			require.Equal(t, deadline, retained, duty.String())
		}
	})

	t.Run("proposer and randao deadline post gloas", func(t *testing.T) {
		gloasBmock, err := beaconmock.New(t.Context(),
			beaconmock.WithSpecOverride("GLOAS_FORK_VERSION", "0x07000000"),
			beaconmock.WithSpecOverride("GLOAS_FORK_EPOCH", "0"),
		)
		require.NoError(t, err)

		gloasSchedule, err := eth2wrap.FetchForkConfig(t.Context(), gloasBmock)
		require.NoError(t, err)

		gloasDeadlineFunc, err := core.NewDutyDeadlineFunc(t.Context(), gloasBmock, func() eth2wrap.ForkForkSchedule { return gloasSchedule })
		require.NoError(t, err)

		// The proposal deadline follows the attestation due offset, a quarter of the slot post-gloas.
		for _, duty := range []core.Duty{core.NewProposerDuty(currentSlot), core.NewRandaoDuty(currentSlot)} {
			end, ok := gloasDeadlineFunc(duty)
			require.True(t, ok)
			require.Equal(t, now.Add(slotDuration/4+margin), end)
		}
	})
}

// addDuties runs a goroutine which adds the duties to the deadliner channel.
func addDuties(t *testing.T, wg *sync.WaitGroup, duties []core.Duty, expCh chan core.DeadlineStatus, deadliner core.Deadliner) {
	t.Helper()

	wg.Add(1)

	go func(duties []core.Duty, expCh chan core.DeadlineStatus) {
		defer wg.Done()

		for _, duty := range duties {
			res := deadliner.Add(duty)
			expCh <- res
		}
	}(duties, expCh)
}

// setupData sets up the duties to send to deadliner.
func setupData(t *testing.T) ([]core.Duty, []core.Duty, []core.Duty, func(core.Duty) bool) {
	t.Helper()

	expiredDuties := []core.Duty{
		core.NewAttesterDuty(1),
		core.NewProposerDuty(2),
		core.NewRandaoDuty(3),
	}

	nonExpiredDuties := []core.Duty{
		core.NewProposerDuty(1),
		core.NewAttesterDuty(2),
	}

	voluntaryExits := []core.Duty{
		core.NewVoluntaryExit(2),
		core.NewVoluntaryExit(4),
	}

	dutyExpired := func(duty core.Duty) bool {
		return slices.Contains(expiredDuties, duty)
	}

	return expiredDuties, nonExpiredDuties, voluntaryExits, dutyExpired
}

func TestNewDutyStartFunc(t *testing.T) {
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	genesisTime, err := eth2wrap.FetchGenesisTime(t.Context(), bmock)
	require.NoError(t, err)

	slotDuration, _, err := eth2wrap.FetchSlotsConfig(t.Context(), bmock)
	require.NoError(t, err)

	forkSchedule, err := eth2wrap.FetchForkConfig(t.Context(), bmock)
	require.NoError(t, err)

	startFunc, err := core.NewDutyStartFunc(t.Context(), bmock, func() eth2wrap.ForkForkSchedule { return forkSchedule })
	require.NoError(t, err)

	slotStart := genesisTime.Add(10 * slotDuration)
	require.Equal(t, slotStart, startFunc(core.NewProposerDuty(10)))
	require.Equal(t, slotStart.Add(slotDuration/3), startFunc(core.NewAttesterDuty(10)))

	// Without a genesis time (only in tests), duties have no start time.
	zeroBmock, err := beaconmock.New(t.Context(), beaconmock.WithGenesisTime(time.Time{}))
	require.NoError(t, err)

	zeroFunc, err := core.NewDutyStartFunc(t.Context(), zeroBmock, func() eth2wrap.ForkForkSchedule { return forkSchedule })
	require.NoError(t, err)
	require.True(t, zeroFunc(core.NewAttesterDuty(10)).IsZero())
}

// TestLeanXMSSAttesterDeadline checks that from the Izar fork an attester duty expires at its leanXMSS publication
// deadline, 11/20 of the slot with no margin, and before it as for BLS.
func TestLeanXMSSAttesterDeadline(t *testing.T) {
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	genesisTime, err := eth2wrap.FetchGenesisTime(t.Context(), bmock)
	require.NoError(t, err)

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(t.Context(), bmock)
	require.NoError(t, err)

	forkSchedule, err := eth2wrap.FetchForkConfig(t.Context(), bmock)
	require.NoError(t, err)

	const izarEpoch = 10

	forkSchedule[eth2wrap.Izar] = eth2wrap.ForkSchedule{Epoch: izarEpoch}

	forks := func() eth2wrap.ForkForkSchedule { return forkSchedule }

	deadlineFunc, err := core.NewDutyDeadlineFunc(t.Context(), bmock, forks, core.WithLeanXMSSAttesters())
	require.NoError(t, err)

	blsDeadlineFunc, err := core.NewDutyDeadlineFunc(t.Context(), bmock, forks)
	require.NoError(t, err)

	slotStart := func(slot uint64) time.Time { return genesisTime.Add(time.Duration(slot) * slotDuration) }
	blsDeadline := func(slot uint64) time.Time {
		return slotStart(slot).Add(time.Duration(slotsPerEpoch)*slotDuration + slotDuration/12)
	}

	izarSlot := izarEpoch * slotsPerEpoch
	deadline, ok := deadlineFunc(core.NewAttesterDuty(izarSlot))
	require.True(t, ok)
	require.Equal(t, slotStart(izarSlot).Add(core.LeanXMSSAttesterDeadline(slotDuration)), deadline)

	before := izarSlot - 1
	deadline, ok = deadlineFunc(core.NewAttesterDuty(before))
	require.True(t, ok)
	require.Equal(t, blsDeadline(before), deadline)

	// A BLS cluster keeps its deadlines after Izar.
	deadline, ok = blsDeadlineFunc(core.NewAttesterDuty(izarSlot))
	require.True(t, ok)
	require.Equal(t, blsDeadline(izarSlot), deadline)
}
