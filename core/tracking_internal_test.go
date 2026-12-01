// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// timesTracker records the step times of consensus proposals.
type timesTracker struct {
	Tracker

	times []StepTimes
}

func (t *timesTracker) ConsensusProposed(_ Duty, _ UnsignedDataSet, _ error, times StepTimes) {
	t.times = append(t.times, times)
}

func TestWithTrackingStepTimes(t *testing.T) {
	const sleep = 20 * time.Millisecond

	w := wireFuncs{
		ConsensusPropose: func(context.Context, Duty, UnsignedDataSet) error {
			time.Sleep(sleep)
			return nil
		},
	}

	tracker := new(timesTracker)
	WithTracking(tracker, nil)(&w)

	before := time.Now()
	err := w.ConsensusPropose(t.Context(), NewAttesterDuty(1), nil)
	require.NoError(t, err)

	require.Len(t, tracker.times, 1)
	require.False(t, tracker.times[0].Start.Before(before))
	require.GreaterOrEqual(t, tracker.times[0].End.Sub(tracker.times[0].Start), sleep)
}
