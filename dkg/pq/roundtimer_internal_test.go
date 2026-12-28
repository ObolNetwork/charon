// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRoundTimer(t *testing.T) {
	const tag = 7

	synctest.Test(t, func(t *testing.T) {
		// Three operators, this one is 0.
		r := newRoundTimer(3)
		require.Zero(t, r.responseTimes(1))
		require.Zero(t, r.workTimes())

		// Round 1: peer 1 answers after a while, peer 2 was ahead.
		r.received(2, tag)
		r.sent(1, tag)
		r.sent(2, tag)
		time.Sleep(20 * time.Millisecond)
		r.received(1, tag)

		slow := r.responseTimes(1)
		require.EqualValues(t, 1, slow.Count)
		require.Equal(t, 20*time.Millisecond, slow.Average)
		require.Equal(t, 20*time.Millisecond, slow.Longest)
		require.InEpsilon(t, slow.Longest, slow.Median, 0.05)
		require.Equal(t, Times{Count: 1}, r.responseTimes(2))

		// The first round has no local work before it.
		require.Zero(t, r.workTimes())

		// Round 2: the local work is the time since the last answer of round 1.
		time.Sleep(30 * time.Millisecond)
		r.sent(1, tag)
		r.sent(2, tag)

		work := r.workTimes()
		require.EqualValues(t, 1, work.Count)
		require.Equal(t, 30*time.Millisecond, work.Average)

		// A round that a member did not answer gives no local work time.
		r.received(1, tag)
		r.sent(1, tag)
		require.EqualValues(t, 1, r.workTimes().Count)

		// The channels are apart, and the frame that ends a channel forgets it.
		r.sent(1, tag+1)
		require.Len(t, r.channels, 2)

		r.sent(1, tag|abortTag)
		r.received(1, tag|abortTag)
		require.Len(t, r.channels, 1)
	})
}

func TestTimeStats(t *testing.T) {
	var s timeStats
	require.Zero(t, s.times())

	// Most times are zero: so is the median.
	for range 3 {
		s.add(0)
	}

	s.add(time.Second)
	require.Equal(t, Times{Count: 4, Average: 250 * time.Millisecond, Longest: time.Second}, s.times())

	// The median of many times is within a few percent.
	s = timeStats{}
	for i := 1; i <= 1001; i++ {
		s.add(time.Duration(i) * time.Millisecond)
	}

	times := s.times()
	require.EqualValues(t, 1001, times.Count)
	require.Equal(t, 501*time.Millisecond, times.Average)
	require.Equal(t, 1001*time.Millisecond, times.Longest)
	require.InEpsilon(t, 501*time.Millisecond, times.Median, 0.05)
}
