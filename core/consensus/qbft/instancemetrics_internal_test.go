// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core/consensus/metrics"
	"github.com/obolnetwork/charon/core/qbft"
)

var metricsT0 = time.Unix(1_700_000_000, 0)

// at returns the time ms milliseconds after the duty start.
func at(ms int64) time.Time {
	return metricsT0.Add(time.Duration(ms) * time.Millisecond)
}

func TestInstanceMetricsRound1(t *testing.T) {
	im := newInstanceMetrics(metricsT0)
	im.uponRule(qbft.UponJustifiedPrePrepare, 1, at(600))
	im.uponRule(qbft.UponQuorumPrepares, 1, at(650))
	im.uponRule(qbft.UponQuorumCommits, 1, at(700))
	delay, ok := im.delay(at(700))

	require.False(t, im.caughtUp())
	require.True(t, ok)
	require.Equal(t, 700*time.Millisecond, delay)
	require.Equal(t, map[string]time.Duration{
		metrics.PhasePrePrepare: 600 * time.Millisecond,
		metrics.PhasePrepare:    50 * time.Millisecond,
		metrics.PhaseCommit:     50 * time.Millisecond,
	}, im.phases(at(700)))
}

func TestInstanceMetricsRound2Leader(t *testing.T) {
	im := newInstanceMetrics(metricsT0)
	require.Equal(t, metrics.ReachedNone, im.roundChanged(2, qbft.UponRoundTimeout, at(1500)))
	im.uponRule(qbft.UponQuorumRoundChanges, 2, at(1520))
	im.uponRule(qbft.UponJustifiedPrePrepare, 2, at(1530))
	im.uponRule(qbft.UponQuorumPrepares, 2, at(1560))
	im.uponRule(qbft.UponQuorumCommits, 2, at(1600))
	delay, _ := im.delay(at(1600))

	require.Equal(t, 1600*time.Millisecond, delay)
	require.Equal(t, map[string]time.Duration{
		metrics.PhaseRoundChange: 20 * time.Millisecond,
		metrics.PhasePrePrepare:  10 * time.Millisecond,
		metrics.PhasePrepare:     30 * time.Millisecond,
		metrics.PhaseCommit:      40 * time.Millisecond,
	}, im.phases(at(1600)))
}

func TestInstanceMetricsRound2Follower(t *testing.T) {
	im := newInstanceMetrics(metricsT0)
	im.roundChanged(2, qbft.UponRoundTimeout, at(1500))
	im.uponRule(qbft.UponJustifiedPrePrepare, 2, at(1540))
	im.uponRule(qbft.UponQuorumPrepares, 2, at(1560))
	im.uponRule(qbft.UponQuorumCommits, 2, at(1600))
	phases := im.phases(at(1600))

	require.Equal(t, 40*time.Millisecond, phases[metrics.PhasePrePrepare])
	require.NotContains(t, phases, metrics.PhaseRoundChange)
}

func TestInstanceMetricsReached(t *testing.T) {
	im := newInstanceMetrics(metricsT0)
	require.Equal(t, metrics.ReachedNone, im.roundChanged(2, qbft.UponRoundTimeout, at(1500)))

	im.uponRule(qbft.UponJustifiedPrePrepare, 2, at(1600))
	require.Equal(t, metrics.ReachedPrePrepare, im.roundChanged(3, qbft.UponRoundTimeout, at(3000)))

	im.uponRule(qbft.UponJustifiedPrePrepare, 3, at(3100))
	im.uponRule(qbft.UponQuorumPrepares, 3, at(3200))
	require.Equal(t, metrics.ReachedPrepare, im.roundChanged(4, qbft.UponRoundTimeout, at(4500)))
	require.Equal(t, metrics.ReachedNone, im.roundChanged(5, qbft.UponFPlus1RoundChanges, at(6000)))
}

// TestInstanceMetricsFuturePrePrepare covers a justified pre-prepare of a later round, which the instance
// changes to right after the rule triggered.
func TestInstanceMetricsFuturePrePrepare(t *testing.T) {
	im := newInstanceMetrics(metricsT0)
	im.uponRule(qbft.UponJustifiedPrePrepare, 2, at(1400))
	require.Equal(t, metrics.ReachedNone, im.roundChanged(2, qbft.UponJustifiedPrePrepare, at(1400)))
	im.uponRule(qbft.UponQuorumPrepares, 2, at(1450))
	im.uponRule(qbft.UponQuorumCommits, 2, at(1500))
	require.Equal(t, map[string]time.Duration{
		metrics.PhasePrePrepare: 0,
		metrics.PhasePrepare:    50 * time.Millisecond,
		metrics.PhaseCommit:     50 * time.Millisecond,
	}, im.phases(at(1500)))
}

func TestInstanceMetricsCatchUp(t *testing.T) {
	im := newInstanceMetrics(metricsT0)
	im.uponRule(qbft.UponJustifiedPrePrepare, 1, at(600))
	im.uponRule(qbft.UponJustifiedDecided, 2, at(1700))
	im.roundChanged(2, qbft.UponJustifiedDecided, at(1700))

	require.True(t, im.caughtUp())
}

func TestInstanceMetricsZeroDutyStart(t *testing.T) {
	im := newInstanceMetrics(time.Time{})
	im.uponRule(qbft.UponJustifiedPrePrepare, 1, at(600))
	im.uponRule(qbft.UponQuorumPrepares, 1, at(650))
	im.uponRule(qbft.UponQuorumCommits, 1, at(700))
	_, ok := im.delay(at(700))

	require.False(t, ok)
	require.Equal(t, map[string]time.Duration{
		metrics.PhasePrepare: 50 * time.Millisecond,
		metrics.PhaseCommit:  50 * time.Millisecond,
	}, im.phases(at(700)))
}
