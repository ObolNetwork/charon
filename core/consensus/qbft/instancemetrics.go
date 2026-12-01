// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft

import (
	"strconv"
	"time"

	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/metrics"
	"github.com/obolnetwork/charon/core/qbft"
)

// instanceMetrics records when the rounds and phases of one consensus instance happened, only to
// instrument their durations once it decides: it has no effect on consensus.
// It is not thread safe, only the goroutine running qbft.Run may call it.
type instanceMetrics struct {
	dutyStart time.Time
	lastRule  qbft.UponRule

	// State of the current round, reset when the round changes.
	round              int64
	roundStart         time.Time // The duty start for round 1.
	quorumRoundChanges time.Time // Only seen by the round's leader.
	prePrepare         time.Time
	quorumPrepares     time.Time
}

// newInstanceMetrics returns the metrics recorder of an instance of a duty starting at dutyStart,
// the zero time without slot timing (only in tests).
func newInstanceMetrics(dutyStart time.Time) *instanceMetrics {
	return &instanceMetrics{dutyStart: dutyStart, round: 1, roundStart: dutyStart}
}

// uponRule records a rule triggered by a message of the round.
func (m *instanceMetrics) uponRule(rule qbft.UponRule, round int64, now time.Time) {
	m.lastRule = rule

	if round != m.round {
		return
	}

	switch rule {
	case qbft.UponQuorumRoundChanges:
		m.quorumRoundChanges = now
	case qbft.UponJustifiedPrePrepare:
		m.prePrepare = now
	case qbft.UponQuorumPrepares:
		m.quorumPrepares = now
	default:
	}
}

// roundChanged records the start of newRound, changed to by the rule, and returns how far the
// round being left got.
func (m *instanceMetrics) roundChanged(newRound int64, rule qbft.UponRule, now time.Time) string {
	reached := metrics.ReachedNone
	if !m.quorumPrepares.IsZero() {
		reached = metrics.ReachedPrepare
	} else if !m.prePrepare.IsZero() {
		reached = metrics.ReachedPrePrepare
	}

	*m = instanceMetrics{dutyStart: m.dutyStart, lastRule: m.lastRule, round: newRound, roundStart: now}

	if rule == qbft.UponJustifiedPrePrepare {
		m.prePrepare = now // The round is entered by its pre-prepare.
	}

	return reached
}

// caughtUp returns true if the instance decided by a peer's decided message, without observing
// the decided round itself.
func (m *instanceMetrics) caughtUp() bool {
	return m.lastRule == qbft.UponJustifiedDecided
}

// delay returns the time from the duty start to now, or false without a duty start.
func (m *instanceMetrics) delay(now time.Time) (time.Duration, bool) {
	if m.dutyStart.IsZero() {
		return 0, false
	}

	return max(now.Sub(m.dutyStart), 0), true
}

// phases returns the durations of the phases observed in the current round, decided at now,
// by metrics.Phase*.
func (m *instanceMetrics) phases(now time.Time) map[string]time.Duration {
	phases := make(map[string]time.Duration)
	phase := func(name string, from, to time.Time) {
		if !from.IsZero() && !to.IsZero() {
			phases[name] = max(to.Sub(from), 0)
		}
	}

	prePrepareFrom := m.roundStart
	if !m.quorumRoundChanges.IsZero() {
		prePrepareFrom = m.quorumRoundChanges
	}

	phase(metrics.PhaseRoundChange, m.roundStart, m.quorumRoundChanges)
	phase(metrics.PhasePrePrepare, prePrepareFrom, m.prePrepare)
	phase(metrics.PhasePrepare, m.prePrepare, m.quorumPrepares)
	phase(metrics.PhaseCommit, m.quorumPrepares, now)

	return phases
}

// observeDecided instruments a decided instance. The decided round and round 1 leader label
// the timings of the proposer duty only, bounding the cardinality of the histograms.
func (c *Consensus) observeDecided(duty core.Duty, timerType string, round int64, inst *instanceMetrics, decidedAt time.Time) {
	var (
		dutyType    = duty.Type.String()
		roundLabel  = metrics.RoundLabel(round)
		leaderLabel = strconv.FormatInt(leader(duty, 1, len(c.peers)), 10)
	)

	c.metrics.IncDecided(dutyType, timerType, roundLabel, leaderLabel)

	if inst.caughtUp() {
		return
	}

	if duty.Type != core.DutyProposer {
		roundLabel, leaderLabel = "", ""
	}

	delay, ok := inst.delay(decidedAt)
	if ok {
		c.metrics.ObserveDecidedDelay(dutyType, timerType, roundLabel, leaderLabel, delay.Seconds())
	}

	for phase, duration := range inst.phases(decidedAt) {
		c.metrics.ObservePhaseDuration(dutyType, timerType, roundLabel, leaderLabel, phase, duration.Seconds())
	}
}
