// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package metrics

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/obolnetwork/charon/app/promauto"
)

var (
	decidedRoundsGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "decided_rounds",
		Help:      "Number of decided rounds by protocol, duty, and timer",
	}, []string{"protocol", "duty", "timer"})

	decidedLeaderGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "decided_leader_index",
		Help:      "Index of the decided leader by protocol and duty",
	}, []string{"protocol", "duty"})

	consensusDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "duration_seconds",
		Help:      "Duration of the consensus process by protocol, duty, and timer",
		Buckets:   []float64{.01, .025, .05, .1, .25, .5, .75, 1, 1.25, 1.5, 1.75, 2.0, 2.25, 2.5, 2.75, 3, 5},
	}, []string{"protocol", "duty", "timer"})

	consensusTimeout = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "timeout_total",
		Help:      "Total count of consensus timeouts by protocol, duty, and timer",
	}, []string{"protocol", "duty", "timer"})

	consensusError = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "error_total",
		Help:      "Total count of consensus errors by protocol",
	}, []string{"protocol"})

	consensusInsufficientRoundChanges = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "insufficient_round_changes_total",
		Help:      "Total count of consensus instances with insufficient round change messages by protocol, duty, timer, and outcome (decided or timeout)",
	}, []string{"protocol", "duty", "timer", "outcome"})

	decidedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "decided_total",
		Help:      "Total count of decided consensus instances by protocol, duty, timer, decided round and round 1 leader peer index",
	}, []string{"protocol", "duty", "timer", "round", "first_leader"})

	decidedDelay = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "decided_delay_seconds",
		Help: "Time from the duty start to the consensus decision. " +
			"The round and first_leader (round 1 leader peer index) labels are only set for the proposer duty",
		Buckets: []float64{.1, .2, .3, .4, .5, .6, .75, 1, 1.25, 1.5, 1.75, 2.1, 2.5, 3, 3.5, 4.2, 4.5, 5, 6, 8, 12},
	}, []string{"protocol", "duty", "timer", "round", "first_leader"})

	phaseDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "phase_duration_seconds",
		Help: "Duration of the phases (round_change, pre_prepare, prepare, commit) of the decided round, " +
			"each from the previous phase, the first from the round start (the duty start in round 1). " +
			"The round and first_leader labels are only set for the proposer duty",
		Buckets: []float64{.005, .01, .02, .03, .05, .075, .1, .15, .2, .25, .3, .4, .5, .6, .75, 1, 1.25, 1.5, 2, 3},
	}, []string{"protocol", "duty", "timer", "round", "first_leader", "phase"})

	roundTimeouts = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "consensus",
		Name:      "round_timeouts_total",
		Help: "Total count of timed out consensus rounds by protocol, duty, timer, round, peer index of the round's leader " +
			"and how far the round got (none, pre_prepare, prepare)",
	}, []string{"protocol", "duty", "timer", "timed_out_round", "leader", "reached"})
)

const (
	OutcomeDecided = "decided"
	OutcomeTimeout = "timeout"

	PhaseRoundChange = "round_change"
	PhasePrePrepare  = "pre_prepare"
	PhasePrepare     = "prepare"
	PhaseCommit      = "commit"

	ReachedNone       = "none"
	ReachedPrePrepare = "pre_prepare"
	ReachedPrepare    = "prepare"

	dutyProposer = "proposer"
	firstRound   = "1"

	// maxRoundLabel is the round from which rounds share a single label value.
	maxRoundLabel = 4
)

// RoundLabel returns the label value of a consensus round, capped to bound cardinality.
func RoundLabel(round int64) string {
	if round >= maxRoundLabel {
		return strconv.Itoa(maxRoundLabel) + "+"
	}

	return strconv.FormatInt(round, 10)
}

// ConsensusMetrics defines the interface for consensus metrics.
type ConsensusMetrics interface {
	// SetDecidedRounds sets the number of decided rounds for a given duty and timer.
	SetDecidedRounds(duty, timer string, rounds int64)

	// SetDecidedLeaderIndex sets the decided leader index for a given duty.
	SetDecidedLeaderIndex(duty string, leaderIndex int64)

	// ObserveConsensusDuration observes the duration of the consensus process for a given duty and timer.
	ObserveConsensusDuration(duty, timer string, duration float64)

	// IncConsensusTimeout increments the consensus timeout counter for a given duty and timer.
	IncConsensusTimeout(duty, timer string)

	// IncConsensusError increments the consensus error counter.
	IncConsensusError()

	// IncInsufficientRoundChanges increments the counter for consensus instances with insufficient round change messages.
	// Outcome is "decided" if the node recovered via MsgDecided, or "timeout" if consensus timed out entirely.
	IncInsufficientRoundChanges(duty, timer, outcome string)

	// IncDecided increments the decided instances counter.
	IncDecided(duty, timer, round, firstLeader string)

	// ObserveDecidedDelay observes the time from the duty start to the decision.
	ObserveDecidedDelay(duty, timer, round, firstLeader string, seconds float64)

	// ObservePhaseDuration observes the duration of a phase of the decided round.
	ObservePhaseDuration(duty, timer, round, firstLeader, phase string, seconds float64)

	// IncRoundTimeout increments the timed out rounds counter.
	IncRoundTimeout(duty, timer, timedOutRound, leader, reached string)

	// InitProposer creates the round 1 series of the proposer duty for each round 1 leader,
	// so that their first observations are not lost to rate calculations.
	InitProposer(timer string, nodes int)
}

type consensusMetrics struct {
	protocolID string
}

// NewConsensusMetrics creates a new instance of ConsensusMetrics with the given protocol ID.
func NewConsensusMetrics(protocolID string) ConsensusMetrics {
	return &consensusMetrics{
		protocolID: protocolID,
	}
}

// SetDecidedRounds sets the number of decided rounds for a given duty and timer.
func (m *consensusMetrics) SetDecidedRounds(duty, timer string, rounds int64) {
	decidedRoundsGauge.WithLabelValues(m.protocolID, duty, timer).Set(float64(rounds))
}

// SetDecidedLeaderIndex sets the decided leader index for a given duty.
func (m *consensusMetrics) SetDecidedLeaderIndex(duty string, leaderIndex int64) {
	decidedLeaderGauge.WithLabelValues(m.protocolID, duty).Set(float64(leaderIndex))
}

// ObserveConsensusDuration observes the duration of the consensus process for a given duty and timer.
func (m *consensusMetrics) ObserveConsensusDuration(duty, timer string, duration float64) {
	consensusDuration.WithLabelValues(m.protocolID, duty, timer).Observe(duration)
}

// IncConsensusTimeout increments the consensus timeout counter for a given duty and timer.
func (m *consensusMetrics) IncConsensusTimeout(duty, timer string) {
	consensusTimeout.WithLabelValues(m.protocolID, duty, timer).Inc()
}

// IncConsensusError increments the consensus error counter.
func (m *consensusMetrics) IncConsensusError() {
	consensusError.WithLabelValues(m.protocolID).Inc()
}

// IncInsufficientRoundChanges increments the counter for consensus instances with insufficient round change messages.
func (m *consensusMetrics) IncInsufficientRoundChanges(duty, timer, outcome string) {
	consensusInsufficientRoundChanges.WithLabelValues(m.protocolID, duty, timer, outcome).Inc()
}

// IncDecided increments the decided instances counter.
func (m *consensusMetrics) IncDecided(duty, timer, round, firstLeader string) {
	decidedTotal.WithLabelValues(m.protocolID, duty, timer, round, firstLeader).Inc()
}

// ObserveDecidedDelay observes the time from the duty start to the decision.
func (m *consensusMetrics) ObserveDecidedDelay(duty, timer, round, firstLeader string, seconds float64) {
	decidedDelay.WithLabelValues(m.protocolID, duty, timer, round, firstLeader).Observe(seconds)
}

// ObservePhaseDuration observes the duration of a phase of the decided round.
func (m *consensusMetrics) ObservePhaseDuration(duty, timer, round, firstLeader, phase string, seconds float64) {
	phaseDuration.WithLabelValues(m.protocolID, duty, timer, round, firstLeader, phase).Observe(seconds)
}

// IncRoundTimeout increments the timed out rounds counter.
func (m *consensusMetrics) IncRoundTimeout(duty, timer, timedOutRound, leader, reached string) {
	roundTimeouts.WithLabelValues(m.protocolID, duty, timer, timedOutRound, leader, reached).Inc()
}

// InitProposer creates the round 1 series of the proposer duty for each round 1 leader.
func (m *consensusMetrics) InitProposer(timer string, nodes int) {
	for i := range nodes {
		firstLeader := strconv.Itoa(i)

		decidedTotal.WithLabelValues(m.protocolID, dutyProposer, timer, firstRound, firstLeader)
		decidedDelay.WithLabelValues(m.protocolID, dutyProposer, timer, firstRound, firstLeader)

		for _, phase := range []string{PhasePrePrepare, PhasePrepare, PhaseCommit} {
			phaseDuration.WithLabelValues(m.protocolID, dutyProposer, timer, firstRound, firstLeader, phase)
		}
	}
}
