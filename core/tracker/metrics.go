// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package tracker

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/obolnetwork/charon/app/promauto"
)

var (
	participationGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "participation",
		Help:      "Set to 1 if peer participated successfully for the given duty or else 0",
	}, []string{"duty", "peer"})

	// TODO(corver): Remove in v0.17 once all dashboards have been updated.
	participationSuccessLegacy = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "participation_total",
		Help:      "Total number of successful participations by peer and duty type",
	}, []string{"duty", "peer"})

	participationSuccess = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "participation_success_total",
		Help:      "Total number of successful participations by peer and duty type",
	}, []string{"duty", "peer"})

	participationMissed = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "participation_missed_total",
		Help:      "Total number of missed participations by peer and duty type",
	}, []string{"duty", "peer"})

	participationExpect = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "participation_expected_total",
		Help:      "Total number of expected participations (fail + success) by peer and duty type",
	}, []string{"duty", "peer"})

	dutyFailed = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "failed_duties_total",
		Help:      "Total number of failed duties by type",
	}, []string{"duty"})

	// dutyFailedReasons is separate from dutyFailed since we do not want to initialise this
	// with all failed reasons since cardinality too high.
	dutyFailedReasons = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "failed_duty_reasons_total",
		Help:      "Total number of failed duties by type and reason code",
	}, []string{"duty", "reason"})

	dutySuccess = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "success_duties_total",
		Help:      "Total number of successful duties by type",
	}, []string{"duty"})

	dutyExpect = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "expect_duties_total",
		Help:      "Total number of expected duties (failed + success) by type",
	}, []string{"duty"})

	unexpectedEventsCounter = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "unexpected_events_total",
		Help:      "Total number of unexpected events by peer",
	}, []string{"peer"})

	inconsistentCounter = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "inconsistent_parsigs_total",
		Help:      "Total number of duties that contained inconsistent partial signed data by duty type",
	}, []string{"duty"})

	cohortRank = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "parsig_cohort_rank_total",
		Help:      "Total sync committee partial signatures per peer per cohort rank (0=largest cohort), for detecting head disagreement",
	}, []string{"duty", "peer_idx", "rank"})

	inclusionDelay = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "inclusion_delay",
		Help:      "Cluster's average attestation inclusion delay in slots. Available only when attestation_inclusion feature flag is enabled.",
	})

	inclusionMisses = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "inclusion_missed_total",
		Help:      "Total number of broadcast duties never included in any block by type",
	}, []string{"duty"})

	attestationExpect = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "attestation_expect_total",
		Help:      "Total number of expected attestations for the slot (counts individual attestations, not duties)",
	})

	attestationSuccess = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "attestation_success_total",
		Help:      "Total number of successful attestations for the slot (counts individual attestations, not duties)",
	})

	builderRequestAuths = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "builder_request_auths_total",
		Help: "Total number of partially signed builder request auths by peer and builder host, " +
			"those for builders not configured on this node counted as unknown",
	}, []string{"peer", "builder"})

	stageDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "stage_duration_seconds",
		Help: "Duration of the stages (value_ready, fetch, vc_sign, partials_threshold, partials_all, publish) of duties " +
			"that reached consensus. The round (decided round) and first_leader (round 1 leader peer index) labels " +
			"are only set for the proposer duty and its randao and execution payload envelope. The envelope's stages run " +
			"from the proposer duty's decision. partials_all is until every peer delivered a partial signature for " +
			"the duty, not for each of its validators",
		Buckets: []float64{.025, .05, .1, .15, .2, .25, .3, .4, .5, .6, .75, 1, 1.25, 1.5, 2, 2.5, 3, 4, 6, 12},
	}, []string{"duty", "stage", "round", "first_leader"})

	aggregateDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "aggregate_duration_seconds",
		Help: "Time from a threshold of partial signatures to the aggregate being stored, of duties that reached consensus. " +
			"The round and first_leader labels are only set for the proposer duty and its randao and execution payload envelope",
		Buckets: []float64{.001, .002, .005, .01, .02, .05, .1, .25, .5, 1},
	}, []string{"duty", "round", "first_leader"})

	earlyPartials = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "core",
		Subsystem: "tracker",
		Name:      "early_partials_total",
		Help:      "Total number of partial signatures from peers stored before this node stored the consensus decision, by duty type",
	}, []string{"duty"})
)

// firstRound is the label value of the first consensus round.
const firstRound = "1"
