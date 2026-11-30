// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package metrics_test

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	pb "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/promauto"
	"github.com/obolnetwork/charon/core/consensus/metrics"
)

func TestConsensusMetrics_SetDecidedRounds(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test")

	cm.SetDecidedRounds("duty", "timer", 1)

	m := gatherMetric(t, "core_consensus_decided_rounds")
	require.InEpsilon(t, 1, m.GetMetric()[0].GetGauge().GetValue(), 0.0001)
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "protocol", "test")
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "duty", "duty")
}

func TestConsensusMetrics_SetDecidedLeaderIndex(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test")

	cm.SetDecidedLeaderIndex("duty", 123)

	m := gatherMetric(t, "core_consensus_decided_leader_index")
	require.InEpsilon(t, 123, m.GetMetric()[0].GetGauge().GetValue(), 0.0001)
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "protocol", "test")
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "duty", "duty")
}

func TestConsensusMetrics_ObserveConsensusDuration(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test")

	cm.ObserveConsensusDuration("duty", "timer", 1)

	m := gatherMetric(t, "core_consensus_duration_seconds")
	require.EqualValues(t, 1, m.GetMetric()[0].GetHistogram().GetSampleCount())
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "protocol", "test")
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "duty", "duty")
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "timer", "timer")
}

func TestConsensusMetrics_IncConsensusTimeout(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test")

	cm.IncConsensusTimeout("duty", "timer")

	m := gatherMetric(t, "core_consensus_timeout_total")
	require.InEpsilon(t, 1, m.GetMetric()[0].GetCounter().GetValue(), 0.0001)
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "protocol", "test")
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "duty", "duty")
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "timer", "timer")
}

func TestConsensusMetrics_IncConsensusError(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test")

	cm.IncConsensusError()

	m := gatherMetric(t, "core_consensus_error_total")
	require.InEpsilon(t, 1, m.GetMetric()[0].GetCounter().GetValue(), 0.0001)
	verifyLabel(t, m.GetMetric()[0].GetLabel(), "protocol", "test")
}

func TestConsensusMetrics_IncInsufficientRoundChanges(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test")

	cm.IncInsufficientRoundChanges("duty", "timer", metrics.OutcomeDecided)
	cm.IncInsufficientRoundChanges("duty", "timer", metrics.OutcomeTimeout)

	m := gatherMetric(t, "core_consensus_insufficient_round_changes_total")
	require.Len(t, m.GetMetric(), 2)

	var outcomes []string

	for _, metric := range m.GetMetric() {
		require.InEpsilon(t, 1, metric.GetCounter().GetValue(), 0.0001)
		verifyLabel(t, metric.GetLabel(), "protocol", "test")
		verifyLabel(t, metric.GetLabel(), "duty", "duty")
		verifyLabel(t, metric.GetLabel(), "timer", "timer")

		for _, label := range metric.GetLabel() {
			if label.GetName() == "outcome" {
				outcomes = append(outcomes, label.GetValue())
			}
		}
	}

	require.ElementsMatch(t, []string{"decided", "timeout"}, outcomes)
}

func gatherMetric(t *testing.T, name string) *pb.MetricFamily {
	t.Helper()

	registry, err := promauto.NewRegistry(prometheus.Labels{})
	require.NoError(t, err)

	mfa, err := registry.Gather()
	require.NoError(t, err)

	for _, mf := range mfa {
		if mf.GetName() == name {
			return mf
		}
	}

	require.Fail(t, "metric not found")

	return nil
}

func verifyLabel(t *testing.T, labels []*pb.LabelPair, name, value string) {
	t.Helper()

	for _, label := range labels {
		if label.GetName() == name {
			require.Equal(t, value, label.GetValue())
			return
		}
	}

	require.Fail(t, "label not found")
}

func TestConsensusMetrics_IncDecided(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test_decided")

	cm.IncDecided("proposer", "linear", "2", "3")

	series := seriesByProtocol(t, "core_consensus_decided_total", "test_decided")
	require.Len(t, series, 1)
	require.InEpsilon(t, 1, series[0].GetCounter().GetValue(), 0.0001)
	verifyLabel(t, series[0].GetLabel(), "duty", "proposer")
	verifyLabel(t, series[0].GetLabel(), "timer", "linear")
	verifyLabel(t, series[0].GetLabel(), "round", "2")
	verifyLabel(t, series[0].GetLabel(), "first_leader", "3")
}

func TestConsensusMetrics_ObserveDecidedDelay(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test_delay")

	cm.ObserveDecidedDelay("proposer", "linear", "1", "0", 0.7)

	series := seriesByProtocol(t, "core_consensus_decided_delay_seconds", "test_delay")
	require.Len(t, series, 1)
	require.EqualValues(t, 1, series[0].GetHistogram().GetSampleCount())
	require.InEpsilon(t, 0.7, series[0].GetHistogram().GetSampleSum(), 0.0001)
	verifyLabel(t, series[0].GetLabel(), "round", "1")
	verifyLabel(t, series[0].GetLabel(), "first_leader", "0")
}

func TestConsensusMetrics_ObservePhaseDuration(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test_phase")

	cm.ObservePhaseDuration("attester", "eager_dlinear", "", "", metrics.PhasePrepare, 0.05)

	series := seriesByProtocol(t, "core_consensus_phase_duration_seconds", "test_phase")
	require.Len(t, series, 1)
	require.InEpsilon(t, 0.05, series[0].GetHistogram().GetSampleSum(), 0.0001)
	verifyLabel(t, series[0].GetLabel(), "phase", "prepare")
	verifyLabel(t, series[0].GetLabel(), "round", "")
	verifyLabel(t, series[0].GetLabel(), "first_leader", "")
}

func TestConsensusMetrics_IncRoundTimeout(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test_round_timeout")

	cm.IncRoundTimeout("proposer", "linear", "1", "2", metrics.ReachedPrePrepare)

	series := seriesByProtocol(t, "core_consensus_round_timeouts_total", "test_round_timeout")
	require.Len(t, series, 1)
	require.InEpsilon(t, 1, series[0].GetCounter().GetValue(), 0.0001)
	verifyLabel(t, series[0].GetLabel(), "timed_out_round", "1")
	verifyLabel(t, series[0].GetLabel(), "leader", "2")
	verifyLabel(t, series[0].GetLabel(), "reached", "pre_prepare")
}

func TestConsensusMetrics_InitProposer(t *testing.T) {
	cm := metrics.NewConsensusMetrics("test_init")

	cm.InitProposer("linear", 4)

	decided := seriesByProtocol(t, "core_consensus_decided_total", "test_init")
	require.Len(t, decided, 4)

	var leaders []string

	for _, s := range decided {
		require.Zero(t, s.GetCounter().GetValue())
		verifyLabel(t, s.GetLabel(), "duty", "proposer")
		verifyLabel(t, s.GetLabel(), "timer", "linear")
		verifyLabel(t, s.GetLabel(), "round", "1")

		for _, label := range s.GetLabel() {
			if label.GetName() == "first_leader" {
				leaders = append(leaders, label.GetValue())
			}
		}
	}

	require.ElementsMatch(t, []string{"0", "1", "2", "3"}, leaders)
	require.Len(t, seriesByProtocol(t, "core_consensus_decided_delay_seconds", "test_init"), 4)

	phases := seriesByProtocol(t, "core_consensus_phase_duration_seconds", "test_init")
	require.Len(t, phases, 12)

	for _, s := range phases {
		verifyLabel(t, s.GetLabel(), "round", "1")
	}
}

func TestRoundLabel(t *testing.T) {
	require.Equal(t, "1", metrics.RoundLabel(1))
	require.Equal(t, "3", metrics.RoundLabel(3))
	require.Equal(t, "4+", metrics.RoundLabel(4))
	require.Equal(t, "4+", metrics.RoundLabel(17))
}

// seriesByProtocol returns the series of the metric with the protocol label value.
func seriesByProtocol(t *testing.T, name, value string) []*pb.Metric {
	t.Helper()

	var resp []*pb.Metric

	for _, m := range gatherMetric(t, name).GetMetric() {
		for _, l := range m.GetLabel() {
			if l.GetName() == "protocol" && l.GetValue() == value {
				resp = append(resp, m)
			}
		}
	}

	return resp
}
