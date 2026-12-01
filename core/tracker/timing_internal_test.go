// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package tracker

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	pb "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/promauto"
	"github.com/obolnetwork/charon/core"
)

var timingT0 = time.Unix(1_700_000_000, 0)

// at returns the time ms milliseconds after the duty start.
func at(ms int64) time.Time {
	return timingT0.Add(time.Duration(ms) * time.Millisecond)
}

// ev returns an event of the step with its call times in milliseconds after the duty start.
func ev(step step, startMs, endMs int64) event {
	return event{step: step, start: at(startMs), end: at(endMs)}
}

// evErr returns a failed event of the step.
func evErr(step step, startMs, endMs int64) event {
	e := ev(step, startMs, endMs)
	e.stepErr = errors.New("step failed")

	return e
}

// par returns a partial signature event of the peer with the share index.
func par(step step, shareIdx int, startMs int64) event {
	e := ev(step, startMs, startMs+1)
	e.parSig = &core.ParSignedData{ShareIdx: shareIdx}

	return e
}

func TestComputeStagesProposer(t *testing.T) {
	events := []event{
		ev(fetcher, 0, 1000),
		ev(consensus, 1000, 1800),
		ev(dutyDB, 1790, 1800),
		par(parSigDBInternal, 1, 1900),
		par(parSigDBExternal, 2, 1950),
		par(parSigDBExternal, 3, 2000),
		ev(sigAgg, 2000, 2010),
		ev(aggSigDB, 2004, 2010),
		par(parSigDBExternal, 4, 2100),
		evErr(bcast, 2010, 2200),
		ev(bcast, 2300, 2450),
	}
	res := computeStages(core.NewProposerDuty(1), events, timingT0, at(400), 4)

	require.Equal(t, map[string]time.Duration{
		stageValueReady:        1000 * time.Millisecond,
		stageFetch:             600 * time.Millisecond,
		stageVCSign:            100 * time.Millisecond,
		stagePartialsThreshold: 200 * time.Millisecond,
		stagePartialsAll:       300 * time.Millisecond,
		stagePublish:           440 * time.Millisecond,
	}, res.stages)
	require.True(t, res.hasAggregate)
	require.Equal(t, 4*time.Millisecond, res.aggregate)
	require.Zero(t, res.earlyPartials)
}

func TestComputeStagesProposerNoRandao(t *testing.T) {
	events := []event{ev(fetcher, 0, 1000), ev(consensus, 1000, 1800)}
	res := computeStages(core.NewProposerDuty(1), events, timingT0, time.Time{}, 4)

	require.Equal(t, map[string]time.Duration{stageValueReady: time.Second}, res.stages)
	require.False(t, res.hasAggregate)
}

func TestComputeStagesEarlyPartials(t *testing.T) {
	events := []event{
		ev(consensus, 1000, 1800),
		par(parSigDBExternal, 2, 1700),
		par(parSigDBExternal, 3, 1740),
		ev(sigAgg, 1750, 1760),
		ev(dutyDB, 1790, 1800),
		par(parSigDBInternal, 1, 1900),
		par(parSigDBExternal, 4, 1950),
	}
	res := computeStages(core.NewProposerDuty(1), events, timingT0, time.Time{}, 4)

	threshold, ok := res.stages[stagePartialsThreshold]
	require.True(t, ok)
	require.Zero(t, threshold)
	require.Equal(t, 2, res.earlyPartials)
	require.Equal(t, 150*time.Millisecond, res.stages[stagePartialsAll])
}

func TestComputeStagesNotAllPeers(t *testing.T) {
	events := []event{
		ev(dutyDB, 1790, 1800),
		par(parSigDBInternal, 1, 1900),
		par(parSigDBExternal, 2, 1950),
		par(parSigDBExternal, 2, 1960),
		par(parSigDBExternal, 3, 2000),
	}
	res := computeStages(core.NewAttesterDuty(1), events, timingT0, time.Time{}, 4)

	require.NotContains(t, res.stages, stagePartialsAll)
	require.Contains(t, res.stages, stageVCSign)
}

func TestComputeStagesBroadcastNeverSucceeds(t *testing.T) {
	events := []event{evErr(bcast, 2010, 2200), evErr(bcast, 2300, 2450)}
	res := computeStages(core.NewAttesterDuty(1), events, timingT0, time.Time{}, 4)

	require.NotContains(t, res.stages, stagePublish)
}

func TestComputeStagesAttester(t *testing.T) {
	dutyStart := at(4000)
	events := []event{ev(fetcher, 4000, 4100), ev(consensus, 4100, 4300)}
	res := computeStages(core.NewAttesterDuty(1), events, dutyStart, at(100), 4)

	require.Equal(t, map[string]time.Duration{
		stageValueReady: 100 * time.Millisecond,
		stageFetch:      100 * time.Millisecond,
	}, res.stages)
}

func TestComputeStagesEventsOutOfOrder(t *testing.T) {
	// Events are tracked when their call returns, so a call started later may be tracked first.
	events := []event{
		ev(dutyDB, 1790, 1800),
		par(parSigDBInternal, 1, 1900),
		par(parSigDBExternal, 2, 1990),
		par(parSigDBExternal, 2, 1950),
		par(parSigDBExternal, 3, 1960),
		par(parSigDBExternal, 4, 1970),
		ev(sigAgg, 2050, 2060),
		ev(aggSigDB, 2055, 2060),
		ev(sigAgg, 2000, 2070),
		ev(aggSigDB, 2004, 2070),
	}
	res := computeStages(core.NewAttesterDuty(1), events, timingT0, time.Time{}, 4)

	require.Equal(t, 200*time.Millisecond, res.stages[stagePartialsThreshold])
	require.Equal(t, 170*time.Millisecond, res.stages[stagePartialsAll])
	require.Equal(t, 4*time.Millisecond, res.aggregate)
}

func TestComputeStagesRandao(t *testing.T) {
	events := []event{
		par(parSigDBInternal, 1, 100),
		par(parSigDBExternal, 2, 150),
		par(parSigDBExternal, 3, 150),
		ev(sigAgg, 150, 160),
		ev(aggSigDB, 153, 160),
		par(parSigDBExternal, 4, 300),
		ev(bcast, 160, 161),
	}
	res := computeStages(core.NewRandaoDuty(1), events, timingT0, time.Time{}, 4)

	require.Equal(t, map[string]time.Duration{
		stagePartialsThreshold: 150 * time.Millisecond,
		stagePartialsAll:       300 * time.Millisecond,
	}, res.stages)
	require.True(t, res.hasAggregate)
	require.Equal(t, 3*time.Millisecond, res.aggregate)
	require.Zero(t, res.earlyPartials)
}

func TestComputeStagesEnvelope(t *testing.T) {
	events := []event{
		par(parSigDBInternal, 1, 2100),
		par(parSigDBExternal, 2, 2150),
		par(parSigDBExternal, 3, 2200),
		ev(sigAgg, 2200, 2210),
		ev(aggSigDB, 2204, 2210),
		par(parSigDBExternal, 4, 2300),
		ev(bcast, 2210, 2400),
	}
	res := computeStages(core.NewExecutionPayloadEnvelopeDuty(1), events, timingT0, at(1800), 4)

	require.Equal(t, map[string]time.Duration{
		stageVCSign:            300 * time.Millisecond,
		stagePartialsThreshold: 400 * time.Millisecond,
		stagePartialsAll:       500 * time.Millisecond,
		stagePublish:           190 * time.Millisecond,
	}, res.stages)
	require.True(t, res.hasAggregate)
	require.Equal(t, 4*time.Millisecond, res.aggregate)
	require.Zero(t, res.earlyPartials)
}

func TestComputeStagesEnvelopeNoProposerDecision(t *testing.T) {
	events := []event{par(parSigDBInternal, 1, 2100), ev(sigAgg, 2200, 2210), ev(bcast, 2210, 2400)}
	res := computeStages(core.NewExecutionPayloadEnvelopeDuty(1), events, timingT0, time.Time{}, 4)

	require.Equal(t, map[string]time.Duration{stagePublish: 190 * time.Millisecond}, res.stages)
}

func TestTimingReporterEnvelope(t *testing.T) {
	const slot = 7003

	var (
		proposer = core.NewProposerDuty(slot)
		envelope = core.NewExecutionPayloadEnvelopeDuty(slot)
		report   = newTimingReporter(4, func(core.Duty) time.Time { return timingT0 })
		events   = map[core.Duty][]event{
			proposer: {ev(consensus, 1000, 1800), evErr(dutyDB, 1700, 1710), ev(dutyDB, 1790, 1800)},
			envelope: {par(parSigDBInternal, 1, 2100), ev(sigAgg, 2200, 2210), ev(bcast, 2210, 2400)},
		}
	)

	before := stageSamples(t, "execution_payload_envelope")

	report(envelope, events, nil)
	require.Equal(t, before, stageSamples(t, "execution_payload_envelope"))

	// The envelope duty takes the decision of the proposer duty of its slot, and is measured from it being stored.
	report(envelope, events, map[core.Duty]decision{proposer: {round: 2, firstLeader: 3}})

	vcSign := stageSeries(t, "execution_payload_envelope", stageVCSign, "2", "3")
	require.EqualValues(t, 1, vcSign.GetHistogram().GetSampleCount())
	require.InEpsilon(t, 0.3, vcSign.GetHistogram().GetSampleSum(), 0.0001)

	threshold := stageSeries(t, "execution_payload_envelope", stagePartialsThreshold, "2", "3")
	require.InEpsilon(t, 0.4, threshold.GetHistogram().GetSampleSum(), 0.0001)
}

func TestComputeStagesZeroDutyStart(t *testing.T) {
	events := []event{
		ev(consensus, 1000, 1800),
		ev(dutyDB, 1790, 1800),
		par(parSigDBInternal, 1, 1900),
	}
	res := computeStages(core.NewAttesterDuty(1), events, time.Time{}, time.Time{}, 4)

	require.NotContains(t, res.stages, stageValueReady)
	require.Contains(t, res.stages, stageVCSign)

	randao := computeStages(core.NewRandaoDuty(1), []event{ev(sigAgg, 150, 160)}, time.Time{}, time.Time{}, 4)
	require.Empty(t, randao.stages)
}

func TestTimingReporterNoDecision(t *testing.T) {
	const slot = 7001

	var (
		proposer = core.NewProposerDuty(slot)
		randao   = core.NewRandaoDuty(slot)
		report   = newTimingReporter(4, func(core.Duty) time.Time { return timingT0 })
		events   = map[core.Duty][]event{
			proposer: {ev(consensus, 1000, 1800), ev(dutyDB, 1790, 1800), par(parSigDBInternal, 1, 1900)},
			randao:   {par(parSigDBInternal, 1, 100), ev(sigAgg, 150, 160), ev(aggSigDB, 153, 160)},
		}
	)

	before := stageSamples(t, "")

	report(proposer, events, nil)
	report(randao, events, nil)
	require.Equal(t, before, stageSamples(t, ""))

	// The randao duty takes the decision of the proposer duty of its slot.
	decided := map[core.Duty]decision{proposer: {round: 2, firstLeader: 3}}
	report(randao, events, decided)

	series := stageSeries(t, "randao", stagePartialsThreshold, "2", "3")
	require.EqualValues(t, 1, series.GetHistogram().GetSampleCount())
	require.InEpsilon(t, 0.15, series.GetHistogram().GetSampleSum(), 0.0001)

	// The proposer duty measures its fetch from the randao aggregate being stored.
	report(proposer, events, decided)

	fetch := stageSeries(t, "proposer", stageFetch, "2", "3")
	require.InEpsilon(t, 0.84, fetch.GetHistogram().GetSampleSum(), 0.0001)
}

func TestTimingReporterLabels(t *testing.T) {
	report := newTimingReporter(4, func(core.Duty) time.Time { return timingT0 })
	events := []event{ev(fetcher, 0, 100), ev(consensus, 100, 300)}

	attester := core.NewAttesterDuty(7002)
	report(attester, map[core.Duty][]event{attester: events}, map[core.Duty]decision{attester: {round: 1, firstLeader: 2}})
	require.EqualValues(t, 1, stageSeries(t, "attester", stageFetch, "", "").GetHistogram().GetSampleCount())

	proposer := core.NewProposerDuty(7002)
	report(proposer, map[core.Duty][]event{proposer: events}, map[core.Duty]decision{proposer: {round: 5, firstLeader: 1}})
	require.EqualValues(t, 1, stageSeries(t, "proposer", stageValueReady, "4+", "1").GetHistogram().GetSampleCount())
}

func TestTimingReporterInit(t *testing.T) {
	newTimingReporter(4, func(core.Duty) time.Time { return timingT0 })

	for _, stage := range []string{stageValueReady, stageFetch, stageVCSign, stagePartialsThreshold, stagePartialsAll, stagePublish} {
		for _, leader := range []string{"0", "1", "2", "3"} {
			require.NotNil(t, stageSeries(t, "proposer", stage, "1", leader))
		}
	}

	require.NotNil(t, stageSeries(t, "randao", stagePartialsAll, "1", "3"))
	require.NotNil(t, stageSeries(t, "execution_payload_envelope", stageVCSign, "1", "3"))
}

// stageSamples returns the total sample count of the stage durations, of a duty type if not empty.
func stageSamples(t *testing.T, dutyType string) uint64 {
	t.Helper()

	var total uint64

	for _, m := range gatherTimingMetric(t, "core_tracker_stage_duration_seconds") {
		if dutyType == "" || labelValue(m, "duty") == dutyType {
			total += m.GetHistogram().GetSampleCount()
		}
	}

	return total
}

// stageSeries returns the stage duration series with the labels.
func stageSeries(t *testing.T, dutyType, stage, round, firstLeader string) *pb.Metric {
	t.Helper()

	for _, m := range gatherTimingMetric(t, "core_tracker_stage_duration_seconds") {
		if labelValue(m, "duty") == dutyType && labelValue(m, "stage") == stage &&
			labelValue(m, "round") == round && labelValue(m, "first_leader") == firstLeader {
			return m
		}
	}

	require.Fail(t, "series not found", "%s %s %s %s", dutyType, stage, round, firstLeader)

	return nil
}

func labelValue(m *pb.Metric, name string) string {
	for _, l := range m.GetLabel() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}

	return ""
}

func gatherTimingMetric(t *testing.T, name string) []*pb.Metric {
	t.Helper()

	registry, err := promauto.NewRegistry(prometheus.Labels{})
	require.NoError(t, err)

	mfa, err := registry.Gather()
	require.NoError(t, err)

	for _, mf := range mfa {
		if mf.GetName() == name {
			return mf.GetMetric()
		}
	}

	return nil
}
