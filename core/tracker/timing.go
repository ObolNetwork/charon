// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package tracker

import (
	"strconv"
	"time"

	"github.com/obolnetwork/charon/core"
	consmetrics "github.com/obolnetwork/charon/core/consensus/metrics"
)

// Stages of a duty that are timed.
const (
	stageValueReady        = "value_ready"        // Duty start until the unsigned data is proposed to consensus.
	stageFetch             = "fetch"              // Fetching the unsigned data.
	stageVCSign            = "vc_sign"            // Decision stored until the local VC's partial signature.
	stagePartialsThreshold = "partials_threshold" // Decision stored until a threshold of partial signatures.
	stagePartialsAll       = "partials_all"       // Decision stored until a partial signature of every peer.
	stagePublish           = "publish"            // Broadcasting to the beacon node, including retries.
)

// decision is the consensus outcome of a duty.
type decision struct {
	round       int64
	firstLeader int64
}

// stageTimings are the measured stage durations of a duty.
type stageTimings struct {
	stages        map[string]time.Duration // By stage, absent if not measured.
	aggregate     time.Duration
	hasAggregate  bool
	earlyPartials int // Peer partial signatures stored before the local decision.
}

// computeStages derives the stage durations of a decided duty from its events.
// slotAnchor is taken from another duty of the slot: when the randao aggregate was stored for the
// proposer duty, when the proposer duty's decision was stored for the envelope duty, else zero.
func computeStages(duty core.Duty, events []event, dutyStart, slotAnchor time.Time, peers int) stageTimings {
	var (
		res          = stageTimings{stages: make(map[string]time.Duration)}
		first        = make(map[step]event) // Earliest started event by step.
		firstPartial = make(map[int]time.Time)
		lastPartial  time.Time
		decided      time.Time
		published    time.Time
	)

	for _, e := range events {
		// Events are tracked when their call returns, so not in the order the calls started.
		f, ok := first[e.step]
		if !ok || e.start.Before(f.start) {
			first[e.step] = e
		}

		switch {
		case e.step == dutyDB && e.stepErr == nil && decided.IsZero():
			decided = e.end
		case e.step == bcast && e.stepErr == nil && published.IsZero():
			published = e.end
		case (e.step == parSigDBInternal || e.step == parSigDBExternal) && e.parSig != nil:
			t, ok := firstPartial[e.parSig.ShareIdx]
			if !ok || e.start.Before(t) {
				firstPartial[e.parSig.ShareIdx] = e.start
			}
		default:
		}
	}

	for _, t := range firstPartial {
		lastPartial = latest(lastPartial, t)
	}

	set := func(stage string, from, to time.Time) {
		if from.IsZero() || to.IsZero() {
			return
		}

		res.stages[stage] = max(to.Sub(from), 0)
	}

	// The envelope duty has no consensus of its own, it follows the proposer duty's decision.
	if duty.Type == core.DutyExecutionPayloadEnvelope {
		decided = slotAnchor
	}

	// Partial signatures are awaited from the decision, or from the duty start without consensus.
	partialsFrom := decided
	if duty.Type == core.DutyRandao {
		partialsFrom = dutyStart
	}

	set(stagePartialsThreshold, partialsFrom, first[sigAgg].start)

	if len(firstPartial) == peers {
		set(stagePartialsAll, partialsFrom, lastPartial)
	}

	if !first[sigAgg].start.IsZero() && !first[aggSigDB].start.IsZero() {
		res.hasAggregate = true
		res.aggregate = max(first[aggSigDB].start.Sub(first[sigAgg].start), 0)
	}

	if duty.Type == core.DutyRandao {
		return res
	}

	fetchFrom := first[fetcher].start
	if duty.Type == core.DutyProposer {
		fetchFrom = slotAnchor
	}

	set(stageValueReady, dutyStart, first[consensus].start)
	set(stageFetch, fetchFrom, first[consensus].start)
	set(stageVCSign, decided, first[parSigDBInternal].start)
	set(stagePublish, first[bcast].start, published)

	for _, e := range events {
		if e.step == parSigDBExternal && !decided.IsZero() && e.start.Before(decided) {
			res.earlyPartials++
		}
	}

	return res
}

// newTimingReporter returns a function instrumenting the stage durations of decided duties.
// The decided round and round 1 leader label the proposer duty, its randao and its envelope only,
// bounding the cardinality of the histograms.
func newTimingReporter(peers int, dutyStart func(core.Duty) time.Time) func(core.Duty, map[core.Duty][]event, map[core.Duty]decision) {
	// Create the round 1 series so that their first observations are not lost to rate calculations.
	for i := range peers {
		firstLeader := strconv.Itoa(i)

		for _, stage := range []string{stageValueReady, stageFetch, stageVCSign, stagePartialsThreshold, stagePartialsAll, stagePublish} {
			stageDuration.WithLabelValues(core.DutyProposer.String(), stage, firstRound, firstLeader)
		}

		for _, stage := range []string{stagePartialsThreshold, stagePartialsAll} {
			stageDuration.WithLabelValues(core.DutyRandao.String(), stage, firstRound, firstLeader)
		}

		for _, stage := range []string{stageVCSign, stagePartialsThreshold, stagePartialsAll, stagePublish} {
			stageDuration.WithLabelValues(core.DutyExecutionPayloadEnvelope.String(), stage, firstRound, firstLeader)
		}

		for _, dutyType := range []core.DutyType{core.DutyProposer, core.DutyRandao, core.DutyExecutionPayloadEnvelope} {
			aggregateDuration.WithLabelValues(dutyType.String(), firstRound, firstLeader)
		}
	}

	return func(duty core.Duty, allEvents map[core.Duty][]event, decided map[core.Duty]decision) {
		var (
			decidedDuty = duty
			slotAnchor  time.Time
			round       string
			firstLeader string
		)

		if duty.Type == core.DutyRandao || duty.Type == core.DutyExecutionPayloadEnvelope {
			decidedDuty = core.NewProposerDuty(duty.Slot)
		}

		dec, ok := decided[decidedDuty]
		if !ok {
			return
		}

		if decidedDuty.Type == core.DutyProposer {
			round = consmetrics.RoundLabel(dec.round)
			firstLeader = strconv.FormatInt(dec.firstLeader, 10)
		}

		switch duty.Type {
		case core.DutyProposer:
			slotAnchor = firstSuccess(allEvents[core.NewRandaoDuty(duty.Slot)], aggSigDB)
		case core.DutyExecutionPayloadEnvelope:
			slotAnchor = firstSuccess(allEvents[decidedDuty], dutyDB)
		default:
		}

		dutyType := duty.Type.String()
		timings := computeStages(duty, allEvents[duty], dutyStart(duty), slotAnchor, peers)

		for stage, duration := range timings.stages {
			stageDuration.WithLabelValues(dutyType, stage, round, firstLeader).Observe(duration.Seconds())
		}

		if timings.hasAggregate {
			aggregateDuration.WithLabelValues(dutyType, round, firstLeader).Observe(timings.aggregate.Seconds())
		}

		earlyPartials.WithLabelValues(dutyType).Add(float64(timings.earlyPartials))
	}
}

// firstSuccess returns when the first successful call of the step returned, or the zero time.
func firstSuccess(events []event, s step) time.Time {
	for _, e := range events {
		if e.step == s && e.stepErr == nil {
			return e.end
		}
	}

	return time.Time{}
}

// latest returns the later of the two times.
func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}

	return a
}
