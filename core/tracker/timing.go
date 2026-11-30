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
	stagePartialsAll       = "partials_all"       // Decision stored until the partial signatures of all peers.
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
// randaoStored is when the randao aggregate of the slot was stored (proposer duty only, else zero).
func computeStages(duty core.Duty, events []event, dutyStart, randaoStored time.Time, peers int) stageTimings {
	var (
		res          = stageTimings{stages: make(map[string]time.Duration)}
		first        = make(map[step]event)
		firstPartial = make(map[int]time.Time)
		lastPartial  time.Time
		decided      time.Time
		published    time.Time
	)

	for _, e := range events {
		if _, ok := first[e.step]; !ok {
			first[e.step] = e
		}

		switch {
		case e.step == dutyDB && e.stepErr == nil && decided.IsZero():
			decided = e.end
		case e.step == bcast && e.stepErr == nil && published.IsZero():
			published = e.end
		case (e.step == parSigDBInternal || e.step == parSigDBExternal) && e.parSig != nil:
			if _, ok := firstPartial[e.parSig.ShareIdx]; !ok {
				firstPartial[e.parSig.ShareIdx] = e.start
				lastPartial = latest(lastPartial, e.start)
			}
		default:
		}
	}

	set := func(stage string, from, to time.Time) {
		if from.IsZero() || to.IsZero() {
			return
		}

		res.stages[stage] = max(to.Sub(from), 0)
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
		fetchFrom = randaoStored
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
// The decided round and round 1 leader label the proposer duty and its randao only, bounding
// the cardinality of the histograms.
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

		aggregateDuration.WithLabelValues(core.DutyProposer.String(), firstRound, firstLeader)
		aggregateDuration.WithLabelValues(core.DutyRandao.String(), firstRound, firstLeader)
	}

	return func(duty core.Duty, allEvents map[core.Duty][]event, decided map[core.Duty]decision) {
		var (
			decidedDuty  = duty
			randaoStored time.Time
			round        string
			firstLeader  string
		)

		if duty.Type == core.DutyRandao {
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

		if duty.Type == core.DutyProposer {
			for _, e := range allEvents[core.NewRandaoDuty(duty.Slot)] {
				if e.step == aggSigDB && e.stepErr == nil {
					randaoStored = e.end
					break
				}
			}
		}

		dutyType := duty.Type.String()
		timings := computeStages(duty, allEvents[duty], dutyStart(duty), randaoStored, peers)

		for stage, duration := range timings.stages {
			stageDuration.WithLabelValues(dutyType, stage, round, firstLeader).Observe(duration.Seconds())
		}

		if timings.hasAggregate {
			aggregateDuration.WithLabelValues(dutyType, round, firstLeader).Observe(timings.aggregate.Seconds())
		}

		earlyPartials.WithLabelValues(dutyType).Add(float64(timings.earlyPartials))
	}
}

// latest returns the later of the two times.
func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}

	return a
}
