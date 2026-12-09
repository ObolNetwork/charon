// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package timer

import (
	"fmt"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/featureset"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/testutil"
)

// TestTimerDeadlines records the deadlines of every timer, for attester and proposer duties, with and
// without the proposal timeout, so that restructuring the timers is verified to preserve them.
func TestTimerDeadlines(t *testing.T) {
	const (
		slot         = 2
		slotDuration = 12 * time.Second
		rounds       = 6
	)

	var (
		genesisTime = time.Unix(1_000_000, 0)
		slotStart   = genesisTime.Add(slot * slotDuration)
		// Attestations are due a third into the slot pre-gloas, proposals at its start.
		offsetFunc = func(duty core.Duty) time.Duration {
			if duty.Type == core.DutyAttester {
				return 4 * time.Second
			}

			return 0
		}
	)

	// roundDeadlines are a round's deadlines relative to the start of the slot.
	type roundDeadlines struct {
		Round int64  `json:"round"`
		First string `json:"first"` // Upon arming the round when the previous round times out.
		Rearm string `json:"rearm"` // Upon re-arming the round rearmAfter later.
	}

	results := make(map[string][]roundDeadlines)

	for _, typ := range []Type{TimerIncreasing, TimerLinear, TimerEagerDoubleLinear} {
		for _, duty := range []core.Duty{core.NewAttesterDuty(slot), core.NewProposerDuty(slot)} {
			for _, proposalTimeout := range []bool{true, false} {
				for _, zeroTiming := range []bool{false, true} {
					name := fmt.Sprintf("%s/%s/proposal_timeout=%v/zero_timing=%v", typ, duty.Type, proposalTimeout, zeroTiming)

					t.Run(name, func(t *testing.T) {
						if proposalTimeout {
							featureset.EnableForT(t, featureset.ProposalTimeout)
						} else {
							featureset.DisableForT(t, featureset.ProposalTimeout)
						}

						genesis, duration := genesisTime, slotDuration
						if zeroTiming {
							genesis, duration = time.Time{}, 0
						}

						clock := &recordingClock{FakeClock: clockwork.NewFakeClockAt(slotStart)}
						roundTimer := timerForT(duty, typ, genesis, duration, offsetFunc, clock)

						for i, deadlines := range armRounds(clock, roundTimer, slotStart, rounds) {
							results[name] = append(results[name], roundDeadlines{
								Round: int64(i + 1),
								First: deadlines.armed.String(),
								Rearm: deadlines.rearmed.String(),
							})
						}
					})
				}
			}
		}
	}

	testutil.RequireGoldenJSON(t, results)
}

// timerForT returns the round timer of the type for the duty, with the extensions applied as when
// selected by GetRoundTimerFunc.
func timerForT(duty core.Duty, typ Type, genesisTime time.Time, slotDuration time.Duration,
	offsetFunc core.SlotOffsetFunc, clock clockwork.Clock,
) RoundTimer {
	defs := map[Type]timerDef{
		TimerIncreasing:        incTimer(),
		TimerLinear:            linearTimer(linearRoundFirst, linearRoundStep, anchorLocalDutyStart{}, resetOnRearm{}),
		TimerEagerDoubleLinear: eagerDLinearTimer(eagerDLinearRound, doubleTotalOnRearm{}),
	}

	timing := slotTiming{
		genesisTime:  genesisTime,
		slotDuration: slotDuration,
		slotOffset:   offsetFunc,
	}

	return newRoundTimer(duty, withExtensions(duty, defs[typ], featureExtensions()...), timing, clock)
}

// roundArming are a round's deadlines relative to the start of the slot, when armed and when
// re-armed 100ms later, as upon a justified pre-prepare.
type roundArming struct {
	armed   time.Duration
	rearmed time.Duration
}

// armRounds arms rounds 1 to n in turn, each when the previous one times out, starting at the
// start of the slot, re-arming each 100ms after arming it, and returns their deadlines.
func armRounds(clock *recordingClock, roundTimer RoundTimer, slotStart time.Time, n int64) []roundArming {
	const rearmAfter = 100 * time.Millisecond

	var (
		resp  []roundArming
		armAt = slotStart
	)

	for round := int64(1); round <= n; round++ {
		clock.Advance(armAt.Sub(clock.Now()))

		_, stop := roundTimer.Timer(round)
		armed := clock.deadline

		stop()
		clock.Advance(rearmAfter)

		_, stop = roundTimer.Timer(round)
		rearmed := clock.deadline

		stop()

		resp = append(resp, roundArming{armed: armed.Sub(slotStart), rearmed: rearmed.Sub(slotStart)})
		armAt = armed
	}

	return resp
}

// recordingClock is a fake clock recording the deadline of the last created timer.
type recordingClock struct {
	*clockwork.FakeClock

	deadline time.Time
}

func (c *recordingClock) NewTimer(d time.Duration) clockwork.Timer {
	c.deadline = c.Now().Add(d)

	return c.FakeClock.NewTimer(d)
}

func TestRoundDurations(t *testing.T) {
	tests := []struct {
		name      string
		durations roundDurations
		want      []time.Duration // Durations of rounds 1 onwards.
	}{
		{
			name:      "flat",
			durations: eagerDLinearTimer(eagerDLinearRound, doubleTotalOnRearm{}).durations,
			want:      []time.Duration{time.Second, time.Second, time.Second, time.Second},
		},
		{
			name:      "increasing",
			durations: incTimer().durations,
			want:      []time.Duration{time.Second, 1250 * time.Millisecond, 1500 * time.Millisecond, 1750 * time.Millisecond},
		},
		{
			name:      "linear",
			durations: linearTimer(linearRoundFirst, linearRoundStep, anchorLocalDutyStart{}, resetOnRearm{}).durations,
			want:      []time.Duration{time.Second, 400 * time.Millisecond, 600 * time.Millisecond, 800 * time.Millisecond},
		},
		{
			name:      "steps then growth",
			durations: roundDurations{first: 4 * time.Second, step: time.Second, steps: 2, growth: time.Second},
			want:      []time.Duration{4 * time.Second, time.Second, time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second},
		},
		{
			name:      "ahead split, 3s interval, 3 attempts",
			durations: aheadSplit(3*time.Second, 3),
			want:      []time.Duration{4 * time.Second, time.Second, time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second},
		},
		{
			name:      "ahead split, 4s interval, 2 attempts",
			durations: aheadSplit(4*time.Second, 2),
			want:      []time.Duration{6 * time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var end time.Duration

			require.Zero(t, test.durations.end(0), "end before the first round")

			for i, want := range test.want {
				round := int64(i + 1)
				end += want

				require.Equal(t, want, test.durations.duration(round), "duration of round %d", round)
				require.Equal(t, end, test.durations.end(round), "end of round %d", round)
			}
		})
	}
}

func TestProposalTimeout(t *testing.T) {
	require.True(t, proposalTimeout{}.appliesForDuty(core.NewProposerDuty(1)))
	require.False(t, proposalTimeout{}.appliesForDuty(core.NewAttesterDuty(1)))

	require.Equal(t, 500*time.Millisecond, proposalTimeout{}.onArm(1))
	require.Zero(t, proposalTimeout{}.onArm(2))

	def := withExtensions(core.NewProposerDuty(1), eagerDLinearTimer(eagerDLinearRound, doubleTotalOnRearm{}), proposalTimeout{})
	require.Equal(t, []extension{doubleTotalOnRearm{}, proposalTimeout{}}, def.extensions)

	def = withExtensions(core.NewAttesterDuty(1), eagerDLinearTimer(eagerDLinearRound, doubleTotalOnRearm{}), proposalTimeout{})
	require.Equal(t, []extension{doubleTotalOnRearm{}}, def.extensions)

	// Extensions leave the timer's round durations unchanged.
	require.Equal(t, eagerDLinearTimer(eagerDLinearRound, doubleTotalOnRearm{}).durations, def.durations)
}

func TestWithExtensionsDeduplicates(t *testing.T) {
	// Extensions declared by the timer and added again, or added twice, are only kept once, in the
	// order of their first occurrence.
	def := withExtensions(core.NewProposerDuty(1), eagerDLinearTimer(eagerDLinearRound, doubleTotalOnRearm{}), doubleTotalOnRearm{}, proposalTimeout{}, proposalTimeout{})
	require.Equal(t, []extension{doubleTotalOnRearm{}, proposalTimeout{}}, def.extensions)
}

func TestDoubleRoundOnRearm(t *testing.T) {
	ext := doubleRoundOnRearm{minimum: time.Second}
	require.Equal(t, "double_round_on_rearm_min_1s", ext.name())

	var (
		deadline = time.Unix(1_000_000, 0)
		now      = deadline.Add(-time.Second)
		ms       = func(ms int64) time.Duration { return time.Duration(ms) * time.Millisecond }
	)

	tests := []struct {
		name     string
		duration time.Duration
		end      time.Duration
		lead     time.Duration
		want     time.Duration // Extension from the deadline.
	}{
		{name: "round shorter than minimum", duration: ms(400), end: ms(1400), want: ms(1000)},
		{name: "round longer than minimum", duration: ms(1200), end: ms(4000), want: ms(1200)},
		{name: "first round spanning the lead", duration: ms(4000), end: ms(4000), lead: ms(3000), want: ms(1000)},
		{name: "later round after the lead", duration: ms(2000), end: ms(8000), lead: ms(3000), want: ms(2000)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			extended, ok := ext.onRearm(test.duration, test.end, test.lead, deadline, now)
			require.True(t, ok)
			require.Equal(t, deadline.Add(test.want), extended)
		})
	}
}

func TestAnchorPreviousInterval(t *testing.T) {
	const slotDuration = 12 * time.Second

	var (
		genesisTime = time.Unix(1_000_000, 0)
		duty        = core.NewAttesterDuty(2)
		slotStart   = genesisTime.Add(2 * slotDuration)
		now         = slotStart.Add(time.Hour)
		anchor      = anchorPreviousInterval{leadTime: 3 * time.Second}
		timing      = slotTiming{
			genesisTime:  genesisTime,
			slotDuration: slotDuration,
			slotOffset:   func(core.Duty) time.Duration { return 5 * time.Second },
		}
	)

	// Rounds start one interval before the duty start, regardless of when they are armed.
	require.Equal(t, slotStart.Add(2*time.Second), anchor.start(duty, timing, now, 0))
	require.Equal(t, slotStart.Add(6*time.Second), anchor.start(duty, timing, now, 4*time.Second))

	// Without slot timing, the first round starts when armed.
	require.Equal(t, now.Add(4*time.Second), anchor.start(duty, slotTiming{}, now, 4*time.Second))

	require.Equal(t, 3*time.Second, anchor.lead())
	require.Zero(t, anchorDutyStart{}.lead())
	require.Zero(t, anchorLocalDutyStart{}.lead())
}

func TestFeatureExtensions(t *testing.T) {
	featureset.EnableForT(t, featureset.ProposalTimeout)
	require.Equal(t, []extension{proposalTimeout{}}, featureExtensions())

	featureset.DisableForT(t, featureset.ProposalTimeout)
	require.Empty(t, featureExtensions())
}

func TestTimerSelection(t *testing.T) {
	const (
		slot         = 2
		slotDuration = 12 * time.Second
	)

	var (
		genesisTime = time.Unix(1_000_000, 0)
		slotStart   = genesisTime.Add(slot * slotDuration)
		// timingFor returns the slot timing with attestations due at the offset into the slot, payload
		// attestations 3/4 into the slot, and proposals at its start.
		timingFor = func(attestationDue time.Duration) slotTiming {
			return slotTiming{
				genesisTime:  genesisTime,
				slotDuration: slotDuration,
				slotOffset: func(duty core.Duty) time.Duration {
					switch duty.Type {
					case core.DutyAttester:
						return attestationDue
					case core.DutyPayloadAttestation:
						return 9 * time.Second
					default:
						return 0
					}
				},
			}
		}
		ms = func(ms int64) time.Duration { return time.Duration(ms) * time.Millisecond }
	)

	// Each case is a configuration users can set with feature flags, on top of the defaults: the
	// stable eager_double_linear and proposal_timeout features enabled, the alpha linear feature disabled.
	// From gloas, attester, payload attestation and proposer duties ignore the stable features.
	tests := []struct {
		name           string
		enable         []featureset.Feature
		disable        []featureset.Feature
		duty           core.Duty
		gloas          bool   // Whether gloas is active at the duty's slot.
		proposerTimer  string // The proposer timer the cluster agreed on, if any.
		wantType       Type
		wantExtensions []string
		want           []roundArming // Rounds 1 onwards, relative to the start of the slot.
	}{
		{
			name:           "attester, defaults",
			duty:           core.NewAttesterDuty(slot),
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_total_on_rearm"},
			want:           []roundArming{{ms(5000), ms(6000)}, {ms(6000), ms(8000)}, {ms(7000), ms(10000)}},
		},
		{
			name:           "attester, linear enabled",
			enable:         []featureset.Feature{featureset.Linear},
			duty:           core.NewAttesterDuty(slot),
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_total_on_rearm"},
			want:           []roundArming{{ms(5000), ms(6000)}, {ms(6000), ms(8000)}, {ms(7000), ms(10000)}},
		},
		{
			name:           "attester, eager double linear disabled",
			disable:        []featureset.Feature{featureset.EagerDoubleLinear},
			duty:           core.NewAttesterDuty(slot),
			wantType:       TimerIncreasing,
			wantExtensions: []string{"reset_on_rearm"},
			want:           []roundArming{{ms(1000), ms(1100)}, {ms(2250), ms(2350)}, {ms(3750), ms(3850)}},
		},
		{
			name:           "gloas attester, defaults",
			duty:           core.NewAttesterDuty(slot),
			gloas:          true,
			wantType:       TimerEagerAheadSplit,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(4000), ms(5000)}, {ms(5000), ms(6000)}, {ms(6000), ms(7000)}, {ms(8000), ms(10000)}, {ms(11000), ms(14000)}},
		},
		{
			name:           "gloas attester, eager double linear disabled and linear enabled",
			enable:         []featureset.Feature{featureset.Linear},
			disable:        []featureset.Feature{featureset.EagerDoubleLinear},
			duty:           core.NewAttesterDuty(slot),
			gloas:          true,
			wantType:       TimerEagerAheadSplit,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(4000), ms(5000)}, {ms(5000), ms(6000)}, {ms(6000), ms(7000)}, {ms(8000), ms(10000)}, {ms(11000), ms(14000)}},
		},
		{
			name:           "payload attestation, defaults",
			duty:           core.NewPayloadAttestationDuty(slot),
			gloas:          true,
			wantType:       TimerEagerAheadSplit,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(10000), ms(11000)}, {ms(11000), ms(12000)}, {ms(12000), ms(13000)}, {ms(14000), ms(16000)}, {ms(17000), ms(20000)}},
		},
		{
			name:           "payload attestation, eager double linear disabled and linear enabled",
			enable:         []featureset.Feature{featureset.Linear},
			disable:        []featureset.Feature{featureset.EagerDoubleLinear},
			duty:           core.NewPayloadAttestationDuty(slot),
			gloas:          true,
			wantType:       TimerEagerAheadSplit,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(10000), ms(11000)}, {ms(11000), ms(12000)}, {ms(12000), ms(13000)}, {ms(14000), ms(16000)}, {ms(17000), ms(20000)}},
		},
		{
			name:           "gloas proposer, defaults",
			duty:           core.NewProposerDuty(slot),
			gloas:          true,
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(1500), ms(3000)}, {ms(3000), ms(4500)}, {ms(4500), ms(6000)}},
		},
		{
			name:           "gloas proposer, legacy features disabled",
			disable:        []featureset.Feature{featureset.EagerDoubleLinear, featureset.ProposalTimeout},
			duty:           core.NewProposerDuty(slot),
			gloas:          true,
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(1500), ms(3000)}, {ms(3000), ms(4500)}, {ms(4500), ms(6000)}},
		},
		{
			name:           "gloas proposer, linear agreed",
			duty:           core.NewProposerDuty(slot),
			gloas:          true,
			proposerTimer:  "linear/1.5s/300ms",
			wantType:       TimerLinear,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(1500), ms(3000)}, {ms(2100), ms(3100)}, {ms(3000), ms(4000)}, {ms(4200), ms(5400)}},
		},
		{
			name:           "gloas proposer, linear agreed and proposal timeout disabled",
			disable:        []featureset.Feature{featureset.ProposalTimeout},
			duty:           core.NewProposerDuty(slot),
			gloas:          true,
			proposerTimer:  "linear/1.5s/300ms",
			wantType:       TimerLinear,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(1500), ms(3000)}, {ms(2100), ms(3100)}, {ms(3000), ms(4000)}, {ms(4200), ms(5400)}},
		},
		{
			name:           "gloas proposer, other linear inputs agreed",
			duty:           core.NewProposerDuty(slot),
			gloas:          true,
			proposerTimer:  "linear/1.2s/400ms",
			wantType:       TimerLinear,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(1200), ms(2400)}, {ms(2000), ms(3000)}, {ms(3200), ms(4400)}, {ms(4800), ms(6400)}},
		},
		{
			name:           "gloas proposer, other eager double linear inputs agreed",
			duty:           core.NewProposerDuty(slot),
			gloas:          true,
			proposerTimer:  "eager_dlinear/1s",
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(1000), ms(2000)}, {ms(2000), ms(3000)}, {ms(3000), ms(4000)}},
		},
		{
			name:           "gloas proposer, invalid agreement",
			duty:           core.NewProposerDuty(slot),
			gloas:          true,
			proposerTimer:  "linear/1.5s",
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(1500), ms(3000)}, {ms(3000), ms(4500)}, {ms(4500), ms(6000)}},
		},
		{
			name:           "gloas proposer, linear enabled but not agreed",
			enable:         []featureset.Feature{featureset.Linear},
			duty:           core.NewProposerDuty(slot),
			gloas:          true,
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_round_on_rearm_min_1s"},
			want:           []roundArming{{ms(1500), ms(3000)}, {ms(3000), ms(4500)}, {ms(4500), ms(6000)}},
		},
		{
			name:           "proposer, linear agreed but not enabled",
			duty:           core.NewProposerDuty(slot),
			proposerTimer:  "linear/1.5s/300ms",
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_total_on_rearm", "proposal_timeout"},
			want:           []roundArming{{ms(1500), ms(3000)}, {ms(2500), ms(5000)}, {ms(3500), ms(7000)}},
		},
		{
			name:           "proposer, defaults",
			duty:           core.NewProposerDuty(slot),
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_total_on_rearm", "proposal_timeout"},
			want:           []roundArming{{ms(1500), ms(3000)}, {ms(2500), ms(5000)}, {ms(3500), ms(7000)}},
		},
		{
			name:           "proposer, proposal timeout disabled",
			disable:        []featureset.Feature{featureset.ProposalTimeout},
			duty:           core.NewProposerDuty(slot),
			wantType:       TimerEagerDoubleLinear,
			wantExtensions: []string{"double_total_on_rearm"},
			want:           []roundArming{{ms(1000), ms(2000)}, {ms(2000), ms(4000)}, {ms(3000), ms(6000)}},
		},
		{
			name:           "proposer, eager double linear disabled",
			disable:        []featureset.Feature{featureset.EagerDoubleLinear},
			duty:           core.NewProposerDuty(slot),
			wantType:       TimerIncreasing,
			wantExtensions: []string{"reset_on_rearm", "proposal_timeout"},
			want:           []roundArming{{ms(1500), ms(1600)}, {ms(2750), ms(2850)}, {ms(4250), ms(4350)}},
		},
		{
			name:           "proposer, eager double linear and proposal timeout disabled",
			disable:        []featureset.Feature{featureset.EagerDoubleLinear, featureset.ProposalTimeout},
			duty:           core.NewProposerDuty(slot),
			wantType:       TimerIncreasing,
			wantExtensions: []string{"reset_on_rearm"},
			want:           []roundArming{{ms(1000), ms(1100)}, {ms(2250), ms(2350)}, {ms(3750), ms(3850)}},
		},
		{
			name:           "proposer, linear enabled",
			enable:         []featureset.Feature{featureset.Linear},
			duty:           core.NewProposerDuty(slot),
			wantType:       TimerLinear,
			wantExtensions: []string{"reset_on_rearm", "proposal_timeout"},
			want:           []roundArming{{ms(1500), ms(1600)}, {ms(1900), ms(2000)}, {ms(2500), ms(2600)}},
		},
		{
			name:           "proposer, linear enabled and proposal timeout disabled",
			enable:         []featureset.Feature{featureset.Linear},
			disable:        []featureset.Feature{featureset.ProposalTimeout},
			duty:           core.NewProposerDuty(slot),
			wantType:       TimerLinear,
			wantExtensions: []string{"reset_on_rearm"},
			want:           []roundArming{{ms(1000), ms(1100)}, {ms(1400), ms(1500)}, {ms(2000), ms(2100)}},
		},
		{
			name:           "proposer, linear enabled and eager double linear disabled",
			enable:         []featureset.Feature{featureset.Linear},
			disable:        []featureset.Feature{featureset.EagerDoubleLinear},
			duty:           core.NewProposerDuty(slot),
			wantType:       TimerLinear,
			wantExtensions: []string{"reset_on_rearm", "proposal_timeout"},
			want:           []roundArming{{ms(1500), ms(1600)}, {ms(1900), ms(2000)}, {ms(2500), ms(2600)}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, feature := range test.enable {
				featureset.EnableForT(t, feature)
			}

			for _, feature := range test.disable {
				featureset.DisableForT(t, feature)
			}

			// Attestations are due a third into the slot pre-gloas, a quarter from gloas.
			timing := timingFor(4 * time.Second)
			if test.gloas {
				timing = timingFor(3 * time.Second)
			}

			clock := &recordingClock{FakeClock: clockwork.NewFakeClockAt(slotStart)}
			roundTimer := newRoundTimer(test.duty, selectTimer(test.duty, test.gloas, func(uint64) string { return test.proposerTimer }), timing, clock)

			require.Equal(t, test.wantType, roundTimer.Type())
			require.Equal(t, test.wantExtensions, roundTimer.Extensions())
			require.Equal(t, test.want, armRounds(clock, roundTimer, slotStart, int64(len(test.want))))
		})
	}
}

func TestProposerTimerProposal(t *testing.T) {
	require.Equal(t, "eager_dlinear/1.5s", ProposerTimerProposal(false))
	require.Equal(t, "linear/1.5s/300ms", ProposerTimerProposal(true))
}

func TestParseProposerTimer(t *testing.T) {
	ms := func(ms ...int64) []time.Duration {
		var resp []time.Duration
		for _, m := range ms {
			resp = append(resp, time.Duration(m)*time.Millisecond)
		}

		return resp
	}

	tests := []struct {
		name       string
		input      string
		wantType   Type
		wantInputs []time.Duration
	}{
		{name: "proposed default", input: ProposerTimerProposal(false), wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "proposed linear", input: ProposerTimerProposal(true), wantType: TimerLinear, wantInputs: ms(1500, 300)},
		{name: "other linear inputs", input: "linear/1.2s/400ms", wantType: TimerLinear, wantInputs: ms(1200, 400)},
		{name: "other eager dlinear inputs", input: "eager_dlinear/1s", wantType: TimerEagerDoubleLinear, wantInputs: ms(1000)},
		{name: "none agreed", input: "", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "unknown type", input: "bogus/1s", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "too few inputs", input: "linear/1.5s", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "too many inputs", input: "eager_dlinear/1s/2s", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "invalid duration", input: "linear/1.5s/abc", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "zero duration", input: "linear/1.5s/0s", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "negative duration", input: "eager_dlinear/-1s", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "input too short", input: "linear/1.5s/50ms", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "input too long", input: "eager_dlinear/1h", wantType: TimerEagerDoubleLinear, wantInputs: ms(1500)},
		{name: "input bounds", input: "linear/4s/100ms", wantType: TimerLinear, wantInputs: ms(4000, 100)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			typ, inputs := parseProposerTimer(test.input)
			require.Equal(t, test.wantType, typ)
			require.Equal(t, test.wantInputs, inputs)
		})
	}
}

// TestEarliestRoundStartWithinMaxLead asserts that no timer starts its first round more than MaxLead before the duty
// start, for every duty type, fork, proposer timer and timer feature: a restart fence derived from MaxLead (core/pqdv)
// stays safe if a timer's anchor changes.
func TestEarliestRoundStartWithinMaxLead(t *testing.T) {
	const slotDuration = 12 * time.Second

	var (
		genesisTime = time.Unix(1_000_000, 0)
		timing      = slotTiming{
			genesisTime:  genesisTime,
			slotDuration: slotDuration,
			slotOffset:   func(core.Duty) time.Duration { return 4 * time.Second },
		}
	)

	for _, features := range [][]featureset.Feature{nil, {featureset.Linear}, {featureset.EagerDoubleLinear}, {featureset.Linear, featureset.EagerDoubleLinear}} {
		t.Run(fmt.Sprint(features), func(t *testing.T) {
			for _, f := range features {
				featureset.EnableForT(t, f)
			}

			maxLead := MaxLead()
			require.Positive(t, maxLead, "the gloas attester timer anchors ahead of the duty")
			require.Less(t, maxLead, slotDuration, "the fence is at most one slot")

			for _, typ := range core.AllDutyTypes() {
				for _, gloas := range []bool{false, true} {
					for _, proposerTimer := range proposerTimers() {
						duty := core.Duty{Slot: 10, Type: typ}
						def := selectTimer(duty, gloas, func(uint64) string { return proposerTimer })
						dutyStart := timing.dutyStart(duty)

						// Armed as early as the duty start minus the anchor's lead (when a node triggers early).
						armed := dutyStart.Add(-def.anchor.lead())
						first := def.anchor.start(duty, timing, armed, 0)

						require.False(t, first.Before(dutyStart.Add(-maxLead)), "%s gloas=%v %q", typ, gloas, proposerTimer)
						require.LessOrEqual(t, Lead(duty, gloas, proposerTimer), maxLead)
					}
				}
			}
		})
	}
}
