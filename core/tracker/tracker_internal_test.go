// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package tracker

import (
	"context"
	"math/rand"
	"net/http"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
)

func TestStepString(t *testing.T) {
	for step := range sentinel {
		require.NotEmpty(t, step.String())
	}
}

func TestTrackerFailedDuty(t *testing.T) {
	const slot = 1

	testData, pubkeys := setupData(t, []int{slot}, 3)

	t.Run("FailAtConsensus", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		analyser := testDeadliner{deadlineChan: make(chan core.Duty)}
		deleter := testDeadliner{deadlineChan: make(chan core.Duty)}
		consensusErr := errors.New("consensus error")

		count := 0
		failedDutyReporter := func(_ context.Context, failedDuty core.Duty, isFailed bool, step step, reason reason, err error, _ int) {
			require.Equal(t, testData[0].duty, failedDuty)
			require.True(t, isFailed)
			require.Equal(t, consensus, step)
			require.Equal(t, reason, reasonNoConsensus)
			require.ErrorIs(t, err, consensusErr)

			count++

			if count == len(testData) {
				cancel()
			}
		}

		tr := New(analyser, deleter, []p2p.Peer{}, 0, zeroDutyStart)
		tr.failedDutyReporter = failedDutyReporter
		tr.participationReporter = func(_ context.Context, _ core.Duty, failed bool, _ map[int]int, _ map[int]int, _ int) {
			require.True(t, failed)
		}

		go func() {
			for _, td := range testData {
				tr.FetcherFetched(td.duty, td.defSet, nil, core.StepTimes{})
				tr.ConsensusProposed(td.duty, td.unsignedDataSet, consensusErr, core.StepTimes{})

				// Explicitly mark the current duty as deadlined.
				analyser.deadlineChan <- td.duty

				// Delete duty from events.
				deleter.deadlineChan <- td.duty
			}
		}()

		require.ErrorIs(t, tr.Run(ctx), context.Canceled)
	})

	t.Run("Success", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		analyser := testDeadliner{deadlineChan: make(chan core.Duty)}
		deleter := testDeadliner{deadlineChan: make(chan core.Duty)}

		count := 0
		failedDutyReporter := func(_ context.Context, failedDuty core.Duty, isFailed bool, step step, reason reason, _ error, _ int) {
			require.Equal(t, testData[0].duty, failedDuty)
			require.False(t, isFailed)
			require.Equal(t, zero, step)
			require.Empty(t, reason)

			count++

			if count == len(testData) {
				cancel()
			}
		}

		tr := New(analyser, deleter, []p2p.Peer{}, 0, zeroDutyStart)
		tr.failedDutyReporter = failedDutyReporter
		tr.participationReporter = func(_ context.Context, _ core.Duty, failed bool, _ map[int]int, _ map[int]int, _ int) {
			require.False(t, failed)
		}

		go func() {
			for _, td := range testData {
				tr.FetcherFetched(td.duty, td.defSet, nil, core.StepTimes{})
				tr.ConsensusProposed(td.duty, td.unsignedDataSet, nil, core.StepTimes{})
				tr.DutyDBStored(td.duty, td.unsignedDataSet, nil, core.StepTimes{})
				tr.ParSigDBStoredInternal(td.duty, td.parSignedDataSet, nil, core.StepTimes{})
				tr.ParSigDBStoredExternal(td.duty, td.parSignedDataSet, nil, core.StepTimes{})

				for _, pubkey := range pubkeys {
					tr.SigAggAggregated(td.duty, map[core.PubKey][]core.ParSignedData{pubkey: nil}, nil, core.StepTimes{})
					tr.BroadcasterBroadcast(td.duty, core.SignedDataSet{pubkey: nil}, nil, core.StepTimes{})

					if lastStep(td.duty.Type) == chainInclusion {
						tr.InclusionChecked(td.duty, pubkey, nil, nil)
					}
				}

				// Explicitly mark the current duty as deadlined.
				analyser.deadlineChan <- td.duty

				// Delete duty from events.
				deleter.deadlineChan <- td.duty
			}
		}()

		require.ErrorIs(t, tr.Run(ctx), context.Canceled)
	})
}

// TestAnalyseDutyFailedPayloadAttestationNoPayload asserts the outcomes of a payload attestation
// duty where the cluster proposes the no payload data (no block seen for the slot).
func TestAnalyseDutyFailedPayloadAttestationNoPayload(t *testing.T) {
	duty := core.NewPayloadAttestationDuty(123)
	pubkey := testutil.RandomCorePubKey(t)

	t.Run("agreed no payload is a no-op", func(t *testing.T) {
		events := map[core.Duty][]event{duty: {
			{duty: duty, step: fetcher, pubkey: pubkey},
			{duty: duty, step: consensus, pubkey: pubkey, noPayload: true},
			{duty: duty, step: dutyDB, pubkey: pubkey, noPayload: true},
		}}

		failed, step, r, err := analyseDutyFailed(duty, events, true)
		require.NoError(t, err)
		require.False(t, failed)
		// Reported like other no-op duties (nothing expected to be performed).
		require.Equal(t, fetcher, step)
		require.Equal(t, reason{}, r)
	})

	t.Run("no payload proposal without decision fails at consensus", func(t *testing.T) {
		events := map[core.Duty][]event{duty: {
			{duty: duty, step: fetcher, pubkey: pubkey},
			{duty: duty, step: consensus, pubkey: pubkey, noPayload: true},
		}}

		failed, step, _, _ := analyseDutyFailed(duty, events, true)
		require.True(t, failed)
		require.Equal(t, consensus, step)
	})

	t.Run("agreed data without signatures fails at validator api", func(t *testing.T) {
		events := map[core.Duty][]event{duty: {
			{duty: duty, step: fetcher, pubkey: pubkey},
			{duty: duty, step: consensus, pubkey: pubkey},
			{duty: duty, step: dutyDB, pubkey: pubkey},
		}}

		failed, step, r, _ := analyseDutyFailed(duty, events, true)
		require.True(t, failed)
		require.Equal(t, validatorAPI, step)
		require.Equal(t, reasonNoLocalVCSignature, r)
	})
}

// TestTrackerNoPayloadEvents asserts that consensus and dutydb events flag the no payload data,
// so an agreed no-block outcome is visible to the duty analysis.
func TestTrackerNoPayloadEvents(t *testing.T) {
	duty := core.NewPayloadAttestationDuty(123)

	noPayload, err := core.NewNoPayloadAttestationData(eth2spec.DataVersionGloas, 123)
	require.NoError(t, err)

	withPayload, err := core.NewVersionedPayloadAttestationData(testutil.RandomVersionedPayloadAttestationData())
	require.NoError(t, err)

	for _, test := range []struct {
		data core.UnsignedData
		want bool
	}{
		{data: noPayload, want: true},
		{data: withPayload, want: false},
	} {
		tr := &Tracker{input: make(chan event, 4), quit: make(chan struct{})}
		set := core.UnsignedDataSet{testutil.RandomCorePubKey(t): test.data}

		tr.ConsensusProposed(duty, set, nil, core.StepTimes{})
		tr.DutyDBStored(duty, set, nil, core.StepTimes{})

		require.Len(t, tr.input, 2)

		e1 := <-tr.input
		require.Equal(t, consensus, e1.step)
		require.Equal(t, test.want, e1.noPayload)

		e2 := <-tr.input
		require.Equal(t, dutyDB, e2.step)
		require.Equal(t, test.want, e2.noPayload)
	}
}

func TestAnalyseDutyFailed(t *testing.T) {
	slot := 1
	attDuty := core.NewAttesterDuty(uint64(slot))
	proposerDuty := core.NewProposerDuty(uint64(slot))
	randaoDuty := core.NewRandaoDuty(uint64(slot))
	syncMsgDuty := core.NewSyncMessageDuty(uint64(slot))

	// Note the order of the events inserted by subtests below is important.
	events := make(map[core.Duty][]event)

	t.Run("Failed at fetcher", func(t *testing.T) {
		fetcherErr := errors.New("fetcher failed").Error()
		events[attDuty] = append(events[attDuty], event{
			duty:    attDuty,
			step:    fetcher,
			stepErr: errors.New("fetcher failed"),
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.ErrorContains(t, err, fetcherErr)
		require.True(t, failed)
		require.Equal(t, step, fetcher)
		require.Equal(t, reason, reasonBugFetchError)
	})

	t.Run("Failed at consensus", func(t *testing.T) {
		consensusErr := errors.New("consensus failed").Error()
		events[attDuty] = append(events[attDuty], event{
			duty:    attDuty,
			step:    consensus,
			stepErr: errors.New("consensus failed"),
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.ErrorContains(t, err, consensusErr)
		require.True(t, failed)
		require.Equal(t, step, consensus)
		require.Equal(t, reason, reasonNoConsensus)
	})

	// Failed at validatorAPI
	t.Run("Failed at validatorAPI", func(t *testing.T) {
		events[attDuty] = append(events[attDuty], event{
			duty: attDuty,
			step: dutyDB,
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.NoError(t, err)
		require.True(t, failed)
		require.Equal(t, step, validatorAPI)
		require.Equal(t, reason, reasonNoLocalVCSignature)
	})
	// Failed at parsigDBInternal
	t.Run("Failed at parsigDBInternal", func(t *testing.T) {
		parSigDBInternalErr := errors.New("parsigdb_internal failed").Error()
		events[attDuty] = append(events[attDuty], event{
			duty:    attDuty,
			step:    parSigDBInternal,
			stepErr: errors.New("parsigdb_internal failed"),
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.ErrorContains(t, err, parSigDBInternalErr)
		require.True(t, failed)
		require.Equal(t, step, parSigDBInternal)
		require.Equal(t, reason, reasonBugParSigDBInternal)
	})

	// Failed at parsigEx
	t.Run("Failed at parsigEx", func(t *testing.T) {
		events[attDuty] = append(events[attDuty], event{
			duty: attDuty,
			step: parSigEx,
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.NoError(t, err)
		require.True(t, failed)
		require.Equal(t, step, parSigEx)
		require.Equal(t, reason, reasonNoPeerSignatures)
	})

	// Failed at parsigDBInternal
	t.Run("Failed at parsigDBInternal", func(t *testing.T) {
		parSigDBExternalErr := errors.New("parsigdb_external failed").Error()
		events[attDuty] = append(events[attDuty], event{
			duty:    attDuty,
			step:    parSigDBExternal,
			stepErr: errors.New("parsigdb_external failed"),
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.ErrorContains(t, err, parSigDBExternalErr)
		require.True(t, failed)
		require.Equal(t, step, parSigDBExternal)
		require.Equal(t, reason, reasonBugParSigDBExternal)
	})

	t.Run("Failed at parsigDBThreshold", func(t *testing.T) {
		events[attDuty] = append(events[attDuty], event{
			duty: attDuty,
			step: parSigDBExternal,
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.NoError(t, err)
		require.True(t, failed)
		require.Equal(t, step, parSigDBExternal)
		require.Equal(t, reason, reasonInsufficientPeerSignatures)

		failed, step, reason, err = analyseDutyFailed(attDuty, events, false)
		require.NoError(t, err)
		require.True(t, failed)
		require.Equal(t, step, parSigDBExternal)
		require.Equal(t, reason, reasonBugParSigDBInconsistent)

		events[syncMsgDuty] = events[attDuty]
		failed, step, reason, err = analyseDutyFailed(syncMsgDuty, events, false)
		require.NoError(t, err)
		require.True(t, failed)
		require.Equal(t, step, parSigDBExternal)
		require.Equal(t, reason, reasonParSigDBInconsistentSync)

		propPrefDuty := core.NewProposerPreferencesDuty(uint64(slot))
		events[propPrefDuty] = events[attDuty]
		failed, step, reason, err = analyseDutyFailed(propPrefDuty, events, false)
		require.NoError(t, err)
		require.True(t, failed)
		require.Equal(t, step, parSigDBExternal)
		require.Equal(t, reason, reasonParSigDBInconsistentPreferences)

		// A proposer authorizes several builders for the same slot, so builder request auths
		// with different message roots are expected: missing threshold is insufficient signatures.
		builderPrefDuty := core.NewBuilderPreferencesDuty(uint64(slot))
		events[builderPrefDuty] = events[attDuty]
		failed, step, reason, err = analyseDutyFailed(builderPrefDuty, events, false)
		require.NoError(t, err)
		require.True(t, failed)
		require.Equal(t, step, parSigDBExternal)
		require.Equal(t, reason, reasonInsufficientPeerSignatures)

		// Execution payload envelopes are consensus-gated, so inconsistent partial signatures are a
		// bug (like a block proposal), not the expected divergence of proposer preferences.
		envelopeDuty := core.NewExecutionPayloadEnvelopeDuty(uint64(slot))
		events[envelopeDuty] = events[attDuty]
		failed, step, reason, err = analyseDutyFailed(envelopeDuty, events, false)
		require.NoError(t, err)
		require.True(t, failed)
		require.Equal(t, step, parSigDBExternal)
		require.Equal(t, reason, reasonBugParSigDBInconsistent)
	})

	t.Run("Failed at bcast", func(t *testing.T) {
		bcastErr := errors.New("bcast failed")
		events[attDuty] = append(events[attDuty], event{
			duty:    attDuty,
			step:    bcast,
			stepErr: bcastErr,
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.ErrorIs(t, err, bcastErr)
		require.True(t, failed)
		require.Equal(t, step, bcast)
		require.Equal(t, reason, reasonBroadcastBNError)
	})

	t.Run("Failed at chain inclusion", func(t *testing.T) {
		inclErr := errors.New("not included on chain")
		events[attDuty] = append(events[attDuty], event{
			duty:    attDuty,
			step:    chainInclusion,
			stepErr: inclErr,
		})

		failed, step, reason, err := analyseDutyFailed(attDuty, events, true)
		require.ErrorIs(t, err, inclErr)
		require.True(t, failed)
		require.Equal(t, step, chainInclusion)
		require.Equal(t, reason, reasonNotIncludedOnChain)
	})

	t.Run("FailedAtFetcherAsRandaoFailed", func(t *testing.T) {
		// Randao failed at parSigExReceive/parSigDBExternal
		expectedErr := context.Canceled.Error()
		events := map[core.Duty][]event{
			proposerDuty: {
				{
					duty:    proposerDuty,
					step:    fetcher,
					stepErr: context.Canceled,
				},
			},
			randaoDuty: {
				{
					duty: proposerDuty,
					step: validatorAPI,
				},
				{
					duty: proposerDuty,
					step: parSigDBInternal,
				},
				{
					duty: proposerDuty,
					step: parSigEx,
				},
			},
		}

		failed, step, reason, err := analyseDutyFailed(proposerDuty, events, true)
		require.ErrorContains(t, err, expectedErr)
		require.True(t, failed)
		require.Equal(t, step, fetcher)
		require.Equal(t, reason, reasonProposerNoExternalRandaos)

		// Randao failed at parSigDBThreshold
		events[randaoDuty] = append(events[randaoDuty], event{
			duty: proposerDuty,
			step: parSigDBExternal,
		})

		failed, step, reason, err = analyseDutyFailed(proposerDuty, events, true)
		require.ErrorContains(t, err, expectedErr)
		require.True(t, failed)
		require.Equal(t, step, fetcher)
		require.Equal(t, reason, reasonProposerInsufficientRandaos)

		// No Randaos
		events[randaoDuty] = nil

		failed, step, reason, err = analyseDutyFailed(proposerDuty, events, true)
		require.ErrorContains(t, err, expectedErr)
		require.True(t, failed)
		require.Equal(t, step, fetcher)
		require.Equal(t, reason, reasonProposerZeroRandaos)
	})

	t.Run("Attester Duty Success", func(t *testing.T) {
		var (
			events  = make(map[core.Duty][]event)
			attDuty = core.NewAttesterDuty(uint64(1))
		)

		require.Equal(t, bcast, lastStep(attDuty.Type))

		for step := fetcher; step < chainInclusion; step++ {
			events[attDuty] = append(events[attDuty], event{step: step, duty: attDuty})
		}

		failed, step, msg, err := analyseDutyFailed(attDuty, events, true)
		require.NoError(t, err)
		require.False(t, failed)
		require.Equal(t, zero, step)
		require.Empty(t, msg)
	})

	t.Run("SyncContrib Duty Success", func(t *testing.T) {
		var (
			events          = make(map[core.Duty][]event)
			syncContribDuty = core.NewSyncContributionDuty(uint64(1))
		)

		require.Equal(t, bcast, lastStep(syncContribDuty.Type))

		for step := fetcher; step < chainInclusion; step++ {
			events[attDuty] = append(events[attDuty], event{step: step, duty: syncContribDuty})
		}

		failed, step, msg, err := analyseDutyFailed(attDuty, events, true)
		require.NoError(t, err)
		require.False(t, failed)
		require.Equal(t, zero, step)
		require.Empty(t, msg)
	})
}

func TestDutyFailedStep(t *testing.T) {
	var events []event
	for step := fetcher; step < chainInclusion; step++ {
		events = append(events, event{step: step, duty: core.NewAttesterDuty(0)})
	}

	t.Run("DutySuccess", func(t *testing.T) {
		failed, step, err := dutyFailedStep(events)
		require.NoError(t, err)
		require.False(t, failed)
		require.Equal(t, zero, step)
	})

	t.Run("EmptyEvents", func(t *testing.T) {
		f, step, err := dutyFailedStep([]event{})
		require.NoError(t, err)
		require.True(t, f)
		require.Equal(t, zero, step)
	})
}

func TestTrackerParticipation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	slots := []int{1, 2, 3}
	testData, pubkeys := setupData(t, slots, 3)

	// Assuming a DV with 4 nodes.
	numPeers := 4

	var peers []p2p.Peer
	for i := range numPeers {
		peers = append(peers, p2p.Peer{Index: i})
	}

	// Participation set per duty for a cluster.
	expectedParticipationPerDuty := map[core.Duty]map[int]int{
		testData[0].duty: {
			1: len(pubkeys),
			2: len(pubkeys),
			3: len(pubkeys),
			4: len(pubkeys),
		},
		testData[1].duty: {
			1: len(pubkeys),
			2: len(pubkeys),
			4: len(pubkeys),
		},
		testData[2].duty: {
			1: len(pubkeys),
			2: len(pubkeys),
			4: len(pubkeys),
		},
	}

	// ParSignedDataSet to be sent by ParSigExEvent per duty per peer for all the DVs.
	psigDataPerDutyPerPeer := make(map[core.Duty][]core.ParSignedDataSet)

	for _, td := range testData {
		// ParSignedDataSet for each peer.
		var data []core.ParSignedDataSet

		for _, p := range peers {
			set := make(core.ParSignedDataSet)

			for _, pk := range pubkeys {
				if expectedParticipationPerDuty[td.duty][p.ShareIdx()] == 0 {
					// This peer hasn't participated in this duty for this DV.
					continue
				}

				parSigData, err := core.NewPartialVersionedAttestation(testutil.RandomDenebVersionedAttestation(), p.ShareIdx())
				require.NoError(t, err)

				set[pk] = parSigData
			}

			data = append(data, set)
		}

		psigDataPerDutyPerPeer[td.duty] = data
	}

	analyser := testDeadliner{deadlineChan: make(chan core.Duty)}
	deleter := testDeadliner{deadlineChan: make(chan core.Duty)}
	tr := New(analyser, deleter, peers, 0, zeroDutyStart)

	var (
		count             int
		lastParticipation map[int]int
	)

	tr.participationReporter = func(_ context.Context, actualDuty core.Duty, failed bool, actualParticipation map[int]int, _ map[int]int, _ int) {
		require.Equal(t, testData[count].duty, actualDuty)
		require.True(t, reflect.DeepEqual(actualParticipation, expectedParticipationPerDuty[testData[count].duty]))
		require.False(t, failed)

		if count == 2 {
			// For third duty, last Participation should be equal to that of second duty.
			require.Equal(t, expectedParticipationPerDuty[testData[count].duty], lastParticipation)
		} else {
			require.NotEqual(t, expectedParticipationPerDuty[testData[count].duty], lastParticipation)
		}

		count++

		if count == len(testData) {
			// Signal exit to central go routine.
			cancel()
		}

		lastParticipation = actualParticipation
	}

	// Ignore failedDutyReporter part to isolate participation only.
	tr.failedDutyReporter = func(context.Context, core.Duty, bool, step, reason, error, int) {}

	go func() {
		for _, td := range testData {
			tr.FetcherFetched(td.duty, td.defSet, nil, core.StepTimes{})
			tr.ParSigDBStoredInternal(td.duty, td.parSignedDataSet, nil, core.StepTimes{})

			for _, data := range psigDataPerDutyPerPeer[td.duty] {
				tr.ParSigDBStoredExternal(td.duty, data, nil, core.StepTimes{})
			}

			for _, pk := range pubkeys {
				tr.SigAggAggregated(td.duty, map[core.PubKey][]core.ParSignedData{pk: nil}, nil, core.StepTimes{})
				tr.BroadcasterBroadcast(td.duty, core.SignedDataSet{pk: nil}, nil, core.StepTimes{})

				if lastStep(td.duty.Type) == chainInclusion {
					tr.InclusionChecked(td.duty, pk, nil, nil)
				}
			}

			// Explicitly mark the current duty as deadlined.
			analyser.deadlineChan <- td.duty

			// Delete duty from events.
			deleter.deadlineChan <- td.duty
		}
	}()

	require.ErrorIs(t, tr.Run(ctx), context.Canceled)
}

func TestUnexpectedParticipation(t *testing.T) {
	const (
		slot           = 123
		unexpectedPeer = 2
	)

	var peers []p2p.Peer

	analyser := testDeadliner{deadlineChan: make(chan core.Duty)}
	deleter := testDeadliner{deadlineChan: make(chan core.Duty)}
	data := core.NewPartialSignature(testutil.RandomCoreSignature(), unexpectedPeer)
	pubkey := testutil.RandomCorePubKey(t)
	participation := make(map[int]int)

	duties := []core.Duty{
		core.NewRandaoDuty(slot),
		core.NewProposerDuty(slot),
		core.NewAttesterDuty(slot),
	}

	for _, d := range duties {
		t.Run(d.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			tr := New(analyser, deleter, peers, 0, zeroDutyStart)

			tr.participationReporter = func(_ context.Context, duty core.Duty, failed bool, participatedShares map[int]int, unexpectedPeers map[int]int, _ int) {
				require.Equal(t, d, duty)
				require.True(t, reflect.DeepEqual(unexpectedPeers, map[int]int{unexpectedPeer: 1}))
				require.True(t, reflect.DeepEqual(participatedShares, participation))
				require.True(t, failed)
				cancel()
			}

			go func(duty core.Duty) {
				tr.ParSigDBStoredExternal(duty, core.ParSignedDataSet{pubkey: data}, nil, core.StepTimes{})

				analyser.deadlineChan <- duty

				deleter.deadlineChan <- duty
			}(d)

			require.ErrorIs(t, tr.Run(ctx), context.Canceled)
		})
	}
}

func TestDutyRandaoUnexpected(t *testing.T) {
	const (
		slot      = 123
		validPeer = 1
	)

	dutyRandao := core.NewRandaoDuty(slot)
	dutyProposer := core.NewProposerDuty(slot)

	var peers []p2p.Peer

	analyser := testDeadliner{deadlineChan: make(chan core.Duty)}
	deleter := testDeadliner{deadlineChan: make(chan core.Duty)}

	data := core.NewPartialSignature(testutil.RandomCoreSignature(), validPeer)
	pubkey := testutil.RandomCorePubKey(t)
	participation := make(map[int]int)
	unexpected := map[int]int{1: 1}

	ctx, cancel := context.WithCancel(context.Background())
	tr := New(analyser, deleter, peers, 0, zeroDutyStart)

	tr.participationReporter = func(_ context.Context, duty core.Duty, failed bool, participatedShares map[int]int, unexpectedPeers map[int]int, totalParticipationExpected int) {
		if duty.Type == core.DutyProposer {
			return
		}

		require.Equal(t, dutyRandao, duty)
		require.True(t, reflect.DeepEqual(unexpectedPeers, unexpected))
		require.True(t, reflect.DeepEqual(participatedShares, participation))
		require.True(t, failed)

		cancel()
	}

	go func() {
		tr.FetcherFetched(dutyProposer, core.DutyDefinitionSet{pubkey: core.NewProposerDefinition(testutil.RandomProposerDuty(t))}, errors.New("failed to query randao"), core.StepTimes{})
		tr.ParSigDBStoredExternal(dutyRandao, core.ParSignedDataSet{pubkey: data}, nil, core.StepTimes{})

		analyser.deadlineChan <- dutyProposer
		// Trim Proposer events before Randao deadline
		deleter.deadlineChan <- dutyProposer

		analyser.deadlineChan <- dutyRandao
	}()

	require.ErrorIs(t, tr.Run(ctx), context.Canceled)
}

func TestDutyRandaoExpected(t *testing.T) {
	const (
		slot      = 123
		validPeer = 1
	)

	dutyRandao := core.NewRandaoDuty(slot)
	dutyProposer := core.NewProposerDuty(slot)

	var peers []p2p.Peer

	analyser := testDeadliner{deadlineChan: make(chan core.Duty)}
	deleter := testDeadliner{deadlineChan: make(chan core.Duty)}

	data := core.NewPartialSignature(testutil.RandomCoreSignature(), validPeer)
	pubkey := testutil.RandomCorePubKey(t)
	participation := map[int]int{validPeer: 1}
	unexpected := make(map[int]int)

	ctx, cancel := context.WithCancel(context.Background())
	tr := New(analyser, deleter, peers, 0, zeroDutyStart)

	tr.participationReporter = func(_ context.Context, duty core.Duty, failed bool, participatedShares map[int]int, unexpectedPeers map[int]int, totalParticipationExpected int) {
		if duty.Type == core.DutyProposer {
			return
		}

		require.Equal(t, 1, totalParticipationExpected)
		require.Equal(t, dutyRandao, duty)
		require.True(t, failed)
		require.True(t, reflect.DeepEqual(unexpectedPeers, unexpected))
		require.True(t, reflect.DeepEqual(participatedShares, participation))

		cancel()
	}

	go func() {
		tr.FetcherFetched(dutyProposer, core.DutyDefinitionSet{pubkey: core.NewProposerDefinition(testutil.RandomProposerDuty(t))}, errors.New("failed to query randao"), core.StepTimes{})
		tr.ParSigDBStoredExternal(dutyRandao, core.ParSignedDataSet{pubkey: data}, nil, core.StepTimes{})

		analyser.deadlineChan <- dutyProposer

		analyser.deadlineChan <- dutyRandao
		// Trim Proposer events after Randao deadline
		deleter.deadlineChan <- dutyProposer
	}()

	require.ErrorIs(t, tr.Run(ctx), context.Canceled)
}

// testDeadliner is a mock analyser implementation.
type testDeadliner struct {
	deadlineChan chan core.Duty
}

func (testDeadliner) Add(core.Duty) core.DeadlineStatus {
	return core.DeadlineScheduled
}

func (t testDeadliner) C() <-chan core.Duty {
	return t.deadlineChan
}

// testDutyData represents data for each duty.
type testDutyData struct {
	duty             core.Duty
	defSet           core.DutyDefinitionSet
	unsignedDataSet  core.UnsignedDataSet
	parSignedDataSet core.ParSignedDataSet
}

// setupData returns test duty data and pubkeys required to test tracker.
func setupData(t *testing.T, slots []int, numVals int) ([]testDutyData, []core.PubKey) {
	t.Helper()

	const notZero = 99 // Validation require non-zero values

	var pubkeys []core.PubKey

	pubkeysByIdx := make(map[eth2p0.ValidatorIndex]core.PubKey)

	for i := range numVals {
		pubkey := testutil.RandomCorePubKey(t)
		pubkeysByIdx[eth2p0.ValidatorIndex(i)] = pubkey
		pubkeys = append(pubkeys, pubkey)
	}

	var data []testDutyData

	for _, slot := range slots {
		duty := core.NewAttesterDuty(uint64(slot))

		defset := make(core.DutyDefinitionSet)
		unsignedset := make(core.UnsignedDataSet)

		parsignedset := make(core.ParSignedDataSet)

		for i := range numVals {
			defset[pubkeysByIdx[eth2p0.ValidatorIndex(i)]] = core.NewAttesterDefinition(&eth2v1.AttesterDuty{
				Slot:             eth2p0.Slot(slot),
				ValidatorIndex:   eth2p0.ValidatorIndex(i),
				CommitteeIndex:   eth2p0.CommitteeIndex(i),
				CommitteeLength:  notZero,
				CommitteesAtSlot: notZero,
			})

			unsignedset[pubkeysByIdx[eth2p0.ValidatorIndex(i)]] = testutil.RandomCoreAttestationData(t)
			parSigAttestation, err := core.NewPartialVersionedAttestation(testutil.RandomDenebVersionedAttestation(), 1)
			require.NoError(t, err)

			parsignedset[pubkeysByIdx[eth2p0.ValidatorIndex(i)]] = parSigAttestation
		}

		data = append(data, testDutyData{
			duty:             duty,
			defSet:           defset,
			unsignedDataSet:  unsignedset,
			parSignedDataSet: parsignedset,
		})
	}

	return data, pubkeys
}

func TestFromSlot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	analyser := testDeadliner{deadlineChan: make(chan core.Duty)}
	deleter := testDeadliner{deadlineChan: make(chan core.Duty)}

	const (
		thisSlot = 1
		fromSlot = 2
	)

	tr := New(analyser, deleter, nil, fromSlot, zeroDutyStart)

	errCh := make(chan error, 1)

	go func() {
		err := tr.Run(ctx)

		close(done)

		errCh <- err
	}()

	tr.SigAggAggregated(core.NewAggregatorDuty(thisSlot), map[core.PubKey][]core.ParSignedData{"": nil}, nil, core.StepTimes{})
	tr.ParSigDBStoredInternal(core.NewProposerDuty(thisSlot), nil, nil, core.StepTimes{})
	tr.FetcherFetched(core.NewAggregatorDuty(thisSlot), nil, nil, core.StepTimes{})

	require.Empty(t, tr.events)
	cancel()
	<-done

	err := <-errCh
	require.ErrorIs(t, err, context.Canceled)
}

//nolint:maintidx
func TestAnalyseFetcherFailed(t *testing.T) {
	const slot = 123

	dutyAgg := core.NewAggregatorDuty(slot)
	dutyPrepAgg := core.NewPrepareAggregatorDuty(slot)
	dutyAtt := core.NewAttesterDuty(slot)
	dutySyncCon := core.NewSyncContributionDuty(slot)
	dutySyncMsg := core.NewSyncMessageDuty(slot)
	dutyPrepSyncCon := core.NewPrepareSyncContributionDuty(slot)
	dutyProp := core.NewProposerDuty(slot)
	dutyRandao := core.NewRandaoDuty(slot)

	bnErr := errors.Wrap(eth2api.Error{
		Method:     http.MethodGet,
		Endpoint:   "/eth/v1/validator/aggregate_attestation",
		StatusCode: 404,
	}, "beacon api error")

	tests := []struct {
		name   string
		duty   core.Duty
		events map[core.Duty][]event
		reason reason
		failed bool
		err    string
	}{
		{
			name: "eth2 error",
			duty: dutyAtt,
			events: map[core.Duty][]event{
				dutyAtt: {event{
					duty: dutyAtt,
					step: fetcher,
					stepErr: errors.Wrap(eth2api.Error{
						Method:     http.MethodGet,
						Endpoint:   "/eth/v1/validator/attestation_data",
						StatusCode: 404,
						Data:       nil,
					}, "beacon api error"),
				}},
			},
			reason: reasonFetchBNError,
			failed: true,
			err: errors.Wrap(eth2api.Error{
				Method:     http.MethodGet,
				Endpoint:   "/eth/v1/validator/attestation_data",
				StatusCode: 404,
				Data:       nil,
			}, "beacon api error").Error(),
		},
		{
			name: "beacon committee selections endpoint not inclSupported",
			duty: dutyAgg,
			events: map[core.Duty][]event{
				dutyAgg: {event{
					duty:    dutyAgg,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
			},
			reason: reasonZeroAggregatorSelections,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "no external DutyPrepareAggregator signatures received",
			duty: dutyAgg,
			events: map[core.Duty][]event{
				dutyAgg: {event{
					duty:    dutyAgg,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
				dutyPrepAgg: {event{
					duty: dutyPrepAgg,
					step: parSigEx,
				}},
			},
			reason: reasonNoAggregatorSelections,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "insufficient DutyPrepareAggregator signature",
			duty: dutyAgg,
			events: map[core.Duty][]event{
				dutyAgg: {event{
					duty:    dutyAgg,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
				dutyPrepAgg: {event{
					duty: dutyPrepAgg,
					step: parSigDBExternal,
				}},
			},
			reason: reasonInsufficientAggregatorSelections,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "DutyPrepareAggregator failed",
			duty: dutyAgg,
			events: map[core.Duty][]event{
				dutyAgg: {event{
					duty:    dutyAgg,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
				dutyPrepAgg: {event{
					duty: dutyPrepAgg,
					step: sigAgg,
				}},
			},
			reason: reasonFailedAggregatorSelection,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "DutyAttester failed",
			duty: dutyAgg,
			events: map[core.Duty][]event{
				dutyAgg: {event{
					duty:    dutyAgg,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
				dutyPrepAgg: {event{
					duty: dutyPrepAgg,
					step: bcast,
				}},
				dutyAtt: {event{
					duty:    dutyAtt,
					step:    fetcher,
					stepErr: errors.New("some error"),
				}},
			},
			reason: reasonMissingAggregatorAttestation,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "no aggregator found",
			duty: dutyAgg,
			events: map[core.Duty][]event{
				dutyAgg: {event{
					duty: dutyAgg,
					step: fetcher,
				}},
				dutyPrepAgg: {event{
					duty: dutyPrepAgg,
					step: bcast,
				}},
				dutyAtt: {event{
					duty: dutyAtt,
					step: bcast,
				}},
			},
			failed: false,
			err:    "",
		},
		{
			name: "sync committee selections endpoint not inclSupported",
			duty: dutySyncCon,
			events: map[core.Duty][]event{
				dutySyncCon: {event{
					duty:    dutySyncCon,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
			},
			reason: reasonSyncContributionZeroPrepares,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "no external DutyPrepareSyncContribution signatures",
			duty: dutySyncCon,
			events: map[core.Duty][]event{
				dutySyncCon: {event{
					duty:    dutySyncCon,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
				dutyPrepSyncCon: {event{
					duty: dutyPrepSyncCon,
					step: parSigEx,
				}},
			},
			reason: reasonSyncContributionNoExternalPrepares,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "insufficient DutyPrepareSyncContribution signatures",
			duty: dutySyncCon,
			events: map[core.Duty][]event{
				dutySyncCon: {event{
					duty:    dutySyncCon,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
				dutyPrepSyncCon: {event{
					duty: dutyPrepSyncCon,
					step: parSigDBExternal,
				}},
			},
			reason: reasonSyncContributionFewPrepares,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "DutyPrepareSyncContribution failed",
			duty: dutySyncCon,
			events: map[core.Duty][]event{
				dutySyncCon: {event{
					duty:    dutySyncCon,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
				dutyPrepSyncCon: {event{
					duty: dutyPrepSyncCon,
					step: sigAgg,
				}},
			},
			reason: reasonSyncContributionFailedPrepare,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "DutySyncMessage failed",
			duty: dutySyncCon,
			events: map[core.Duty][]event{
				dutySyncCon: {event{
					duty:    dutySyncCon,
					step:    fetcher,
					stepErr: context.Canceled,
				}},
				dutyPrepSyncCon: {event{
					duty: dutyPrepSyncCon,
					step: bcast,
				}},
				dutySyncMsg: {event{
					duty: dutySyncMsg,
					step: parSigEx,
				}},
			},
			reason: reasonSyncContributionNoSyncMsg,
			failed: true,
			err:    context.Canceled.Error(),
		},
		{
			name: "no sync committee aggregators found",
			duty: dutySyncCon,
			events: map[core.Duty][]event{
				dutySyncCon: {event{
					duty: dutySyncCon,
					step: fetcher,
				}},
				dutyPrepSyncCon: {event{
					duty: dutyPrepSyncCon,
					step: bcast,
				}},
				dutySyncMsg: {event{
					duty: dutySyncMsg,
					step: bcast,
				}},
			},
			failed: false,
			err:    "",
		},
		{
			name: "eth2 error fetching aggregate",
			duty: dutyAgg,
			events: map[core.Duty][]event{
				dutyAgg:     {event{duty: dutyAgg, step: fetcher, stepErr: bnErr}},
				dutyPrepAgg: {event{duty: dutyPrepAgg, step: lastStep(dutyPrepAgg.Type)}},
				dutyAtt:     {event{duty: dutyAtt, step: lastStep(dutyAtt.Type)}},
			},
			reason: reasonFetchBNError,
			failed: true,
			err:    bnErr.Error(),
		},
		{
			name: "eth2 error fetching proposal",
			duty: dutyProp,
			events: map[core.Duty][]event{
				dutyProp:   {event{duty: dutyProp, step: fetcher, stepErr: bnErr}},
				dutyRandao: {event{duty: dutyRandao, step: lastStep(dutyRandao.Type)}},
			},
			reason: reasonFetchBNError,
			failed: true,
			err:    bnErr.Error(),
		},
		{
			name: "eth2 error fetching sync contribution",
			duty: dutySyncCon,
			events: map[core.Duty][]event{
				dutySyncCon:     {event{duty: dutySyncCon, step: fetcher, stepErr: bnErr}},
				dutyPrepSyncCon: {event{duty: dutyPrepSyncCon, step: lastStep(dutyPrepSyncCon.Type)}},
				dutySyncMsg:     {event{duty: dutySyncMsg, step: lastStep(dutySyncMsg.Type)}},
			},
			reason: reasonFetchBNError,
			failed: true,
			err:    bnErr.Error(),
		},
		{
			name: "unexpected error",
			duty: dutyAtt,
			events: map[core.Duty][]event{
				dutyAtt: {
					event{
						duty:    dutyAtt,
						step:    fetcher,
						stepErr: errors.New("unexpected error"),
					},
				},
			},
			reason: reasonBugFetchError,
			failed: true,
			err:    errors.New("unexpected error").Error(),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			failed, step, reason, err := analyseDutyFailed(test.duty, test.events, true)
			if test.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, test.err)
			}

			require.Equal(t, test.failed, failed)
			require.Equal(t, reason, test.reason)
			require.Equal(t, fetcher, step)
		})
	}
}

func TestIsParSigEventExpected(t *testing.T) {
	const slot = 123

	pubkey := testutil.RandomCorePubKey(t)
	tests := []struct {
		name   string
		duty   core.Duty
		events map[core.Duty][]event
		out    bool
	}{
		{
			name: "DutyExit",
			duty: core.NewVoluntaryExit(slot),
			out:  true,
		},
		{
			name: "DutyBuilderRegistration",
			duty: core.NewBuilderRegistrationDuty(slot),
			out:  true,
		},
		{
			name: "DutyProposerPreferences",
			duty: core.NewProposerPreferencesDuty(slot),
			out:  true,
		},
		{
			name: "DutyBuilderPreferences",
			duty: core.NewBuilderPreferencesDuty(slot),
			out:  true,
		},
		{
			name: "DutyRandao expected",
			duty: core.NewRandaoDuty(slot),
			events: map[core.Duty][]event{
				core.NewProposerDuty(slot): {event{step: fetcher, pubkey: pubkey}},
			},
			out: true,
		},
		{
			name: "DutyRandao unexpected",
			duty: core.NewRandaoDuty(slot),
			out:  false,
		},
		{
			name: "DutyExecutionPayloadEnvelope expected",
			duty: core.NewExecutionPayloadEnvelopeDuty(slot),
			events: map[core.Duty][]event{
				core.NewProposerDuty(slot): {event{step: fetcher, pubkey: pubkey}},
			},
			out: true,
		},
		{
			name: "DutyExecutionPayloadEnvelope unexpected",
			duty: core.NewExecutionPayloadEnvelopeDuty(slot),
			out:  false,
		},
		{
			name: "DutyPrepareAggregator expected",
			duty: core.NewPrepareAggregatorDuty(slot),
			events: map[core.Duty][]event{
				core.NewAttesterDuty(slot): {event{step: fetcher, pubkey: pubkey}},
			},
			out: true,
		},
		{
			name: "DutyPrepareAggregator unexpected",
			duty: core.NewPrepareAggregatorDuty(slot),
			out:  false,
		},
		{
			name: "DutyPrepareSyncContribution expected",
			duty: core.NewPrepareSyncContributionDuty(slot),
			events: map[core.Duty][]event{
				core.NewSyncContributionDuty(slot): {event{step: fetcher, pubkey: pubkey}},
			},
			out: true,
		},
		{
			name: "DutyPrepareSyncContribution unexpected",
			duty: core.NewPrepareSyncContributionDuty(slot),
			out:  false,
		},
		{
			name: "DutySyncMessage unexpected",
			duty: core.NewSyncMessageDuty(slot),
			out:  false,
		},
		{
			name: "DutySyncMessage expected",
			duty: core.NewSyncMessageDuty(slot),
			events: map[core.Duty][]event{
				core.NewSyncContributionDuty(slot): {event{step: fetcher, pubkey: pubkey}},
			},
			out: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.out, isParSigEventExpected(test.duty, pubkey, test.events))
		})
	}
}

func TestAnalyseParSigs(t *testing.T) {
	t.Run("full block", func(t *testing.T) {
		analyseParSigs(t, func() core.SignedData {
			return testutil.RandomDenebCoreVersionedSignedProposal()
		})
	})

	t.Run("blinded block", func(t *testing.T) {
		analyseParSigs(t, func() core.SignedData {
			return testutil.RandomDenebVersionedSignedBlindedProposal()
		})
	})
}

func analyseParSigs(t *testing.T, dataGen func() core.SignedData) {
	t.Helper()
	require.Empty(t, extractParSigs(context.Background(), nil))

	var events []event

	makeEvents := func(n int, pubkey string, data core.SignedData) {
		offset := len(events)

		for i := range n {
			data, err := data.SetSignature(testutil.RandomCoreSignature())
			require.NoError(t, err)

			events = append(events, event{
				pubkey: core.PubKey(pubkey),
				parSig: &core.ParSignedData{
					ShareIdx:   offset + i,
					SignedData: data,
				},
			})
		}
	}

	expect := map[int]string{
		4: "a",
		2: "a",
		6: "b",
	}
	for n, pubkey := range expect {
		data := dataGen()
		makeEvents(n, pubkey, data)
	}

	allParSigMsgs := extractParSigs(context.Background(), events)

	lengths := make(map[int]string)

	for pubkey, parSigMsgs := range allParSigMsgs {
		for _, indexes := range parSigMsgs {
			lengths[len(indexes)] = string(pubkey)
		}
	}

	require.Equal(t, expect, lengths)
}

func TestDutyFailedMultipleEvents(t *testing.T) {
	duty := core.NewAttesterDuty(123)
	testErr := errors.New("test error")

	var events []event

	for step := fetcher; step < chainInclusion; step++ {
		for range 5 {
			events = append(events, event{step: step, duty: duty, stepErr: testErr})
		}
	}

	// Failed at last step.
	failed, step, err := dutyFailedStep(events)
	require.True(t, failed)
	require.Equal(t, bcast, step)
	require.ErrorIs(t, err, testErr)

	// No Failure.
	for step := fetcher; step < chainInclusion; step++ {
		events = append(events, event{step: step, duty: duty})
	}

	failed, step, err = dutyFailedStep(events)
	require.False(t, failed)
	require.Equal(t, zero, step)
	require.NoError(t, err)
}

func TestUnexpectedFailures(t *testing.T) {
	duty := core.NewAttesterDuty(123)
	tests := []struct {
		name    string
		stepErr string
		step    step
		events  map[core.Duty][]event
	}{
		{
			name:    "consensus failed with nil error",
			stepErr: "",
			step:    consensus,
			events: map[core.Duty][]event{
				duty: {{duty: duty, step: consensus}},
			},
		},
		{
			name:    "parsigex broadcast failed with error",
			stepErr: errors.New("parsigex broadcast err").Error(),
			step:    parSigEx,
			events: map[core.Duty][]event{
				duty: {{duty: duty, step: parSigEx, stepErr: errors.New("parsigex broadcast err")}},
			},
		},
		{
			name:    "consensus failed with nil error",
			stepErr: "",
			step:    sigAgg,
			events: map[core.Duty][]event{
				duty: {{duty: duty, step: sigAgg}},
			},
		},
	}

	for _, test := range tests {
		failed, step, reason, err := analyseDutyFailed(duty, test.events, false)
		require.True(t, failed)
		require.Equal(t, step, test.step)
		require.Equal(t, reasonUnknown, reason)

		if test.stepErr == "" {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, test.stepErr)
		}
	}
}

func TestIgnoreUnsupported(t *testing.T) {
	// Note these tests are stateful, so order is important.
	tests := []struct {
		name   string
		duty   core.Duty
		failed bool
		step   step
		reason reason
		result bool
	}{
		{
			name:   "Attester not ignored",
			duty:   core.NewAttesterDuty(123),
			failed: testutil.RandomBool(),
			step:   randomStep(),
			reason: reasonBugAggregationError,
			result: false,
		},
		{
			name:   "Aggregator failed and ignored",
			duty:   core.NewAggregatorDuty(123),
			failed: true,
			step:   fetcher,
			reason: reasonZeroAggregatorSelections,
			result: true,
		},
		{
			name:   "Aggregator success",
			duty:   core.NewAggregatorDuty(123),
			failed: false,
			step:   fetcher,
			reason: reasonZeroAggregatorSelections,
			result: false,
		},
		{
			name:   "Aggregator failed but not ignored",
			duty:   core.NewAggregatorDuty(123),
			failed: true,
			step:   fetcher,
			reason: reasonZeroAggregatorSelections,
			result: false,
		},
		{
			name:   "SyncContrib failed and ignored",
			duty:   core.NewSyncContributionDuty(123),
			failed: true,
			step:   fetcher,
			reason: reasonSyncContributionZeroPrepares,
			result: true,
		},
		{
			name:   "SyncContrib success",
			duty:   core.NewSyncContributionDuty(123),
			failed: false,
			step:   fetcher,
			reason: reasonSyncContributionZeroPrepares,
			result: false,
		},
		{
			name:   "SyncContrib failed but not ignored",
			duty:   core.NewSyncContributionDuty(123),
			failed: true,
			step:   fetcher,
			reason: reasonSyncContributionZeroPrepares,
			result: false,
		},
	}

	ignorer := newUnsupportedIgnorer()

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.result, ignorer(context.Background(), test.duty, test.failed, test.step, test.reason))
		})
	}
}

func randomStep() step {
	return step(rand.Intn(int(sentinel)))
}

func TestSubmittedProposals(t *testing.T) {
	ic := inclusionCore{
		mu:          sync.Mutex{},
		submissions: make(map[subkey]submission),
	}

	err := ic.Submitted(core.NewProposerDuty(42), testutil.RandomCorePubKey(t), testutil.RandomDenebCoreVersionedSignedProposal(), 1*time.Millisecond)
	require.NoError(t, err)

	err = ic.Submitted(core.NewProposerDuty(42), testutil.RandomCorePubKey(t), testutil.RandomDenebVersionedSignedBlindedProposal(), 1*time.Millisecond)
	require.NoError(t, err)

	require.NotPanics(t, func() {
		// Not blinded
		err = ic.Submitted(core.NewProposerDuty(42), testutil.RandomCorePubKey(t), core.VersionedSignedProposal{
			Version: eth2spec.DataVersionDeneb,
		}, 1*time.Millisecond)
		require.ErrorContains(t, err, "could not determine if proposal was synthetic or not")

		// Blinded
		err = ic.Submitted(core.NewProposerDuty(42), testutil.RandomCorePubKey(t), core.VersionedSignedProposal{
			Blinded: true,
			Version: eth2spec.DataVersionDeneb,
		}, 1*time.Millisecond)
		require.ErrorContains(t, err, "could not determine if proposal was synthetic or not")
	})
}

func TestCountAttestations(t *testing.T) {
	t.Run("non-attester duty returns 0", func(t *testing.T) {
		duty := core.NewProposerDuty(123)
		events := []event{
			{duty: duty, step: fetcher, pubkey: testutil.RandomCorePubKey(t)},
			{duty: duty, step: fetcher, pubkey: testutil.RandomCorePubKey(t)},
		}

		count := countAttestations(duty, events)
		require.Equal(t, 0, count)
	})

	t.Run("attester duty with multiple pubkeys", func(t *testing.T) {
		duty := core.NewAttesterDuty(123)
		pubkey1 := testutil.RandomCorePubKey(t)
		pubkey2 := testutil.RandomCorePubKey(t)
		pubkey3 := testutil.RandomCorePubKey(t)

		events := []event{
			{duty: duty, step: fetcher, pubkey: pubkey1},
			{duty: duty, step: fetcher, pubkey: pubkey2},
			{duty: duty, step: fetcher, pubkey: pubkey3},
			{duty: duty, step: consensus, pubkey: pubkey1}, // Different step, should not affect count
		}

		count := countAttestations(duty, events)
		require.Equal(t, 3, count)
	})

	t.Run("attester duty with empty events", func(t *testing.T) {
		duty := core.NewAttesterDuty(123)
		events := []event{}

		count := countAttestations(duty, events)
		require.Equal(t, 0, count)
	})

	t.Run("attester duty with no fetcher events", func(t *testing.T) {
		duty := core.NewAttesterDuty(123)
		pubkey1 := testutil.RandomCorePubKey(t)

		events := []event{
			{duty: duty, step: consensus, pubkey: pubkey1},
			{duty: duty, step: dutyDB, pubkey: pubkey1},
		}

		count := countAttestations(duty, events)
		require.Equal(t, 0, count)
	})
}

func rootFrom(b byte) [32]byte {
	var r [32]byte

	r[0] = b

	return r
}

func syncSigs(idxs ...int) []core.ParSignedData {
	out := make([]core.ParSignedData, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, core.ParSignedData{ShareIdx: i})
	}

	return out
}

func TestComputeSyncCohorts(t *testing.T) {
	rootA := rootFrom(0x0a)
	rootB := rootFrom(0x0b)
	rootC := rootFrom(0x0c)

	tests := []struct {
		name string
		in   parsigsByMsg
		want [][]int // want[rank] = sorted share indices of the cohort at that rank
	}{
		{
			name: "single cohort",
			in:   parsigsByMsg{"pk": {rootA: syncSigs(1, 2, 3, 4, 5, 6, 7)}},
			want: [][]int{{1, 2, 3, 4, 5, 6, 7}},
		},
		{
			name: "five two split",
			in:   parsigsByMsg{"pk": {rootA: syncSigs(1, 2, 3, 4, 5), rootB: syncSigs(6, 7)}},
			want: [][]int{{1, 2, 3, 4, 5}, {6, 7}},
		},
		{
			name: "three way split",
			in:   parsigsByMsg{"pk": {rootA: syncSigs(1, 2, 3, 4), rootB: syncSigs(5, 6), rootC: syncSigs(7)}},
			want: [][]int{{1, 2, 3, 4}, {5, 6}, {7}},
		},
		{
			name: "equal size tie broken by root ascending",
			in:   parsigsByMsg{"pk": {rootB: syncSigs(3, 4), rootA: syncSigs(1, 2)}},
			want: [][]int{{1, 2}, {3, 4}}, // rootA (0x0a) ranks before rootB (0x0b)
		},
		{
			name: "collapsed across validators",
			in: parsigsByMsg{
				"pk1": {rootA: syncSigs(1, 2, 3, 4, 5), rootB: syncSigs(6, 7)},
				"pk2": {rootA: syncSigs(1, 2, 3, 4, 5), rootB: syncSigs(6, 7)},
			},
			want: [][]int{{1, 2, 3, 4, 5}, {6, 7}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cohorts := computeSyncCohorts(tt.in)
			require.Len(t, cohorts, len(tt.want))

			for rank, wantIdxs := range tt.want {
				require.Equal(t, wantIdxs, cohorts[rank].shareIdxs, "rank %d", rank)
			}
		})
	}
}

func BenchmarkComputeSyncCohorts(b *testing.B) {
	const (
		validators = 500
		shares     = 7
	)

	rootA := rootFrom(0x0a)
	rootB := rootFrom(0x0b)

	build := func(split bool) parsigsByMsg {
		out := make(parsigsByMsg, validators)
		for v := range validators {
			byRoot := make(map[[32]byte][]core.ParSignedData)
			if split {
				// 5/2 head disagreement: exercises the multi-cohort sort and bytes.Compare tie-break.
				byRoot[rootA] = syncSigs(1, 2, 3, 4, 5)
				byRoot[rootB] = syncSigs(6, 7)
			} else {
				byRoot[rootA] = syncSigs(1, 2, 3, 4, 5, 6, 7)
			}

			out[core.PubKey(strconv.Itoa(v))] = byRoot
		}

		return out
	}

	for name, in := range map[string]parsigsByMsg{
		"agreement": build(false),
		"split_5_2": build(true),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()

			for range b.N {
				_ = computeSyncCohorts(in)
			}
		})
	}
}

func TestReportSyncMessageCohorts(t *testing.T) {
	ctx := context.Background()
	rootA := rootFrom(0x1a)
	rootB := rootFrom(0x1b)

	duty := core.NewSyncMessageDuty(123)
	dutyLabel := duty.Type.String()

	cohortVal := func(peerIdx, rank int) float64 {
		return promtestutil.ToFloat64(cohortRank.WithLabelValues(dutyLabel, strconv.Itoa(peerIdx), strconv.Itoa(rank)))
	}
	inconsistentVal := func() float64 {
		return promtestutil.ToFloat64(inconsistentCounter.WithLabelValues(dutyLabel))
	}

	t.Run("agreement emits rank 0 only", func(t *testing.T) {
		peer0, peer4, before := cohortVal(0, 0), cohortVal(4, 0), inconsistentVal()

		reportSyncMessageCohorts(ctx, duty, parsigsByMsg{"pk": {rootA: syncSigs(1, 2, 3, 4, 5)}})

		require.InDelta(t, peer0+1, cohortVal(0, 0), 0)
		require.InDelta(t, peer4+1, cohortVal(4, 0), 0)
		require.InDelta(t, before, inconsistentVal(), 0) // No disagreement flagged.
	})

	t.Run("split ranks peers and flags disagreement", func(t *testing.T) {
		majority, minority, before := cohortVal(0, 0), cohortVal(5, 1), inconsistentVal()

		// share idx 1-5 (peer_idx 0-4) sign rootA (rank 0), share idx 6-7 (peer_idx 5-6) sign rootB (rank 1).
		reportSyncMessageCohorts(ctx, duty, parsigsByMsg{"pk": {rootA: syncSigs(1, 2, 3, 4, 5), rootB: syncSigs(6, 7)}})

		require.InDelta(t, majority+1, cohortVal(0, 0), 0)
		require.InDelta(t, minority+1, cohortVal(5, 1), 0)
		require.InDelta(t, before+1, inconsistentVal(), 0)
	})

	t.Run("non-sync duty does not emit cohort rank", func(t *testing.T) {
		attDuty := core.NewAttesterDuty(123)
		attLabel := attDuty.Type.String()
		before := promtestutil.ToFloat64(cohortRank.WithLabelValues(attLabel, "0", "0"))

		reportParSigs(ctx, attDuty, parsigsByMsg{"pk": {rootA: syncSigs(1, 2, 3), rootB: syncSigs(4, 5)}})

		require.InDelta(t, before, promtestutil.ToFloat64(cohortRank.WithLabelValues(attLabel, "0", "0")), 0)
	})
}

// TestReportParSigsBuilderPreferences verifies that builder request auths with differing message
// roots aren't reported as inconsistent: a proposer authorizes each builder with its own auth, and
// which builder's auth is kept per peer depends on the order the events arrived in.
func TestReportParSigsBuilderPreferences(t *testing.T) {
	duty := core.NewBuilderPreferencesDuty(123)

	inconsistentVal := func() float64 {
		return promtestutil.ToFloat64(inconsistentCounter.WithLabelValues(duty.Type.String()))
	}

	before := inconsistentVal()

	// Shares 1 and 2 are kept with builder A's auth, share 3 with builder B's.
	reportParSigs(context.Background(), duty, parsigsByMsg{"pk": {rootFrom(0x0a): syncSigs(1, 2), rootFrom(0x0b): syncSigs(3)}})

	require.InDelta(t, before, inconsistentVal(), 0)
}

// TestReportParSigsSyncSubcommittees verifies that a validator's sync contributions and selection proofs
// for different subcommittees aren't warned about as inconsistent, since their message roots differ.
func TestReportParSigsSyncSubcommittees(t *testing.T) {
	for _, duty := range []core.Duty{core.NewSyncContributionDuty(123), core.NewPrepareSyncContributionDuty(123)} {
		t.Run(duty.Type.String(), func(t *testing.T) {
			var buf zaptest.Buffer
			log.InitConsoleForT(t, &buf)

			reportParSigs(context.Background(), duty, parsigsByMsg{"pk": {rootFrom(0x0a): syncSigs(1, 2), rootFrom(0x0b): syncSigs(3)}})

			require.Contains(t, buf.String(), "Inconsistent sync committee partial signed data")
			require.NotContains(t, buf.String(), "Inconsistent partial signed data")
		})
	}
}

func TestBuilderAuthReporter(t *testing.T) {
	const (
		builderA = "builder-a.example.com"
		builderB = "builder-b.example.com"
		builderC = "builder-c.example.com"
		removed  = "removed.example.com"
	)

	// This node has builders A, B and C configured.
	peers := []p2p.Peer{{Index: 0, Name: "peer1"}, {Index: 1, Name: "peer2"}, {Index: 2, Name: "peer3"}}
	hosts := []string{builderA, builderB, builderC}
	reporter := newBuilderAuthReporter(peers, func() []string { return hosts })

	duty := core.NewBuilderPreferencesDuty(1)
	pubkey := testutil.RandomCorePubKey(t)

	authEvent := func(step step, shareIdx int, host string) event {
		parSig := core.NewPartialSignedBuilderRequestAuth(&gloas.SignedBuilderRequestAuth{
			Message: &gloas.BuilderRequestAuth{Data: []byte(host), Slot: 1},
		}, shareIdx)

		return event{duty: duty, step: step, pubkey: pubkey, parSig: &parSig}
	}

	count := func(peer, builder string) float64 {
		return promtestutil.ToFloat64(builderRequestAuths.WithLabelValues(peer, builder))
	}

	before := make(map[string]float64)

	for _, peer := range []string{"peer1", "peer2", "peer3"} {
		for _, builder := range []string{builderA, builderB, builderC, builderUnknown} {
			before[peer+builder] = count(peer, builder)
		}
	}

	// A report initialises the counter of each peer and configured builder, so a peer that never signs for a
	// builder shows 0 rather than no series.
	series := func() int { return promtestutil.CollectAndCount(builderRequestAuths) }

	reporter(duty, nil)
	require.GreaterOrEqual(t, series(), len(peers)*len(hosts))
	require.InDelta(t, before["peer3"+builderC], count("peer3", builderC), 0)

	reporter(duty, []event{
		// Peer 1's validator client signs for all three builders.
		authEvent(parSigDBInternal, 1, builderA),
		authEvent(parSigDBInternal, 1, builderB),
		authEvent(parSigDBInternal, 1, builderC),
		// Peer 2's validator client doesn't know builder C. A repeated auth is counted once.
		authEvent(parSigDBExternal, 2, builderA),
		authEvent(parSigDBExternal, 2, builderA),
		authEvent(parSigDBExternal, 2, builderB),
		// Peer 3's validator client signs for A and C, and still for a removed builder. Only
		// stored auths are counted.
		authEvent(parSigEx, 3, builderB),
		authEvent(parSigDBExternal, 3, builderA),
		authEvent(parSigDBExternal, 3, builderC),
		authEvent(parSigDBExternal, 3, removed),
	})

	expected := map[string]float64{
		"peer1" + builderA: 1, "peer1" + builderB: 1, "peer1" + builderC: 1,
		"peer2" + builderA: 1, "peer2" + builderB: 1,
		"peer3" + builderA: 1, "peer3" + builderC: 1, "peer3" + builderUnknown: 1,
	}

	for _, peer := range []string{"peer1", "peer2", "peer3"} {
		for _, builder := range []string{builderA, builderB, builderC, builderUnknown} {
			require.InDelta(t, before[peer+builder]+expected[peer+builder], count(peer, builder), 0, "%s %s", peer, builder)
		}
	}

	// Other duties are ignored.
	reporter(core.NewProposerDuty(1), []event{authEvent(parSigDBInternal, 1, builderA)})
	require.InDelta(t, before["peer1"+builderA]+1, count("peer1", builderA), 0)

	// The hosts are read at report time: after a reload dropping builder C, its auths are unknown.
	hosts = []string{builderA, builderB}
	unknownBefore := count("peer1", builderUnknown)

	reporter(duty, []event{authEvent(parSigDBInternal, 1, builderC)})
	require.InDelta(t, unknownBefore+1, count("peer1", builderUnknown), 0)
}

func TestTrackerDecision(t *testing.T) {
	ctx := t.Context()

	var (
		duty     = core.NewAttesterDuty(1)
		pubkey   = testutil.RandomCorePubKey(t)
		set      = core.UnsignedDataSet{pubkey: testutil.RandomCoreAttestationData(t)}
		analyser = testDeadliner{deadlineChan: make(chan core.Duty)}
		deleter  = testDeadliner{deadlineChan: make(chan core.Duty)}
		times    = core.StepTimes{Start: time.Unix(10, 0), End: time.Unix(11, 0)}
	)

	type report struct {
		duty     core.Duty
		events   int
		start    time.Time
		decision decision
		decided  bool
	}

	reports := make(chan report, 1)

	tr := New(analyser, deleter, nil, 0, zeroDutyStart)
	tr.timingReporter = func(duty core.Duty, allEvents map[core.Duty][]event, decided map[core.Duty]decision) {
		r := report{duty: duty, events: len(allEvents[duty])}
		r.decision, r.decided = decided[duty]

		if r.events > 0 {
			r.start = allEvents[duty][0].start
		}

		reports <- r
	}

	go func() {
		_ = tr.Run(ctx)
	}()

	tr.ConsensusDecided(ctx, duty, 2, 1)
	tr.ConsensusProposed(duty, set, nil, times)

	analyser.deadlineChan <- duty

	require.Equal(t, report{duty: duty, events: 1, start: times.Start, decision: decision{round: 2, firstLeader: 1}, decided: true}, <-reports)

	// The decision is deleted with the duty's events.
	deleter.deadlineChan <- duty

	analyser.deadlineChan <- duty

	require.Equal(t, report{duty: duty}, <-reports)
}

// zeroDutyStart returns no duty start times, disabling the timings anchored to them.
func zeroDutyStart(core.Duty) time.Time {
	return time.Time{}
}

// addsDeadliner records the duties added to it.
type addsDeadliner struct {
	testDeadliner

	adds chan core.Duty
}

func (d addsDeadliner) Add(duty core.Duty) core.DeadlineStatus {
	d.adds <- duty

	return core.DeadlineScheduled
}

// TestTrackerDecisionNotAnalysed ensures a decision alone schedules the duty's deletion but not its
// analysis, which would report it as failed.
func TestTrackerDecisionNotAnalysed(t *testing.T) {
	ctx := t.Context()

	var (
		duty     = core.NewAttesterDuty(31)
		analyser = addsDeadliner{deadlineChan: make(chan core.Duty), adds: make(chan core.Duty, 1)}
		deleter  = addsDeadliner{deadlineChan: make(chan core.Duty), adds: make(chan core.Duty, 1)}
	)

	tr := New(analyser, deleter, nil, 0, zeroDutyStart)

	go func() {
		_ = tr.Run(ctx)
	}()

	tr.ConsensusDecided(ctx, duty, 1, 0)
	require.Equal(t, duty, <-deleter.adds)

	// Deleting the duty syncs with the tracker having handled the decision.
	deleter.deadlineChan <- duty

	require.Empty(t, analyser.adds)
}

// TestTrackerDecisionInfoSync ensures the decisions of the priority protocol's duties, which the
// tracker doesn't track, are dropped without waiting for the tracker.
func TestTrackerDecisionInfoSync(t *testing.T) {
	analyser := testDeadliner{deadlineChan: make(chan core.Duty)}
	deleter := testDeadliner{deadlineChan: make(chan core.Duty)}
	tr := New(analyser, deleter, nil, 0, zeroDutyStart) // Not running, so sending to it would block.

	done := make(chan struct{})

	go func() {
		tr.ConsensusDecided(t.Context(), core.NewInfoSyncDuty(31), 1, 0)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.Fail(t, "info sync decision blocked on the tracker")
	}
}
