// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core

import (
	"context"
	"time"

	"github.com/obolnetwork/charon/app/log"
)

// StepTimes are the times a tracked component call started and returned.
type StepTimes struct {
	Start time.Time
	End   time.Time
}

// WithTracking wraps component input functions to support tracking of core components.
func WithTracking(tracker Tracker, inclusion InclusionChecker) WireOption {
	return func(w *wireFuncs) {
		clone := *w

		w.FetcherFetch = func(ctx context.Context, duty Duty, set DutyDefinitionSet) error {
			start := time.Now()
			err := clone.FetcherFetch(ctx, duty, set)
			tracker.FetcherFetched(duty, set, err, StepTimes{Start: start, End: time.Now()})

			return err
		}
		// TODO(corver): Should we track the new ConsensusParticipate function?
		w.ConsensusPropose = func(ctx context.Context, duty Duty, set UnsignedDataSet) error {
			start := time.Now()
			err := clone.ConsensusPropose(ctx, duty, set)
			tracker.ConsensusProposed(duty, set, err, StepTimes{Start: start, End: time.Now()})

			return err
		}
		w.DutyDBStore = func(ctx context.Context, duty Duty, set UnsignedDataSet) error {
			start := time.Now()
			err := clone.DutyDBStore(ctx, duty, set)
			tracker.DutyDBStored(duty, set, err, StepTimes{Start: start, End: time.Now()})

			return err
		}
		w.ParSigDBStoreInternal = func(ctx context.Context, duty Duty, set ParSignedDataSet) error {
			start := time.Now()
			err := clone.ParSigDBStoreInternal(ctx, duty, set)
			tracker.ParSigDBStoredInternal(duty, set, err, StepTimes{Start: start, End: time.Now()})

			return err
		}
		w.ParSigExBroadcast = func(ctx context.Context, duty Duty, set ParSignedDataSet) error {
			start := time.Now()
			err := clone.ParSigExBroadcast(ctx, duty, set)
			tracker.ParSigExBroadcasted(duty, set, err, StepTimes{Start: start, End: time.Now()})

			return err
		}
		w.ParSigDBStoreExternal = func(ctx context.Context, duty Duty, set ParSignedDataSet) error {
			start := time.Now()
			err := clone.ParSigDBStoreExternal(ctx, duty, set)
			tracker.ParSigDBStoredExternal(duty, set, err, StepTimes{Start: start, End: time.Now()})

			return err
		}
		w.SigAggAggregate = func(ctx context.Context, duty Duty, set map[PubKey][]ParSignedData) error {
			start := time.Now()
			err := clone.SigAggAggregate(ctx, duty, set)
			tracker.SigAggAggregated(duty, set, err, StepTimes{Start: start, End: time.Now()})

			return err
		}
		w.AggSigDBStore = func(ctx context.Context, duty Duty, set SignedDataSet) error {
			start := time.Now()
			err := clone.AggSigDBStore(ctx, duty, set)
			tracker.AggSigDBStored(duty, set, err, StepTimes{Start: start, End: time.Now()})

			return err
		}
		w.BroadcasterBroadcast = func(ctx context.Context, duty Duty, set SignedDataSet) error {
			// Check inclusion even if we fail to broadcast, since peers may succeed.
			if err := inclusion.Submitted(duty, set); err != nil {
				log.Error(ctx, "Internal error: Failed to submit duty to inclusion checker. This indicates a tracking bug that should be reported", err)
			}

			start := time.Now()
			err := clone.BroadcasterBroadcast(ctx, duty, set)
			tracker.BroadcasterBroadcast(duty, set, err, StepTimes{Start: start, End: time.Now()})

			if err != nil {
				return err
			}

			return nil
		}
	}
}
