// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package eth2wrap_test

import (
	"context"
	"maps"
	"math"
	"math/rand"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

const (
	farFutureEpoch   = eth2p0.Epoch(math.MaxUint64)
	maxSeedLookahead = 4
)

// cacheValidator returns a validator with the provided activation and exit epochs.
func cacheValidator(t *testing.T, index eth2p0.ValidatorIndex, activation, exit eth2p0.Epoch) *eth2v1.Validator {
	t.Helper()

	return &eth2v1.Validator{
		Index:   index,
		Balance: 32,
		Validator: &eth2p0.Validator{
			PublicKey:         testutil.RandomEth2PubKey(t),
			EffectiveBalance:  32,
			ActivationEpoch:   activation,
			ExitEpoch:         exit,
			WithdrawableEpoch: farFutureEpoch,
		},
	}
}

// cacheClock is a settable current epoch.
type cacheClock struct{ epoch atomic.Uint64 }

func (c *cacheClock) Epoch() eth2p0.Epoch { return eth2p0.Epoch(c.epoch.Load()) }

func TestValidatorCache(t *testing.T) {
	const epoch = 10

	var (
		ongoing    = cacheValidator(t, 1, 0, farFutureEpoch)
		activating = cacheValidator(t, 2, epoch+1, farFutureEpoch)
		exiting    = cacheValidator(t, 3, 0, epoch+2)
		set        = beaconmock.ValidatorSet{1: ongoing, 2: activating, 3: exiting}
		pubkeys    = []eth2p0.BLSPubKey{ongoing.Validator.PublicKey, activating.Validator.PublicKey, exiting.Validator.PublicKey}
	)

	eth2Cl, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	var queried int

	eth2Cl.ValidatorsFunc = func(_ context.Context, opts *eth2api.ValidatorsOpts) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
		queried++

		require.Equal(t, "head", opts.State)
		require.Equal(t, pubkeys, opts.PubKeys)

		return set, nil
	}

	var clock cacheClock
	clock.epoch.Store(epoch)

	valCache := eth2wrap.NewValidatorCache(eth2Cl, pubkeys, clock.Epoch, maxSeedLookahead)
	ctx := t.Context()

	statuses := func(complete eth2wrap.CompleteValidators) map[eth2p0.ValidatorIndex]eth2v1.ValidatorState {
		resp := make(map[eth2p0.ValidatorIndex]eth2v1.ValidatorState)
		for idx, val := range complete {
			resp[idx] = val.Status
		}

		return resp
	}

	// The cache is populated from the head state.
	active, complete, err := valCache.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, queried)
	require.Equal(t, eth2wrap.ActiveValidators{1: ongoing.Validator.PublicKey, 3: exiting.Validator.PublicKey}, active)
	require.Equal(t, map[eth2p0.ValidatorIndex]eth2v1.ValidatorState{
		1: eth2v1.ValidatorStateActiveOngoing,
		2: eth2v1.ValidatorStatePendingQueued,
		3: eth2v1.ValidatorStateActiveExiting,
	}, statuses(complete))

	// The cache is used.
	active, _, err = valCache.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, queried)
	require.Len(t, active, 2)

	// The next epochs are derived from the cached validators, without querying the beacon node.
	clock.epoch.Store(epoch + 1)

	active, complete, err = valCache.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, queried)
	require.Len(t, active, 3)
	require.Equal(t, eth2v1.ValidatorStateActiveOngoing, complete[2].Status)

	clock.epoch.Store(epoch + 2)

	active, complete, err = valCache.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, queried)
	require.Equal(t, eth2wrap.ActiveValidators{1: ongoing.Validator.PublicKey, 2: activating.Validator.PublicKey}, active)
	require.Equal(t, eth2v1.ValidatorStateExitedUnslashed, complete[3].Status)

	// The validators fetched from the head state hold for three more epochs.
	clock.epoch.Store(epoch + 3)

	_, _, err = valCache.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, queried)

	clock.epoch.Store(epoch + 4)

	_, _, err = valCache.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, queried)
}

func TestValidatorCacheStatuses(t *testing.T) {
	const epoch = 10

	validator := func(index eth2p0.ValidatorIndex, mutate func(*eth2v1.Validator)) *eth2v1.Validator {
		val := cacheValidator(t, index, 0, farFutureEpoch)
		mutate(val)

		return val
	}

	set := beaconmock.ValidatorSet{
		1: validator(1, func(val *eth2v1.Validator) {
			val.Validator.ActivationEligibilityEpoch = farFutureEpoch
			val.Validator.ActivationEpoch = farFutureEpoch
		}),
		2: validator(2, func(val *eth2v1.Validator) { val.Validator.ActivationEpoch = epoch + 1 }),
		3: validator(3, func(*eth2v1.Validator) {}),
		4: validator(4, func(val *eth2v1.Validator) { val.Validator.ExitEpoch = epoch + 1 }),
		5: validator(5, func(val *eth2v1.Validator) {
			val.Validator.ExitEpoch = epoch + 1
			val.Validator.Slashed = true
		}),
		6: validator(6, func(val *eth2v1.Validator) { val.Validator.ExitEpoch = epoch }),
		7: validator(7, func(val *eth2v1.Validator) {
			val.Validator.ExitEpoch = epoch
			val.Validator.Slashed = true
		}),
		8: validator(8, func(val *eth2v1.Validator) {
			val.Validator.ExitEpoch = epoch - 1
			val.Validator.WithdrawableEpoch = epoch
		}),
		9: validator(9, func(val *eth2v1.Validator) {
			val.Validator.ExitEpoch = epoch - 1
			val.Validator.WithdrawableEpoch = epoch
			val.Balance = 0
		}),
	}

	eth2Cl, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	eth2Cl.ValidatorsFunc = func(context.Context, *eth2api.ValidatorsOpts) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
		return set, nil
	}

	var clock cacheClock
	clock.epoch.Store(epoch)

	active, complete, err := eth2wrap.NewValidatorCache(eth2Cl, nil, clock.Epoch, maxSeedLookahead).Get(t.Context())
	require.NoError(t, err)

	statuses := make(map[eth2p0.ValidatorIndex]eth2v1.ValidatorState)
	for idx, val := range complete {
		statuses[idx] = val.Status
	}

	require.Equal(t, map[eth2p0.ValidatorIndex]eth2v1.ValidatorState{
		1: eth2v1.ValidatorStatePendingInitialized,
		2: eth2v1.ValidatorStatePendingQueued,
		3: eth2v1.ValidatorStateActiveOngoing,
		4: eth2v1.ValidatorStateActiveExiting,
		5: eth2v1.ValidatorStateActiveSlashed,
		6: eth2v1.ValidatorStateExitedUnslashed,
		7: eth2v1.ValidatorStateExitedSlashed,
		8: eth2v1.ValidatorStateWithdrawalPossible,
		9: eth2v1.ValidatorStateWithdrawalDone,
	}, statuses)
	require.ElementsMatch(t, []eth2p0.ValidatorIndex{3, 4, 5}, active.Indices())
}

func TestValidatorCacheConcurrentGet(t *testing.T) {
	eth2Cl, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	var (
		queried atomic.Int64
		release = make(chan struct{})
	)

	eth2Cl.ValidatorsFunc = func(context.Context, *eth2api.ValidatorsOpts) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
		queried.Add(1)
		<-release

		return beaconmock.ValidatorSet{1: cacheValidator(t, 1, 0, farFutureEpoch)}, nil
	}

	var clock cacheClock

	valCache := eth2wrap.NewValidatorCache(eth2Cl, nil, clock.Epoch, maxSeedLookahead)

	// Concurrent readers of an empty cache wait for a single fetch.
	const readers = 8

	done := make(chan error, readers)

	for range readers {
		go func() {
			active, _, err := valCache.Get(t.Context())
			if err == nil && len(active) != 1 {
				err = errors.New("unexpected active validators")
			}

			done <- err
		}()
	}

	require.Eventually(t, func() bool { return queried.Load() == 1 }, time.Second, time.Millisecond)
	close(release)

	for range readers {
		require.NoError(t, <-done)
	}

	require.EqualValues(t, 1, queried.Load())
}

func TestValidatorCacheRefresh(t *testing.T) {
	const epoch = 10

	newCache := func(t *testing.T, validatorsFunc func() (beaconmock.ValidatorSet, error)) (*eth2wrap.ValidatorCache, *cacheClock) {
		t.Helper()

		eth2Cl, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		eth2Cl.ValidatorsFunc = func(_ context.Context, opts *eth2api.ValidatorsOpts) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
			require.Equal(t, "head", opts.State)

			return validatorsFunc()
		}

		var clock cacheClock
		clock.epoch.Store(epoch)

		return eth2wrap.NewValidatorCache(eth2Cl, nil, clock.Epoch, maxSeedLookahead), &clock
	}

	t.Run("successful fetch", func(t *testing.T) {
		activating := cacheValidator(t, 0, epoch+3, farFutureEpoch)
		ongoing := cacheValidator(t, 1, 0, farFutureEpoch)

		var queried int

		valCache, clock := newCache(t, func() (beaconmock.ValidatorSet, error) {
			queried++

			return beaconmock.ValidatorSet{0: activating, 1: ongoing}, nil
		})

		require.NoError(t, valCache.Refresh(t.Context()))

		active, complete, err := valCache.Get(t.Context())
		require.NoError(t, err)
		require.Equal(t, eth2wrap.ActiveValidators{1: ongoing.Validator.PublicKey}, active)
		require.Len(t, complete, 2)

		// The head state may be an epoch behind, so its validators hold for three more epochs.
		clock.epoch.Store(epoch + 3)

		active, _, err = valCache.Get(t.Context())
		require.NoError(t, err)
		require.Len(t, active, 2)
		require.Equal(t, 1, queried)

		clock.epoch.Store(epoch + 4)

		_, _, err = valCache.Get(t.Context())
		require.NoError(t, err)
		require.Equal(t, 2, queried)
	})

	t.Run("failed fetch keeps validators", func(t *testing.T) {
		fail := false

		valCache, _ := newCache(t, func() (beaconmock.ValidatorSet, error) {
			if fail {
				return nil, errors.New("beacon node down")
			}

			return beaconmock.ValidatorSet{1: cacheValidator(t, 1, 0, farFutureEpoch)}, nil
		})

		require.NoError(t, valCache.Refresh(t.Context()))

		fail = true

		require.ErrorContains(t, valCache.Refresh(t.Context()), "beacon node down")

		active, _, err := valCache.Get(t.Context())
		require.NoError(t, err)
		require.Len(t, active, 1)
	})

	t.Run("readers not blocked by fetch", func(t *testing.T) {
		var (
			fetching = make(chan struct{})
			release  = make(chan struct{})
			block    atomic.Bool
		)

		valCache, _ := newCache(t, func() (beaconmock.ValidatorSet, error) {
			if block.Load() {
				close(fetching)
				<-release
			}

			return beaconmock.ValidatorSet{1: cacheValidator(t, 1, 0, farFutureEpoch)}, nil
		})

		_, _, err := valCache.Get(t.Context())
		require.NoError(t, err)

		block.Store(true)

		done := make(chan error, 1)
		go func() {
			done <- valCache.Refresh(t.Context())
		}()

		<-fetching

		// The cached validators are served while the beacon node is being queried.
		active, _, err := valCache.Get(t.Context())
		require.NoError(t, err)
		require.Len(t, active, 1)

		close(release)
		require.NoError(t, <-done)
	})

	t.Run("nil validator", func(t *testing.T) {
		valCache, _ := newCache(t, func() (beaconmock.ValidatorSet, error) {
			return beaconmock.ValidatorSet{1: {Index: 1}}, nil
		})

		require.ErrorContains(t, valCache.Refresh(t.Context()), "validator data is nil")
	})
}

func TestValidatorCacheReorg(t *testing.T) {
	const epoch = 10

	// newCache returns a cache refreshed in the epoch, so holding for the three epochs after it.
	newCache := func(t *testing.T) (*eth2wrap.ValidatorCache, *cacheClock, *int) {
		t.Helper()

		eth2Cl, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		var queried int

		eth2Cl.ValidatorsFunc = func(context.Context, *eth2api.ValidatorsOpts) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
			queried++

			return beaconmock.ValidatorSet{1: cacheValidator(t, 1, 0, farFutureEpoch)}, nil
		}

		var clock cacheClock
		clock.epoch.Store(epoch)

		valCache := eth2wrap.NewValidatorCache(eth2Cl, nil, clock.Epoch, maxSeedLookahead)
		require.NoError(t, valCache.Refresh(t.Context()))
		require.Equal(t, 1, queried)

		return valCache, &clock, &queried
	}

	// requireQueried requires the count of beacon node queries after getting the validators in the epoch.
	requireQueried := func(t *testing.T, valCache *eth2wrap.ValidatorCache, clock *cacheClock, queried *int, getEpoch uint64, expect int) {
		t.Helper()

		clock.epoch.Store(getEpoch)

		_, _, err := valCache.Get(t.Context())
		require.NoError(t, err)
		require.Equal(t, expect, *queried)
	}

	t.Run("within epoch", func(t *testing.T) {
		valCache, clock, queried := newCache(t)

		valCache.InvalidateCache(t.Context(), epoch)

		requireQueried(t, valCache, clock, queried, epoch+3, 1)
	})

	t.Run("through epoch boundaries", func(t *testing.T) {
		valCache, clock, queried := newCache(t)

		// The assignments of the epoch boundaries reorged through may differ on the new chain,
		// those of the earliest take effect four epochs after the epoch reorged back to.
		valCache.InvalidateCache(t.Context(), epoch-2)

		requireQueried(t, valCache, clock, queried, epoch+2, 1)
		requireQueried(t, valCache, clock, queried, epoch+3, 2)
	})

	t.Run("refresh restores", func(t *testing.T) {
		valCache, clock, queried := newCache(t)

		valCache.InvalidateCache(t.Context(), epoch-2)

		// The validators fetched after the reorg hold for the three epochs after the refresh again.
		require.NoError(t, valCache.Refresh(t.Context()))

		requireQueried(t, valCache, clock, queried, epoch+3, 2)
		requireQueried(t, valCache, clock, queried, epoch+4, 3)
	})

	t.Run("deep", func(t *testing.T) {
		valCache, clock, queried := newCache(t)

		// The validators of the current epoch can't be told from the cached ones anymore.
		valCache.InvalidateCache(t.Context(), epoch-5)

		requireQueried(t, valCache, clock, queried, epoch, 2)
	})
}

func TestDutiesCache(t *testing.T) {
	NValidators := 64
	// Create a set of validators
	valSet := testutil.RandomValidatorSet(t, NValidators)

	proposerDutiesCalled := false

	// Create a mock client.
	eth2Cl, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(valSet))
	require.NoError(t, err)

	eth2Cl.ProposerDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
		resp := []*eth2v1.ProposerDuty{}

		for idx, vidx := range vidxs {
			validator := *valSet[vidxs[rand.Intn(NValidators)]]
			resp = append(resp, &eth2v1.ProposerDuty{
				PubKey:         validator.Validator.PublicKey,
				ValidatorIndex: vidx,
				Slot:           eth2p0.Slot(idx),
			})
		}

		proposerDutiesCalled = true

		return resp, nil
	}

	// Create a cache.
	valCache := newDutiesCache(t, eth2Cl, slices.Collect(maps.Keys(valSet)))
	ctx := t.Context()

	// First call should populate the cache
	_, err = valCache.ProposerDutiesCache(ctx, 0, slices.Collect(maps.Keys(valSet)))
	require.NoError(t, err)
	require.True(t, proposerDutiesCalled)

	// Second call should use the cache
	proposerDutiesCalled = false
	_, err = valCache.ProposerDutiesCache(ctx, 0, slices.Collect(maps.Keys(valSet)))
	require.NoError(t, err)
	require.False(t, proposerDutiesCalled)

	// Trim cache
	valCache.Trim(7)

	// Third call should populate the cache
	_, err = valCache.ProposerDutiesCache(ctx, 0, slices.Collect(maps.Keys(valSet)))
	require.NoError(t, err)
	require.True(t, proposerDutiesCalled)
}

// cacheAdapter captures the per-duty-type differences needed to exercise DutiesCache
// under the shared scenario runners below. installBN wires the mock's duty endpoint to
// record every call's indices and return one duty per requested index; callCache
// invokes the matching cache method and returns the number of duties in the response.
type cacheAdapter struct {
	installBN func(m *beaconmock.Mock, record func([]eth2p0.ValidatorIndex), valSet beaconmock.ValidatorSet)
	callCache func(c *eth2wrap.DutiesCache, ctx context.Context, vidxs []eth2p0.ValidatorIndex) (int, error)
}

func proposerCacheAdapter() cacheAdapter {
	return cacheAdapter{
		installBN: func(m *beaconmock.Mock, record func([]eth2p0.ValidatorIndex), valSet beaconmock.ValidatorSet) {
			m.ProposerDutiesFunc = func(_ context.Context, _ eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
				record(vidxs)

				resp := make([]*eth2v1.ProposerDuty, 0, len(vidxs))
				for _, vidx := range vidxs {
					val, ok := valSet[vidx]
					if !ok {
						continue
					}

					resp = append(resp, &eth2v1.ProposerDuty{
						PubKey:         val.Validator.PublicKey,
						ValidatorIndex: vidx,
					})
				}

				return resp, nil
			}
		},
		callCache: func(c *eth2wrap.DutiesCache, ctx context.Context, vidxs []eth2p0.ValidatorIndex) (int, error) {
			r, err := c.ProposerDutiesCache(ctx, 0, vidxs)
			return len(r.Duties), err
		},
	}
}

func proposerV2CacheAdapter() cacheAdapter {
	return cacheAdapter{
		installBN: func(m *beaconmock.Mock, record func([]eth2p0.ValidatorIndex), valSet beaconmock.ValidatorSet) {
			m.ProposerDutiesV2Func = func(_ context.Context, _ eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
				record(vidxs)

				resp := make([]*eth2v1.ProposerDuty, 0, len(vidxs))
				for _, vidx := range vidxs {
					val, ok := valSet[vidx]
					if !ok {
						continue
					}

					resp = append(resp, &eth2v1.ProposerDuty{
						PubKey:         val.Validator.PublicKey,
						ValidatorIndex: vidx,
					})
				}

				return resp, nil
			}
		},
		callCache: func(c *eth2wrap.DutiesCache, ctx context.Context, vidxs []eth2p0.ValidatorIndex) (int, error) {
			r, err := c.ProposerDutiesV2Cache(ctx, 0, vidxs)
			return len(r.Duties), err
		},
	}
}

func attesterCacheAdapter() cacheAdapter {
	return cacheAdapter{
		installBN: func(m *beaconmock.Mock, record func([]eth2p0.ValidatorIndex), valSet beaconmock.ValidatorSet) {
			m.AttesterDutiesFunc = func(_ context.Context, _ eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) ([]*eth2v1.AttesterDuty, error) {
				record(vidxs)

				resp := make([]*eth2v1.AttesterDuty, 0, len(vidxs))
				for _, vidx := range vidxs {
					val, ok := valSet[vidx]
					if !ok {
						continue
					}

					resp = append(resp, &eth2v1.AttesterDuty{
						PubKey:         val.Validator.PublicKey,
						ValidatorIndex: vidx,
					})
				}

				return resp, nil
			}
		},
		callCache: func(c *eth2wrap.DutiesCache, ctx context.Context, vidxs []eth2p0.ValidatorIndex) (int, error) {
			r, err := c.AttesterDutiesCache(ctx, 0, vidxs)
			return len(r.Duties), err
		},
	}
}

func syncCommitteeCacheAdapter() cacheAdapter {
	return cacheAdapter{
		installBN: func(m *beaconmock.Mock, record func([]eth2p0.ValidatorIndex), valSet beaconmock.ValidatorSet) {
			m.SyncCommitteeDutiesFunc = func(_ context.Context, _ eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) ([]*eth2v1.SyncCommitteeDuty, error) {
				record(vidxs)

				resp := make([]*eth2v1.SyncCommitteeDuty, 0, len(vidxs))
				for _, vidx := range vidxs {
					val, ok := valSet[vidx]
					if !ok {
						continue
					}

					resp = append(resp, &eth2v1.SyncCommitteeDuty{
						PubKey:         val.Validator.PublicKey,
						ValidatorIndex: vidx,
					})
				}

				return resp, nil
			}
		},
		callCache: func(c *eth2wrap.DutiesCache, ctx context.Context, vidxs []eth2p0.ValidatorIndex) (int, error) {
			r, err := c.SyncCommDutiesCache(ctx, 0, vidxs)
			return len(r.Duties), err
		},
	}
}

// cacheHarnessValidators is the validator-set size used by every scenario runner; kept
// as a shared constant so assertions can reference it without plumbing it through.
const cacheHarnessValidators = 8

// newCacheHarness builds a DutiesCache wired to a beaconmock whose duty endpoint (as
// installed by the adapter) records every call. It returns the cache, the sorted list
// of all validator indices, and a pointer to the growing slice of recorded BN calls.
func newCacheHarness(t *testing.T, a cacheAdapter) (*eth2wrap.DutiesCache, []eth2p0.ValidatorIndex, *[][]eth2p0.ValidatorIndex) {
	t.Helper()

	valSet := testutil.RandomValidatorSet(t, cacheHarnessValidators)
	allIdxs := slices.Collect(maps.Keys(valSet))
	slices.Sort(allIdxs)

	eth2Cl, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(valSet))
	require.NoError(t, err)

	var bnCalls [][]eth2p0.ValidatorIndex

	a.installBN(&eth2Cl, func(vidxs []eth2p0.ValidatorIndex) {
		bnCalls = append(bnCalls, slices.Clone(vidxs))
	}, valSet)

	return newDutiesCache(t, eth2Cl, allIdxs), allIdxs, &bnCalls
}

func sortedIdxs(idxs []eth2p0.ValidatorIndex) []eth2p0.ValidatorIndex {
	out := slices.Clone(idxs)
	slices.Sort(out)

	return out
}

// runAllThenAllCached covers: cache empty -> request all validators causes a single BN
// fetch; a second request for all validators is fully served from the cache.
func runAllThenAllCached(t *testing.T, a cacheAdapter) {
	t.Helper()

	cache, allIdxs, bnCalls := newCacheHarness(t, a)
	ctx := t.Context()

	// Call 1: all validators -> cache miss, BN fetch for all.
	count, err := a.callCache(cache, ctx, slices.Clone(allIdxs))
	require.NoError(t, err)
	require.Equal(t, cacheHarnessValidators, count)
	require.Len(t, *bnCalls, 1)
	require.Equal(t, allIdxs, sortedIdxs((*bnCalls)[0]))

	// Call 2: all validators -> fully served from cache, no BN call.
	count, err = a.callCache(cache, ctx, slices.Clone(allIdxs))
	require.NoError(t, err)
	require.Equal(t, cacheHarnessValidators, count)
	require.Len(t, *bnCalls, 1, "cache should serve without hitting the beacon node")
}

// runSingleThenAllThenCached covers: cache empty -> request one validator X causes a BN
// fetch for [X]; a follow-up request for all validators causes a BN fetch for
// all-except-X; a subsequent request for a now-cached validator Y is served entirely
// from the cache.
func runSingleThenAllThenCached(t *testing.T, a cacheAdapter) {
	t.Helper()

	cache, allIdxs, bnCalls := newCacheHarness(t, a)
	ctx := t.Context()

	x := allIdxs[0]
	y := allIdxs[1]

	// Call 1: validator X only -> BN fetch [X].
	count, err := a.callCache(cache, ctx, []eth2p0.ValidatorIndex{x})
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Len(t, *bnCalls, 1)
	require.Equal(t, []eth2p0.ValidatorIndex{x}, (*bnCalls)[0])

	// Call 2: all validators -> BN fetch for all-except-X; X is served from cache.
	count, err = a.callCache(cache, ctx, slices.Clone(allIdxs))
	require.NoError(t, err)
	require.Equal(t, cacheHarnessValidators, count)
	require.Len(t, *bnCalls, 2)

	expectedSecondCall := slices.DeleteFunc(slices.Clone(allIdxs), func(i eth2p0.ValidatorIndex) bool {
		return i == x
	})
	require.Equal(t, expectedSecondCall, sortedIdxs((*bnCalls)[1]))

	// Call 3: validator Y only -> fully served from cache, no BN call.
	count, err = a.callCache(cache, ctx, []eth2p0.ValidatorIndex{y})
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Len(t, *bnCalls, 2, "Y was populated by the all-validators call; no BN call expected")
}

// runSingleThenSingleThenAll covers: cache empty -> request one validator X causes a BN
// fetch for [X]; a request for a different validator Y (not yet cached) causes a BN
// fetch for [Y]; a subsequent request for all validators causes a BN fetch for
// all-except-{X,Y} while X and Y are served from the cache.
func runSingleThenSingleThenAll(t *testing.T, a cacheAdapter) {
	t.Helper()

	cache, allIdxs, bnCalls := newCacheHarness(t, a)
	ctx := t.Context()

	x := allIdxs[0]
	y := allIdxs[1]

	// Call 1: validator X -> BN fetch [X].
	count, err := a.callCache(cache, ctx, []eth2p0.ValidatorIndex{x})
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Len(t, *bnCalls, 1)
	require.Equal(t, []eth2p0.ValidatorIndex{x}, (*bnCalls)[0])

	// Call 2: validator Y (not yet cached) -> BN fetch [Y].
	count, err = a.callCache(cache, ctx, []eth2p0.ValidatorIndex{y})
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Len(t, *bnCalls, 2)
	require.Equal(t, []eth2p0.ValidatorIndex{y}, (*bnCalls)[1])

	// Call 3: all validators -> BN fetch for all-except-{X,Y}; X and Y come from cache.
	count, err = a.callCache(cache, ctx, slices.Clone(allIdxs))
	require.NoError(t, err)
	require.Equal(t, cacheHarnessValidators, count)
	require.Len(t, *bnCalls, 3)

	expectedThirdCall := slices.DeleteFunc(slices.Clone(allIdxs), func(i eth2p0.ValidatorIndex) bool {
		return i == x || i == y
	})
	require.Equal(t, expectedThirdCall, sortedIdxs((*bnCalls)[2]))
}

// runCallerSliceNotMutated covers the regression that used to make the cache mutate the
// caller's vidxs via slices.DeleteFunc. Exercises both the non-empty vidxs path and the
// len(vidxs)==0 "all active" path, across a cold miss and a subsequent call that needs to
// fetch missing indices (so requestVidxs is narrowed internally).
func runCallerSliceNotMutated(t *testing.T, a cacheAdapter) {
	t.Helper()

	cache, allIdxs, _ := newCacheHarness(t, a)
	ctx := t.Context()

	// Non-empty vidxs path: pre-seed the cache with one index, then request a subset
	// that overlaps (forces the internal "narrow to missing" branch).
	_, err := a.callCache(cache, ctx, []eth2p0.ValidatorIndex{allIdxs[0]})
	require.NoError(t, err)

	subset := []eth2p0.ValidatorIndex{allIdxs[0], allIdxs[1], allIdxs[2]}
	original := slices.Clone(subset)
	_, err = a.callCache(cache, ctx, subset)
	require.NoError(t, err)
	require.Equal(t, original, subset, "caller's vidxs must not be mutated")

	// Empty vidxs path: the cache expands to allActive internally. Pass nil and an empty
	// slice (both are valid "all validators" inputs) and assert they are unchanged.
	var nilVidxs []eth2p0.ValidatorIndex

	_, err = a.callCache(cache, ctx, nilVidxs)
	require.NoError(t, err)
	require.Nil(t, nilVidxs, "nil vidxs must remain nil")

	emptyVidxs := []eth2p0.ValidatorIndex{}
	_, err = a.callCache(cache, ctx, emptyVidxs)
	require.NoError(t, err)
	require.Empty(t, emptyVidxs, "empty vidxs must remain empty")
}

func TestProposerDutiesCache_AllValidators(t *testing.T) {
	runAllThenAllCached(t, proposerCacheAdapter())
}

func TestProposerDutiesCache_SingleThenAllThenCached(t *testing.T) {
	runSingleThenAllThenCached(t, proposerCacheAdapter())
}

func TestProposerDutiesCache_SingleThenSingleThenAll(t *testing.T) {
	runSingleThenSingleThenAll(t, proposerCacheAdapter())
}

func TestProposerDutiesV2Cache_AllValidators(t *testing.T) {
	runAllThenAllCached(t, proposerV2CacheAdapter())
}

func TestProposerDutiesV2Cache_SingleThenAllThenCached(t *testing.T) {
	runSingleThenAllThenCached(t, proposerV2CacheAdapter())
}

func TestProposerDutiesV2Cache_SingleThenSingleThenAll(t *testing.T) {
	runSingleThenSingleThenAll(t, proposerV2CacheAdapter())
}

// TestProposerDutiesV2Cache_IndependentOfV1 asserts that populating the v1 proposer duties
// cache does not serve v2 requests (and vice versa): the two endpoints return different
// dependent_root metadata, so sharing entries would poison the v2 response.
func TestProposerDutiesV2Cache_IndependentOfV1(t *testing.T) {
	v1 := proposerCacheAdapter()
	v2 := proposerV2CacheAdapter()

	valSet := testutil.RandomValidatorSet(t, cacheHarnessValidators)
	allIdxs := slices.Collect(maps.Keys(valSet))
	slices.Sort(allIdxs)

	eth2Cl, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(valSet))
	require.NoError(t, err)

	var v1Calls, v2Calls [][]eth2p0.ValidatorIndex

	v1.installBN(&eth2Cl, func(vidxs []eth2p0.ValidatorIndex) {
		v1Calls = append(v1Calls, slices.Clone(vidxs))
	}, valSet)
	v2.installBN(&eth2Cl, func(vidxs []eth2p0.ValidatorIndex) {
		v2Calls = append(v2Calls, slices.Clone(vidxs))
	}, valSet)

	cache := newDutiesCache(t, eth2Cl, allIdxs)
	ctx := t.Context()

	// Populate the v1 cache with all validators.
	count, err := v1.callCache(cache, ctx, slices.Clone(allIdxs))
	require.NoError(t, err)
	require.Equal(t, cacheHarnessValidators, count)
	require.Len(t, v1Calls, 1)

	// A v2 request must hit the v2 endpoint, not be served from the v1 cache.
	count, err = v2.callCache(cache, ctx, slices.Clone(allIdxs))
	require.NoError(t, err)
	require.Equal(t, cacheHarnessValidators, count)
	require.Len(t, v2Calls, 1, "v2 cache must fetch from the v2 endpoint, not reuse v1 entries")

	// Both caches now serve without further BN calls.
	_, err = v1.callCache(cache, ctx, slices.Clone(allIdxs))
	require.NoError(t, err)
	_, err = v2.callCache(cache, ctx, slices.Clone(allIdxs))
	require.NoError(t, err)
	require.Len(t, v1Calls, 1)
	require.Len(t, v2Calls, 1)
}

func TestAttesterDutiesCache_AllValidators(t *testing.T) {
	runAllThenAllCached(t, attesterCacheAdapter())
}

func TestAttesterDutiesCache_SingleThenAllThenCached(t *testing.T) {
	runSingleThenAllThenCached(t, attesterCacheAdapter())
}

func TestAttesterDutiesCache_SingleThenSingleThenAll(t *testing.T) {
	runSingleThenSingleThenAll(t, attesterCacheAdapter())
}

func TestSyncCommDutiesCache_AllValidators(t *testing.T) {
	runAllThenAllCached(t, syncCommitteeCacheAdapter())
}

func TestSyncCommDutiesCache_SingleThenAllThenCached(t *testing.T) {
	runSingleThenAllThenCached(t, syncCommitteeCacheAdapter())
}

func TestSyncCommDutiesCache_SingleThenSingleThenAll(t *testing.T) {
	runSingleThenSingleThenAll(t, syncCommitteeCacheAdapter())
}

func TestProposerDutiesCache_CallerSliceNotMutated(t *testing.T) {
	runCallerSliceNotMutated(t, proposerCacheAdapter())
}

func TestProposerDutiesV2Cache_CallerSliceNotMutated(t *testing.T) {
	runCallerSliceNotMutated(t, proposerV2CacheAdapter())
}

func TestAttesterDutiesCache_CallerSliceNotMutated(t *testing.T) {
	runCallerSliceNotMutated(t, attesterCacheAdapter())
}

func TestSyncCommDutiesCache_CallerSliceNotMutated(t *testing.T) {
	runCallerSliceNotMutated(t, syncCommitteeCacheAdapter())
}

// rootedAttesterClient is a beaconmock whose attester duties carry a configurable dependent root.
type rootedAttesterClient struct {
	beaconmock.Mock

	root eth2p0.Root
}

func (c rootedAttesterClient) AttesterDuties(_ context.Context, opts *eth2api.AttesterDutiesOpts) (*eth2api.Response[[]*eth2v1.AttesterDuty], error) {
	duties := make([]*eth2v1.AttesterDuty, 0, len(opts.Indices))
	for _, vidx := range opts.Indices {
		duties = append(duties, &eth2v1.AttesterDuty{ValidatorIndex: vidx})
	}

	return &eth2api.Response[[]*eth2v1.AttesterDuty]{
		Data:     duties,
		Metadata: map[string]any{"dependent_root": c.root},
	}, nil
}

func TestAttesterDutiesDependentRoot(t *testing.T) {
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	idxs := []eth2p0.ValidatorIndex{1, 2}

	t.Run("cached root", func(t *testing.T) {
		cache := newDutiesCache(t, rootedAttesterClient{Mock: bmock, root: eth2p0.Root{0x01}}, idxs)

		_, err := cache.AttesterDutiesCache(t.Context(), 11, idxs)
		require.NoError(t, err)

		root, ok := cache.AttesterDutiesDependentRoot(11)
		require.True(t, ok)
		require.Equal(t, eth2p0.Root{0x01}, root)
	})

	t.Run("uncached epoch", func(t *testing.T) {
		cache := newDutiesCache(t, rootedAttesterClient{Mock: bmock, root: eth2p0.Root{0x01}}, idxs)

		_, ok := cache.AttesterDutiesDependentRoot(11)
		require.False(t, ok)
	})

	t.Run("zero root is unknown", func(t *testing.T) {
		// beaconmock returns a zero dependent root.
		cache := newDutiesCache(t, bmock, idxs)

		_, err := cache.AttesterDutiesCache(t.Context(), 11, idxs)
		require.NoError(t, err)

		_, ok := cache.AttesterDutiesDependentRoot(11)
		require.False(t, ok)
	})
}

// newDutiesCache returns a duties cache applying the client's fork schedule.
func newDutiesCache(t *testing.T, eth2Cl eth2wrap.Client, vidxs []eth2p0.ValidatorIndex) *eth2wrap.DutiesCache {
	t.Helper()

	forkSchedule, err := eth2wrap.FetchForkConfig(t.Context(), eth2Cl)
	require.NoError(t, err)

	return eth2wrap.NewDutiesCache(eth2Cl, vidxs, func() eth2wrap.ForkForkSchedule { return forkSchedule })
}

// TestProposerDutiesCache_NotCachedFromEpochBeforeGloas verifies that v1 proposer duties are cached up to two epochs
// before the gloas fork and not from the epoch before it onwards, since ones fetched ahead of their epoch hold a
// provisional dependent root which VCs sign into the first gloas epoch's proposer preferences.
func TestProposerDutiesCache_NotCachedFromEpochBeforeGloas(t *testing.T) {
	ctx := context.Background()
	valSet := beaconmock.ValidatorSetA

	eth2Cl, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(valSet),
		beaconmock.WithSpecOverride("GLOAS_FORK_VERSION", "0x07000000"),
		beaconmock.WithSpecOverride("GLOAS_FORK_EPOCH", "5"))
	require.NoError(t, err)

	var calls int

	eth2Cl.ProposerDutiesFunc = func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
		calls++

		return []*eth2v1.ProposerDuty{}, nil
	}

	cache := newDutiesCache(t, eth2Cl, slices.Collect(maps.Keys(valSet)))

	tests := []struct {
		epoch     eth2p0.Epoch
		wantCalls int
	}{
		{epoch: 3, wantCalls: 1}, // Cached.
		{epoch: 4, wantCalls: 3}, // Epoch before gloas, not cached.
		{epoch: 5, wantCalls: 5}, // Gloas, not cached.
	}

	for _, test := range tests {
		for range 2 {
			_, err := cache.ProposerDutiesCache(ctx, test.epoch, nil)
			require.NoError(t, err)
		}

		require.Equal(t, test.wantCalls, calls, "epoch %d", test.epoch)
	}
}
