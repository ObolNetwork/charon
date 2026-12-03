// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package eth2wrap

import (
	"context"
	"math"
	"slices"
	"sync"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
)

// dutiesCacheTrimThreshold is the number of epochs after which duties are trimmed from the cache.
// Ethereum is usually considered final after all validators signed twice, which is at most 3 epochs minus 1 slot.
// There is no need to keep duties older than that, as usually the validator client does not request.
const dutiesCacheTrimThreshold = 3

// ActiveValidators is a map of active validator indices to pubkeys.
type ActiveValidators map[eth2p0.ValidatorIndex]eth2p0.BLSPubKey

// CompleteValidators represents the complete response of the beacon node validators endpoint.
type CompleteValidators map[eth2p0.ValidatorIndex]*eth2v1.Validator

// Pubkeys returns a list of active validator pubkeys.
func (m ActiveValidators) Pubkeys() []eth2p0.BLSPubKey {
	var pubkeys []eth2p0.BLSPubKey
	for _, pubkey := range m {
		pubkeys = append(pubkeys, pubkey)
	}

	return pubkeys
}

// Indices returns a list of active validator indices.
func (m ActiveValidators) Indices() []eth2p0.ValidatorIndex {
	var indices []eth2p0.ValidatorIndex
	for index := range m {
		indices = append(indices, index)
	}

	return indices
}

// CachedValidatorsProvider is the interface for providing current epoch's cached active validator
// identity information.
type CachedValidatorsProvider interface {
	ActiveValidators(context.Context) (ActiveValidators, error)
	CompleteValidators(context.Context) (CompleteValidators, error)
}

// farFutureEpoch is the FAR_FUTURE_EPOCH constant.
const farFutureEpoch = eth2p0.Epoch(math.MaxUint64)

// NewValidatorCache creates a new validator cache. The currentEpoch function returns the current
// epoch per the wall clock and maxSeedLookahead is the MAX_SEED_LOOKAHEAD of the network spec.
func NewValidatorCache(eth2Cl Client, pubkeys []eth2p0.BLSPubKey, currentEpoch func() eth2p0.Epoch, maxSeedLookahead uint64) *ValidatorCache {
	return &ValidatorCache{
		eth2Cl:           eth2Cl,
		pubkeys:          pubkeys,
		currentEpoch:     currentEpoch,
		maxSeedLookahead: eth2p0.Epoch(maxSeedLookahead),
	}
}

// ValidatorCache caches the validators fetched from the beacon node and derives the active
// validators and validator statuses of the current epoch from them.
type ValidatorCache struct {
	sync.RWMutex

	eth2Cl       Client
	pubkeys      []eth2p0.BLSPubKey
	currentEpoch func() eth2p0.Epoch

	// maxSeedLookahead is the MAX_SEED_LOOKAHEAD of the network spec. Activation and exit epochs
	// are assigned at least an epoch more than it ahead, so the validators of a state in an epoch
	// tell which of them are active in each of the following maxSeedLookahead epochs.
	maxSeedLookahead eth2p0.Epoch

	// complete are the validators fetched from the beacon node, with their status as of epoch,
	// and active those of them active in it. Their activation and exit epochs tell which of them
	// are active up to and including the validThrough epoch.
	epoch        eth2p0.Epoch
	active       ActiveValidators
	complete     CompleteValidators
	validThrough eth2p0.Epoch
}

// cached returns the cached active and complete validators and true if they are derived for the epoch.
func (c *ValidatorCache) cached(epoch eth2p0.Epoch) (ActiveValidators, CompleteValidators, bool) {
	c.RLock()
	defer c.RUnlock()

	if c.complete == nil || c.epoch != epoch || epoch > c.validThrough {
		return nil, nil, false
	}

	return c.active, c.complete, true
}

// derive sets the active and complete validators of the epoch from the provided validators.
func (c *ValidatorCache) derive(vals CompleteValidators, epoch eth2p0.Epoch) {
	active := make(ActiveValidators)
	complete := make(CompleteValidators, len(vals))

	for idx, val := range vals {
		derived := *val // Copy, since earlier responses are still referenced by their callers.
		derived.Status = eth2v1.ValidatorToState(val.Validator, &derived.Balance, epoch, farFutureEpoch)
		complete[idx] = &derived

		if derived.Status.IsActive() {
			active[idx] = val.Validator.PublicKey
		}
	}

	c.epoch = epoch
	c.active = active
	c.complete = complete
}

// store caches the validators fetched from the head state in the epoch and derives those of it.
func (c *ValidatorCache) store(fetched CompleteValidators, epoch eth2p0.Epoch) error {
	for _, val := range fetched {
		if val == nil || val.Validator == nil {
			return errors.New("validator data is nil")
		}
	}

	// The head state may still be in the previous epoch.
	c.validThrough = epoch + c.maxSeedLookahead - 1

	c.derive(fetched, epoch)

	return nil
}

// Get returns the active and complete validators of the current epoch. They are derived from the
// cached validators, which are fetched from the head state if they don't cover the epoch.
func (c *ValidatorCache) Get(ctx context.Context) (ActiveValidators, CompleteValidators, error) {
	epoch := c.currentEpoch()

	active, complete, ok := c.cached(epoch)
	if ok {
		usedCacheCount.WithLabelValues("validators").Inc()
		return active, complete, nil
	}

	c.Lock()
	defer c.Unlock()

	if c.complete != nil && epoch <= c.validThrough {
		usedCacheCount.WithLabelValues("validators").Inc()

		if c.epoch != epoch {
			c.derive(c.complete, epoch)
		}

		return c.active, c.complete, nil
	}

	missedCacheCount.WithLabelValues("validators").Inc()

	fetched, err := c.fetch(ctx)
	if err != nil {
		return nil, nil, err
	}

	err = c.store(fetched, epoch)
	if err != nil {
		return nil, nil, err
	}

	return c.active, c.complete, nil
}

// Refresh fetches the validators from the head state and caches them. Cached validators are
// served while it fetches.
func (c *ValidatorCache) Refresh(ctx context.Context) error {
	missedCacheCount.WithLabelValues("validators").Inc()

	epoch := c.currentEpoch()

	fetched, err := c.fetch(ctx)
	if err != nil {
		return err
	}

	c.Lock()
	defer c.Unlock()

	return c.store(fetched, epoch)
}

// fetch returns the validators of the head state.
func (c *ValidatorCache) fetch(ctx context.Context) (CompleteValidators, error) {
	opts := &eth2api.ValidatorsOpts{
		State:   "head",
		PubKeys: c.pubkeys,
	}

	eth2Resp, err := c.eth2Cl.Validators(ctx, opts)
	if err != nil {
		return nil, err
	}

	return eth2Resp.Data, nil
}

// InvalidateCache handles a chain reorg back to the provided epoch. A reorg through an epoch
// boundary may change the activation and exit epochs assigned at it, which take effect later than
// MAX_SEED_LOOKAHEAD epochs after the provided one, so the cached validators hold until then at most.
func (c *ValidatorCache) InvalidateCache(ctx context.Context, epoch eth2p0.Epoch) {
	c.Lock()
	defer c.Unlock()

	bound := epoch + c.maxSeedLookahead
	if c.complete == nil || bound >= c.validThrough {
		return
	}

	c.validThrough = bound

	if bound < c.epoch {
		c.active, c.complete = nil, nil
	}

	log.Debug(ctx, "Reorg occurred through epoch transition, limiting validators cache",
		z.U64("reorged_back_to_epoch", uint64(epoch)), z.U64("valid_through_epoch", uint64(bound)))
	invalidatedCacheDueReorgCount.WithLabelValues("validators").Inc()
}

// ProposerDuties is a map of proposer duties per epoch.
type ProposerDuties struct {
	sync.RWMutex

	requestedIdxs map[eth2p0.Epoch][]eth2p0.ValidatorIndex
	duties        map[eth2p0.Epoch][]eth2v1.ProposerDuty
	metadata      map[eth2p0.Epoch]map[string]any
}

// ProposerDutiesForEpoch is a map of proposer duties for specific epoch.
type ProposerDutiesForEpoch struct {
	requestedIdxs []eth2p0.ValidatorIndex
	duties        []eth2v1.ProposerDuty
	metadata      map[string]any
}

// AttesterDuties is a map of attester duties per epoch.
type AttesterDuties struct {
	sync.RWMutex

	requestedIdxs map[eth2p0.Epoch][]eth2p0.ValidatorIndex
	duties        map[eth2p0.Epoch][]eth2v1.AttesterDuty
	metadata      map[eth2p0.Epoch]map[string]any
}

// AttesterDutiesForEpoch is a map of attester duties for specific epoch.
type AttesterDutiesForEpoch struct {
	requestedIdxs []eth2p0.ValidatorIndex
	duties        []eth2v1.AttesterDuty
	metadata      map[string]any
}

// SyncDuties is a map of sync committee duties per epoch.
type SyncDuties struct {
	sync.RWMutex

	requestedIdxs map[eth2p0.Epoch][]eth2p0.ValidatorIndex
	duties        map[eth2p0.Epoch][]eth2v1.SyncCommitteeDuty
	metadata      map[eth2p0.Epoch]map[string]any
}

// SyncDutiesForEpoch is a map of sync committee duties for specific epoch.
type SyncDutiesForEpoch struct {
	requestedIdxs []eth2p0.ValidatorIndex
	duties        []eth2v1.SyncCommitteeDuty
	metadata      map[string]any
}

// ValIdxs is a slice of active validator indices.
type ValIdxs struct {
	sync.RWMutex

	valIdxs []eth2p0.ValidatorIndex
}
type ProposerDutyWithMeta struct {
	Duties   []*eth2v1.ProposerDuty
	Metadata map[string]any
}

type AttesterDutyWithMeta struct {
	Duties   []*eth2v1.AttesterDuty
	Metadata map[string]any
}

type SyncDutyWithMeta struct {
	Duties   []*eth2v1.SyncCommitteeDuty
	Metadata map[string]any
}

// CachedDutiesProvider is the interface for providing current epoch's duties.
type CachedDutiesProvider interface {
	ProposerDutiesCache(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error)
	ProposerDutiesV2Cache(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error)
	AttesterDutiesCache(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (AttesterDutyWithMeta, error)
	SyncCommDutiesCache(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (SyncDutyWithMeta, error)
}

// NewDutiesCache creates a new duties cache. The fork schedule function returns the schedule charon currently applies.
func NewDutiesCache(eth2Cl Client, valIdxs []eth2p0.ValidatorIndex, forkSchedule func() ForkForkSchedule) *DutiesCache {
	return &DutiesCache{
		eth2Cl:        eth2Cl,
		forkSchedule:  forkSchedule,
		activeValIdxs: ValIdxs{valIdxs: valIdxs},

		proposerDuties: ProposerDuties{
			duties:        make(map[eth2p0.Epoch][]eth2v1.ProposerDuty),
			metadata:      make(map[eth2p0.Epoch]map[string]any),
			requestedIdxs: make(map[eth2p0.Epoch][]eth2p0.ValidatorIndex),
		},
		proposerDutiesV2: ProposerDuties{
			duties:        make(map[eth2p0.Epoch][]eth2v1.ProposerDuty),
			metadata:      make(map[eth2p0.Epoch]map[string]any),
			requestedIdxs: make(map[eth2p0.Epoch][]eth2p0.ValidatorIndex),
		},
		attesterDuties: AttesterDuties{
			duties:        make(map[eth2p0.Epoch][]eth2v1.AttesterDuty),
			metadata:      make(map[eth2p0.Epoch]map[string]any),
			requestedIdxs: make(map[eth2p0.Epoch][]eth2p0.ValidatorIndex),
		},
		syncDuties: SyncDuties{
			duties:        make(map[eth2p0.Epoch][]eth2v1.SyncCommitteeDuty),
			metadata:      make(map[eth2p0.Epoch]map[string]any),
			requestedIdxs: make(map[eth2p0.Epoch][]eth2p0.ValidatorIndex),
		},
	}
}

// DutiesCache caches active duties.
type DutiesCache struct {
	eth2Cl        Client
	forkSchedule  func() ForkForkSchedule
	activeValIdxs ValIdxs

	// proposerDuties and proposerDutiesV2 are cached separately: the endpoints return the
	// same duties but different dependent_root metadata (E-1 vs E-2 shuffling anchor).
	proposerDuties   ProposerDuties
	proposerDutiesV2 ProposerDuties
	attesterDuties   AttesterDuties
	syncDuties       SyncDuties
}

// Trim trims the cache of 3 epochs older than the current.
// This should be called on epoch boundary.
func (c *DutiesCache) Trim(epoch eth2p0.Epoch) {
	if epoch < dutiesCacheTrimThreshold {
		return
	}

	c.trimBeforeProposerDuties(epoch - dutiesCacheTrimThreshold)
	c.trimBeforeProposerDutiesV2(epoch - dutiesCacheTrimThreshold)
	c.trimBeforeAttesterDuties(epoch - dutiesCacheTrimThreshold)
	c.trimBeforeSyncDuties(epoch - dutiesCacheTrimThreshold)
}

// InvalidateCache handles chain reorg, invalidating cached duties.
// The epoch parameter indicates the epoch the chain has reorged back to.
// Meaning, we should invalidate all duties after that epoch.
func (c *DutiesCache) InvalidateCache(ctx context.Context, epoch eth2p0.Epoch) {
	invalidated := false

	ok := c.trimAfterProposerDuties(epoch)
	if ok {
		invalidated = true
	}

	ok = c.trimAfterProposerDutiesV2(epoch)
	if ok {
		invalidated = true
	}

	ok = c.trimAfterAttesterDuties(epoch)
	if ok {
		invalidated = true
	}

	ok = c.trimAfterSyncDuties(epoch)
	if ok {
		invalidated = true
	}

	if invalidated {
		log.Debug(ctx, "Reorg occurred through epoch transition, invalidating duties cache", z.U64("reorged_back_to_epoch", uint64(epoch)))
		invalidatedCacheDueReorgCount.WithLabelValues("validators").Inc()
	} else {
		log.Debug(ctx, "Reorg occurred, but it was not through epoch transition, duties cache is not invalidated", z.U64("reorged_epoch", uint64(epoch)))
	}
}

// AttesterDutiesDependentRoot returns the dependent root recorded with the epoch's cached attester duties,
// or false if the epoch is not cached or the root is unknown (zero).
func (c *DutiesCache) AttesterDutiesDependentRoot(epoch eth2p0.Epoch) (eth2p0.Root, bool) {
	c.attesterDuties.RLock()
	defer c.attesterDuties.RUnlock()

	root, ok := c.attesterDuties.metadata[epoch]["dependent_root"].(eth2p0.Root)
	if !ok || root == (eth2p0.Root{}) {
		return eth2p0.Root{}, false
	}

	return root, true
}

// UpdateActiveValIndices updates the active validator indices in the cache.
func (c *DutiesCache) UpdateActiveValIndices(vidxs []eth2p0.ValidatorIndex) {
	c.activeValIdxs.Lock()
	defer c.activeValIdxs.Unlock()

	c.activeValIdxs.valIdxs = vidxs
}

// ProposerDutiesCache returns the cached proposer duties, or fetches them if not available, populating the cache with the newly fetched ones.
func (c *DutiesCache) ProposerDutiesCache(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error) {
	cacheUsed := false

	defer func() {
		if cacheUsed {
			usedCacheCount.WithLabelValues("proposer_duties").Inc()
		} else {
			missedCacheCount.WithLabelValues("proposer_duties").Inc()
		}
	}()

	c.activeValIdxs.RLock()
	allActive := c.activeValIdxs.valIdxs
	c.activeValIdxs.RUnlock()

	// Clone so requestVidxs is an independent working copy; it is narrowed to missing indices below
	// and must never alias either the caller's slice or the shared activeValIdxs slice.
	requestVidxs := slices.Clone(vidxs)
	if len(requestVidxs) == 0 {
		requestVidxs = slices.Clone(allActive)
	}

	dutiesForEpoch, ok := c.fetchProposerDuties(epoch)
	dutiesResult := make([]*eth2v1.ProposerDuty, 0, len(vidxs))

	if ok {
		// previouslyRequested is the set of indices already queried from the beacon for this epoch.
		// A validator with no duty for the epoch is absent from dutiesForEpoch.duties but present
		// in dutiesForEpoch.requestedIdxs, so this set (not the duties list) determines cache hits.
		previouslyRequested := make(map[eth2p0.ValidatorIndex]struct{}, len(dutiesForEpoch.requestedIdxs))
		for _, idx := range dutiesForEpoch.requestedIdxs {
			previouslyRequested[idx] = struct{}{}
		}

		requestedSet := make(map[eth2p0.ValidatorIndex]struct{}, len(requestVidxs))

		var missing []eth2p0.ValidatorIndex

		for _, idx := range requestVidxs {
			requestedSet[idx] = struct{}{}

			if _, hit := previouslyRequested[idx]; !hit {
				missing = append(missing, idx)
			}
		}

		for _, d := range dutiesForEpoch.duties {
			if _, hit := requestedSet[d.ValidatorIndex]; hit {
				dutiesResult = append(dutiesResult, &d)
			}
		}

		// Fast path: every requested index has been queried previously, so the cache answer is complete.
		if len(missing) == 0 {
			cacheUsed = true
			return ProposerDutyWithMeta{Duties: dutiesResult, Metadata: dutiesForEpoch.metadata}, nil
		}

		if len(dutiesResult) > 0 {
			cacheUsed = true
		}

		requestVidxs = missing

		log.Debug(ctx, "Cached proposer duties do not contain all requested validator indices, fetching from beacon node...", z.Any("missing_validator_indices", requestVidxs), z.Any("requested_validator_indices", vidxs))
	}

	eth2Resp, err := c.eth2Cl.ProposerDuties(ctx, &eth2api.ProposerDutiesOpts{Epoch: epoch, Indices: requestVidxs})
	if err != nil {
		return ProposerDutyWithMeta{}, err
	}

	dutiesDeref := make([]eth2v1.ProposerDuty, 0, len(eth2Resp.Data))
	for _, duty := range eth2Resp.Data {
		if duty == nil {
			return ProposerDutyWithMeta{}, errors.New("proposer duty is nil")
		}

		d := *duty
		dutiesDeref = append(dutiesDeref, d)
	}

	dutiesResult = append(dutiesResult, eth2Resp.Data...)

	// The v1 dependent root is the block root preceding the epoch, so duties fetched ahead of their epoch hold a
	// provisional one, which VCs sign into the first gloas epoch's proposer preferences. Don't cache v1 duties from
	// the epoch before the fork onwards, from which VCs resolve their duties via v2.
	if c.forkSchedule().Active(Gloas, epoch+1) {
		return ProposerDutyWithMeta{Duties: dutiesResult, Metadata: eth2Resp.Metadata}, nil
	}

	_, ok = c.storeOrAmendProposerDuties(epoch, ProposerDutiesForEpoch{duties: dutiesDeref, metadata: eth2Resp.Metadata, requestedIdxs: requestVidxs})
	if !ok {
		log.Debug(ctx, "Failed to cache proposer duties - another routine already cached duties for this epoch, skipping", z.U64("epoch", uint64(epoch)))
	}

	return ProposerDutyWithMeta{Duties: dutiesResult, Metadata: eth2Resp.Metadata}, nil
}

// ProposerDutiesV2Cache returns the cached v2 proposer duties, or fetches them if not available, populating the cache with the newly fetched ones.
// It is cached separately from v1 since the v2 endpoint returns the E-2 shuffling anchor as dependent_root metadata instead of E-1.
//
//nolint:dupl // The logic is very similar between proposer, attester and sync duties, but the code is not easily reusable without adding complexity, hence the duplication.
func (c *DutiesCache) ProposerDutiesV2Cache(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (ProposerDutyWithMeta, error) {
	cacheUsed := false

	defer func() {
		if cacheUsed {
			usedCacheCount.WithLabelValues("proposer_duties_v2").Inc()
		} else {
			missedCacheCount.WithLabelValues("proposer_duties_v2").Inc()
		}
	}()

	c.activeValIdxs.RLock()
	allActive := c.activeValIdxs.valIdxs
	c.activeValIdxs.RUnlock()

	// Clone so requestVidxs is an independent working copy; it is narrowed to missing indices below
	// and must never alias either the caller's slice or the shared activeValIdxs slice.
	requestVidxs := slices.Clone(vidxs)
	if len(requestVidxs) == 0 {
		requestVidxs = slices.Clone(allActive)
	}

	dutiesForEpoch, ok := c.fetchProposerDutiesV2(epoch)
	dutiesResult := make([]*eth2v1.ProposerDuty, 0, len(vidxs))

	if ok {
		// previouslyRequested is the set of indices already queried from the beacon for this epoch.
		// A validator with no duty for the epoch is absent from dutiesForEpoch.duties but present
		// in dutiesForEpoch.requestedIdxs, so this set (not the duties list) determines cache hits.
		previouslyRequested := make(map[eth2p0.ValidatorIndex]struct{}, len(dutiesForEpoch.requestedIdxs))
		for _, idx := range dutiesForEpoch.requestedIdxs {
			previouslyRequested[idx] = struct{}{}
		}

		requestedSet := make(map[eth2p0.ValidatorIndex]struct{}, len(requestVidxs))

		var missing []eth2p0.ValidatorIndex

		for _, idx := range requestVidxs {
			requestedSet[idx] = struct{}{}

			if _, hit := previouslyRequested[idx]; !hit {
				missing = append(missing, idx)
			}
		}

		for _, d := range dutiesForEpoch.duties {
			if _, hit := requestedSet[d.ValidatorIndex]; hit {
				dutiesResult = append(dutiesResult, &d)
			}
		}

		// Fast path: every requested index has been queried previously, so the cache answer is complete.
		if len(missing) == 0 {
			cacheUsed = true
			return ProposerDutyWithMeta{Duties: dutiesResult, Metadata: dutiesForEpoch.metadata}, nil
		}

		if len(dutiesResult) > 0 {
			cacheUsed = true
		}

		requestVidxs = missing

		log.Debug(ctx, "Cached v2 proposer duties do not contain all requested validator indices, fetching from beacon node...", z.Any("missing_validator_indices", requestVidxs), z.Any("requested_validator_indices", vidxs))
	}

	eth2Resp, err := c.eth2Cl.ProposerDutiesV2(ctx, &eth2api.ProposerDutiesOpts{Epoch: epoch, Indices: requestVidxs})
	if err != nil {
		return ProposerDutyWithMeta{}, err
	}

	dutiesDeref := make([]eth2v1.ProposerDuty, 0, len(eth2Resp.Data))
	for _, duty := range eth2Resp.Data {
		if duty == nil {
			return ProposerDutyWithMeta{}, errors.New("proposer duty is nil")
		}

		d := *duty
		dutiesDeref = append(dutiesDeref, d)
	}

	_, ok = c.storeOrAmendProposerDutiesV2(epoch, ProposerDutiesForEpoch{duties: dutiesDeref, metadata: eth2Resp.Metadata, requestedIdxs: requestVidxs})
	if !ok {
		log.Debug(ctx, "Failed to cache v2 proposer duties - another routine already cached duties for this epoch, skipping", z.U64("epoch", uint64(epoch)))
	}

	dutiesResult = append(dutiesResult, eth2Resp.Data...)

	return ProposerDutyWithMeta{Duties: dutiesResult, Metadata: eth2Resp.Metadata}, nil
}

// AttesterDutiesCache returns the cached attester duties, or fetches them if not available, populating the cache with the newly fetched ones.
//
//nolint:dupl // The logic is very similar between proposer, attester and sync duties, but the code is not easily reusable without adding complexity, hence the duplication.
func (c *DutiesCache) AttesterDutiesCache(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (AttesterDutyWithMeta, error) {
	cacheUsed := false

	defer func() {
		if cacheUsed {
			usedCacheCount.WithLabelValues("attester_duties").Inc()
		} else {
			missedCacheCount.WithLabelValues("attester_duties").Inc()
		}
	}()

	c.activeValIdxs.RLock()
	allActive := c.activeValIdxs.valIdxs
	c.activeValIdxs.RUnlock()

	// Clone so requestVidxs is an independent working copy; it is narrowed to missing indices below
	// and must never alias either the caller's slice or the shared activeValIdxs slice.
	requestVidxs := slices.Clone(vidxs)
	if len(requestVidxs) == 0 {
		requestVidxs = slices.Clone(allActive)
	}

	dutiesForEpoch, ok := c.fetchAttesterDuties(epoch)
	dutiesResult := make([]*eth2v1.AttesterDuty, 0, len(vidxs))

	if ok {
		// previouslyRequested is the set of indices already queried from the beacon for this epoch.
		// A validator with no duty for the epoch is absent from dutiesForEpoch.duties but present
		// in dutiesForEpoch.requestedIdxs, so this set (not the duties list) determines cache hits.
		previouslyRequested := make(map[eth2p0.ValidatorIndex]struct{}, len(dutiesForEpoch.requestedIdxs))
		for _, idx := range dutiesForEpoch.requestedIdxs {
			previouslyRequested[idx] = struct{}{}
		}

		requestedSet := make(map[eth2p0.ValidatorIndex]struct{}, len(requestVidxs))

		var missing []eth2p0.ValidatorIndex

		for _, idx := range requestVidxs {
			requestedSet[idx] = struct{}{}

			if _, hit := previouslyRequested[idx]; !hit {
				missing = append(missing, idx)
			}
		}

		for _, d := range dutiesForEpoch.duties {
			if _, hit := requestedSet[d.ValidatorIndex]; hit {
				dutiesResult = append(dutiesResult, &d)
			}
		}

		// Fast path: every requested index has been queried previously, so the cache answer is complete.
		if len(missing) == 0 {
			cacheUsed = true
			return AttesterDutyWithMeta{Duties: dutiesResult, Metadata: dutiesForEpoch.metadata}, nil
		}

		if len(dutiesResult) > 0 {
			cacheUsed = true
		}

		requestVidxs = missing

		log.Debug(ctx, "Cached attester duties do not contain all requested validator indices, fetching from beacon node...", z.Any("missing_validator_indices", requestVidxs), z.Any("requested_validator_indices", vidxs))
	}

	eth2Resp, err := c.eth2Cl.AttesterDuties(ctx, &eth2api.AttesterDutiesOpts{Epoch: epoch, Indices: requestVidxs})
	if err != nil {
		return AttesterDutyWithMeta{}, err
	}

	dutiesDeref := make([]eth2v1.AttesterDuty, 0, len(eth2Resp.Data))
	for _, duty := range eth2Resp.Data {
		if duty == nil {
			return AttesterDutyWithMeta{}, errors.New("attester duty is nil")
		}

		d := *duty
		dutiesDeref = append(dutiesDeref, d)
	}

	_, ok = c.storeOrAmendAttesterDuties(epoch, AttesterDutiesForEpoch{duties: dutiesDeref, metadata: eth2Resp.Metadata, requestedIdxs: requestVidxs})
	if !ok {
		log.Debug(ctx, "Failed to cache attester duties - another routine already cached duties for this epoch, skipping", z.U64("epoch", uint64(epoch)))
	}

	dutiesResult = append(dutiesResult, eth2Resp.Data...)

	return AttesterDutyWithMeta{Duties: dutiesResult, Metadata: eth2Resp.Metadata}, nil
}

// SyncCommDutiesCache returns the cached sync duties, or fetches them if not available, populating the cache with the newly fetched ones.
//
//nolint:dupl // The logic is very similar between proposer, attester and sync duties, but the code is not easily reusable without adding complexity, hence the duplication.
func (c *DutiesCache) SyncCommDutiesCache(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (SyncDutyWithMeta, error) {
	cacheUsed := false

	defer func() {
		if cacheUsed {
			usedCacheCount.WithLabelValues("sync_committee_duties").Inc()
		} else {
			missedCacheCount.WithLabelValues("sync_committee_duties").Inc()
		}
	}()

	c.activeValIdxs.RLock()
	allActive := c.activeValIdxs.valIdxs
	c.activeValIdxs.RUnlock()

	// Clone so requestVidxs is an independent working copy; it is narrowed to missing indices below
	// and must never alias either the caller's slice or the shared activeValIdxs slice.
	requestVidxs := slices.Clone(vidxs)
	if len(requestVidxs) == 0 {
		requestVidxs = slices.Clone(allActive)
	}

	dutiesForEpoch, ok := c.fetchSyncDuties(epoch)
	dutiesResult := make([]*eth2v1.SyncCommitteeDuty, 0, len(vidxs))

	if ok {
		// previouslyRequested is the set of indices already queried from the beacon for this epoch.
		// A validator with no duty for the epoch is absent from dutiesForEpoch.duties but present
		// in dutiesForEpoch.requestedIdxs, so this set (not the duties list) determines cache hits.
		previouslyRequested := make(map[eth2p0.ValidatorIndex]struct{}, len(dutiesForEpoch.requestedIdxs))
		for _, idx := range dutiesForEpoch.requestedIdxs {
			previouslyRequested[idx] = struct{}{}
		}

		requestedSet := make(map[eth2p0.ValidatorIndex]struct{}, len(requestVidxs))

		var missing []eth2p0.ValidatorIndex

		for _, idx := range requestVidxs {
			requestedSet[idx] = struct{}{}

			if _, hit := previouslyRequested[idx]; !hit {
				missing = append(missing, idx)
			}
		}

		for _, d := range dutiesForEpoch.duties {
			if _, hit := requestedSet[d.ValidatorIndex]; hit {
				dutiesResult = append(dutiesResult, &d)
			}
		}

		// Fast path: every requested index has been queried previously, so the cache answer is complete.
		if len(missing) == 0 {
			cacheUsed = true
			return SyncDutyWithMeta{Duties: dutiesResult, Metadata: dutiesForEpoch.metadata}, nil
		}

		if len(dutiesResult) > 0 {
			cacheUsed = true
		}

		requestVidxs = missing

		log.Debug(ctx, "Cached sync duties do not contain all requested validator indices, fetching from beacon node...", z.Any("missing_validator_indices", requestVidxs), z.Any("requested_validator_indices", vidxs))
	}

	eth2Resp, err := c.eth2Cl.SyncCommitteeDuties(ctx, &eth2api.SyncCommitteeDutiesOpts{Epoch: epoch, Indices: requestVidxs})
	if err != nil {
		return SyncDutyWithMeta{}, err
	}

	dutiesDeref := make([]eth2v1.SyncCommitteeDuty, 0, len(eth2Resp.Data))
	for _, duty := range eth2Resp.Data {
		if duty == nil {
			return SyncDutyWithMeta{}, errors.New("sync committee duty is nil")
		}

		d := *duty
		dutiesDeref = append(dutiesDeref, d)
	}

	_, ok = c.storeOrAmendSyncDuties(epoch, SyncDutiesForEpoch{duties: dutiesDeref, metadata: eth2Resp.Metadata, requestedIdxs: requestVidxs})
	if !ok {
		log.Debug(ctx, "Failed to cache sync duties - another routine already cached duties for this epoch, skipping", z.U64("epoch", uint64(epoch)))
	}

	dutiesResult = append(dutiesResult, eth2Resp.Data...)

	return SyncDutyWithMeta{Duties: dutiesResult, Metadata: eth2Resp.Metadata}, nil
}

// fetchProposerDuties returns the cached proposer duties and true if they are available.
func (c *DutiesCache) fetchProposerDuties(epoch eth2p0.Epoch) (ProposerDutiesForEpoch, bool) {
	c.proposerDuties.RLock()
	defer c.proposerDuties.RUnlock()

	duties, ok := c.proposerDuties.duties[epoch]
	if !ok {
		return ProposerDutiesForEpoch{}, false
	}

	metadata, ok := c.proposerDuties.metadata[epoch]
	if !ok {
		return ProposerDutiesForEpoch{}, false
	}

	requestedIdxs, ok := c.proposerDuties.requestedIdxs[epoch]
	if !ok {
		return ProposerDutiesForEpoch{}, false
	}

	return ProposerDutiesForEpoch{duties: duties, metadata: metadata, requestedIdxs: requestedIdxs}, true
}

// fetchProposerDutiesV2 returns the cached v2 proposer duties and true if they are available.
func (c *DutiesCache) fetchProposerDutiesV2(epoch eth2p0.Epoch) (ProposerDutiesForEpoch, bool) {
	c.proposerDutiesV2.RLock()
	defer c.proposerDutiesV2.RUnlock()

	duties, ok := c.proposerDutiesV2.duties[epoch]
	if !ok {
		return ProposerDutiesForEpoch{}, false
	}

	metadata, ok := c.proposerDutiesV2.metadata[epoch]
	if !ok {
		return ProposerDutiesForEpoch{}, false
	}

	requestedIdxs, ok := c.proposerDutiesV2.requestedIdxs[epoch]
	if !ok {
		return ProposerDutiesForEpoch{}, false
	}

	return ProposerDutiesForEpoch{duties: duties, metadata: metadata, requestedIdxs: requestedIdxs}, true
}

// fetchAttesterDuties returns the cached attester duties and true if they are available.
func (c *DutiesCache) fetchAttesterDuties(epoch eth2p0.Epoch) (AttesterDutiesForEpoch, bool) {
	c.attesterDuties.RLock()
	defer c.attesterDuties.RUnlock()

	duties, ok := c.attesterDuties.duties[epoch]
	if !ok {
		return AttesterDutiesForEpoch{}, false
	}

	metadata, ok := c.attesterDuties.metadata[epoch]
	if !ok {
		return AttesterDutiesForEpoch{}, false
	}

	requestedIdxs, ok := c.attesterDuties.requestedIdxs[epoch]
	if !ok {
		return AttesterDutiesForEpoch{}, false
	}

	return AttesterDutiesForEpoch{duties: duties, metadata: metadata, requestedIdxs: requestedIdxs}, true
}

// fetchSyncDuties returns the cached sync duties and true if they are available.
func (c *DutiesCache) fetchSyncDuties(epoch eth2p0.Epoch) (SyncDutiesForEpoch, bool) {
	c.syncDuties.RLock()
	defer c.syncDuties.RUnlock()

	duties, ok := c.syncDuties.duties[epoch]
	if !ok {
		return SyncDutiesForEpoch{}, false
	}

	metadata, ok := c.syncDuties.metadata[epoch]
	if !ok {
		return SyncDutiesForEpoch{}, false
	}

	requestedIdxs, ok := c.syncDuties.requestedIdxs[epoch]
	if !ok {
		return SyncDutiesForEpoch{}, false
	}

	return SyncDutiesForEpoch{duties: duties, metadata: metadata, requestedIdxs: requestedIdxs}, true
}

// storeOrAmendProposerDuties stores proposer duties in the cache for the given epoch if they don't exist and false if they already exists.
//
//nolint:unparam // The duties saved may differ from the duties requested to be saved, that's why we also return them, even though we don't currently use this info.
func (c *DutiesCache) storeOrAmendProposerDuties(epoch eth2p0.Epoch, dutiesForEpoch ProposerDutiesForEpoch) ([]eth2v1.ProposerDuty, bool) {
	c.proposerDuties.Lock()
	defer c.proposerDuties.Unlock()

	alreadySavedDuties, ok := c.proposerDuties.duties[epoch]
	if !ok {
		c.proposerDuties.duties[epoch] = dutiesForEpoch.duties
		c.proposerDuties.metadata[epoch] = dutiesForEpoch.metadata
		c.proposerDuties.requestedIdxs[epoch] = dutiesForEpoch.requestedIdxs

		return dutiesForEpoch.duties, true
	}

	appended := false

	// In the scenarios where we reach this code, it's very likely that the validator client is making 1 call per validator index, hence those O(n^2) loops are not a problem.
	newlyFetchedIdxs := []eth2p0.ValidatorIndex{}

	alreadyRequestedIdxs := c.proposerDuties.requestedIdxs[epoch]

	for _, idx := range dutiesForEpoch.requestedIdxs {
		if !slices.Contains(alreadyRequestedIdxs, idx) {
			appended = true

			newlyFetchedIdxs = append(newlyFetchedIdxs, idx)
		}
	}

	c.proposerDuties.requestedIdxs[epoch] = append(c.proposerDuties.requestedIdxs[epoch], newlyFetchedIdxs...)

	newlyFetchedDuties := []eth2v1.ProposerDuty{}

	for _, idx := range newlyFetchedIdxs {
		for _, d := range dutiesForEpoch.duties {
			if d.ValidatorIndex == idx {
				newlyFetchedDuties = append(newlyFetchedDuties, d)
			}
		}
	}

	c.proposerDuties.duties[epoch] = append(c.proposerDuties.duties[epoch], newlyFetchedDuties...)

	return alreadySavedDuties, appended
}

// storeOrAmendProposerDutiesV2 stores v2 proposer duties in the cache for the given epoch if they don't exist and false if they already exists.
func (c *DutiesCache) storeOrAmendProposerDutiesV2(epoch eth2p0.Epoch, dutiesForEpoch ProposerDutiesForEpoch) ([]eth2v1.ProposerDuty, bool) {
	c.proposerDutiesV2.Lock()
	defer c.proposerDutiesV2.Unlock()

	alreadySavedDuties, ok := c.proposerDutiesV2.duties[epoch]
	if !ok {
		c.proposerDutiesV2.duties[epoch] = dutiesForEpoch.duties
		c.proposerDutiesV2.metadata[epoch] = dutiesForEpoch.metadata
		c.proposerDutiesV2.requestedIdxs[epoch] = dutiesForEpoch.requestedIdxs

		return dutiesForEpoch.duties, true
	}

	appended := false

	// In the scenarios where we reach this code, it's very likely that the validator client is making 1 call per validator index, hence those O(n^2) loops are not a problem.
	newlyFetchedIdxs := []eth2p0.ValidatorIndex{}

	alreadyRequestedIdxs := c.proposerDutiesV2.requestedIdxs[epoch]

	for _, idx := range dutiesForEpoch.requestedIdxs {
		if !slices.Contains(alreadyRequestedIdxs, idx) {
			appended = true

			newlyFetchedIdxs = append(newlyFetchedIdxs, idx)
		}
	}

	c.proposerDutiesV2.requestedIdxs[epoch] = append(c.proposerDutiesV2.requestedIdxs[epoch], newlyFetchedIdxs...)

	newlyFetchedDuties := []eth2v1.ProposerDuty{}

	for _, idx := range newlyFetchedIdxs {
		for _, d := range dutiesForEpoch.duties {
			if d.ValidatorIndex == idx {
				newlyFetchedDuties = append(newlyFetchedDuties, d)
			}
		}
	}

	c.proposerDutiesV2.duties[epoch] = append(c.proposerDutiesV2.duties[epoch], newlyFetchedDuties...)

	return alreadySavedDuties, appended
}

// storeOrAmendAttesterDuties stores attester duties in the cache for the given epoch if they don't exist and false if they already exists.
//
//nolint:unparam // The duties saved may differ from the duties requested to be saved, that's why we also return them, even though we don't currently use this info.
func (c *DutiesCache) storeOrAmendAttesterDuties(epoch eth2p0.Epoch, dutiesForEpoch AttesterDutiesForEpoch) ([]eth2v1.AttesterDuty, bool) {
	c.attesterDuties.Lock()
	defer c.attesterDuties.Unlock()

	alreadySavedDuties, ok := c.attesterDuties.duties[epoch]
	if !ok {
		c.attesterDuties.duties[epoch] = dutiesForEpoch.duties
		c.attesterDuties.metadata[epoch] = dutiesForEpoch.metadata
		c.attesterDuties.requestedIdxs[epoch] = dutiesForEpoch.requestedIdxs

		return dutiesForEpoch.duties, true
	}

	appended := false

	// In the scenarios where we reach this code, it's very likely that the validator client is making 1 call per validator index, hence those O(n^2) loops are not a problem.
	newlyFetchedIdxs := []eth2p0.ValidatorIndex{}

	alreadyRequestedIdxs := c.attesterDuties.requestedIdxs[epoch]

	for _, idx := range dutiesForEpoch.requestedIdxs {
		if !slices.Contains(alreadyRequestedIdxs, idx) {
			appended = true

			newlyFetchedIdxs = append(newlyFetchedIdxs, idx)
		}
	}

	c.attesterDuties.requestedIdxs[epoch] = append(c.attesterDuties.requestedIdxs[epoch], newlyFetchedIdxs...)

	newlyFetchedDuties := []eth2v1.AttesterDuty{}

	for _, idx := range newlyFetchedIdxs {
		for _, d := range dutiesForEpoch.duties {
			if d.ValidatorIndex == idx {
				newlyFetchedDuties = append(newlyFetchedDuties, d)
			}
		}
	}

	c.attesterDuties.duties[epoch] = append(c.attesterDuties.duties[epoch], newlyFetchedDuties...)

	return alreadySavedDuties, appended
}

// storeOrAmendSyncDuties stores sync duties in the cache for the given epoch. If the epoch already exists, it amends the new duties to the existing duties.
// Returns the newly set duties and true if any new duties were added.
//
//nolint:unparam // The duties saved may differ from the duties requested to be saved, that's why we also return them, even though we don't currently use this info.
func (c *DutiesCache) storeOrAmendSyncDuties(epoch eth2p0.Epoch, dutiesForEpoch SyncDutiesForEpoch) ([]eth2v1.SyncCommitteeDuty, bool) {
	c.syncDuties.Lock()
	defer c.syncDuties.Unlock()

	alreadySavedDuties, ok := c.syncDuties.duties[epoch]
	if !ok {
		c.syncDuties.duties[epoch] = dutiesForEpoch.duties
		c.syncDuties.metadata[epoch] = dutiesForEpoch.metadata
		c.syncDuties.requestedIdxs[epoch] = dutiesForEpoch.requestedIdxs

		return dutiesForEpoch.duties, true
	}

	appended := false

	// In the scenarios where we reach this code, it's very likely that the validator client is making 1 call per validator index, hence those O(n^2) loops are not a problem.
	newlyFetchedIdxs := []eth2p0.ValidatorIndex{}

	alreadyRequestedIdxs := c.syncDuties.requestedIdxs[epoch]

	for _, idx := range dutiesForEpoch.requestedIdxs {
		if !slices.Contains(alreadyRequestedIdxs, idx) {
			appended = true

			newlyFetchedIdxs = append(newlyFetchedIdxs, idx)
		}
	}

	c.syncDuties.requestedIdxs[epoch] = append(c.syncDuties.requestedIdxs[epoch], newlyFetchedIdxs...)

	newlyFetchedDuties := []eth2v1.SyncCommitteeDuty{}

	for _, idx := range newlyFetchedIdxs {
		for _, d := range dutiesForEpoch.duties {
			if d.ValidatorIndex == idx {
				newlyFetchedDuties = append(newlyFetchedDuties, d)
			}
		}
	}

	c.syncDuties.duties[epoch] = append(c.syncDuties.duties[epoch], newlyFetchedDuties...)

	return alreadySavedDuties, appended
}

// trimBeforeProposerDuties removes cached proposer duties before the given epoch and returns if any were removed.
func (c *DutiesCache) trimBeforeProposerDuties(epoch eth2p0.Epoch) bool {
	c.proposerDuties.Lock()
	defer c.proposerDuties.Unlock()

	ok := false

	for k := range c.proposerDuties.duties {
		if k < epoch {
			delete(c.proposerDuties.duties, k)

			ok = true
		}
	}

	for k := range c.proposerDuties.metadata {
		if k < epoch {
			delete(c.proposerDuties.metadata, k)

			ok = true
		}
	}

	for k := range c.proposerDuties.requestedIdxs {
		if k < epoch {
			delete(c.proposerDuties.requestedIdxs, k)

			ok = true
		}
	}

	return ok
}

// trimBeforeProposerDutiesV2 removes cached v2 proposer duties before the given epoch and returns if any were removed.
func (c *DutiesCache) trimBeforeProposerDutiesV2(epoch eth2p0.Epoch) bool {
	c.proposerDutiesV2.Lock()
	defer c.proposerDutiesV2.Unlock()

	ok := false

	for k := range c.proposerDutiesV2.duties {
		if k < epoch {
			delete(c.proposerDutiesV2.duties, k)

			ok = true
		}
	}

	for k := range c.proposerDutiesV2.metadata {
		if k < epoch {
			delete(c.proposerDutiesV2.metadata, k)

			ok = true
		}
	}

	for k := range c.proposerDutiesV2.requestedIdxs {
		if k < epoch {
			delete(c.proposerDutiesV2.requestedIdxs, k)

			ok = true
		}
	}

	return ok
}

// trimBeforeAttesterDuties removes cached attester duties before the given epoch and returns if any were removed.
func (c *DutiesCache) trimBeforeAttesterDuties(epoch eth2p0.Epoch) bool {
	c.attesterDuties.Lock()
	defer c.attesterDuties.Unlock()

	ok := false

	for k := range c.attesterDuties.duties {
		if k < epoch {
			delete(c.attesterDuties.duties, k)

			ok = true
		}
	}

	for k := range c.attesterDuties.metadata {
		if k < epoch {
			delete(c.attesterDuties.metadata, k)

			ok = true
		}
	}

	for k := range c.attesterDuties.requestedIdxs {
		if k < epoch {
			delete(c.attesterDuties.requestedIdxs, k)

			ok = true
		}
	}

	return ok
}

// trimBeforeSyncDuties removes cached sync duties before the given epoch and returns if any were removed.
func (c *DutiesCache) trimBeforeSyncDuties(epoch eth2p0.Epoch) bool {
	c.syncDuties.Lock()
	defer c.syncDuties.Unlock()

	ok := false

	for k := range c.syncDuties.duties {
		if k < epoch {
			delete(c.syncDuties.duties, k)

			ok = true
		}
	}

	for k := range c.syncDuties.metadata {
		if k < epoch {
			delete(c.syncDuties.metadata, k)

			ok = true
		}
	}

	for k := range c.syncDuties.requestedIdxs {
		if k < epoch {
			delete(c.syncDuties.requestedIdxs, k)

			ok = true
		}
	}

	return ok
}

// trimAfterProposerDuties removes cached proposer duties after the given epoch and returns if any were removed.
func (c *DutiesCache) trimAfterProposerDuties(epoch eth2p0.Epoch) bool {
	c.proposerDuties.Lock()
	defer c.proposerDuties.Unlock()

	ok := false

	for k := range c.proposerDuties.duties {
		if k > epoch {
			delete(c.proposerDuties.duties, k)

			ok = true
		}
	}

	for k := range c.proposerDuties.metadata {
		if k > epoch {
			delete(c.proposerDuties.metadata, k)

			ok = true
		}
	}

	for k := range c.proposerDuties.requestedIdxs {
		if k > epoch {
			delete(c.proposerDuties.requestedIdxs, k)

			ok = true
		}
	}

	return ok
}

// trimAfterProposerDutiesV2 removes cached v2 proposer duties after the given epoch and returns if any were removed.
func (c *DutiesCache) trimAfterProposerDutiesV2(epoch eth2p0.Epoch) bool {
	c.proposerDutiesV2.Lock()
	defer c.proposerDutiesV2.Unlock()

	ok := false

	for k := range c.proposerDutiesV2.duties {
		if k > epoch {
			delete(c.proposerDutiesV2.duties, k)

			ok = true
		}
	}

	for k := range c.proposerDutiesV2.metadata {
		if k > epoch {
			delete(c.proposerDutiesV2.metadata, k)

			ok = true
		}
	}

	for k := range c.proposerDutiesV2.requestedIdxs {
		if k > epoch {
			delete(c.proposerDutiesV2.requestedIdxs, k)

			ok = true
		}
	}

	return ok
}

// trimAfterAttesterDuties removes cached attester duties after the given epoch and returns if any were removed.
func (c *DutiesCache) trimAfterAttesterDuties(epoch eth2p0.Epoch) bool {
	c.attesterDuties.Lock()
	defer c.attesterDuties.Unlock()

	ok := false

	for k := range c.attesterDuties.duties {
		if k > epoch {
			delete(c.attesterDuties.duties, k)

			ok = true
		}
	}

	for k := range c.attesterDuties.metadata {
		if k > epoch {
			delete(c.attesterDuties.metadata, k)

			ok = true
		}
	}

	for k := range c.attesterDuties.requestedIdxs {
		if k > epoch {
			delete(c.attesterDuties.requestedIdxs, k)

			ok = true
		}
	}

	return ok
}

// trimAfterSyncDuties removes cached sync duties after the given epoch and returns if any were removed.
func (c *DutiesCache) trimAfterSyncDuties(epoch eth2p0.Epoch) bool {
	c.syncDuties.Lock()
	defer c.syncDuties.Unlock()

	ok := false

	for k := range c.syncDuties.duties {
		if k > epoch {
			delete(c.syncDuties.duties, k)

			ok = true
		}
	}

	for k := range c.syncDuties.metadata {
		if k > epoch {
			delete(c.syncDuties.metadata, k)

			ok = true
		}
	}

	for k := range c.syncDuties.requestedIdxs {
		if k > epoch {
			delete(c.syncDuties.requestedIdxs, k)

			ok = true
		}
	}

	return ok
}
