// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package scheduler

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/expbackoff"
	"github.com/obolnetwork/charon/app/featureset"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
)

const trimEpochOffset = 3 // Trim cached duties after 3 epochs. Note inclusion delay calculation requires now-32 slot duties.

// BuilderRegistrationProvider provides access to current builder registrations.
type BuilderRegistrationProvider interface {
	Registrations() []*eth2api.VersionedSignedValidatorRegistration
}

// delayFunc abstracts slot offset delaying/sleeping for deterministic tests.
type delayFunc func(duty core.Duty, deadline time.Time) <-chan time.Time

// schedSlotFunc is a function type that is called before every scheduled slot.
// Used only in testing.
type schedSlotFunc func(ctx context.Context, slot core.Slot)

// NewForT returns a new scheduler for testing using a fake clock.
func NewForT(t *testing.T, clock clockwork.Clock, delayFunc delayFunc, builderRegProvider BuilderRegistrationProvider,
	eth2Cl eth2wrap.Client, schedSlotFunc schedSlotFunc, builderEnabled bool,
) *Scheduler {
	t.Helper()

	forkSchedule, err := eth2wrap.FetchForkConfig(t.Context(), eth2Cl)
	require.NoError(t, err)

	s, err := New(t.Context(), builderRegProvider, eth2Cl, func() eth2wrap.ForkForkSchedule { return forkSchedule }, builderEnabled)
	require.NoError(t, err)

	s.clock = clock
	s.delayFunc = delayFunc
	s.schedSlotFunc = schedSlotFunc

	return s
}

// New returns a new scheduler. The fork schedule function returns the schedule charon currently
// applies, which may change at runtime.
func New(ctx context.Context, builderRegProvider BuilderRegistrationProvider, eth2Cl eth2wrap.Client,
	forkSchedule func() eth2wrap.ForkForkSchedule, builderEnabled bool,
) (*Scheduler, error) {
	slotOffsetFunc, err := core.NewSlotOffsetFunc(ctx, eth2Cl, forkSchedule)
	if err != nil {
		return nil, errors.Wrap(err, "new slot offset func")
	}

	return &Scheduler{
		eth2Cl:                     eth2Cl,
		slotOffsetFunc:             slotOffsetFunc,
		forkSchedule:               forkSchedule,
		builderRegProvider:         builderRegProvider,
		submittedRegistrationEpoch: math.MaxUint64,
		quit:                       make(chan struct{}),
		duties:                     make(map[core.Duty]core.DutyDefinitionSet),
		dutiesByEpoch:              make(map[uint64][]core.Duty),
		epochResolved:              make(map[uint64]chan struct{}),
		clock:                      clockwork.NewRealClock(),
		delayFunc: func(_ core.Duty, deadline time.Time) <-chan time.Time {
			return time.After(time.Until(deadline))
		},
		metricSubmitter: newMetricSubmitter(),
		resolvedEpoch:   math.MaxInt64,
		resolvingEpoch:  math.MaxInt64,
		builderEnabled:  builderEnabled,
	}, nil
}

type Scheduler struct {
	eth2Cl                     eth2wrap.Client
	slotOffsetFunc             core.SlotOffsetFunc
	forkSchedule               func() eth2wrap.ForkForkSchedule
	builderRegProvider         BuilderRegistrationProvider
	submittedRegistrationEpoch uint64
	registrationMutex          sync.Mutex
	quit                       chan struct{}
	clock                      clockwork.Clock
	delayFunc                  delayFunc
	metricSubmitter            metricSubmitter
	resolvedEpoch              uint64
	resolvingEpoch             uint64
	duties                     map[core.Duty]core.DutyDefinitionSet
	dutiesByEpoch              map[uint64][]core.Duty
	dutiesMutex                sync.RWMutex
	dutySubs                   []func(context.Context, core.Duty, core.DutyDefinitionSet) error
	slotSubs                   []func(context.Context, core.Slot) error
	// TODO(post-gloas): remove the pre-gloas early attestation fetch.
	fetcherFetchOnly           func(context.Context, core.Duty, core.DutyDefinitionSet, string, eth2p0.Root) error
	builderEnabled             bool
	schedSlotFunc              schedSlotFunc
	epochResolved              map[uint64]chan struct{} // Notification channels for epoch resolution
	lean                       *leanXMSS                // The cluster's leanXMSS validators, from the Izar fork; nil for BLS clusters.
	eventTriggeredAttestations sync.Map                 // Track attestation duties triggered via sse head event (map[uint64]bool). TODO(post-gloas): remove.
}

// SubscribeDuties subscribes a callback function for triggered duties.
// Note this should be called *before* Start.
func (s *Scheduler) SubscribeDuties(fn func(context.Context, core.Duty, core.DutyDefinitionSet) error) {
	s.dutySubs = append(s.dutySubs, fn)
}

// RegisterFetcherFetchOnly registers the fetcher's FetchOnly method for early attestation fetching.
// Note this should be called *before* Start.
// TODO(post-gloas): remove the pre-gloas early attestation fetch.
func (s *Scheduler) RegisterFetcherFetchOnly(fn func(context.Context, core.Duty, core.DutyDefinitionSet, string, eth2p0.Root) error) {
	s.fetcherFetchOnly = fn
}

// SubscribeSlots subscribes a callback function for triggered slots.
// Note this should be called *before* Start.
// TODO(corver): Add subscriber names for improved logging.
func (s *Scheduler) SubscribeSlots(fn func(context.Context, core.Slot) error) {
	s.slotSubs = append(s.slotSubs, fn)
}

func (s *Scheduler) Stop() {
	close(s.quit)
}

// getSubmittedRegistrationEpoch returns the last epoch for which registrations were submitted.
func (s *Scheduler) getSubmittedRegistrationEpoch() uint64 {
	s.registrationMutex.Lock()
	defer s.registrationMutex.Unlock()

	return s.submittedRegistrationEpoch
}

// setSubmittedRegistrationEpoch sets the last epoch for which registrations were submitted.
func (s *Scheduler) setSubmittedRegistrationEpoch(epoch uint64) {
	s.registrationMutex.Lock()
	defer s.registrationMutex.Unlock()

	s.submittedRegistrationEpoch = epoch
}

// Run blocks and runs the scheduler until Stop is called.
func (s *Scheduler) Run() error {
	ctx := log.WithTopic(context.Background(), "sched")

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	waitChainStart(ctx, s.eth2Cl, s.clock)
	waitBeaconSync(ctx, s.eth2Cl, s.clock)

	// Submit validator registrations on startup if builder is enabled and the gloas fork, which
	// deprecates them, is not active yet. This ensures registrations are sent before the first
	// proposal opportunity.
	if s.builderEnabled && !s.reachedGloasFork(ctx) {
		go s.submitValidatorRegistrations(ctx, 0)
	}

	slotTicker, err := newSlotTicker(ctx, s.eth2Cl, s.clock)
	if err != nil {
		return err
	}

	for {
		select {
		case <-s.quit:
			return nil
		case slot := <-slotTicker:
			log.Debug(ctx, "Slot ticked", z.U64("slot", slot.Slot)) // Not adding slot to context since duty will be added that also contains slot.

			instrumentSlot(slot)

			// emitCoreSlot doesn't need to be called inside a goroutine
			// as it calls subscribers in their separate goroutines.
			s.emitCoreSlot(ctx, slot)

			s.scheduleSlot(ctx, slot)
		}
	}
}

// HandleChainReorgEvent is connected to SSE Listener and handles chain reorg events.
func (s *Scheduler) HandleChainReorgEvent(ctx context.Context, epoch eth2p0.Epoch) {
	if featureset.Enabled(featureset.SSEReorgDuties) {
		resolvedEpoch := s.getResolvedEpoch()
		if uint64(epoch) < resolvedEpoch {
			// Removing current epoch duties, because of a chain reorg.
			s.trimDuties(resolvedEpoch)
			// Duties are to be resolved again in the next slot by scheduleSlot().
			s.setResolvedEpoch(math.MaxInt64)

			if s.lean != nil {
				s.lean.forget(epoch)
			}

			log.Info(ctx, "Chain reorg event handled, duties trimmed", z.U64("reorg_epoch", uint64(epoch)), z.U64("resolved_epoch", resolvedEpoch))
		}
	} else {
		log.Warn(ctx, "Chain reorg event ignored due to disabled SSEReorgDuties feature", nil, z.U64("reorg_epoch", uint64(epoch)))
	}
}

// HandleHeadEvent handles SSE "head" events (fork-choice head updated) and triggers early attestation data fetching.
// Triggering on the head event (rather than the block event) ensures the beacon node's head has settled onto the
// new block before we fetch, avoiding stale attestation data at epoch boundaries.
//
// TODO(post-gloas): remove the pre-gloas early attestation fetch (this handler, FetchOnly and its
// cache, waitForEarlyFetchOrTimeout) once all supported networks have activated gloas. Pre-gloas
// networks then fetch attestation data at the deadline, while the gloas fork checks must remain.
func (s *Scheduler) HandleHeadEvent(ctx context.Context, slot eth2p0.Slot, blockRoot eth2p0.Root, bnAddr string) {
	if s.fetcherFetchOnly == nil {
		log.Warn(ctx, "Early attestation data fetch skipped, fetcher fetch-only function not registered", nil, z.U64("slot", uint64(slot)), z.Str("bn_addr", log.RedactURL(bnAddr, true)))
		return
	}

	// Only process if either feature flag is enabled
	if !featureset.Enabled(featureset.FetchAttOnBlock) {
		return
	}

	_, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, s.eth2Cl)
	if err != nil {
		log.Warn(ctx, "Early attestation data fetch skipped, failed to fetch slots config", err, z.U64("slot", uint64(slot)))
		return
	}

	// From gloas the fetcher handles head events itself, see fetcher.HandleHeadEvent.
	if s.forkSchedule().Active(eth2wrap.Gloas, eth2p0.Epoch(uint64(slot)/slotsPerEpoch)) {
		return
	}

	duty := core.Duty{
		Slot: uint64(slot),
		Type: core.DutyAttester,
	}

	defSet, ok := s.getDutyDefinitionSet(duty)
	if !ok {
		// Nothing for this duty
		return
	}

	_, alreadyTriggered := s.eventTriggeredAttestations.LoadOrStore(uint64(slot), true)
	if alreadyTriggered {
		return
	}

	// Clone defSet to prevent race conditions when it's modified or trimmed
	clonedDefSet, err := defSet.Clone()
	if err != nil {
		log.Error(ctx, "Failed to clone duty definition set for early fetch", err)
		return
	}

	log.Debug(ctx, "Early attestation data fetch triggered by SSE head event", z.U64("slot", uint64(slot)), z.Str("bn_addr", log.RedactURL(bnAddr, true)))

	// Fetch attestation data early without triggering consensus
	// Use background context to prevent cancellation if SSE connection drops
	//nolint:gosec // The use of background context is intentional.
	go func() {
		fetchCtx := log.CopyFields(context.Background(), ctx)
		if err := s.fetcherFetchOnly(fetchCtx, duty, clonedDefSet, bnAddr, blockRoot); err != nil {
			log.Warn(fetchCtx, "Early attestation data fetch failed", err, z.U64("slot", uint64(slot)), z.Str("bn_addr", log.RedactURL(bnAddr, true)))
		}
	}()
}

// emitCoreSlot calls all slot subscriptions asynchronously with the provided slot.
func (s *Scheduler) emitCoreSlot(ctx context.Context, slot core.Slot) {
	for _, sub := range s.slotSubs {
		go func(sub func(context.Context, core.Slot) error) {
			err := sub(ctx, slot)
			if err != nil {
				log.Error(ctx, "Failed to emit scheduled slot event", err, z.U64("slot", slot.Slot))
			}
		}(sub)
	}
}

// GetDutyDefinition returns the definition for a duty or core.ErrNotFound if no definitions exist for a resolved epoch
// or another error.
func (s *Scheduler) GetDutyDefinition(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
	if duty.Type == core.DutyBuilderProposer {
		return nil, core.ErrDeprecatedDutyBuilderProposer
	}

	_, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, s.eth2Cl)
	if err != nil {
		return nil, err
	}

	epoch := duty.Slot / slotsPerEpoch

	// This has to be very rare event, when the requested epoch is being resolved.
	// We wait for the epoch to be resolved before returning the duty definition.
	if s.isResolvingEpoch(epoch) {
		ch := s.getEpochResolvedChan(epoch)
		select {
		case <-ctx.Done():
			return nil, errors.Wrap(ctx.Err(), "context cancelled while waiting for epoch to resolve")
		case <-ch:
			// Epoch resolved, continue
		}
	}

	if !s.isEpochResolved(epoch) {
		return nil, errors.New("epoch not resolved yet",
			z.Str("duty", duty.String()), z.U64("epoch", epoch))
	}

	if s.isEpochTrimmed(epoch) {
		return nil, errors.New("epoch already trimmed",
			z.Str("duty", duty.String()), z.U64("epoch", epoch))
	}

	defSet, ok := s.getDutyDefinitionSet(duty)
	if !ok {
		return nil, errors.Wrap(core.ErrNotFound, "duty not present for resolved epoch",
			z.Any("duty", duty), z.U64("epoch", epoch))
	}

	return defSet.Clone() // Clone before returning.
}

// scheduleSlot resolves upcoming duties and triggers resolved duties for the slot.
func (s *Scheduler) scheduleSlot(ctx context.Context, slot core.Slot) {
	if s.schedSlotFunc != nil {
		s.schedSlotFunc(ctx, slot)
	}

	// Resolving duties is given a slot's duration, so that a hanging beacon node doesn't hold up the following slots.
	resolveCtx, cancel := context.WithTimeout(ctx, slot.SlotDuration)
	defer cancel()

	if s.lean != nil {
		s.lean.tick(slot.Epoch())
	}

	if s.getResolvedEpoch() != slot.Epoch() {
		log.Debug(ctx, "Resolving duties for slot", z.U64("slot", slot.Slot), z.U64("epoch", slot.Epoch()))

		if err := s.resolveDuties(resolveCtx, slot); err != nil {
			log.Warn(ctx, "Resolving duties error (retrying next slot)", err, z.U64("slot", slot.Slot))
		}
	}

	// Submit validator registrations asynchronously to avoid blocking duty triggering.
	// Only submit at slot 0 of each epoch, delayed to end of slot to reduce BN load. Registrations
	// are deprecated from the gloas fork, so stop submitting once it is reached (checked here, once
	// per epoch, rather than in the submit path which would otherwise skip-log every epoch).
	if s.builderEnabled && s.getSubmittedRegistrationEpoch() != slot.Epoch() {
		if slot.Slot%slot.SlotsPerEpoch == 0 && !s.forkSchedule().Active(eth2wrap.Gloas, eth2p0.Epoch(slot.Epoch())) {
			go s.submitValidatorRegistrationsDelayed(ctx, slot)
		}
	}

	for _, dutyType := range core.AllDutyTypes() {
		duty := core.Duty{
			Slot: slot.Slot,
			Type: dutyType,
		}

		var span trace.Span

		dutyCtx := log.WithCtx(ctx, z.Any("duty", duty))

		dutyCtx, span = core.StartDutyTrace(dutyCtx, duty, "core/scheduler.scheduleSlot")

		defSet, ok := s.getDutyDefinitionSet(duty)
		if !ok {
			span.End()
			// Nothing for this duty.
			continue
		}

		// Trigger duty async
		go func(duty core.Duty, defSet core.DutyDefinitionSet) {
			defer span.End()

			gloasAttester := duty.Type == core.DutyAttester && s.forkSchedule().Active(eth2wrap.Gloas, eth2p0.Epoch(slot.Epoch()))

			// Special handling for attester duties when FetchAttOnBlock features are enabled
			if duty.Type == core.DutyAttester && !gloasAttester && featureset.Enabled(featureset.FetchAttOnBlock) {
				if !s.waitForEarlyFetchOrTimeout(dutyCtx, slot) {
					return // context cancelled
				}

				s.eventTriggeredAttestations.Store(slot.Slot, true)
			} else if !delaySlotOffset(dutyCtx, slot, duty, s.delayFunc, s.triggerOffset(slot, duty)) {
				return // context cancelled
			}

			instrumentDuty(duty, defSet)

			for _, sub := range s.dutySubs {
				clone, err := defSet.Clone() // Clone for each subscriber.
				if err != nil {
					log.Error(dutyCtx, "Failed to clone duty definition set", err)
					return
				}

				if err := sub(dutyCtx, duty, clone); err != nil {
					log.Error(dutyCtx, "Failed to trigger duty subscriber", err, z.U64("slot", slot.Slot))
				}
			}
		}(duty, defSet)
	}

	if s.lean != nil {
		s.prefetchLeanXMSS(resolveCtx, slot) // After the slot's duties are triggered.
	}

	if slot.LastInEpoch() {
		err := s.resolveDuties(resolveCtx, slot.Next())
		if err != nil {
			log.Warn(ctx, "Resolving duties error (retrying next slot)", err, z.U64("slot", slot.Slot))
		}
	}
}

// triggerOffset returns the offset into the slot at which the duty is triggered, its slot offset.
// Duties the fetcher waits for data of are triggered an interval ahead of their due time instead, for
// consensus to start meanwhile: from gloas attester duties at the start of the slot, as the fetcher
// waits for the block itself, and payload attestation duties once the payload is due, as the fetcher
// waits for the payload's blob data.
func (s *Scheduler) triggerOffset(slot core.Slot, duty core.Duty) time.Duration {
	switch duty.Type {
	case core.DutyAttester:
		if s.forkSchedule().Active(eth2wrap.Gloas, eth2p0.Epoch(slot.Epoch())) {
			return 0
		}
	case core.DutyPayloadAttestation:
		return s.slotOffsetFunc(core.Duty{Slot: duty.Slot, Type: core.DutyExecutionPayloadEnvelope})
	default:
	}

	return s.slotOffsetFunc(duty)
}

// delaySlotOffset blocks until the offset into the slot has been reached and return true.
// It returns false if the context is cancelled.
func delaySlotOffset(ctx context.Context, slot core.Slot, duty core.Duty, delayFunc delayFunc, offset time.Duration) bool {
	if offset == 0 {
		// Duty is triggered at the start of the slot.
		return true
	}

	deadline := slot.Time.Add(offset)

	select {
	case <-ctx.Done():
		return false
	case <-delayFunc(duty, deadline):
		return true
	}
}

// waitForEarlyFetchOrTimeout waits until the attestation slot offset is reached.
// The head-event-triggered early fetch (HandleHeadEvent) runs concurrently and populates the
// attestation data cache before this deadline in the happy path.
// Returns false if the context is cancelled, true otherwise.
// TODO(post-gloas): remove the pre-gloas early attestation fetch.
func (s *Scheduler) waitForEarlyFetchOrTimeout(ctx context.Context, slot core.Slot) bool {
	// Calculate fallback timeout
	offset := s.slotOffsetFunc(core.Duty{Slot: slot.Slot, Type: core.DutyAttester})
	fallbackDeadline := slot.Time.Add(offset)

	select {
	case <-ctx.Done():
		return false
	case <-s.delayFunc(core.NewAttesterDuty(slot.Slot), fallbackDeadline):
		// Check if head event triggered early fetch
		if _, triggered := s.eventTriggeredAttestations.Load(slot.Slot); !triggered {
			log.Debug(ctx, "Proceeding with attestation at slot offset (no early head event)",
				z.U64("slot", slot.Slot), z.Any("offset", offset))
		}

		return true
	}
}

// resolveDuties resolves the duties for the slot's epoch, caching the results.
func (s *Scheduler) resolveDuties(ctx context.Context, slot core.Slot) error {
	s.setResolvingEpoch(slot.Epoch())
	defer s.setResolvingEpoch(math.MaxInt64)

	if s.leanActive(slot.Epoch()) {
		if err := s.resolveLeanXMSSDuties(ctx, slot); err != nil {
			return errors.Wrap(err, "resolve leanXMSS duties")
		}

		s.setResolvedEpoch(slot.Epoch())
		s.trimDuties(slot.Epoch() - trimEpochOffset)

		return nil
	}

	vals, syncVals, err := resolveValidators(ctx, s.eth2Cl, s.metricSubmitter, slot.Epoch())
	if err != nil {
		return err
	}

	activeValsGauge.Set(float64(len(vals)))

	if len(syncVals) == 0 {
		log.Info(ctx, "No validators for slot", z.U64("slot", slot.Slot))
		s.setResolvedEpoch(slot.Epoch())

		return nil
	}

	// Resolve in parallel, so that a slow beacon node doesn't hold up the scheduler for a timeout per request.
	var eg errgroup.Group

	// Attestation and proposal duties only apply to active validators, so skip them when the
	// cluster has no active validators this epoch (e.g. all have exited but still owe sync duties).
	if len(vals) > 0 {
		eg.Go(func() error { return s.resolveAttDuties(ctx, slot, vals) })
		eg.Go(func() error { return s.resolveProDuties(ctx, slot, vals) })
	}

	// Resolve sync committee duties for the sync set (active plus recently-exited validators that
	// may still be committee members); the beacon node returns duties only for the current period's
	// actual members.
	eg.Go(func() error { return s.resolveSyncCommDuties(ctx, slot, syncVals) })
	eg.Go(func() error { return s.resolvePTCDuties(ctx, slot, vals) })

	err = eg.Wait()
	if err != nil {
		return errors.Wrap(err, "resolve duties")
	}

	s.setResolvedEpoch(slot.Epoch())
	s.trimDuties(slot.Epoch() - trimEpochOffset)

	return nil
}

// resolveAttDuties resolves attester duties for the given validators.
func (s *Scheduler) resolveAttDuties(ctx context.Context, slot core.Slot, vals validators) error {
	var attDuties []*eth2v1.AttesterDuty

	if featureset.Enabled(featureset.DisableDutiesCache) {
		eth2Resp, err := s.eth2Cl.AttesterDuties(ctx, &eth2api.AttesterDutiesOpts{Epoch: eth2p0.Epoch(slot.Epoch()), Indices: vals.Indexes()})
		if err != nil {
			return err
		}

		attDuties = eth2Resp.Data
	} else {
		cachedResp, err := s.eth2Cl.AttesterDutiesCache(ctx, eth2p0.Epoch(slot.Epoch()), vals.Indexes())
		if err != nil {
			return err
		}

		attDuties = cachedResp.Duties
	}

	// Check if any of the attester duties returned are nil.
	for _, duty := range attDuties {
		if duty == nil {
			return errors.New("attester duty is nil")
		}
	}

	remaining := make(map[eth2p0.ValidatorIndex]bool)
	for _, index := range vals.Indexes() {
		remaining[index] = true
	}

	// Sort so logging below in ascending slot order.
	slices.SortFunc(attDuties, func(i, j *eth2v1.AttesterDuty) int {
		if i.Slot < j.Slot {
			return -1
		}

		if i.Slot > j.Slot {
			return 1
		}

		return 0
	})

	var resolvedPubkeys []string

	for _, attDuty := range attDuties {
		delete(remaining, attDuty.ValidatorIndex)

		if attDuty.Slot < eth2p0.Slot(slot.Slot) {
			// Skip duties for earlier slots in initial epoch.
			continue
		}

		duty := core.NewAttesterDuty(uint64(attDuty.Slot))

		pubkey, ok := vals.PubKeyFromIndex(attDuty.ValidatorIndex)
		if !ok {
			log.Warn(ctx, "Received attester duty for unknown validator. The validator may not be part of this cluster. Ignoring. If edit command was recently executed, Charon and/or VC might have not been restarted or not read the new keys properly", nil, z.U64("vidx", uint64(attDuty.ValidatorIndex)), z.U64("slot", slot.Slot))
			continue
		}

		if core.PubKeyFrom48Bytes(attDuty.PubKey) != pubkey {
			return errors.New("invalid attester duty pubkey")
		}

		if !s.setDutyDefinition(duty, slot.Epoch(), pubkey, core.NewAttesterDefinition(attDuty)) {
			continue
		}

		resolvedPubkeys = append(resolvedPubkeys, pubkey.String())

		// Schedule aggregation duty as well.
		aggDuty := core.NewAggregatorDuty(uint64(attDuty.Slot))

		if !s.setDutyDefinition(aggDuty, slot.Epoch(), pubkey, core.NewAttesterDefinition(attDuty)) {
			continue
		}
	}

	logResolvedDuties(ctx, "Resolved attester duties", slot.Epoch(), resolvedPubkeys)

	if len(remaining) > 0 {
		log.Warn(ctx, "Missing attester duties from beacon node. Some validators did not receive duty assignments. Check beacon node sync status and validator activation", nil,
			z.U64("slot", slot.Slot),
			z.U64("epoch", slot.Epoch()),
			z.Any("validator_indexes", remaining),
		)
	}

	return nil
}

// resolveProDuties resolves proposer duties for the given validators. From the gloas fork it uses the v2 endpoint,
// whose dependent root is already known when the next epoch's duties are resolved at the epoch's last slot, and
// which only gloas-ready beacon nodes serve.
func (s *Scheduler) resolveProDuties(ctx context.Context, slot core.Slot, vals validators) error {
	var proDuties []*eth2v1.ProposerDuty

	epoch := eth2p0.Epoch(slot.Epoch())

	proposerDuties, proposerDutiesCache := s.eth2Cl.ProposerDuties, s.eth2Cl.ProposerDutiesCache
	if s.forkSchedule().Active(eth2wrap.Gloas, epoch) {
		proposerDuties, proposerDutiesCache = s.eth2Cl.ProposerDutiesV2, s.eth2Cl.ProposerDutiesV2Cache
	}

	if featureset.Enabled(featureset.DisableDutiesCache) {
		eth2Resp, err := proposerDuties(ctx, &eth2api.ProposerDutiesOpts{Epoch: epoch, Indices: vals.Indexes()})
		if err != nil {
			return err
		}

		proDuties = eth2Resp.Data
	} else {
		cachedResp, err := proposerDutiesCache(ctx, epoch, vals.Indexes())
		if err != nil {
			return err
		}

		proDuties = cachedResp.Duties
	}

	// Check if any of the proposer duties returned are nil.
	for _, duty := range proDuties {
		if duty == nil {
			return errors.New("proposer duty is nil")
		}
	}

	for _, proDuty := range proDuties {
		if proDuty.Slot < eth2p0.Slot(slot.Slot) {
			// Skip duties for earlier slots in initial epoch.
			continue
		}

		duty := core.NewProposerDuty(uint64(proDuty.Slot))

		pubkey, ok := vals.PubKeyFromIndex(proDuty.ValidatorIndex)
		if !ok {
			log.Warn(ctx, "Received proposer duty for unknown validator. The validator may not be part of this cluster. Ignoring", nil, z.U64("vidx", uint64(proDuty.ValidatorIndex)), z.U64("slot", slot.Slot))
			continue
		}

		if core.PubKeyFrom48Bytes(proDuty.PubKey) != pubkey {
			return errors.New("invalid proposer duty pubkey")
		}

		if !s.setDutyDefinition(duty, slot.Epoch(), pubkey, core.NewProposerDefinition(proDuty)) {
			continue
		}

		log.Info(ctx, "Resolved proposer duty",
			z.U64("slot", uint64(proDuty.Slot)),
			z.U64("vidx", uint64(proDuty.ValidatorIndex)),
			z.Any("pubkey", pubkey),
			z.U64("epoch", slot.Epoch()),
		)
	}

	return nil
}

// resolveSyncCommDuties resolves sync committee duties for the validators in the given slot's epoch, caching the results.
func (s *Scheduler) resolveSyncCommDuties(ctx context.Context, slot core.Slot, vals validators) error {
	var duties []*eth2v1.SyncCommitteeDuty

	if featureset.Enabled(featureset.DisableDutiesCache) {
		eth2Resp, err := s.eth2Cl.SyncCommitteeDuties(ctx, &eth2api.SyncCommitteeDutiesOpts{Epoch: eth2p0.Epoch(slot.Epoch()), Indices: vals.Indexes()})
		if err != nil {
			return err
		}

		duties = eth2Resp.Data
	} else {
		cachedResp, err := s.eth2Cl.SyncCommDutiesCache(ctx, eth2p0.Epoch(slot.Epoch()), vals.Indexes())
		if err != nil {
			return err
		}

		duties = cachedResp.Duties
	}

	// Check if any of the sync committee duties returned are nil.
	for _, duty := range duties {
		if duty == nil {
			return errors.New("sync committee duty is nil")
		}
	}

	var syncResolvedPubkeys []string

	for _, syncCommDuty := range duties {
		vIdx := syncCommDuty.ValidatorIndex

		pubkey, ok := vals.PubKeyFromIndex(vIdx)
		if !ok {
			log.Warn(ctx, "Received sync committee duty for unknown validator. The validator may not be part of this cluster. Ignoring", nil, z.U64("vidx", uint64(vIdx)), z.U64("slot", slot.Slot))
			continue
		}

		if core.PubKeyFrom48Bytes(syncCommDuty.PubKey) != pubkey {
			return errors.New("invalid sync committee duty pubkey")
		}

		// TODO(xenowits): sync committee duties start in the slot before the sync committee period.
		// Refer: https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#sync-committee
		var (
			startSlot = slot
			currEpoch = slot.Epoch()
		)

		for sl := startSlot; sl.Epoch() == currEpoch; sl = sl.Next() {
			// Schedule sync committee contribution aggregation.
			duty := core.NewSyncContributionDuty(sl.Slot)

			s.setDutyDefinition(duty, slot.Epoch(), pubkey, core.NewSyncCommitteeDefinition(syncCommDuty))
		}

		syncResolvedPubkeys = append(syncResolvedPubkeys, pubkey.String())
	}

	logResolvedDuties(ctx, "Resolved sync committee duties", slot.Epoch(), syncResolvedPubkeys)

	return nil
}

// resolvePTCDuties resolves payload timeliness committee duties for the epoch of the slot.
// PTC duties only exist from the gloas fork onwards.
func (s *Scheduler) resolvePTCDuties(ctx context.Context, slot core.Slot, vals validators) error {
	if !s.forkSchedule().Active(eth2wrap.Gloas, eth2p0.Epoch(slot.Epoch())) {
		return nil
	}

	eth2Resp, err := s.eth2Cl.PTCDuties(ctx, &eth2api.PTCDutiesOpts{
		Epoch:   eth2p0.Epoch(slot.Epoch()),
		Indices: vals.Indexes(),
	})
	if err != nil {
		return err
	}

	var ptcResolvedPubkeys []string

	for _, ptcDuty := range eth2Resp.Data {
		if ptcDuty == nil {
			return errors.New("ptc duty is nil")
		}

		if ptcDuty.Slot < eth2p0.Slot(slot.Slot) {
			// Skip duties for earlier slots in initial epoch.
			continue
		}

		pubkey, ok := vals.PubKeyFromIndex(ptcDuty.ValidatorIndex)
		if !ok {
			log.Warn(ctx, "Received ptc duty for unknown validator. The validator may not be part of this cluster. Ignoring", nil, z.U64("vidx", uint64(ptcDuty.ValidatorIndex)), z.U64("slot", uint64(ptcDuty.Slot)))
			continue
		}

		if core.PubKeyFrom48Bytes(ptcDuty.PubKey) != pubkey {
			return errors.New("invalid ptc duty pubkey")
		}

		duty := core.NewPayloadAttestationDuty(uint64(ptcDuty.Slot))
		if !s.setDutyDefinition(duty, slot.Epoch(), pubkey, core.NewPTCDefinition(ptcDuty)) {
			continue
		}

		ptcResolvedPubkeys = append(ptcResolvedPubkeys, pubkey.String())
	}

	logResolvedDuties(ctx, "Resolved ptc duties", slot.Epoch(), ptcResolvedPubkeys)

	return nil
}

func (s *Scheduler) getDutyDefinitionSet(duty core.Duty) (core.DutyDefinitionSet, bool) {
	s.dutiesMutex.RLock()
	defer s.dutiesMutex.RUnlock()

	defSet, ok := s.duties[duty]

	return defSet, ok
}

// setDutyDefinition returns true if the duty definition for the pubkey was set, false if it was already set.
func (s *Scheduler) setDutyDefinition(duty core.Duty, epoch uint64, pubkey core.PubKey, set core.DutyDefinition) bool {
	s.dutiesMutex.Lock()
	defer s.dutiesMutex.Unlock()

	defSet, ok := s.duties[duty]
	if !ok {
		defSet = make(core.DutyDefinitionSet)
	}

	if _, ok := defSet[pubkey]; ok {
		return false
	}

	defSet[pubkey] = set
	s.duties[duty] = defSet
	s.dutiesByEpoch[epoch] = append(s.dutiesByEpoch[epoch], duty)

	return true
}

func (s *Scheduler) getResolvedEpoch() uint64 {
	s.dutiesMutex.RLock()
	defer s.dutiesMutex.RUnlock()

	return s.resolvedEpoch
}

func (s *Scheduler) setResolvedEpoch(epoch uint64) {
	s.dutiesMutex.Lock()
	defer s.dutiesMutex.Unlock()

	s.resolvedEpoch = epoch

	// Notify waiters that epoch is resolved
	if ch, ok := s.epochResolved[epoch]; ok {
		close(ch)
		delete(s.epochResolved, epoch)
	}
}

// getEpochResolvedChan returns a channel that will be closed when the epoch is resolved.
func (s *Scheduler) getEpochResolvedChan(epoch uint64) <-chan struct{} {
	s.dutiesMutex.Lock()
	defer s.dutiesMutex.Unlock()

	// If already resolved, return closed channel
	if s.resolvedEpoch != math.MaxInt64 && s.resolvedEpoch >= epoch {
		ch := make(chan struct{})
		close(ch)

		return ch
	}

	// Create or reuse notification channel
	ch, ok := s.epochResolved[epoch]
	if !ok {
		ch = make(chan struct{})
		s.epochResolved[epoch] = ch
	}

	return ch
}

func (s *Scheduler) setResolvingEpoch(epoch uint64) {
	s.dutiesMutex.Lock()
	defer s.dutiesMutex.Unlock()

	s.resolvingEpoch = epoch
}

func (s *Scheduler) isResolvingEpoch(epoch uint64) bool {
	s.dutiesMutex.RLock()
	defer s.dutiesMutex.RUnlock()

	if s.resolvingEpoch == math.MaxInt64 {
		return false
	}

	return s.resolvingEpoch == epoch
}

// isEpochResolved returns true if the epoch is resolved.
func (s *Scheduler) isEpochResolved(epoch uint64) bool {
	if s.getResolvedEpoch() == math.MaxInt64 {
		return false
	}

	return s.getResolvedEpoch() >= epoch
}

// isEpochTrimmed returns true if the epoch's duties have been trimmed.
func (s *Scheduler) isEpochTrimmed(epoch uint64) bool {
	if s.getResolvedEpoch() == math.MaxInt64 {
		return false
	}

	return s.getResolvedEpoch() >= epoch+trimEpochOffset
}

// trimDuties deletes all duties for the provided epoch.
func (s *Scheduler) trimDuties(epoch uint64) {
	s.dutiesMutex.Lock()
	defer s.dutiesMutex.Unlock()

	duties := s.dutiesByEpoch[epoch]
	if len(duties) == 0 {
		return
	}

	for _, duty := range duties {
		delete(s.duties, duty)
	}

	delete(s.dutiesByEpoch, epoch)

	if featureset.Enabled(featureset.FetchAttOnBlock) {
		s.trimEventTriggeredAttestations(epoch)
	}
}

// trimEventTriggeredAttestations removes old slot entries from eventTriggeredAttestations.
func (s *Scheduler) trimEventTriggeredAttestations(epoch uint64) {
	ctx := context.Background()

	_, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, s.eth2Cl)
	if err != nil {
		log.Warn(ctx, "Failed to fetch slots config for trimming event triggered attestations", err, z.U64("epoch", epoch))
		return
	}

	minSlotToKeep := (epoch + 1) * slotsPerEpoch // first slot of next epoch

	s.eventTriggeredAttestations.Range(func(key, _ any) bool {
		slot, ok := key.(uint64)
		if !ok {
			return true // continue iteration
		}

		if slot < minSlotToKeep {
			s.eventTriggeredAttestations.Delete(slot)
		}

		return true // continue iteration
	})
}

// submitValidatorRegistrationsDelayed delays submission until near the end of slot 0 to reduce BN load.
func (s *Scheduler) submitValidatorRegistrationsDelayed(ctx context.Context, slot core.Slot) {
	slotDuration, _, err := eth2wrap.FetchSlotsConfig(ctx, s.eth2Cl)
	if err != nil {
		log.Warn(ctx, "Failed to fetch slot duration for delayed registration", err)
		// Fall back to immediate submission
		s.submitValidatorRegistrations(ctx, slot.Epoch())

		return
	}

	// Wait for 75% of slot duration before submitting (end of slot 0)
	delay := (slotDuration * 3) / 4

	select {
	case <-s.quit:
		return
	case <-s.clock.After(delay):
		s.submitValidatorRegistrations(ctx, slot.Epoch())
	}
}

// submitValidatorRegistrations submits the validator registrations for all DVs.
func (s *Scheduler) submitValidatorRegistrations(ctx context.Context, epoch uint64) {
	if s.getSubmittedRegistrationEpoch() == epoch {
		return
	}

	submitRegistrationCounter.Add(1)

	regs := s.builderRegProvider.Registrations()

	err := s.eth2Cl.SubmitValidatorRegistrations(ctx, regs)
	if err != nil {
		submitRegistrationErrors.Add(1)
		log.Error(ctx, "Failed to submit validator registrations", err, z.U64("epoch", epoch))
	} else {
		log.Info(ctx, "Submitted validator registrations", z.Int("count", len(regs)), z.U64("epoch", epoch))
		s.setSubmittedRegistrationEpoch(epoch)
	}
}

// reachedGloasFork reports whether the gloas fork is active at the current clock epoch, for use on
// startup before the first slot ticks. Errors resolve to false so registrations keep flowing.
func (s *Scheduler) reachedGloasFork(ctx context.Context) bool {
	genesisTime, err := eth2wrap.FetchGenesisTime(ctx, s.eth2Cl)
	if err != nil {
		return false
	}

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, s.eth2Cl)
	if err != nil || slotDuration == 0 || slotsPerEpoch == 0 {
		return false
	}

	epoch := uint64(s.clock.Since(genesisTime)/slotDuration) / slotsPerEpoch

	return s.forkSchedule().Active(eth2wrap.Gloas, eth2p0.Epoch(epoch))
}

// newSlotTicker returns a blocking channel that will be populated with new slots in real time.
// It is also populated with the current slot immediately.
func newSlotTicker(ctx context.Context, eth2Cl eth2wrap.Client, clock clockwork.Clock) (<-chan core.Slot, error) {
	genesisTime, err := eth2wrap.FetchGenesisTime(ctx, eth2Cl)
	if err != nil {
		return nil, err
	}

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, eth2Cl)
	if err != nil {
		return nil, err
	}

	if slotDuration == 0 {
		return nil, errors.New("slot duration is zero")
	}

	currentSlot := func() core.Slot {
		chainAge := clock.Since(genesisTime)
		slot := int64(chainAge / slotDuration)
		startTime := genesisTime.Add(time.Duration(slot) * slotDuration)

		return core.Slot{
			Slot:          uint64(slot),
			Time:          startTime,
			SlotsPerEpoch: slotsPerEpoch,
			SlotDuration:  slotDuration,
		}
	}

	resp := make(chan core.Slot)

	go func() {
		slot := currentSlot()

		for {
			select {
			case <-ctx.Done():
				return
			case <-clock.After(slot.Time.Sub(clock.Now())):
			}

			// Avoid "thundering herd" problem by skipping slots if missed due
			// to pause-the-world events (i.e. resources are already constrained).
			if clock.Now().After(slot.Next().Time) {
				actual := currentSlot()
				log.Warn(ctx, "Slot(s) skipped", nil, z.U64("actual_slot", actual.Slot), z.U64("expect_slot", slot.Slot))
				skipCounter.Inc()

				slot = actual
			}

			select {
			case <-ctx.Done():
				return
			case resp <- slot:
			}

			slot = slot.Next()
		}
	}()

	return resp, nil
}

// resolveValidators returns the epoch's active validators (for attestation and proposal duties)
// and its sync committee validators: the active set plus validators that exited in the current or
// previous sync committee period, which may still be members (the beacon node filters non-members).
func resolveValidators(ctx context.Context, eth2Cl eth2wrap.Client, submitter metricSubmitter, epoch uint64,
) (active, syncComm validators, err error) {
	eth2Resp, err := eth2Cl.CompleteValidators(ctx)
	if err != nil {
		return nil, nil, err
	}

	syncPeriod, err := eth2wrap.FetchSyncCommitteePeriod(ctx, eth2Cl)
	if err != nil {
		return nil, nil, err
	}

	currentPeriod := epoch / syncPeriod

	for index, val := range eth2Resp {
		if val == nil || val.Validator == nil {
			return nil, nil, errors.New("validator data is nil")
		}

		pubkey, err := core.PubKeyFromBytes(val.Validator.PublicKey[:])
		if err != nil {
			return nil, nil, err
		}

		submitter(pubkey, val.Balance, val.Status.String())

		v := validator{PubKey: pubkey, VIdx: index}

		// Attestation and proposal duties apply only to active validators, which are also sync
		// committee candidates. The activation epoch needs to be checked in cases where this
		// function is called before the epoch starts.
		if val.Status.IsActive() || val.Validator.ActivationEpoch == eth2p0.Epoch(epoch) {
			active = append(active, v)
			syncComm = append(syncComm, v)

			continue
		}

		// An exited validator may still owe sync committee duties: membership is locked in one
		// period ahead, so a validator that exited in the current or previous sync committee period
		// can still be a member. Validators exited longer ago cannot be, so are dropped.
		if val.Status.HasExited() {
			exitPeriod := uint64(val.Validator.ExitEpoch) / syncPeriod
			if currentPeriod >= exitPeriod && currentPeriod-exitPeriod <= 1 {
				syncComm = append(syncComm, v)
			}
		}
	}

	return active, syncComm, nil
}

// waitChainStart blocks until the beacon chain has started.
func waitChainStart(ctx context.Context, eth2Cl eth2wrap.Client, clock clockwork.Clock) {
	for i := 0; ctx.Err() == nil; i++ {
		genesis, err := eth2Cl.Genesis(ctx, &eth2api.GenesisOpts{})
		if err != nil {
			log.Error(ctx, "Failed to fetch genesis information from beacon node. Check beacon node connectivity and API availability", err)
			clock.Sleep(expbackoff.Backoff(expbackoff.FastConfig, i))

			continue
		}

		genesisTime := genesis.Data.GenesisTime

		now := clock.Now()
		if now.Before(genesisTime) {
			delta := genesisTime.Sub(now)
			log.Info(ctx, "Sleeping until genesis time", z.Str("genesisTime", genesisTime.String()), z.Str("sleep", delta.String()))
			clock.Sleep(delta)

			continue
		}

		return
	}
}

// waitBeaconSync blocks until the beacon node is synced.
func waitBeaconSync(ctx context.Context, eth2Cl eth2wrap.Client, clock clockwork.Clock) {
	for i := 0; ctx.Err() == nil; i++ {
		eth2Resp, err := eth2Cl.NodeSyncing(ctx, &eth2api.NodeSyncingOpts{})
		if err != nil {
			log.Error(ctx, "Failed to fetch sync state from beacon node. Check beacon node connectivity and ensure it is synced", err)
			clock.Sleep(expbackoff.Backoff(expbackoff.FastConfig, i))

			continue
		}

		state := eth2Resp.Data

		if state.IsSyncing {
			log.Info(ctx, "Waiting for beacon node to sync", z.U64("distance", uint64(state.SyncDistance)))
			clock.Sleep(expbackoff.Backoff(expbackoff.DefaultConfig, i))

			continue
		}

		return
	}
}

// validator is a validator public key and index.
type validator struct {
	PubKey core.PubKey
	VIdx   eth2p0.ValidatorIndex
}

// validators is a list of validators with convenience functions.
type validators []validator

// PubKeyFromIndex is a convenience function that returns the public key for the validator indexes .
func (v validators) PubKeyFromIndex(vIdx eth2p0.ValidatorIndex) (core.PubKey, bool) {
	for _, val := range v {
		if val.VIdx == vIdx {
			return val.PubKey, true
		}
	}

	return "", false
}

// Indexes is a convenience function that extracts the validator indexes from the validators.
func (v validators) Indexes() []eth2p0.ValidatorIndex {
	var resp []eth2p0.ValidatorIndex
	for _, val := range v {
		resp = append(resp, val.VIdx)
	}

	return resp
}

// logResolvedDuties logs resolved duties with pubkeys chunked to stay within Loki's max log line length.
func logResolvedDuties(ctx context.Context, msg string, epoch uint64, pubkeys []string) {
	if len(pubkeys) == 0 {
		return
	}

	const chunkSize = 400 // ~8 bytes per pubkey, 400*8=3200 bytes leaves room for other fields within 4KB limit.

	chunks := (len(pubkeys) + chunkSize - 1) / chunkSize
	for i := range chunks {
		start := i * chunkSize
		end := min(start+chunkSize, len(pubkeys))

		log.Info(ctx, msg,
			z.Int("count", len(pubkeys)),
			z.U64("epoch", epoch),
			z.Str("chunk", fmt.Sprintf("%d/%d", i+1, chunks)),
			z.Str("pubkeys", strings.Join(pubkeys[start:end], ",")),
		)
	}
}
