// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package fetcher

import (
	"context"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/jonboulle/clockwork"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/eth2exp"
)

// New returns a new fetcher instance. The fork schedule function returns the schedule charon
// currently applies, which may change at runtime, as do the builder configuration and the fee recipient of
// gloas proposals, read from their funcs at each proposal. A nil builder configuration func sends a nil
// configuration, which the beacon node client rejects, so production callers must supply one.
func New(ctx context.Context, eth2Cl eth2wrap.Client, feeRecipientFunc func(core.PubKey) string, builderEnabled bool, graffitiBuilder *GraffitiBuilder,
	forkSchedule func() eth2wrap.ForkForkSchedule, slotsPerEpoch uint64, builderConfigFunc func() *gloas.BuilderConfig, epbsFeeRecipientFunc func(core.PubKey) string, fetchOnlyCommIdx0 bool,
) (*Fetcher, error) {
	if slotsPerEpoch == 0 {
		return nil, errors.New("zero slots per epoch")
	}

	genesisTime, err := eth2wrap.FetchGenesisTime(ctx, eth2Cl)
	if err != nil {
		return nil, err
	}

	slotDuration, _, err := eth2wrap.FetchSlotsConfig(ctx, eth2Cl)
	if err != nil {
		return nil, err
	}

	slotOffsetFunc, err := core.NewSlotOffsetFunc(ctx, eth2Cl, forkSchedule)
	if err != nil {
		return nil, errors.Wrap(err, "new slot offset func")
	}

	return &Fetcher{
		eth2Cl:               eth2Cl,
		feeRecipientFunc:     feeRecipientFunc,
		builderEnabled:       builderEnabled,
		graffitiBuilder:      graffitiBuilder,
		forkSchedule:         forkSchedule,
		slotsPerEpoch:        slotsPerEpoch,
		builderConfigFunc:    builderConfigFunc,
		epbsFeeRecipientFunc: epbsFeeRecipientFunc,
		fetchOnlyCommIdx0:    fetchOnlyCommIdx0,
		clock:                clockwork.NewRealClock(),
		genesisTime:          genesisTime,
		slotDuration:         slotDuration,
		slotOffsetFunc:       slotOffsetFunc,
		headEvents:           make(map[uint64]chan headEvent),
	}, nil
}

// Fetcher fetches proposed duty data.
type Fetcher struct {
	eth2Cl                 eth2wrap.Client
	feeRecipientFunc       func(core.PubKey) string
	subs                   []func(context.Context, core.Duty, core.UnsignedDataSet) error
	payloadContentsSubs    []func(context.Context, core.VersionedProposal) error
	aggSigDBFunc           func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error)
	awaitAttDataFunc       func(ctx context.Context, slot, commIdx uint64) (*eth2p0.AttestationData, error)
	syncContributionV2Func func(slot uint64) bool
	builderEnabled         bool
	graffitiBuilder        *GraffitiBuilder
	forkSchedule           func() eth2wrap.ForkForkSchedule
	slotsPerEpoch          uint64
	builderConfigFunc      func() *gloas.BuilderConfig
	epbsFeeRecipientFunc   func(core.PubKey) string
	fetchOnlyCommIdx0      bool
	attDataCache           sync.Map // Cache for early-fetched attestation data (map[uint64]core.UnsignedDataSet). TODO(post-gloas): remove.
	clock                  clockwork.Clock
	genesisTime            time.Time
	slotDuration           time.Duration
	slotOffsetFunc         core.SlotOffsetFunc

	headEventsMu sync.Mutex
	headEvents   map[uint64]chan headEvent // SSE head events of slots with a gloas attestation data fetch waiting.
}

// headEvent is an SSE head event of a beacon node.
type headEvent struct {
	root   eth2p0.Root
	bnAddr string
}

// headEventBuffer is the number of head events buffered per slot, enough for every beacon node to
// report the slot's block and a reorg.
const headEventBuffer = 16

// Subscribe registers a callback for fetched duties.
// Note this is not thread safe should be called *before* Fetch.
func (f *Fetcher) Subscribe(fn func(context.Context, core.Duty, core.UnsignedDataSet) error) {
	f.subs = append(f.subs, fn)
}

// SubscribePayloadContents registers a callback for the execution payload envelope, blobs and KZG
// proofs of fetched self-built gloas proposals, which are proposed to consensus without them.
// Note this is not thread safe should be called *before* Fetch.
func (f *Fetcher) SubscribePayloadContents(fn func(context.Context, core.VersionedProposal) error) {
	f.payloadContentsSubs = append(f.payloadContentsSubs, fn)
}

// FetchOnly fetches attestation data and caches it without triggering subscribers.
// This allows early fetching on head events while deferring consensus to the scheduled time.
// The data is only cached if it votes for headBlockRoot (the head from the SSE head event);
// otherwise it is dropped so consensus re-fetches fresh data at the scheduled deadline.
// TODO(post-gloas): remove the pre-gloas early attestation fetch.
func (f *Fetcher) FetchOnly(ctx context.Context, duty core.Duty, defSet core.DutyDefinitionSet, bnAddr string, headBlockRoot eth2p0.Root) error {
	if duty.Type != core.DutyAttester {
		return errors.New("unsupported duty", z.Str("type", duty.Type.String()))
	}

	// Evict stale cache entries: head events arrive in increasing slot order, so any cached slot
	// below the current one is past its consensus deadline and was either already consumed by Fetch
	// or permanently orphaned (e.g. a late head event arriving after consensus already ran). This
	// bounds the cache without relying on reorg events.
	f.attDataCache.Range(func(key, _ any) bool {
		if s, ok := key.(uint64); ok && s < duty.Slot {
			f.attDataCache.Delete(s)
		}

		return true
	})

	unsignedSet, err := f.fetchAttesterDataFrom(ctx, duty.Slot, defSet, bnAddr)
	if err != nil {
		return errors.Wrap(err, "fetch attester data for early cache")
	}

	// Verify the fetched attestation data votes for the head block reported by the SSE head event.
	// If the beacon node served data for a different head (e.g. the head moved on between the event
	// and the request), skip caching so consensus re-fetches fresh data at the scheduled deadline.
	for _, data := range unsignedSet {
		attData, ok := data.(core.AttestationData)
		if !ok {
			return errors.New("invalid attestation data type")
		}

		if attData.Data.BeaconBlockRoot != headBlockRoot {
			log.Debug(ctx, "Skipping early attestation cache: fetched head differs from head event",
				z.U64("slot", duty.Slot), z.Str("bn_addr", log.RedactURL(bnAddr, true)),
				z.Str("head_event_root", headBlockRoot.String()),
				z.Str("fetched_root", attData.Data.BeaconBlockRoot.String()))

			return nil
		}
	}

	f.attDataCache.Store(duty.Slot, unsignedSet)
	log.Debug(ctx, "Early attestation data fetched and cached", z.U64("slot", duty.Slot), z.Str("bn_addr", log.RedactURL(bnAddr, true)))

	return nil
}

// HandleChainReorg invalidates the early-fetch cache upon a chain reorg, since cached
// attestation data was verified against a head that may no longer be canonical.
// Consensus then re-fetches fresh data at the scheduled deadline.
// TODO(post-gloas): remove the pre-gloas early attestation fetch.
func (f *Fetcher) HandleChainReorg(ctx context.Context, epoch eth2p0.Epoch) {
	f.attDataCache.Clear()
	log.Debug(ctx, "Early attestation data cache invalidated due to chain reorg", z.U64("epoch", uint64(epoch)))
}

// HandleHeadEvent passes SSE head events to the gloas attestation data fetch waiting for the slot's
// head, if any. It doesn't block, as head event subscribers are called inline.
func (f *Fetcher) HandleHeadEvent(ctx context.Context, slot eth2p0.Slot, root eth2p0.Root, bnAddr string) {
	f.headEventsMu.Lock()
	defer f.headEventsMu.Unlock()

	events, ok := f.headEvents[uint64(slot)]
	if !ok {
		return
	}

	select {
	case events <- headEvent{root: root, bnAddr: bnAddr}:
	default:
		log.Debug(ctx, "Dropping head event, buffer full", z.U64("slot", uint64(slot)), z.Str("bn_addr", log.RedactURL(bnAddr, true)))
	}
}

// fetchGloasAttesterData returns the attestation data of the slot as soon as it is available: upon a
// head event of the slot from the beacon node reporting it, or from all beacon nodes at the
// attestation due time, the end of the block proposal interval. If the reporting beacon node fails or
// its data doesn't vote for the head event's block, since its head moved on, it waits for the next
// head event.
func (f *Fetcher) fetchGloasAttesterData(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet) (core.UnsignedDataSet, error) {
	events := make(chan headEvent, headEventBuffer)

	f.headEventsMu.Lock()
	f.headEvents[slot] = events
	f.headEventsMu.Unlock()

	defer func() {
		f.headEventsMu.Lock()
		delete(f.headEvents, slot)
		f.headEventsMu.Unlock()
	}()

	// Fall back to fetching from all beacon nodes at the attestation due time, if no block arrived in
	// the block proposal interval.
	dueTime := f.dueTime(core.NewAttesterDuty(slot))

	timer := f.clock.NewTimer(dueTime.Sub(f.clock.Now()))
	defer timer.Stop()

	for {
		var event headEvent

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.Chan():
			return f.fetchAttesterData(ctx, slot, defSet)
		case event = <-events:
		}

		unsignedSet, err := f.fetchAttesterDataFrom(ctx, slot, defSet, event.bnAddr)
		if err != nil {
			log.Warn(ctx, "Attestation data fetch upon head event failed, waiting for next head event", err,
				z.U64("slot", slot), z.Str("bn_addr", log.RedactURL(event.bnAddr, true)))

			continue
		}

		if !votesFor(unsignedSet, event.root) {
			log.Debug(ctx, "Attestation data fetched upon head event votes for another head, waiting for next head event",
				z.U64("slot", slot), z.Str("bn_addr", log.RedactURL(event.bnAddr, true)), z.Str("head_event_root", event.root.String()))

			continue
		}

		return unsignedSet, nil
	}
}

// votesFor returns true if all attestation data in the set votes for the beacon block root.
func votesFor(unsignedSet core.UnsignedDataSet, root eth2p0.Root) bool {
	for _, data := range unsignedSet {
		attData, ok := data.(core.AttestationData)
		if !ok || attData.Data.BeaconBlockRoot != root {
			return false
		}
	}

	return true
}

// Fetch triggers fetching of a proposed duty data set.
func (f *Fetcher) Fetch(ctx context.Context, duty core.Duty, defSet core.DutyDefinitionSet) error {
	var (
		span        trace.Span
		unsignedSet core.UnsignedDataSet
		err         error
	)

	ctx, span = core.StartDutyTrace(ctx, duty, "core/fetcher.Fetch")
	defer span.End()

	switch duty.Type {
	case core.DutyProposer:
		// From the gloas fork blocks are produced by the v4 EPBS endpoint.
		if f.forkActive(eth2wrap.Gloas, duty.Slot) {
			unsignedSet, err = f.fetchEPBSProposerData(ctx, duty.Slot, defSet)
		} else {
			unsignedSet, err = f.fetchProposerData(ctx, duty.Slot, defSet)
		}

		if err != nil {
			return errors.Wrap(err, "fetch proposer data")
		}
	case core.DutyAttester:
		if f.forkActive(eth2wrap.Gloas, duty.Slot) {
			unsignedSet, err = f.fetchGloasAttesterData(ctx, duty.Slot, defSet)
			if err != nil {
				return errors.Wrap(err, "fetch attester data")
			}

			break
		}

		// Check if attestation data was already fetched early and cached.
		// TODO(post-gloas): remove the pre-gloas early attestation fetch.
		if cached, ok := f.attDataCache.Load(duty.Slot); ok {
			f.attDataCache.Delete(duty.Slot)

			if data, valid := cached.(core.UnsignedDataSet); valid {
				unsignedSet = data

				log.Debug(ctx, "Using early-fetched attestation data from cache", z.U64("slot", duty.Slot))
			} else {
				log.Warn(ctx, "Cached attestation data has invalid type, re-fetching", err, z.U64("slot", duty.Slot))
				// Type assertion failed, re-fetch
				unsignedSet, err = f.fetchAttesterData(ctx, duty.Slot, defSet)
				if err != nil {
					return errors.Wrap(err, "fetch attester data")
				}
			}
		} else {
			unsignedSet, err = f.fetchAttesterData(ctx, duty.Slot, defSet)
			if err != nil {
				return errors.Wrap(err, "fetch attester data")
			}
		}
	case core.DutyBuilderProposer:
		return core.ErrDeprecatedDutyBuilderProposer
	case core.DutyAggregator:
		unsignedSet, err = f.fetchAggregatorData(ctx, duty.Slot, defSet)
		if err != nil {
			return errors.Wrap(err, "fetch aggregator data")
		} else if len(unsignedSet) == 0 { // No aggregators found in this slot
			return nil
		}
	case core.DutySyncContribution:
		unsignedSet, err = f.fetchContributionData(ctx, duty.Slot, defSet)
		if err != nil {
			return errors.Wrap(err, "fetch contribution data")
		} else if len(unsignedSet) == 0 { // No sync committee contributors found in this slot
			return nil
		}
	case core.DutyPayloadAttestation:
		// The no payload data (no block seen for the slot) is proposed as well, so the cluster
		// agrees on the no-block outcome rather than each node acting on its own view.
		unsignedSet, err = f.fetchPayloadAttestationData(ctx, duty.Slot, defSet)
		if err != nil {
			return errors.Wrap(err, "fetch payload attestation data")
		}
	default:
		return errors.New("unsupported duty type", z.Str("type", duty.Type.String()))
	}

	for _, sub := range f.subs {
		clone, err := unsignedSet.Clone() // Clone before calling each subscriber.
		if err != nil {
			return err
		}

		if err := sub(ctx, duty, clone); err != nil {
			return err
		}
	}

	return nil
}

// RegisterAggSigDB registers a function to get resolved aggregated signed data from AggSigDB.
// Note: This is not thread safe and should only be called *before* Fetch.
func (f *Fetcher) RegisterAggSigDB(fn func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error)) {
	f.aggSigDBFunc = fn
}

// RegisterSyncContributionV2 registers a function reporting whether, for a given slot, the
// cluster supports the plural SyncContributions encoding, i.e. at least a threshold of peers
// advertised charon >= v1.11. When it returns false, or is unregistered, the fetcher falls
// back to a single SyncContribution per validator for backwards compatibility.
// Note: This is not thread safe and should only be called *before* Fetch.
func (f *Fetcher) RegisterSyncContributionV2(fn func(slot uint64) bool) {
	f.syncContributionV2Func = fn
}

// RegisterAwaitAttData registers a function to get attestation data from DutyDB.
// Note: This is not thread safe and should only be called *before* Fetch.
func (f *Fetcher) RegisterAwaitAttData(fn func(ctx context.Context, slot uint64, commIdx uint64) (*eth2p0.AttestationData, error)) {
	f.awaitAttDataFunc = fn
}

// fetchAttesterDataFrom returns the fetched attestation data set from a specific beacon node address.
func (f *Fetcher) fetchAttesterDataFrom(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet, bnAddr string,
) (core.UnsignedDataSet, error) {
	// Create a scoped client for the specific BN address
	scopedCl := f.eth2Cl.ClientForAddress(bnAddr)
	return f.fetchAttesterDataWithClient(ctx, slot, defSet, scopedCl)
}

// fetchAttesterData returns the fetched attestation data set for committees and validators in the arg set.
func (f *Fetcher) fetchAttesterData(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet,
) (core.UnsignedDataSet, error) {
	return f.fetchAttesterDataWithClient(ctx, slot, defSet, f.eth2Cl)
}

// fetchAttesterDataWithClient is a helper that fetches attestation data using the provided client.
// It handles Electra committee index logic and caches attestation data by committee index.
func (f *Fetcher) fetchAttesterDataWithClient(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet, client eth2wrap.Client,
) (core.UnsignedDataSet, error) {
	// We may have multiple validators in the same committee, use the same attestation data in that case.
	dataByCommIdx := make(map[eth2p0.CommitteeIndex]*eth2p0.AttestationData)

	resp := make(core.UnsignedDataSet)

	for pubkey, def := range defSet {
		attDuty, ok := def.(core.AttesterDefinition)
		if !ok {
			return nil, errors.New("invalid attester definition")
		}

		commIdx := attDuty.CommitteeIndex

		// Attestation data for Electra onwards is not bound by committee index, so a single
		// fetch serves every committee. Some validator clients still ask per committee
		// index though, so the electra-era collapse hides behind a feature flag:
		// https://ethereum.github.io/beacon-APIs/#/Validator/produceAttestationData
		// From gloas the collapse is unconditional: data.index is repurposed as the beacon
		// node's one-bit payload availability vote, and fetching per committee could even
		// return different payload bits as the node's view changes, splitting the
		// cluster's agreed data.
		if f.forkActive(eth2wrap.Gloas, slot) || (f.fetchOnlyCommIdx0 && f.forkActive(eth2wrap.Electra, slot)) {
			commIdx = 0
		}

		eth2AttData, ok := dataByCommIdx[commIdx]
		if !ok {
			var err error

			// The committee index is kept for backwards compatibility with pre-electra forks.
			// Per the spec the deprecated committee_index parameter may always be 0 for electra
			// and later slots, and should be omitted for gloas and later slots.
			opts := &eth2api.AttestationDataOpts{
				Slot:           eth2p0.Slot(slot),
				CommitteeIndex: commIdx,
			}

			eth2Resp, err := client.AttestationData(ctx, opts)
			if err != nil {
				return nil, err
			}

			eth2AttData = eth2Resp.Data
			if eth2AttData == nil {
				return nil, errors.New("attestation data is nil")
			}

			dataByCommIdx[commIdx] = eth2AttData
		}

		resp[pubkey] = core.AttestationData{
			Data: *eth2AttData,
			Duty: attDuty.AttesterDuty,
		}
	}

	return resp, nil
}

// fetchAggregatorData fetches the attestation aggregation data.
func (f *Fetcher) fetchAggregatorData(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet) (core.UnsignedDataSet, error) {
	pt := newPubkeysTracker("attester aggregation")
	defer pt.log(ctx)

	// We may have multiple aggregators in the same committee, use the same aggregated attestation in that case.
	aggAttByCommIdx := make(map[eth2p0.CommitteeIndex]*eth2spec.VersionedAttestation)

	resp := make(core.UnsignedDataSet)

	for pubkey, dutyDef := range defSet {
		attDef, ok := dutyDef.(core.AttesterDefinition)
		if !ok {
			return core.UnsignedDataSet{}, errors.New("invalid attester definition")
		}

		// Query AggSigDB for DutyPrepareAggregator to get beacon committee selections.
		prepAggData, err := f.aggSigDBFunc(ctx, core.NewPrepareAggregatorDuty(slot), pubkey, core.AwaitOpts{})
		if err != nil {
			return core.UnsignedDataSet{}, err
		}

		selection, ok := prepAggData.(core.BeaconCommitteeSelection)
		if !ok {
			return core.UnsignedDataSet{}, errors.New("invalid beacon committee selection")
		}

		ok, err = eth2exp.IsAttAggregator(ctx, f.eth2Cl, attDef.CommitteeLength, selection.SelectionProof)
		if err != nil {
			return core.UnsignedDataSet{}, err
		} else if !ok {
			pt.addNotSelected(pubkey.String())
			continue
		}

		pt.addResolved(pubkey.String())

		aggAtt, ok := aggAttByCommIdx[attDef.CommitteeIndex]
		if ok {
			resp[pubkey] = core.VersionedAggregatedAttestation{
				VersionedAttestation: *aggAtt,
			}

			// Skips querying aggregate attestation for aggregators of same committee.
			continue
		}

		// Query DutyDB for Attestation data to get attestation data root.
		attData, err := f.awaitAttDataFunc(ctx, slot, uint64(attDef.CommitteeIndex))
		if err != nil {
			return core.UnsignedDataSet{}, err
		}

		dataRoot, err := attData.HashTreeRoot()
		if err != nil {
			return core.UnsignedDataSet{}, err
		}

		// Query BN for aggregate attestation.
		opts := &eth2api.AggregateAttestationOpts{
			Slot:                eth2p0.Slot(slot),
			AttestationDataRoot: dataRoot,
			CommitteeIndex:      attDef.CommitteeIndex,
		}

		eth2Resp, err := f.eth2Cl.AggregateAttestation(ctx, opts)
		if err != nil {
			return core.UnsignedDataSet{}, err
		}

		aggAtt = eth2Resp.Data
		if aggAtt == nil {
			// Some beacon nodes return nil if the root is not found, return retryable error.
			// This could happen if the beacon node didn't subscribe to the correct subnet.
			return core.UnsignedDataSet{}, errors.New("aggregate attestation not found by root (retryable)", z.Hex("root", dataRoot[:]))
		}

		aggAttByCommIdx[attDef.CommitteeIndex] = aggAtt

		resp[pubkey] = core.VersionedAggregatedAttestation{
			VersionedAttestation: *aggAtt,
		}
	}

	return resp, nil
}

func (f *Fetcher) fetchProposerData(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet) (core.UnsignedDataSet, error) {
	resp := make(core.UnsignedDataSet)

	for pubkey := range defSet {
		randao, err := f.fetchRandao(ctx, slot, pubkey)
		if err != nil {
			return nil, err
		}

		var bbf uint64
		if f.builderEnabled {
			// This gives maximum priority to builder blocks:
			// https://ethereum.github.io/beacon-APIs/#/Validator/produceBlockV3
			bbf = math.MaxUint64
		}

		opts := &eth2api.ProposalOpts{
			Slot:               eth2p0.Slot(slot),
			RandaoReveal:       randao,
			Graffiti:           f.graffitiBuilder.GetGraffiti(pubkey),
			BuilderBoostFactor: &bbf,
		}

		eth2Resp, err := f.eth2Cl.Proposal(ctx, opts)
		if err != nil {
			return nil, err
		}

		proposal := eth2Resp.Data

		coreProposal, err := core.NewVersionedProposal(proposal)
		if err != nil {
			return nil, errors.Wrap(err, "new proposal")
		}

		// Ensure fee recipient is correctly populated in the proposal.
		verifyFeeRecipient(ctx, coreProposal, f.feeRecipientFunc(pubkey))

		// Track whether the fetched proposal was built by a MEV builder (blinded) or locally.
		source := proposalSourceLocal
		if proposal.Blinded {
			source = proposalSourceBuilder
		}

		setProposalSource(source, "")

		resp[pubkey] = coreProposal
	}

	return resp, nil
}

// fetchEPBSProposerData returns proposal data fetched via the v4 EPBS endpoint, used from
// the gloas fork onwards. The endpoint selects between the locally built payload and
// builder bids on the beacon node side, steered by this node's builder configuration.
// A self-built proposal is returned without its execution payload envelope, blobs and KZG
// proofs, which are emitted to the payload contents subscribers instead, so consensus agrees on
// the beacon block only.
func (f *Fetcher) fetchEPBSProposerData(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet) (core.UnsignedDataSet, error) {
	resp := make(core.UnsignedDataSet)

	for pubkey := range defSet {
		randao, err := f.fetchRandao(ctx, slot, pubkey)
		if err != nil {
			return nil, err
		}

		// Always request the payload-included (stateless) form so any beacon node in the
		// cluster can publish the block. An external builder bid comes back
		// payload-excluded regardless.
		includePayload := true

		opts := &eth2api.EPBSProposalOpts{
			Slot:           eth2p0.Slot(slot),
			RandaoReveal:   randao,
			Graffiti:       f.graffitiBuilder.GetGraffiti(pubkey),
			BuilderConfig:  f.builderConfigFor(ctx, slot, pubkey),
			IncludePayload: &includePayload,
		}

		eth2Resp, err := f.eth2Cl.EPBSProposal(ctx, opts)
		if err != nil {
			return nil, err
		}

		coreProposal, err := core.NewVersionedEPBSProposal(eth2Resp.Data)
		if err != nil {
			return nil, errors.Wrap(err, "new epbs proposal")
		}

		// Ensure fee recipient is correctly populated in the proposal.
		verifyFeeRecipient(ctx, coreProposal, f.epbsFeeRecipientFunc(pubkey))

		bid, err := core.EPBSBid(coreProposal.EPBS)
		if err != nil {
			return nil, err
		}

		// The beacon node returns the URL of the direct builder whose bid won, agreed with the
		// block so that every node forwards it when publishing.
		var builderURL string
		if bid.BuilderIndex != core.BuilderIndexSelfBuild {
			builderURL = builderURLFromMetadata(eth2Resp.Metadata)
		}

		// A URL longer than the maximum can't be agreed, so the proposal is agreed without it.
		if len(builderURL) > core.MaxBuilderURLSize {
			log.Warn(ctx, "Ignoring builder URL of fetched proposal, longer than the maximum", nil,
				z.U64("slot", slot), z.Int("size", len(builderURL)))

			builderURL = ""
		}

		coreProposal.BuilderURL = builderURL

		source := core.BuilderSource(bid.BuilderIndex, builderURL)
		setProposalSource(proposalSourceValue(source), builderURL)

		if source != core.BuilderSourceLocal {
			addProposalValue(proposalValueBid, float64(bid.Value))
		}

		addProposalWeiValue(proposalValueExecution, eth2Resp.Data.ExecutionValue)
		addProposalWeiValue(proposalValueConsensus, eth2Resp.Data.ConsensusValue)

		log.Info(ctx, "Fetched gloas proposal",
			z.U64("slot", slot),
			z.Any("pubkey", pubkey),
			z.Str("builder_source", source),
			z.U64("builder_index", uint64(bid.BuilderIndex)),
			z.Str("builder_url", builderURL),
			z.Str("execution_value_wei", weiString(eth2Resp.Data.ExecutionValue)),
			z.Str("consensus_value_wei", weiString(eth2Resp.Data.ConsensusValue)),
		)

		if coreProposal.EPBS.ExecutionPayloadIncluded {
			for _, sub := range f.payloadContentsSubs {
				err := sub(ctx, coreProposal)
				if err != nil {
					return nil, errors.Wrap(err, "payload contents subscriber")
				}
			}

			coreProposal, err = core.WithoutPayloadContents(coreProposal)
			if err != nil {
				return nil, err
			}
		} else if bid.BuilderIndex == core.BuilderIndexSelfBuild {
			log.Warn(ctx, "Beacon node returned a self-built proposal without its execution payload, which cannot be revealed", nil,
				z.U64("slot", slot))
		}

		resp[pubkey] = coreProposal
	}

	return resp, nil
}

// builderURLFromMetadata returns the Eth-Builder-Url header of a beacon node response, empty if absent.
func builderURLFromMetadata(metadata map[string]any) string {
	for key, value := range metadata {
		if !strings.EqualFold(key, "Eth-Builder-Url") {
			continue
		}

		url, ok := value.(string)
		if !ok {
			return ""
		}

		return url
	}

	return ""
}

// proposalSourceValue returns the proposalBlindedGauge value of a gloas proposal's builder source.
func proposalSourceValue(source string) float64 {
	switch source {
	case core.BuilderSourceLocal:
		return proposalSourceLocal
	case core.BuilderSourceDirect:
		return proposalSourceDirect
	default:
		return proposalSourceBuilder
	}
}

// weiString returns a wei value as a decimal string, empty if unknown.
func weiString(v *big.Int) string {
	if v == nil {
		return ""
	}

	return v.String()
}

// builderAuthTimeout bounds how long a proposal waits for the aggregated builder request auths.
// Validator clients sign them ahead of the proposal, so they are usually aggregated already.
const builderAuthTimeout = 500 * time.Millisecond

// builderConfigFor returns the builder configuration of the validator's proposal: the configured
// builders with their aggregated builder request auths. A builder whose auth isn't aggregated in
// time is left out, since the beacon node can't request bids from it without one.
func (f *Fetcher) builderConfigFor(ctx context.Context, slot uint64, pubkey core.PubKey) *gloas.BuilderConfig {
	var config *gloas.BuilderConfig
	if f.builderConfigFunc != nil {
		config = f.builderConfigFunc()
	}

	if config == nil || len(config.Builders) == 0 || f.aggSigDBFunc == nil {
		return config
	}

	ctx, cancel := context.WithTimeout(ctx, builderAuthTimeout)
	defer cancel()

	entries := make([]*gloas.BuilderEntry, len(config.Builders))

	var wg sync.WaitGroup
	for i, entry := range config.Builders {
		wg.Go(func() {
			auth, err := f.awaitBuilderAuth(ctx, slot, pubkey, entry)
			if err != nil {
				// The error names the builder by its host, the URL may carry credentials.
				log.Warn(ctx, "Requesting proposal without builder, its request auth isn't aggregated", err, z.U64("slot", slot))

				return
			}

			withAuth := *entry
			withAuth.BuilderPubkeys = slices.Clone(entry.BuilderPubkeys)
			withAuth.Auth = auth
			entries[i] = &withAuth
		})
	}

	wg.Wait()

	// Keep the builders whose auth resolved, in configured order.
	var builders []*gloas.BuilderEntry

	for _, entry := range entries {
		if entry != nil {
			builders = append(builders, entry)
		}
	}

	return &gloas.BuilderConfig{
		MinBid:             config.MinBid,
		BuilderBoostFactor: config.BuilderBoostFactor,
		Builders:           builders,
	}
}

// awaitBuilderAuth returns the aggregated builder request auth of the validator's proposal for the builder.
func (f *Fetcher) awaitBuilderAuth(ctx context.Context, slot uint64, pubkey core.PubKey, entry *gloas.BuilderEntry) (*gloas.SignedBuilderRequestAuth, error) {
	builderHost, err := eth2util.BuilderAuthData(string(entry.URL))
	if err != nil {
		return nil, err
	}

	signed, err := f.aggSigDBFunc(ctx, core.NewBuilderPreferencesDuty(slot), pubkey, core.AwaitOpts{BuilderHost: string(builderHost)})
	if err != nil {
		return nil, errors.Wrap(err, "await builder request auth", z.Str("builder", string(builderHost)))
	}

	auth, ok := signed.(core.SignedBuilderRequestAuth)
	if !ok {
		return nil, errors.New("invalid builder request auth", z.Str("builder", string(builderHost)))
	}

	return &auth.SignedBuilderRequestAuth, nil
}

// fetchRandao returns the previously aggregated randao reveal for the slot from the AggSigDB.
func (f *Fetcher) fetchRandao(ctx context.Context, slot uint64, pubkey core.PubKey) (eth2p0.BLSSignature, error) {
	randaoData, err := f.aggSigDBFunc(ctx, core.NewRandaoDuty(slot), pubkey, core.AwaitOpts{})
	if err != nil {
		return eth2p0.BLSSignature{}, err
	}

	return randaoData.Signature().ToETH2(), nil
}

// forkActive returns true if the fork is scheduled and active at the provided slot.
func (f *Fetcher) forkActive(fork eth2wrap.Fork, slot uint64) bool {
	return f.forkSchedule().Active(fork, eth2p0.Epoch(slot/f.slotsPerEpoch))
}

// dueTime returns the time the duty's data is due, its slot offset into its slot.
func (f *Fetcher) dueTime(duty core.Duty) time.Time {
	slotStart := f.genesisTime.Add(f.slotDuration * time.Duration(duty.Slot))

	return slotStart.Add(f.slotOffsetFunc(duty))
}

// fetchPayloadAttestationData returns the payload attestation data of the slot. The data is per-slot,
// not per-validator, so all payload timeliness committee members in the arg set attest to the same data.
//
// The spec has members attest as soon as the payload and its blob data are seen, but only report
// either as missing once the payload attestation due time elapsed, since they may still arrive. So
// data that doesn't report both, or a failed fetch, is fetched again at the due time.
func (f *Fetcher) fetchPayloadAttestationData(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet) (core.UnsignedDataSet, error) {
	dueTime := f.dueTime(core.NewPayloadAttestationDuty(slot))

	if f.clock.Now().Before(dueTime) {
		data, err := f.fetchPayloadAttestationDataOnce(ctx, slot)
		if err != nil {
			log.Debug(ctx, "Payload attestation data fetch failed, fetching again at due time",
				z.U64("slot", slot), z.Any("due_time", dueTime), z.Err(err))
		} else if data.Gloas != nil && data.Gloas.PayloadPresent && data.Gloas.BlobDataAvailable {
			return payloadAttestationSet(data, defSet), nil
		} else {
			log.Debug(ctx, "Payload or blob data not seen yet, fetching payload attestation data again at due time",
				z.U64("slot", slot), z.Bool("no_block", data.NoPayload), z.Any("due_time", dueTime))
		}

		timer := f.clock.NewTimer(dueTime.Sub(f.clock.Now()))
		defer timer.Stop()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.Chan():
		}
	}

	data, err := f.fetchPayloadAttestationDataOnce(ctx, slot)
	if err != nil {
		return nil, err
	}

	return payloadAttestationSet(data, defSet), nil
}

// fetchPayloadAttestationDataOnce fetches the payload attestation data of the slot from the beacon node,
// returning the no payload data if it has not seen a block for the slot.
func (f *Fetcher) fetchPayloadAttestationDataOnce(ctx context.Context, slot uint64) (core.VersionedPayloadAttestationData, error) {
	opts := &eth2api.PayloadAttestationDataOpts{
		Slot: eth2p0.Slot(slot),
	}

	eth2Resp, err := f.eth2Cl.PayloadAttestationData(ctx, opts)
	if errors.Is(err, eth2client.ErrNoPayloadAttestationData) {
		// The beacon node has not seen a block for the slot. Propose the no payload data for it,
		// so the cluster agrees on the no-block outcome like on any other value.
		version := f.forkSchedule().DataVersion(eth2p0.Epoch(slot / f.slotsPerEpoch))
		if version > eth2spec.DataVersionGloas {
			// go-eth2-client models payload attestation data up to Gloas; Heze keeps its shape, and Izar's leanXMSS
			// PTC duties aren't served yet.
			version = eth2spec.DataVersionGloas
		}

		return core.NewNoPayloadAttestationData(version, eth2p0.Slot(slot))
	} else if err != nil {
		return core.VersionedPayloadAttestationData{}, err
	} else if eth2Resp.Data == nil {
		return core.VersionedPayloadAttestationData{}, errors.New("payload attestation data is nil")
	}

	return core.NewVersionedPayloadAttestationData(eth2Resp.Data)
}

// payloadAttestationSet returns the unsigned data set attesting the data for each validator of the set.
func payloadAttestationSet(data core.VersionedPayloadAttestationData, defSet core.DutyDefinitionSet) core.UnsignedDataSet {
	resp := make(core.UnsignedDataSet)
	for pubkey := range defSet {
		resp[pubkey] = data
	}

	return resp
}

// fetchContributionData fetches the sync committee contribution data.
func (f *Fetcher) fetchContributionData(ctx context.Context, slot uint64, defSet core.DutyDefinitionSet) (core.UnsignedDataSet, error) {
	pt := newPubkeysTracker("sync committee contribution")
	defer pt.log(ctx)

	resp := make(core.UnsignedDataSet)

	subcommSize, err := f.syncSubcommitteeSize(ctx)
	if err != nil {
		return core.UnsignedDataSet{}, err
	}

	// The plural SyncContributions encoding (one entry per subcommittee) is only
	// used once a threshold of peers are on a version that understands it
	// (charon >= v1.11). Until then fall back to a single SyncContribution per
	// validator, matching the pre-v1.11 wire format. Peers behind that threshold
	// won't decode the plural form and simply skip contributing.
	syncContribV2 := f.syncContributionV2Func != nil && f.syncContributionV2Func(slot)

	// A sync committee contribution is identified by its subcommittee and beacon block
	// root, not by validator, so all aggregators sharing both contribute the same one.
	// Keep it for the duration of this fetch to query the beacon node once per distinct
	// contribution instead of once per aggregating validator.
	fetched := &syncContribs{byKey: make(map[syncContribKey]core.SyncContribution)}

	var (
		eg      errgroup.Group
		mu      sync.Mutex // Protects resp, pt and leftOut.
		leftOut bool
	)

	// The validators are fetched concurrently, so that one waiting for its aggregated selection
	// or sync message doesn't hold up the contributions of the others.
	for pubkey, def := range defSet {
		eg.Go(func() error {
			// A validator can occupy multiple sync subcommittees in the same slot,
			// producing a distinct contribution for each it aggregates.
			subcommIdxs, err := syncSubcommittees(def, subcommSize)
			if err != nil {
				return err
			}

			var (
				contribs core.SyncContributions
				late     bool
			)

			for _, subcommIdx := range subcommIdxs {
				contrib, ok, err := f.fetchSubcommContribution(ctx, slot, pubkey, subcommIdx, fetched)
				if errors.Is(err, errNotAggregated) {
					log.Warn(ctx, "Sync contribution input not aggregated in time", err, z.U64("slot", slot), z.Any("pubkey", pubkey))

					late = true

					continue
				} else if err != nil {
					return err
				} else if !ok {
					continue // Validator is not an aggregator for this subcommittee.
				}

				contribs = append(contribs, contrib)

				if !syncContribV2 {
					// Backwards-compatible mode: a single contribution per validator
					// (the lowest aggregated subcommittee, subcommIdxs is sorted).
					break
				}
			}

			mu.Lock()
			defer mu.Unlock()

			if len(contribs) == 0 && late {
				leftOut = true
				return nil
			} else if len(contribs) == 0 {
				pt.addNotSelected(pubkey.String())
				return nil
			}

			pt.addResolved(pubkey.String())

			if syncContribV2 {
				resp[pubkey] = contribs
			} else {
				resp[pubkey] = contribs[0] // Single SyncContribution (old wire format).
			}

			return nil
		})
	}

	err = eg.Wait()
	if err != nil {
		return core.UnsignedDataSet{}, errors.Wrap(err, "fetch contributions")
	}

	if leftOut && len(resp) == 0 {
		return core.UnsignedDataSet{}, errors.Wrap(errNotAggregated, "no sync contributions", z.U64("slot", slot))
	}

	return resp, nil
}

// syncContribTimeout bounds how long a sync contribution waits for a validator's aggregated
// selection or sync message. Validator clients sign them earlier in the slot, so they are usually
// aggregated already.
const syncContribTimeout = 500 * time.Millisecond

var errNotAggregated = errors.NewSentinel("not aggregated in time (retryable)")

// awaitSyncContribInput returns the validator's aggregated selection or sync message, or
// errNotAggregated if it isn't aggregated within syncContribTimeout.
func (f *Fetcher) awaitSyncContribInput(ctx context.Context, duty core.Duty, pubkey core.PubKey, opts core.AwaitOpts) (core.SignedData, error) {
	awaitCtx, cancel := context.WithTimeout(ctx, syncContribTimeout)
	defer cancel()

	data, err := f.aggSigDBFunc(awaitCtx, duty, pubkey, opts)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return nil, errors.Wrap(errNotAggregated, "await aggregated signature", z.Any("duty", duty))
	}

	return data, err
}

// syncContribKey identifies a sync committee contribution within a slot.
type syncContribKey struct {
	SubcommIdx core.SubcommitteeIndex
	BlockRoot  eth2p0.Root
}

// syncContribs are the contributions fetched so far for a slot. Its lock is held while fetching
// one, so that concurrent aggregators of the same contribution query the beacon node once.
type syncContribs struct {
	mu    sync.Mutex
	byKey map[syncContribKey]core.SyncContribution
}

// fetchSubcommContribution fetches the sync committee contribution for a single
// validator and subcommittee, reusing any contribution already fetched for the same
// subcommittee and beacon block root. It returns ok=false if the validator is not an
// aggregator for the subcommittee.
func (f *Fetcher) fetchSubcommContribution(ctx context.Context, slot uint64, pubkey core.PubKey, subcommIdx core.SubcommitteeIndex, fetched *syncContribs) (core.SyncContribution, bool, error) {
	// Query AggSigDB for DutyPrepareSyncContribution to get the sync committee selection.
	selectionData, err := f.awaitSyncContribInput(ctx, core.NewPrepareSyncContributionDuty(slot), pubkey, core.AwaitOpts{SubcommIdx: subcommIdx})
	if err != nil {
		return core.SyncContribution{}, false, err
	}

	selection, ok := selectionData.(core.SyncCommitteeSelection)
	if !ok {
		return core.SyncContribution{}, false, errors.New("invalid sync committee selection")
	}

	// Check if the validator is an aggregator for the subcommittee.
	ok, err = eth2exp.IsSyncCommAggregator(ctx, f.eth2Cl, selection.SelectionProof)
	if err != nil {
		return core.SyncContribution{}, false, err
	} else if !ok {
		return core.SyncContribution{}, false, nil
	}

	// Query AggSigDB for DutySyncMessage to get the beacon block root.
	syncMsgData, err := f.awaitSyncContribInput(ctx, core.NewSyncMessageDuty(slot), pubkey, core.AwaitOpts{})
	if err != nil {
		return core.SyncContribution{}, false, err
	}

	msg, ok := syncMsgData.(core.SignedSyncMessage)
	if !ok {
		return core.SyncContribution{}, false, errors.New("invalid sync committee message")
	}

	blockRoot := msg.BeaconBlockRoot

	// Another aggregator may already have fetched this contribution. Reusing it avoids a
	// redundant beacon node query and keeps the contributions consistent, since a beacon
	// node aggregates sync committee messages as they arrive and therefore returns a
	// different aggregate to each query. Fetch clones the set per subscriber, so sharing
	// the value between validators here is safe.
	key := syncContribKey{SubcommIdx: subcommIdx, BlockRoot: blockRoot}

	fetched.mu.Lock()
	defer fetched.mu.Unlock()

	contrib, ok := fetched.byKey[key]
	if !ok {
		// Query BN for the sync committee contribution.
		opts := &eth2api.SyncCommitteeContributionOpts{
			Slot:              eth2p0.Slot(slot),
			SubcommitteeIndex: uint64(subcommIdx),
			BeaconBlockRoot:   blockRoot,
		}

		eth2Resp, err := f.eth2Cl.SyncCommitteeContribution(ctx, opts)
		if err != nil {
			return core.SyncContribution{}, false, err
		}

		contribution := eth2Resp.Data
		if contribution == nil {
			// Some beacon nodes return nil if the beacon block root is not found for the subcommittee, return retryable error.
			// This could happen if the beacon node didn't subscribe to the correct subnet.
			return core.SyncContribution{}, false, errors.New("sync committee contribution not found by root (retryable)", z.U64("subcommidx", uint64(subcommIdx)), z.Hex("root", blockRoot[:]))
		}

		contrib = core.SyncContribution{SyncCommitteeContribution: *contribution}
		fetched.byKey[key] = contrib
	}

	return contrib, true, nil
}

// syncSubcommitteeSize returns the number of validators per sync subcommittee
// (SYNC_COMMITTEE_SIZE / SYNC_COMMITTEE_SUBNET_COUNT), used to map a sync
// committee position to its subcommittee index.
func (f *Fetcher) syncSubcommitteeSize(ctx context.Context) (uint64, error) {
	eth2Resp, err := f.eth2Cl.Spec(ctx, &eth2api.SpecOpts{})
	if err != nil {
		return 0, err
	}

	commSize, ok := eth2Resp.Data["SYNC_COMMITTEE_SIZE"].(uint64)
	if !ok {
		return 0, errors.New("invalid SYNC_COMMITTEE_SIZE")
	}

	subnetCount, ok := eth2Resp.Data["SYNC_COMMITTEE_SUBNET_COUNT"].(uint64)
	if !ok || subnetCount == 0 {
		return 0, errors.New("invalid SYNC_COMMITTEE_SUBNET_COUNT")
	}

	subcommSize := commSize / subnetCount
	if subcommSize == 0 {
		// Guard against a division by zero in syncSubcommittees; a valid spec has
		// SYNC_COMMITTEE_SIZE (512) well above SYNC_COMMITTEE_SUBNET_COUNT (4).
		return 0, errors.New("invalid sync subcommittee size", z.U64("comm_size", commSize), z.U64("subnet_count", subnetCount))
	}

	return subcommSize, nil
}

// syncSubcommittees returns the sorted, unique sync subcommittee indices that the
// validator of the provided sync committee duty definition occupies. subcommSize
// is the number of validators per subcommittee.
func syncSubcommittees(def core.DutyDefinition, subcommSize uint64) ([]core.SubcommitteeIndex, error) {
	syncDef, ok := def.(core.SyncCommitteeDefinition)
	if !ok {
		return nil, errors.New("invalid sync committee duty definition")
	}

	seen := make(map[core.SubcommitteeIndex]bool)

	var subcommIdxs []core.SubcommitteeIndex

	for _, idx := range syncDef.ValidatorSyncCommitteeIndices {
		subcommIdx := core.SubcommitteeIndex(uint64(idx) / subcommSize)
		if seen[subcommIdx] {
			continue
		}

		seen[subcommIdx] = true

		subcommIdxs = append(subcommIdxs, subcommIdx)
	}

	slices.Sort(subcommIdxs)

	return subcommIdxs, nil
}

// verifyFeeRecipient logs a warning when the fee recipient is not correctly populated in
// a locally built proposal carrying its execution payload. Blinded proposals and EPBS
// builder bids are skipped since builders commit to their own payments.
// Warn-only is intentional, see KNOWN_ISSUES.md.
func verifyFeeRecipient(ctx context.Context, proposal core.VersionedProposal, feeRecipientAddress string) {
	if proposal.Blinded {
		return
	}

	// Note that fee-recipient is not available in forks earlier than bellatrix.
	var actualAddr string

	switch proposal.Version {
	case eth2spec.DataVersionBellatrix:
		actualAddr = fmt.Sprintf("%#x", proposal.Bellatrix.Body.ExecutionPayload.FeeRecipient)
	case eth2spec.DataVersionCapella:
		actualAddr = fmt.Sprintf("%#x", proposal.Capella.Body.ExecutionPayload.FeeRecipient)
	case eth2spec.DataVersionDeneb:
		actualAddr = fmt.Sprintf("%#x", proposal.Deneb.Block.Body.ExecutionPayload.FeeRecipient)
	case eth2spec.DataVersionElectra:
		actualAddr = fmt.Sprintf("%#x", proposal.Electra.Block.Body.ExecutionPayload.FeeRecipient)
	case eth2spec.DataVersionFulu:
		actualAddr = fmt.Sprintf("%#x", proposal.Fulu.Block.Body.ExecutionPayload.FeeRecipient)
	case eth2spec.DataVersionGloas:
		contents := proposal.EPBS.GloasContents
		if !proposal.EPBS.ExecutionPayloadIncluded || contents == nil ||
			contents.ExecutionPayloadEnvelope == nil || contents.ExecutionPayloadEnvelope.Payload == nil {
			return
		}

		actualAddr = fmt.Sprintf("%#x", contents.ExecutionPayloadEnvelope.Payload.FeeRecipient)
	default:
		return
	}

	if actualAddr != "" && !strings.EqualFold(actualAddr, feeRecipientAddress) {
		log.Warn(ctx, "Proposal with unexpected fee recipient address", nil,
			z.Str("expected", feeRecipientAddress), z.Str("actual", actualAddr))
		proposalLocalMismatchFeeRecipientGauge.Set(2.0)
	} else {
		proposalLocalMismatchFeeRecipientGauge.Set(1.0)
	}
}

type pubkeysTracker struct {
	title              string
	notSelectedPubKeys []string
	resolvedPubKeys    []string
}

func newPubkeysTracker(title string) *pubkeysTracker {
	return &pubkeysTracker{
		title:              title,
		notSelectedPubKeys: make([]string, 0),
		resolvedPubKeys:    make([]string, 0),
	}
}

func (pt *pubkeysTracker) addNotSelected(pubkey string) {
	pt.notSelectedPubKeys = append(pt.notSelectedPubKeys, pubkey)
}

func (pt *pubkeysTracker) addResolved(pubkey string) {
	pt.resolvedPubKeys = append(pt.resolvedPubKeys, pubkey)
}

func (pt *pubkeysTracker) log(ctx context.Context) {
	if len(pt.notSelectedPubKeys) > 0 {
		s := strings.Join(pt.notSelectedPubKeys, ",")
		log.Debug(ctx, pt.title+": not selected pubkeys", z.Str("pubkeys", s))
	}

	if len(pt.resolvedPubKeys) > 0 {
		s := strings.Join(pt.resolvedPubKeys, ",")
		log.Info(ctx, pt.title+": resolved pubkeys", z.Str("pubkeys", s))
	}
}
