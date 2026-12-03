// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package tracker

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/p2p"
)

// Steps arranged in the order they are triggered in the core workflow.
const (
	zero             step = iota
	fetcher               // Duty data fetched
	consensus             // Duty data consensus reached
	dutyDB                // Duty data stored in DutyDB
	validatorAPI          // Partial signed data from local VC submitted to vapi
	parSigDBInternal      // Partial signed data from local VC stored in parsigdb
	parSigEx              // Partial signed data from local VC to/from other peers in cluster
	parSigDBExternal      // Partial signed data from other VC stored in parsigdb
	sigAgg                // Partial signed data aggregated; emitted from sigagg
	aggSigDB              // Aggregated signed data stored in aggsigdb
	bcast                 // Aggregated data submitted to beacon node
	chainInclusion        // Aggregated data included in canonical chain
	sentinel
)

var stepLabels = map[step]string{
	zero:             "unknown",
	fetcher:          "fetcher",
	consensus:        "consensus",
	dutyDB:           "duty_db",
	validatorAPI:     "validator_api",
	parSigDBInternal: "parsig_db_local",
	parSigEx:         "parsig_ex",
	parSigDBExternal: "parsig_db_external",
	sigAgg:           "sig_aggregation",
	aggSigDB:         "aggsig_db",
	bcast:            "bcast",
	chainInclusion:   "chain_inclusion",
	sentinel:         "sentinel",
}

// step in the core workflow.
type step int

func (s step) String() string {
	return stepLabels[s]
}

// parsigsByMsg contains partial signatures grouped by message root grouped by pubkey.
type parsigsByMsg map[core.PubKey]map[[32]byte][]core.ParSignedData

// MsgRootsConsistent returns true if the all partial signatures have consistent message roots.
func (m parsigsByMsg) MsgRootsConsistent() bool {
	for _, roots := range m {
		if len(roots) > 1 {
			return false
		}
	}

	return true
}

// event represents an event emitted by a core workflow step.
type event struct {
	duty    core.Duty
	step    step
	pubkey  core.PubKey
	stepErr error

	// start and end are the times the step's call started and returned, zero for chain inclusion events.
	start, end time.Time

	// parSig is an optional field only set by validatorAPI, parSigDBInternal and parSigExReceive events.
	parSig *core.ParSignedData

	// noPayload is set by consensus and dutyDB events for payload attestation data without a
	// payload to attest, i.e. the cluster agreed there is nothing to perform for the duty.
	noPayload bool
}

// Tracker represents the step that listens to events from core workflow steps.
// It identifies where a duty gets stuck in the course of its execution.
type Tracker struct {
	input chan event
	// decidedInput receives the consensus decisions of duties.
	decidedInput chan decidedEvent

	// events stores all the events corresponding to a particular duty.
	events map[core.Duty][]event
	// decided stores the consensus decision of each decided duty.
	decided map[core.Duty]decision
	// analyser triggers duty analysis.
	analyser core.Deadliner
	// deleter triggers duty deletion after all associated analysis are done.
	deleter core.Deadliner
	// fromSlot indicates the slot to start tracking events from.
	fromSlot uint64
	quit     chan struct{}

	// parSigReporter instruments partial signature data inconsistencies.
	parSigReporter func(ctx context.Context, duty core.Duty, parsigMsgs parsigsByMsg)

	// failedDutyReporter instruments duty failures.
	failedDutyReporter func(ctx context.Context, duty core.Duty, failed bool, step step, reason reason, err error, attestationCount int)

	// participationReporter instruments duty peer participation.
	participationReporter func(ctx context.Context, duty core.Duty, failed bool, participatedShares map[int]int, unexpectedPeers map[int]int, expectedPerPeer int)

	// builderAuthReporter instruments the builder request auths of each peer by builder.
	builderAuthReporter func(duty core.Duty, events []event)

	// timingReporter instruments the stage durations of decided duties.
	timingReporter func(duty core.Duty, allEvents map[core.Duty][]event, decided map[core.Duty]decision)
}

// decidedEvent is the consensus decision of a duty.
type decidedEvent struct {
	duty     core.Duty
	decision decision
}

// Option configures a Tracker.
type Option func(*options)

// options are the optional Tracker settings.
type options struct {
	builderHostsFunc func() []string
}

// WithBuilderHostsFunc sets the func returning the hosts of the builders configured on this node, by which
// the builder request auths of each peer are counted.
func WithBuilderHostsFunc(hosts func() []string) Option {
	return func(o *options) {
		o.builderHostsFunc = hosts
	}
}

// New returns a new Tracker. The deleter deadliner must return well after analyser deadliner since duties of the same slot are often analysed together.
func New(analyser core.Deadliner, deleter core.Deadliner, peers []p2p.Peer, fromSlot uint64, dutyStart func(core.Duty) time.Time, opts ...Option) *Tracker {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	t := &Tracker{
		input:                 make(chan event),
		decidedInput:          make(chan decidedEvent),
		events:                make(map[core.Duty][]event),
		decided:               make(map[core.Duty]decision),
		quit:                  make(chan struct{}),
		analyser:              analyser,
		deleter:               deleter,
		fromSlot:              fromSlot,
		parSigReporter:        reportParSigs,
		failedDutyReporter:    newFailedDutyReporter(),
		participationReporter: newParticipationReporter(peers),
		builderAuthReporter:   newBuilderAuthReporter(peers, o.builderHostsFunc),
		timingReporter:        newTimingReporter(len(peers), dutyStart),
	}

	return t
}

// Run blocks and registers events from each step in tracker's input channel.
// It also analyses and reports the duties whose deadline gets crossed.
func (t *Tracker) Run(ctx context.Context) error {
	ctx = log.WithTopic(ctx, "tracker")

	defer close(t.quit)

	ignoreUnsupported := newUnsupportedIgnorer()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case e := <-t.input:
			if e.duty.Slot < t.fromSlot {
				continue // Ignore events before from slot.
			}

			// Ignore expired or exempt duties.
			if status := t.deleter.Add(e.duty); status == core.DeadlineExpired || status == core.DeadlineExempt {
				continue
			}

			if status := t.analyser.Add(e.duty); status == core.DeadlineExpired || status == core.DeadlineExempt {
				continue
			}

			t.events[e.duty] = append(t.events[e.duty], e)
		case d := <-t.decidedInput:
			if d.duty.Slot < t.fromSlot {
				continue
			}

			// A decision alone doesn't trigger analysis, which reports duties without events as failed.
			status := t.deleter.Add(d.duty)
			if status == core.DeadlineExpired || status == core.DeadlineExempt {
				continue
			}

			t.decided[d.duty] = d.decision
		case duty := <-t.analyser.C():
			ctx := log.WithCtx(ctx, z.Any("duty", duty))

			parsigs := extractParSigs(ctx, t.events[duty])
			t.parSigReporter(ctx, duty, parsigs)

			// Analyse failed duties
			failed, failedStep, reason, failedErr := analyseDutyFailed(duty, t.events, parsigs.MsgRootsConsistent())
			if ignoreUnsupported(ctx, duty, failed, failedStep, reason) {
				continue // Ignore unsupported duties
			}

			// Count attestations for attester duties
			attestationCount := countAttestations(duty, t.events[duty])
			t.failedDutyReporter(ctx, duty, failed, failedStep, reason, failedErr, attestationCount)

			// Analyse peer participation
			participatedShares, unexpectedShares, expectedPerPeer := analyseParticipation(duty, t.events)
			t.participationReporter(ctx, duty, failed, participatedShares, unexpectedShares, expectedPerPeer)

			t.builderAuthReporter(duty, t.events[duty])
			t.timingReporter(duty, t.events, t.decided)
		case duty := <-t.deleter.C():
			delete(t.events, duty)
			delete(t.decided, duty)
		}
	}
}

// dutyFailedStep returns true if the duty failed. It also returns the step where the
// duty got stuck and the last error that component returned.
// If the duty didn't fail, it returns false and the zero step and a nil error.
// It assumes that all the input events are for a single duty.
// If the input events slice is empty, it returns true and the zero step.
func dutyFailedStep(es []event) (bool, step, error) {
	if len(es) == 0 {
		return true, zero, nil // Duty failed since no events.
	}

	// Group events by step.
	eventsByStep := make(map[step][]event)
	for _, e := range es {
		eventsByStep[e.step] = append(eventsByStep[e.step], e)
	}

	// Find last failed/successful step.
	var lastEvent event

	for step := sentinel - 1; step > zero; step-- {
		if len(eventsByStep[step]) == 0 {
			continue
		}

		lastEvent = eventsByStep[step][len(eventsByStep[step])-1]

		break
	}

	// Final step was successful.
	//nolint:gosec // false positive slice index out of range
	if lastEvent.step == lastStep(es[0].duty.Type) && lastEvent.stepErr == nil {
		return false, zero, nil
	}

	return true, lastEvent.step, lastEvent.stepErr
}

// lastStep returns the last step of the duty which is either bcast or chainInclusion.
func lastStep(dutyType core.DutyType) step {
	if inclSupported()[dutyType] {
		return chainInclusion
	}

	return bcast
}

// countAttestations returns the number of attestations in the events for an attester duty.
// For attester duties, it counts the fetcher events which represents the number of attestations.
// For other duty types, it returns 0.
func countAttestations(duty core.Duty, events []event) int {
	if duty.Type != core.DutyAttester {
		return 0
	}

	// Count fetcher events
	count := 0

	for _, e := range events {
		if e.step == fetcher && e.pubkey != "" {
			count++
		}
	}

	return count
}

// analyseDutyFailed detects if the given duty failed.
//
// It returns true if the duty failed as well as the step
// where the duty got stuck and a human friendly error message explaining why
// as well as the error reported by the step/component.
//
// It returns false if the duty didn't fail, i.e., the duty
// didn't get stuck and completed the bcast step.
func analyseDutyFailed(duty core.Duty, allEvents map[core.Duty][]event, msgRootConsistent bool,
) (bool, step, reason, error) {
	failed, failedStep, failedErr := dutyFailedStep(allEvents[duty])
	if !failed {
		return false, failedStep, reason{}, nil
	}

	// The cluster agreed there is no payload to attest, so there is nothing to perform:
	// a no-op duty reported like other no-op duties (step fetcher, not expected to be performed).
	if failedStep == dutyDB && failedErr == nil && storedNoPayload(allEvents[duty]) {
		return false, fetcher, reason{}, nil
	}

	reason := reasonUnknown

	switch failedStep {
	case fetcher:
		return analyseFetcherFailed(duty, allEvents, failedErr)
	case consensus:
		if failedErr != nil {
			reason = reasonNoConsensus
		}
	case dutyDB:
		if failedErr != nil {
			reason = reasonBugDutyDBError
		} else {
			failedStep = validatorAPI
			reason = reasonNoLocalVCSignature
		}
	case parSigDBInternal:
		reason = reasonBugParSigDBInternal
	case parSigEx:
		if failedErr == nil {
			reason = reasonNoPeerSignatures
		}
	case parSigDBExternal:
		if failedErr != nil {
			return true, parSigDBExternal, reasonBugParSigDBExternal, failedErr
		}

		// A proposer authorizes several builders for the same slot, so builder request auths
		// legitimately carry different message roots for the same duty and pubkey.
		if msgRootConsistent || duty.Type == core.DutyBuilderPreferences {
			reason = reasonInsufficientPeerSignatures
		} else {
			reason = reasonBugParSigDBInconsistent
			// Sync committee duties skip consensus, so inconsistent partial signatures are expected, not a bug.
			if duty.Type == core.DutySyncMessage || duty.Type == core.DutySyncContribution {
				reason = reasonParSigDBInconsistentSync
			}
			// Proposer preferences also skip consensus and legitimately diverge on a reorg
			// (changed dependent root) or a staggered fee recipient or gas limit change.
			if duty.Type == core.DutyProposerPreferences {
				reason = reasonParSigDBInconsistentPreferences
			}
		}
	case sigAgg:
		if failedErr != nil {
			reason = reasonBugSigAgg
		}
	case aggSigDB:
		reason = reasonBugAggregationError
	case bcast:
		if failedErr == nil {
			failedErr = errors.New("bug: missing chain inclusion event")
		} else {
			reason = reasonBroadcastBNError
		}
	case chainInclusion:
		if failedErr == nil {
			failedErr = errors.New("bug: missing chain inclusion error")
		} else {
			reason = reasonNotIncludedOnChain
		}
	case zero:
		failedErr = errors.New("no events for duty") // This should never happen.
	default:
		failedErr = errors.New("duty failed at step", z.Int("step", int(failedStep))) // This should never happen.
	}

	return true, failedStep, reason, failedErr
}

// storedNoPayload returns true if the dutyDB stored payload attestation data without a payload
// to attest for the duty.
func storedNoPayload(events []event) bool {
	for _, e := range events {
		if e.step == dutyDB && e.noPayload && e.stepErr == nil {
			return true
		}
	}

	return false
}

// noPayload returns true if the unsigned data is payload attestation data without a payload to attest.
func noPayload(data core.UnsignedData) bool {
	ptc, ok := data.(core.VersionedPayloadAttestationData)

	return ok && ptc.NoPayload
}

// analyseFetcherFailed returns whether the duty that got stuck in fetcher actually failed
// and the reason which might actually be due a pre-requisite duty that failed.
func analyseFetcherFailed(duty core.Duty, allEvents map[core.Duty][]event, fetchErr error) (bool, step, reason, error) {
	failedReason := reasonBugFetchError
	// Check for beacon api errors.
	var eth2Error eth2api.Error
	if errors.As(fetchErr, &eth2Error) {
		failedReason = reasonFetchBNError
	}

	// Proposer duties depend on randao duty, so check if that was why it failed.
	if duty.Type == core.DutyProposer {
		return analyseFetcherFailedProposer(duty, allEvents, fetchErr)
	}

	// Duty aggregator depend on prepare aggregator duty, so check if that was why it failed.
	if duty.Type == core.DutyAggregator {
		return analyseFetcherFailedAggregator(duty, allEvents, fetchErr)
	}

	// Duty sync contribution depends on prepare sync contribution duty, so check if that was why it failed.
	if duty.Type == core.DutySyncContribution {
		return analyseFetcherFailedSyncContribution(duty, allEvents, fetchErr)
	}

	return true, fetcher, failedReason, fetchErr
}

// analyseFetcherFailedProposer returns the reason behind why proposer duty failed which might actually
// be due to randao duty failed.
func analyseFetcherFailedProposer(duty core.Duty, allEvents map[core.Duty][]event, fetchErr error) (bool, step, reason, error) {
	reason := reasonBugFetchError
	// Check for beacon api errors.
	var eth2Error eth2api.Error
	if errors.As(fetchErr, &eth2Error) {
		reason = reasonFetchBNError
	}

	// Proposer duties will fail if core.DutyRandao fails.
	// Ignoring error as it will be handled in DutyRandao analysis.
	randaoFailed, randaoStep, _ := dutyFailedStep(allEvents[core.NewRandaoDuty(duty.Slot)])
	if randaoFailed {
		switch randaoStep {
		case parSigEx:
			reason = reasonProposerNoExternalRandaos
		case parSigDBExternal:
			reason = reasonProposerInsufficientRandaos
		case zero:
			reason = reasonProposerZeroRandaos
		default:
			reason = reasonFailedProposerRandao
		}
	}

	return true, fetcher, reason, fetchErr
}

// analyseFetcherFailedAggregator returns the reason behind why aggregator duty failed which might actually
// be due to prepare aggregator duty or attester duty failed.
func analyseFetcherFailedAggregator(duty core.Duty, allEvents map[core.Duty][]event, fetchErr error) (bool, step, reason, error) {
	failedReason := reasonBugFetchError
	// Check for beacon api errors.
	var eth2Error eth2api.Error
	if errors.As(fetchErr, &eth2Error) {
		failedReason = reasonFetchBNError
	}

	// No aggregators present for this slot.
	if fetchErr == nil {
		return false, fetcher, reason{}, nil
	}

	// Aggregator duties will fail if core.DutyPrepareAggregator fails.
	// Ignoring error as it will be handled in DutyPrepareAggregator duty analysis.
	prepAggFailed, prepAggStep, _ := dutyFailedStep(allEvents[core.NewPrepareAggregatorDuty(duty.Slot)])
	if prepAggFailed {
		switch prepAggStep {
		case parSigEx:
			failedReason = reasonNoAggregatorSelections
		case parSigDBExternal:
			failedReason = reasonInsufficientAggregatorSelections
		case zero:
			failedReason = reasonZeroAggregatorSelections
		default:
			failedReason = reasonFailedAggregatorSelection
		}

		return true, fetcher, failedReason, fetchErr
	}

	// Aggregator duties will fail if no attestation data in DutyDB.
	// Ignoring error as it will be handled in DutyAttester analysis.
	attFailed, attStep, _ := dutyFailedStep(allEvents[core.NewAttesterDuty(duty.Slot)])
	if attFailed && attStep <= dutyDB {
		failedReason = reasonMissingAggregatorAttestation
	}

	return true, fetcher, failedReason, fetchErr
}

// analyseFetcherFailedSyncContribution returns the reason behind why sync contribution duty failed which might actually
// be due to prepare sync contribution duty or sync message duty failed.
func analyseFetcherFailedSyncContribution(duty core.Duty, allEvents map[core.Duty][]event, fetchErr error) (bool, step, reason, error) {
	failReason := reasonBugFetchError
	// Check for beacon api errors.
	var eth2Error eth2api.Error
	if errors.As(fetchErr, &eth2Error) {
		failReason = reasonFetchBNError
	}

	// No sync committee aggregators present for this slot.
	if fetchErr == nil {
		return false, fetcher, reason{}, nil
	}

	// Sync contribution duties will fail if core.DutyPrepareSyncContribution fails.
	// Ignoring error as it will be handled in DutyPrepareSyncContribution analysis.
	prepSyncConFailed, prepSyncConStep, _ := dutyFailedStep(allEvents[core.NewPrepareSyncContributionDuty(duty.Slot)])
	if prepSyncConFailed {
		switch prepSyncConStep {
		case parSigEx:
			failReason = reasonSyncContributionNoExternalPrepares
		case parSigDBExternal:
			failReason = reasonSyncContributionFewPrepares
		case zero:
			failReason = reasonSyncContributionZeroPrepares
		default:
			failReason = reasonSyncContributionFailedPrepare
		}

		return true, fetcher, failReason, fetchErr
	}

	// Sync contribution duties will fail if no sync message in AggSigDB.
	// Ignoring error as it will be handled in DutySyncMessage analysis.
	syncMsgFailed, syncMsgStep, _ := dutyFailedStep(allEvents[core.NewSyncMessageDuty(duty.Slot)])
	if syncMsgFailed && syncMsgStep <= aggSigDB {
		failReason = reasonSyncContributionNoSyncMsg
	}

	return true, fetcher, failReason, fetchErr
}

// extractParSigs returns a mapping of unique partial signed data messages by peers (share index) by validator (pubkey).
func extractParSigs(ctx context.Context, events []event) parsigsByMsg {
	type dedupKey struct {
		Pubkey   core.PubKey
		ShareIdx int
	}

	var (
		dedup = make(map[dedupKey]bool)
		resp  = make(parsigsByMsg)
	)

	for _, e := range events {
		if e.parSig == nil {
			continue // Ignore events without parsigs.
		}

		key := dedupKey{Pubkey: e.pubkey, ShareIdx: e.parSig.ShareIdx}
		if dedup[key] {
			continue
		}

		dedup[key] = true

		root, err := e.parSig.MessageRoot()
		if err != nil {
			log.Warn(ctx, "Parsig message root", err)
			continue // Just log and ignore as this is highly unlikely and non-critical code.
		}

		inner, ok := resp[e.pubkey]
		if !ok {
			inner = make(map[[32]byte][]core.ParSignedData)
		}

		inner[root] = append(inner[root], *e.parSig)
		resp[e.pubkey] = inner
	}

	return resp
}

// newFailedDutyReporter returns failed duty reporter which instruments failed duties.
func newFailedDutyReporter() func(ctx context.Context, duty core.Duty, failed bool, step step, reason reason, err error, attestationCount int) {
	// Initialise counters to 0 to avoid non-existent metrics issues when querying prometheus.
	for _, dutyType := range core.AllDutyTypes() {
		dutyFailed.WithLabelValues(dutyType.String()).Add(0)
		dutySuccess.WithLabelValues(dutyType.String()).Add(0)
		dutyExpect.WithLabelValues(dutyType.String()).Add(0)
	}

	return func(ctx context.Context, duty core.Duty, failed bool, step step, reason reason, err error, attestationCount int) {
		if !failed {
			if step == fetcher {
				// TODO(corver): improve detection of duties that are not expected to be performed (aggregation).
				return
			}

			dutyExpect.WithLabelValues(duty.Type.String()).Inc()
			dutySuccess.WithLabelValues(duty.Type.String()).Inc()

			// For attester duties, also count individual attestations
			if duty.Type == core.DutyAttester && attestationCount > 0 {
				attestationExpect.Add(float64(attestationCount))
				attestationSuccess.Add(float64(attestationCount))
			}

			return
		}

		log.Warn(ctx, "Duty failed", err,
			z.Any("step", step),
			z.Str("reason", reason.Short),
			z.Str("reason_code", reason.Code),
		)

		dutyExpect.WithLabelValues(duty.Type.String()).Inc()
		dutyFailed.WithLabelValues(duty.Type.String()).Inc()
		dutyFailedReasons.WithLabelValues(duty.Type.String(), reason.Code).Inc()

		// For attester duties, also count individual attestations as expected (even if failed)
		if duty.Type == core.DutyAttester && attestationCount > 0 {
			attestationExpect.Add(float64(attestationCount))
		}
	}
}

// newUnsupportedIgnorer returns a filter that ignores duties that are not inclSupported by the node.
func newUnsupportedIgnorer() func(ctx context.Context, duty core.Duty, failed bool, step step, reason reason) bool {
	var (
		loggedNoAggregator    bool
		loggedNoContribution  bool
		aggregationSupported  bool
		contributionSupported bool
	)

	return func(ctx context.Context, duty core.Duty, failed bool, step step, reason reason) bool {
		if !failed {
			if duty.Type == core.DutyAggregator {
				aggregationSupported = true
			}

			if duty.Type == core.DutySyncContribution {
				contributionSupported = true
			}

			return false
		}

		if !aggregationSupported && duty.Type == core.DutyAggregator && step == fetcher && reason == reasonZeroAggregatorSelections {
			if !loggedNoAggregator {
				log.Warn(ctx, "Validator client does not support beacon committee selection aggregation. Attestation aggregation duties will be ignored. This is expected for some validator clients", nil)
			}

			loggedNoAggregator = true

			return true
		}

		if !contributionSupported && duty.Type == core.DutySyncContribution && step == fetcher && reason == reasonSyncContributionZeroPrepares {
			if !loggedNoContribution {
				log.Warn(ctx, "Validator client does not support sync committee selection aggregation. Sync contribution duties will be ignored. This is expected for some validator clients", nil)
			}

			loggedNoContribution = true

			return true
		}

		return false
	}
}

// analyseParticipation returns a count of partial signatures submitted (correct and unexpected) by share index
// and total expected partial signatures for the given duty.
func analyseParticipation(duty core.Duty, allEvents map[core.Duty][]event) (resp map[int]int, unexpectedShares map[int]int, pubkeyMapLen int) {
	// Set of shareIdx of participated peers.
	resp = make(map[int]int)
	unexpectedShares = make(map[int]int)

	// Dedup participation for each validator per peer for the given duty. Each peer can submit any number of partial signatures.
	type dedupKey struct {
		shareIdx int
		pubkey   core.PubKey
	}

	dedup := make(map[dedupKey]bool)

	// Set of validator keys which had the given duty scheduled.
	pubkeyMap := make(map[core.PubKey]bool)
	for _, e := range allEvents[duty] {
		pubkeyMap[e.pubkey] = true

		// If we get a parSigDBInternal event, then the current node participated successfully.
		// If we get a parSigDBExternal event, then the corresponding peer with e.shareIdx participated successfully.
		if e.step == parSigDBExternal || e.step == parSigDBInternal {
			if !isParSigEventExpected(duty, e.pubkey, allEvents) {
				unexpectedShares[e.parSig.ShareIdx]++
				continue
			}

			key := dedupKey{pubkey: e.pubkey, shareIdx: e.parSig.ShareIdx}
			if !dedup[key] {
				dedup[key] = true
				resp[e.parSig.ShareIdx]++
			}
		}
	}

	pubkeyMapLen = len(pubkeyMap)

	return resp, unexpectedShares, pubkeyMapLen
}

// builderUnknown is the builder label of builder request auths for builders not configured on this node.
const builderUnknown = "unknown"

// newBuilderAuthReporter returns a reporter counting the partially signed builder request auths of
// each peer by builder host, so that a peer whose validator client doesn't sign for a configured
// builder, or still signs for a removed one, stands out. Hosts of builders not configured on this
// node are counted as unknown, bounding the metric's cardinality.
func newBuilderAuthReporter(peers []p2p.Peer, builderHostsFunc func() []string) func(core.Duty, []event) {
	peerNames := make(map[int]string)
	for _, peer := range peers {
		peerNames[peer.ShareIdx()] = peer.Name
	}

	return func(duty core.Duty, events []event) {
		if duty.Type != core.DutyBuilderPreferences {
			return
		}

		// The hosts are read per report, since they change when the proposer config reloads.
		configured := make(map[string]bool)

		if builderHostsFunc != nil {
			for _, host := range builderHostsFunc() {
				configured[host] = true

				// Initialise each peer's counter so a peer never signing for the builder shows 0 rather than nothing.
				for _, name := range peerNames {
					builderRequestAuths.WithLabelValues(name, host).Add(0)
				}
			}
		}

		// A peer's auth for a validator and builder is counted once, whichever step reported it.
		type dedupKey struct {
			pubkey   core.PubKey
			shareIdx int
			builder  string
		}

		dedup := make(map[dedupKey]bool)

		for _, e := range events {
			if (e.step != parSigDBInternal && e.step != parSigDBExternal) || e.parSig == nil {
				continue
			}

			auth, ok := e.parSig.SignedData.(core.SignedBuilderRequestAuth)
			if !ok || auth.Message == nil {
				continue
			}

			builder := string(auth.Message.Data)
			if !configured[builder] {
				builder = builderUnknown
			}

			key := dedupKey{pubkey: e.pubkey, shareIdx: e.parSig.ShareIdx, builder: builder}
			if dedup[key] {
				continue
			}

			dedup[key] = true

			name, ok := peerNames[e.parSig.ShareIdx]
			if !ok {
				continue
			}

			builderRequestAuths.WithLabelValues(name, builder).Inc()
		}
	}
}

// isParSigEventExpected returns true if a partial signature event is expected for the given duty and pubkey.
// It basically checks if the duty (or an associated duty) was scheduled.
func isParSigEventExpected(duty core.Duty, pubkey core.PubKey, allEvents map[core.Duty][]event) bool {
	// Cannot validate validatorAPI triggered duties that are not linked to locally scheduled duties.
	if duty.Type == core.DutyExit || duty.Type == core.DutyBuilderRegistration || duty.Type == core.DutyProposerPreferences ||
		duty.Type == core.DutyBuilderPreferences {
		return true
	}

	// scheduled returns true if the provided duty type was scheduled for the above slot and pubkey.
	scheduled := func(typ core.DutyType) bool {
		for _, e := range allEvents[core.Duty{Slot: duty.Slot, Type: typ}] {
			if e.step == fetcher && e.pubkey == pubkey {
				return true
			}
		}

		return false
	}

	// For DutyRandao, check that if DutyProposer or DutyBuilderProposer was scheduled.
	if duty.Type == core.DutyRandao {
		return scheduled(core.DutyProposer) || scheduled(core.DutyBuilderProposer)
	}

	// For DutyExecutionPayloadEnvelope, check that DutyProposer was scheduled: the proposer reveals
	// the execution payload its block committed to, so the envelope rides on the proposer duty.
	if duty.Type == core.DutyExecutionPayloadEnvelope {
		return scheduled(core.DutyProposer)
	}

	// For DutyPrepareAggregator, check that if DutyAttester was scheduled.
	if duty.Type == core.DutyPrepareAggregator {
		return scheduled(core.DutyAttester)
	}

	// For DutyPrepareSyncContribution and DutySyncMessage, check that if DutySyncContribution was scheduled.
	if duty.Type == core.DutyPrepareSyncContribution || duty.Type == core.DutySyncMessage {
		return scheduled(core.DutySyncContribution)
	}

	// For all other duties check if the type itself was scheduled.
	return scheduled(duty.Type)
}

// newParticipationReporter returns a new participation reporter function which logs and instruments peer participation
// and unexpectedPeers.
func newParticipationReporter(peers []p2p.Peer) func(context.Context, core.Duty, bool, map[int]int, map[int]int, int) {
	// prevAbsent is the set of peers who didn't participate in the last duty per type.
	prevAbsent := make(map[core.DutyType][]string)

	// Initialise counters to 0 to avoid non-existent metrics issues when querying prometheus.
	for _, dutyType := range core.AllDutyTypes() {
		duty := dutyType.String()
		for _, peer := range peers {
			participationSuccess.WithLabelValues(duty, peer.Name).Add(0)
			participationSuccessLegacy.WithLabelValues(duty, peer.Name).Add(0)
			participationMissed.WithLabelValues(duty, peer.Name).Add(0)
			participationExpect.WithLabelValues(duty, peer.Name).Add(0)
		}
	}

	return func(ctx context.Context, duty core.Duty, failed bool, participatedShares map[int]int, unexpectedShares map[int]int, expectedPerPeer int) {
		if len(participatedShares) == 0 && !failed {
			// Ignore participation metrics and log for noop duties (like DutyAggregator)
			return
		}

		var absentPeers []string

		for _, peer := range peers {
			participationSuccess.WithLabelValues(duty.Type.String(), peer.Name).Add(float64(participatedShares[peer.ShareIdx()]))
			participationSuccessLegacy.WithLabelValues(duty.Type.String(), peer.Name).Add(float64(participatedShares[peer.ShareIdx()]))
			participationExpect.WithLabelValues(duty.Type.String(), peer.Name).Add(float64(expectedPerPeer))
			participationMissed.WithLabelValues(duty.Type.String(), peer.Name).Add(float64(expectedPerPeer - participatedShares[peer.ShareIdx()]))

			if participatedShares[peer.ShareIdx()] > 0 {
				participationGauge.WithLabelValues(duty.Type.String(), peer.Name).Set(1)
			} else if unexpectedShares[peer.ShareIdx()] > 0 {
				log.Warn(ctx, "Unexpected event found", nil, z.Str("peer", peer.Name), z.Str("duty", duty.String()))
				unexpectedEventsCounter.WithLabelValues(peer.Name).Add(float64(unexpectedShares[peer.ShareIdx()]))
			} else {
				absentPeers = append(absentPeers, peer.Name)
				participationGauge.WithLabelValues(duty.Type.String(), peer.Name).Set(0)
			}
		}

		if fmt.Sprint(prevAbsent[duty.Type]) != fmt.Sprint(absentPeers) {
			if len(absentPeers) == 0 {
				log.Info(ctx, "All peers participated in duty")
			} else if len(absentPeers) == len(peers) {
				log.Info(ctx, "No peers participated in duty")
			} else {
				log.Info(ctx, "Not all peers participated in duty", z.Any("absent", absentPeers))
			}
		}

		prevAbsent[duty.Type] = absentPeers
	}
}

// FetcherFetched implements core.Tracker interface.
func (t *Tracker) FetcherFetched(duty core.Duty, set core.DutyDefinitionSet, stepErr error, times core.StepTimes) {
	for pubkey := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:    duty,
			step:    fetcher,
			pubkey:  pubkey,
			stepErr: stepErr,
			start:   times.Start,
			end:     times.End,
		}:
		}
	}
}

// ConsensusProposed implements core.Tracker interface.
func (t *Tracker) ConsensusProposed(duty core.Duty, set core.UnsignedDataSet, stepErr error, times core.StepTimes) {
	for pubkey, data := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:      duty,
			step:      consensus,
			pubkey:    pubkey,
			stepErr:   stepErr,
			start:     times.Start,
			end:       times.End,
			noPayload: noPayload(data),
		}:
		}
	}
}

// DutyDBStored implements core.Tracker interface.
func (t *Tracker) DutyDBStored(duty core.Duty, set core.UnsignedDataSet, stepErr error, times core.StepTimes) {
	for pubkey, data := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:      duty,
			step:      dutyDB,
			pubkey:    pubkey,
			stepErr:   stepErr,
			start:     times.Start,
			end:       times.End,
			noPayload: noPayload(data),
		}:
		}
	}
}

// ParSigDBStoredInternal implements core.Tracker interface.
func (t *Tracker) ParSigDBStoredInternal(duty core.Duty, set core.ParSignedDataSet, stepErr error, times core.StepTimes) {
	for pubkey, parSig := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:    duty,
			step:    parSigDBInternal,
			pubkey:  pubkey,
			parSig:  &parSig,
			stepErr: stepErr,
			start:   times.Start,
			end:     times.End,
		}:
		}
	}
}

// ParSigExBroadcasted implements core.Tracker interface.
func (t *Tracker) ParSigExBroadcasted(duty core.Duty, set core.ParSignedDataSet, stepErr error, times core.StepTimes) {
	for pubkey, parSig := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:    duty,
			step:    parSigEx,
			pubkey:  pubkey,
			parSig:  &parSig,
			stepErr: stepErr,
			start:   times.Start,
			end:     times.End,
		}:
		}
	}
}

// ParSigDBStoredExternal implements core.Tracker interface.
func (t *Tracker) ParSigDBStoredExternal(duty core.Duty, set core.ParSignedDataSet, stepErr error, times core.StepTimes) {
	for pubkey, parSig := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:    duty,
			step:    parSigDBExternal,
			pubkey:  pubkey,
			parSig:  &parSig,
			stepErr: stepErr,
			start:   times.Start,
			end:     times.End,
		}:
		}
	}
}

// SigAggAggregated implements core.Tracker interface.
func (t *Tracker) SigAggAggregated(duty core.Duty, set map[core.PubKey][]core.ParSignedData, stepErr error, times core.StepTimes) {
	for pubkey := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:    duty,
			step:    sigAgg,
			pubkey:  pubkey,
			stepErr: stepErr,
			start:   times.Start,
			end:     times.End,
		}:
		}
	}
}

// AggSigDBStored implements core.Tracker interface.
func (t *Tracker) AggSigDBStored(duty core.Duty, set core.SignedDataSet, stepErr error, times core.StepTimes) {
	for pubkey := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:    duty,
			step:    aggSigDB,
			pubkey:  pubkey,
			stepErr: stepErr,
			start:   times.Start,
			end:     times.End,
		}:
		}
	}
}

// BroadcasterBroadcast implements core.Tracker interface.
func (t *Tracker) BroadcasterBroadcast(duty core.Duty, set core.SignedDataSet, stepErr error, times core.StepTimes) {
	for pubkey := range set {
		select {
		case <-t.quit:
			return
		case t.input <- event{
			duty:    duty,
			step:    bcast,
			pubkey:  pubkey,
			stepErr: stepErr,
			start:   times.Start,
			end:     times.End,
		}:
		}
	}
}

// ConsensusDecided implements core.Tracker interface.
func (t *Tracker) ConsensusDecided(_ context.Context, duty core.Duty, round int64, firstLeader int64) {
	if duty.Type == core.DutyInfoSync {
		return // The priority protocol's duties are not tracked.
	}

	select {
	case <-t.quit:
		return
	case t.decidedInput <- decidedEvent{duty: duty, decision: decision{round: round, firstLeader: firstLeader}}:
	}
}

func (t *Tracker) InclusionChecked(duty core.Duty, key core.PubKey, _ core.SignedData, err error) {
	select {
	case <-t.quit:
		return
	case t.input <- event{
		duty:    duty,
		step:    chainInclusion,
		pubkey:  key,
		stepErr: err,
	}:
	}
}

func reportParSigs(ctx context.Context, duty core.Duty, parsigMsgs parsigsByMsg) {
	// Sync committee messages don't go through consensus: each node signs its own beacon
	// node's head block root, so peers legitimately split into cohorts by head. Report these
	// per-slot (all validators share the head root) via a dedicated per-peer metric and log.
	if duty.Type == core.DutySyncMessage {
		reportSyncMessageCohorts(ctx, duty, parsigMsgs)
		return
	}

	// A proposer authorizes several builders for the same slot with distinct request auths, and
	// which builder's auth a peer is kept with depends on the event order, so differing message
	// roots are expected (see analyseDutyFailed).
	if duty.Type == core.DutyBuilderPreferences {
		return
	}

	if parsigMsgs.MsgRootsConsistent() {
		return // Nothing to report.
	}

	inconsistentCounter.WithLabelValues(duty.Type.String()).Inc()

	for pubkey, parsigsByRoot := range parsigMsgs {
		if len(parsigsByRoot) <= 1 {
			continue // Nothing to report for this pubkey.
		}

		// Build one entry per distinct root showing which shares submitted it and a sample parsig.
		type rootEntry struct {
			MsgRoot    string          `json:"msg_root"`
			ShareIdxs  []int           `json:"share_idxs"`
			SignedData json.RawMessage `json:"signed_data"`
		}

		entries := make([]rootEntry, 0, len(parsigsByRoot))
		for root, parsigs := range parsigsByRoot {
			var idxs []int
			for _, parsig := range parsigs {
				idxs = append(idxs, parsig.ShareIdx)
			}

			sample, err := json.Marshal(parsigs[0].SignedData)
			if err != nil {
				sample = json.RawMessage(fmt.Sprintf("%q", err.Error()))
			}

			entries = append(entries, rootEntry{
				MsgRoot:    hex.EncodeToString(root[:]),
				ShareIdxs:  idxs,
				SignedData: sample,
			})
		}

		entriesJSON, err := json.Marshal(entries)
		if err != nil {
			entriesJSON = json.RawMessage(fmt.Sprintf("%q", err.Error()))
		}

		// DutySyncMessage is handled earlier via reportSyncMessageCohorts. Sync contribution and
		// selection proof inconsistency is expected (per-validator, per-subcommittee) so log at debug.
		if duty.Type == core.DutySyncContribution || duty.Type == core.DutyPrepareSyncContribution {
			log.Debug(ctx, "Inconsistent sync committee partial signed data",
				z.Any("pubkey", pubkey),
				z.Any("duty", duty),
				z.Int("distinct_roots", len(parsigsByRoot)),
				z.Str("data_by_root", string(entriesJSON)))
		} else {
			log.Warn(ctx, "Inconsistent partial signed data", nil,
				z.Any("pubkey", pubkey),
				z.Any("duty", duty),
				z.Int("distinct_roots", len(parsigsByRoot)),
				z.Str("data_by_root", string(entriesJSON)))
		}
	}
}

// cohort is a group of share indices that signed the same message root for a slot.
type cohort struct {
	root      [32]byte
	shareIdxs []int // sorted ascending
}

// computeSyncCohorts groups the share indices that signed each head block root for a sync
// message duty into cohorts, collapsed across all validators (which share the head root).
// Cohorts are sorted by size descending, then root ascending, so their slice index is a
// deterministic rank (0 = largest cohort).
func computeSyncCohorts(parsigMsgs parsigsByMsg) []cohort {
	// Sync messages share one head root, so a share index appears once per validator per
	// root; collect the distinct set of share indices per root.
	idxsByRoot := make(map[[32]byte]map[int]bool)

	for _, byRoot := range parsigMsgs {
		for root, parsigs := range byRoot {
			set, ok := idxsByRoot[root]
			if !ok {
				set = make(map[int]bool)
				idxsByRoot[root] = set
			}

			for _, parsig := range parsigs {
				set[parsig.ShareIdx] = true
			}
		}
	}

	cohorts := make([]cohort, 0, len(idxsByRoot))

	for root, set := range idxsByRoot {
		idxs := make([]int, 0, len(set))
		for idx := range set {
			idxs = append(idxs, idx)
		}

		slices.Sort(idxs)
		cohorts = append(cohorts, cohort{root: root, shareIdxs: idxs})
	}

	slices.SortFunc(cohorts, func(a, b cohort) int {
		if n := len(b.shareIdxs) - len(a.shareIdxs); n != 0 {
			return n // Larger cohort first (rank ascending by size descending).
		}

		return bytes.Compare(a.root[:], b.root[:]) // Deterministic tie-break.
	})

	return cohorts
}

// reportSyncMessageCohorts instruments per-peer head disagreement for a sync message duty.
// It emits the cohort rank metric for every peer that signed (on agreement all peers are
// rank 0) and warns once per slot when peers signed more than one head block root.
func reportSyncMessageCohorts(ctx context.Context, duty core.Duty, parsigMsgs parsigsByMsg) {
	cohorts := computeSyncCohorts(parsigMsgs)
	if len(cohorts) == 0 {
		return
	}

	dutyLabel := duty.Type.String()

	for rank, c := range cohorts {
		rankLabel := strconv.Itoa(rank)
		for _, shareIdx := range c.shareIdxs {
			// peer_idx is 0-based (shareIdx-1) to match the core_parsigdb_store convention.
			cohortRank.WithLabelValues(dutyLabel, strconv.Itoa(shareIdx-1), rankLabel).Inc()
		}
	}

	if len(cohorts) <= 1 {
		return // Consistent: metric emitted, no disagreement to warn about.
	}

	inconsistentCounter.WithLabelValues(dutyLabel).Inc()

	// Build one entry per distinct head root showing which shares signed it. The signed data
	// sample is omitted: the root and share indices are the per-slot cohort table.
	type rootEntry struct {
		MsgRoot   string `json:"msg_root"`
		ShareIdxs []int  `json:"share_idxs"`
	}

	entries := make([]rootEntry, 0, len(cohorts))
	for _, c := range cohorts {
		entries = append(entries, rootEntry{
			MsgRoot:   hex.EncodeToString(c.root[:]),
			ShareIdxs: c.shareIdxs,
		})
	}

	entriesJSON, err := json.Marshal(entries)
	if err != nil {
		entriesJSON = json.RawMessage(fmt.Sprintf("%q", err.Error()))
	}

	log.Warn(ctx, "Sync committee head disagreement", nil,
		z.Any("duty", duty),
		z.U64("slot", duty.Slot),
		z.Int("distinct_roots", len(cohorts)),
		z.Str("data_by_root", string(entriesJSON)))
}
