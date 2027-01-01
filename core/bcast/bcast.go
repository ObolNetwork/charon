// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package bcast provides the core workflow's broadcaster component that
// broadcasts/submits aggregated signed duty data to the beacon node.
package bcast

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/signing"
	"github.com/obolnetwork/charon/tbls"
)

// New returns a new broadcaster instance.
func New(ctx context.Context, eth2Cl eth2wrap.Client, forkSchedule func() eth2wrap.ForkForkSchedule, opts ...Option) (Broadcaster, error) {
	delayFunc, err := newDelayFunc(ctx, eth2Cl, forkSchedule)
	if err != nil {
		return Broadcaster{}, err
	}

	b := Broadcaster{
		eth2Cl:    eth2Cl,
		delayFunc: delayFunc,
	}

	for _, opt := range opts {
		opt(&b)
	}

	return b, nil
}

// Option configures the broadcaster.
type Option func(*Broadcaster)

// WithBuilderConfigFunc sets the func returning the builder configuration whose builders the aggregated
// builder request auths are submitted to the beacon node for.
func WithBuilderConfigFunc(config func() *gloas.BuilderConfig) Option {
	return func(b *Broadcaster) {
		b.builderConfigFunc = config
	}
}

type Broadcaster struct {
	eth2Cl            eth2wrap.Client
	delayFunc         func(slot uint64, duty core.DutyType) time.Duration
	builderConfigFunc func() *gloas.BuilderConfig
	awaitProposalFunc func(ctx context.Context, slot uint64) (core.VersionedProposal, error)
	awaitContentsFunc func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error)
}

// RegisterAwaitVersionedProposal registers the function to query this node's agreed proposal of a
// slot, whose builder URL a gloas proposal is published with.
func (b *Broadcaster) RegisterAwaitVersionedProposal(fn func(ctx context.Context, slot uint64) (core.VersionedProposal, error)) {
	b.awaitProposalFunc = fn
}

// RegisterAwaitPayloadContents registers the function to query the agreed execution payload
// contents of a self-built gloas proposal by slot and block root, whose blobs and KZG proofs an
// aggregated execution payload envelope is published with.
func (b *Broadcaster) RegisterAwaitPayloadContents(fn func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error)) {
	b.awaitContentsFunc = fn
}

// envelopeWithBlobs returns the aggregated execution payload envelope with the blobs and KZG proofs
// to publish it with. Partial signatures carry the signed envelope alone, so the blobs and proofs
// come from this node's agreed contents of the envelope's block (the envelope doesn't commit to
// its blobs, so a block without blobs looks the same and gets none). An envelope aggregated from
// the partials of older nodes may carry them already: those are the agreed ones too, so it is
// published as it is.
func (b Broadcaster) envelopeWithBlobs(ctx context.Context, slot uint64, envelope core.SignedExecutionPayloadEnvelope) (core.SignedExecutionPayloadEnvelope, error) {
	if len(envelope.Blobs) > 0 || len(envelope.KZGProofs) > 0 {
		return envelope, nil
	}

	signed := envelope.SignedExecutionPayloadEnvelope
	if signed == nil || signed.Message == nil {
		return core.SignedExecutionPayloadEnvelope{}, errors.New("nil execution payload envelope message")
	}

	if b.awaitContentsFunc == nil {
		// Not wired: publish it as aggregated (a block without blobs needs none).
		return envelope, nil
	}

	agreed, err := b.awaitContentsFunc(ctx, slot, signed.Message.BeaconBlockRoot)
	if err != nil {
		return core.SignedExecutionPayloadEnvelope{}, errors.Wrap(err, "await agreed execution payload contents")
	}

	if agreed == nil || agreed.GloasContents == nil || agreed.GloasContents.ExecutionPayloadEnvelope == nil {
		return core.SignedExecutionPayloadEnvelope{}, errors.New("agreed proposal has no execution payload contents")
	}

	// The agreed contents are stored by block root; check they are this envelope's too.
	root, err := signed.Message.HashTreeRoot()
	if err != nil {
		return core.SignedExecutionPayloadEnvelope{}, errors.Wrap(err, "hash tree root aggregated envelope")
	}

	agreedRoot, err := agreed.GloasContents.ExecutionPayloadEnvelope.HashTreeRoot()
	if err != nil {
		return core.SignedExecutionPayloadEnvelope{}, errors.Wrap(err, "hash tree root agreed envelope")
	}

	if root != agreedRoot {
		return core.SignedExecutionPayloadEnvelope{}, errors.New("aggregated and agreed execution payload envelopes differ")
	}

	envelope.KZGProofs = agreed.GloasContents.KZGProofs
	envelope.Blobs = agreed.GloasContents.Blobs

	return envelope, nil
}

// builderSourceUnknown is the builder source of a published gloas proposal whose builder bid can't
// be told apart, as its bid or this node's agreed proposal isn't available.
const builderSourceUnknown = "unknown"

// agreedProposalTimeout bounds the lookup of the agreed proposal when publishing a block. It is
// agreed before the validator clients sign it, so the lookup returns at once unless it is gone.
const agreedProposalTimeout = 100 * time.Millisecond

// agreedBuilderURL returns the builder URL of this node's agreed proposal of the slot, or false if it
// can't be found in time, so the block is still published.
func (b Broadcaster) agreedBuilderURL(ctx context.Context, slot uint64) (string, bool) {
	if b.awaitProposalFunc == nil {
		return "", false
	}

	ctx, cancel := context.WithTimeout(ctx, agreedProposalTimeout)
	defer cancel()

	agreed, err := b.awaitProposalFunc(ctx, slot)
	if err != nil {
		log.Warn(ctx, "Publishing block proposal without its builder URL, the agreed proposal isn't available", err, z.U64("slot", slot))
		return "", false
	}

	return agreed.BuilderURL, true
}

// proposalBuilderSource returns the builder source, index and URL of a gloas proposal being
// published, the URL from this node's agreed proposal. The source is unknown if the bid or the agreed
// proposal can't be read: publishing never waits on or fails for them.
func (b Broadcaster) proposalBuilderSource(ctx context.Context, slot uint64, block core.VersionedSignedProposal) (string, uint64, string) {
	bid, err := block.EPBSBid()
	if err != nil {
		log.Warn(ctx, "Publishing block proposal without its builder source, its bid can't be read", err, z.U64("slot", slot))
		return builderSourceUnknown, 0, ""
	}

	if bid.BuilderIndex == core.BuilderIndexSelfBuild {
		return core.BuilderSourceLocal, uint64(bid.BuilderIndex), ""
	}

	builderURL, ok := b.agreedBuilderURL(ctx, slot)
	if !ok {
		return builderSourceUnknown, uint64(bid.BuilderIndex), ""
	}

	return core.BuilderSource(bid.BuilderIndex, builderURL), uint64(bid.BuilderIndex), builderURL
}

// Broadcast broadcasts the aggregated signed duty data object to the beacon-node.
func (b Broadcaster) Broadcast(ctx context.Context, duty core.Duty, set core.SignedDataSet) (err error) {
	ctx = log.WithTopic(ctx, "bcast")

	defer func() {
		if err == nil {
			instrumentDuty(duty, b.delayFunc(duty.Slot, duty.Type))
		}
	}()

	//nolint:revive // `case core.DutyRandao` and `case core.DutyPrepareAggregator` having same result is not an issue, it improves readability.
	switch duty.Type {
	case core.DutyAttester:
		atts, err := setToAttestations(set)
		if err != nil {
			return err
		}

		checkValIdxs := false

		for _, att := range atts {
			// Do not check for validator index pre-electra, as it is not expected.
			if att.Version < eth2spec.DataVersionElectra {
				break
			}

			if att.ValidatorIndex == nil {
				checkValIdxs = true
				break
			}
		}
		// This has been introduced because of a bug in electra for versions v1.3.0, v1.3.1, v1.4.0 and v1.4.1.
		// The code block below will be triggered only if:
		// - there is a charon node in the cluster at one of the above mentioned versions;
		// - the current charon node has received partially signed attestations ONLY from such nodes.
		//
		// As long as charon has received at least one partially signed attestation in its threshold signatures from either:
		// - its own VC;
		// - another charon node at version v1.3.2, v1.4.2 or newer
		// this (expensive) code block will not be triggered.
		if checkValIdxs {
			log.Warn(ctx, "One or more cluster nodes are running outdated Charon versions (v1.3.0, v1.3.1, v1.4.0, or v1.4.1) which cause performance degradation; operators should upgrade all nodes to v1.3.2, v1.4.2, or newer", errors.New("peer version causes slowdown"))

			if len(atts) == 0 {
				return errors.New("no attestations")
			}

			att0Data, err := atts[0].Data()
			if err != nil {
				return errors.Wrap(err, "attestation 0 data")
			}

			epoch := att0Data.Target.Epoch

			valIdxs, err := resolveActiveValidatorsIndices(ctx, b.eth2Cl, epoch)
			if err != nil {
				return errors.Wrap(err, "resolve active validators")
			}
			// Resolve all attester duties that the cluster has for the attestation's epoch.
			resp, err := b.eth2Cl.AttesterDuties(ctx, &eth2api.AttesterDutiesOpts{Epoch: epoch, Indices: valIdxs})
			if err != nil {
				return errors.Wrap(err, "fetch attester duties")
			}
			// Get the signing domain, used later for verifying the signature.
			domain, err := signing.GetDomain(ctx, b.eth2Cl, signing.DomainBeaconAttester, epoch)
			if err != nil {
				return err
			}

			// Try to find the matching attester duty and attestation by verifying the full aggregated signature of the attestation with the pubkey found in the attester duty.
			// Once match is found, update the attestation's validator index with the one from the attester duty.
			for _, attDuty := range resp.Data {
				// If the duty's slot is not the same as the attestation's slot, continue to the next duty.
				if attDuty.Slot != att0Data.Slot {
					continue
				}

				for _, att := range atts {
					attData, err := att.Data()
					if err != nil {
						return errors.Wrap(err, "attestation data")
					}

					attDataRoot, err := attData.HashTreeRoot()
					if err != nil {
						return errors.Wrap(err, "compute hash tree root of attestation")
					}

					attSig, err := att.Signature()
					if err != nil {
						return errors.Wrap(err, "aggregate signature of attestation")
					}

					sigData, err := (&eth2p0.SigningData{ObjectRoot: attDataRoot, Domain: domain}).HashTreeRoot()
					if err != nil {
						return errors.Wrap(err, "signing data hash tree root")
					}

					err = tbls.Verify(tbls.PublicKey(attDuty.PubKey), sigData[:], tbls.Signature(attSig))
					if err == nil {
						att.ValidatorIndex = &attDuty.ValidatorIndex
						break
					} else if !errors.Is(err, tbls.ErrSigNotVerified) {
						return errors.Wrap(err, "sig verification")
					}
				}
			}
		}

		err = b.eth2Cl.SubmitAttestations(ctx, &eth2api.SubmitAttestationsOpts{Attestations: atts})
		if err != nil && strings.Contains(err.Error(), "PriorAttestationKnown") {
			// Lighthouse isn't idempotent, so just swallow this non-issue.
			// See reference github.com/attestantio/go-eth2-client@v0.11.7/multi/submitattestations.go:38
			err = nil
		}

		if err != nil {
			return err
		}

		log.Info(ctx, "Successfully submitted v2 attestations to beacon node",
			z.Any("delay", b.delayFunc(duty.Slot, core.DutyAttester)),
			z.Int("amount", len(atts)),
		)

		return nil
	case core.DutyProposer:
		pubkey, aggData, err := setToOne(set)
		if err != nil {
			return err
		}

		var (
			block core.VersionedSignedProposal
			ok    bool
		)

		block, ok = aggData.(core.VersionedSignedProposal)
		if !ok {
			return errors.New("invalid proposal")
		}

		// From the gloas fork the bid tells where the execution payload comes from.
		var (
			source     string
			builderURL string
			bidFields  []z.Field
		)

		if block.Version >= eth2spec.DataVersionGloas {
			var builderIndex uint64

			source, builderIndex, builderURL = b.proposalBuilderSource(ctx, duty.Slot, block)
			bidFields = []z.Field{
				z.Str("builder_source", source),
				z.U64("builder_index", builderIndex),
				z.Str("builder_url", builderURL),
			}
		}

		if block.Blinded {
			var blinded eth2api.VersionedSignedBlindedProposal

			blinded, err = block.ToBlinded()
			if err != nil {
				return errors.Wrap(err, "convert to blinded proposal")
			}

			err = b.eth2Cl.SubmitBlindedProposal(ctx, &eth2api.SubmitBlindedProposalOpts{
				Proposal: &blinded,
			})
		} else {
			opts := &eth2api.SubmitProposalOpts{
				Proposal: &block.VersionedSignedProposal,
			}

			// Forward the agreed direct builder as the beacon node spelled it, so the beacon node
			// sends it the signed block for its payload reveal.
			if source == core.BuilderSourceDirect {
				opts.BuilderURL = builderURL
			}

			if block.Version >= eth2spec.DataVersionGloas {
				bidFields = append(bidFields, z.Bool("builder_url_forwarded", opts.BuilderURL != ""))
			}

			err = b.eth2Cl.SubmitProposal(ctx, opts)
		}

		logFields := []z.Field{
			z.Any("delay", b.delayFunc(duty.Slot, core.DutyProposer)),
			z.Any("pubkey", pubkey),
		}
		// The blinded flag does not apply from the gloas fork onwards, where proposals are
		// discriminated by execution payload inclusion instead.
		if block.Version < eth2spec.DataVersionGloas {
			logFields = append(logFields, z.Bool("blinded", block.Blinded))
		}

		logFields = append(logFields, bidFields...)

		if err == nil {
			if source != "" && source != builderSourceUnknown {
				var builder string
				if source == core.BuilderSourceDirect {
					builder = builderLabel(builderURL)
				}

				proposalSourceCounter.WithLabelValues(source, builder).Inc()
			}

			log.Info(ctx, "Successfully submitted block proposal to beacon node", logFields...)
		} else {
			log.Error(ctx, "Failed to submit block proposal to beacon node", err, logFields...)
		}

		return err

	case core.DutyExecutionPayloadEnvelope:
		pubkey, aggData, err := setToOne(set)
		if err != nil {
			return err
		}

		envelope, ok := aggData.(core.SignedExecutionPayloadEnvelope)
		if !ok {
			return errors.New("invalid execution payload envelope")
		}

		envelope, err = b.envelopeWithBlobs(ctx, duty.Slot, envelope)
		if err != nil {
			return err
		}

		err = b.eth2Cl.SubmitExecutionPayloadEnvelope(ctx, &eth2api.SubmitExecutionPayloadEnvelopeOpts{
			SignedExecutionPayloadEnvelope: &eth2spec.VersionedSignedExecutionPayloadEnvelope{
				Version: eth2spec.DataVersionGloas,
				Gloas:   envelope.SignedExecutionPayloadEnvelope,
			},
			KZGProofs: envelope.KZGProofs,
			Blobs:     envelope.Blobs,
		})
		if err != nil && isEnvelopeBlockUnknown(err) {
			// The envelope is aggregated milliseconds after the block it reveals, so it can reach
			// the beacon node before the block is imported. Retry until it is.
			return errors.Wrap(err, "envelope block not imported yet (retryable)")
		}

		if err == nil {
			log.Info(ctx, "Successfully submitted execution payload envelope to beacon node",
				z.Any("delay", b.delayFunc(duty.Slot, core.DutyExecutionPayloadEnvelope)),
				z.Any("pubkey", pubkey),
			)
		}

		return err

	case core.DutyBuilderProposer:
		return core.ErrDeprecatedDutyBuilderProposer

	case core.DutyBuilderRegistration:
		// Builder registrations are submitted by the scheduler.
		return nil

	case core.DutyExit:
		var err error // Try submitting all exits and return last error.

		for pubkey, aggData := range set {
			exit, ok := aggData.(core.SignedVoluntaryExit)
			if !ok {
				return errors.New("invalid exit")
			}

			err = b.eth2Cl.SubmitVoluntaryExit(ctx, &exit.SignedVoluntaryExit)
			if err == nil {
				log.Info(ctx, "Successfully submitted voluntary exit to beacon node",
					z.Any("delay", b.delayFunc(duty.Slot, core.DutyExit)),
					z.Any("pubkey", pubkey),
				)
			}
		}

		return err
	case core.DutyRandao:
		// Randao is an internal duty, not broadcasted to beacon chain.
		return nil
	case core.DutyPrepareAggregator:
		// Beacon committee selections are only applicable to DVT, not broadcasted to beacon chain.
		return nil
	case core.DutyProposerPreferences:
		prefs, err := setToProposerPreferences(set)
		if err != nil {
			return err
		}

		err = b.eth2Cl.SubmitProposerPreferences(ctx, &eth2api.SubmitProposerPreferencesOpts{Preferences: prefs})
		if err == nil {
			log.Info(ctx, "Successfully submitted proposer preferences to beacon node",
				z.Any("delay", b.delayFunc(duty.Slot, core.DutyProposerPreferences)),
				z.Int("amount", len(prefs)),
			)
		}

		return err
	case core.DutyBuilderPreferences:
		entries, err := b.builderPreferencesEntries(ctx, set)
		if err != nil {
			return err
		} else if len(entries) == 0 {
			return nil
		}

		err = b.eth2Cl.SubmitBuilderPreferences(ctx, &eth2api.SubmitBuilderPreferencesOpts{Entries: entries})
		if err == nil {
			log.Info(ctx, "Successfully submitted builder preferences to beacon node",
				z.Any("delay", b.delayFunc(duty.Slot, core.DutyBuilderPreferences)),
				z.Int("amount", len(entries)),
			)

			return nil
		}

		return handleBuilderPreferencesError(ctx, err, entries)
	case core.DutyAggregator:
		aggAndProofs, err := setToAggAndProof(set)
		if err != nil {
			return err
		}

		err = b.eth2Cl.SubmitAggregateAttestations(ctx, aggAndProofs)
		if err != nil {
			return err
		}

		log.Info(ctx, "Successfully submitted v2 attestation aggregations to beacon node",
			z.Any("delay", b.delayFunc(duty.Slot, core.DutyAggregator)),
			z.Int("amount", len(aggAndProofs.SignedAggregateAndProofs)),
		)

		return nil
	case core.DutySyncMessage:
		msgs, err := setToSyncMessages(set)
		if err != nil {
			return err
		}

		err = b.eth2Cl.SubmitSyncCommitteeMessages(ctx, msgs)
		if err == nil {
			log.Info(ctx, "Successfully submitted sync committee messages to beacon node",
				z.Any("delay", b.delayFunc(duty.Slot, core.DutyAggregator)),
			)
		}

		return err
	case core.DutyPrepareSyncContribution:
		// Sync committee selections are only applicable to DVT, not broadcasted to beacon chain.
		return nil
	case core.DutySyncContribution:
		contributions, err := setToSyncContributions(set)
		if err != nil {
			return err
		}

		err = b.eth2Cl.SubmitSyncCommitteeContributions(ctx, contributions)
		if err == nil {
			log.Info(ctx, "Successfully submitted sync committee contributions to beacon node",
				z.Any("delay", b.delayFunc(duty.Slot, core.DutySyncContribution)),
			)
		}

		return err
	case core.DutyPayloadAttestation:
		msgs, err := setToPayloadAttestationMessages(set)
		if err != nil {
			return err
		}

		err = b.eth2Cl.SubmitPayloadAttestationMessages(ctx, msgs)
		if err == nil {
			log.Info(ctx, "Successfully submitted payload attestation messages to beacon node",
				z.Any("delay", b.delayFunc(duty.Slot, core.DutyPayloadAttestation)),
				z.Int("amount", len(msgs.Messages)),
			)
		}

		return err
	default:
		return errors.New("unsupported duty type")
	}
}

// setToSyncContributions converts a set of signed data into a list of sync committee contributions.
func setToSyncContributions(set core.SignedDataSet) ([]*altair.SignedContributionAndProof, error) {
	var resp []*altair.SignedContributionAndProof

	for _, contribution := range set {
		contribution, ok := contribution.(core.SignedSyncContributionAndProof)
		if !ok {
			return nil, errors.New("invalid sync committee contribution")
		}

		resp = append(resp, &contribution.SignedContributionAndProof)
	}

	return resp, nil
}

// setToSyncMessages converts a set of signed data into a list of sync committee messages.
func setToSyncMessages(set core.SignedDataSet) ([]*altair.SyncCommitteeMessage, error) {
	var resp []*altair.SyncCommitteeMessage

	for _, msg := range set {
		msg, ok := msg.(core.SignedSyncMessage)
		if !ok {
			return nil, errors.New("invalid sync committee message")
		}

		resp = append(resp, &msg.SyncCommitteeMessage)
	}

	return resp, nil
}

// setToAggAndProof converts a set of signed data into a list of versioned aggregate and proofs.
func setToAggAndProof(set core.SignedDataSet) (*eth2api.SubmitAggregateAttestationsOpts, error) {
	var resp []*eth2spec.VersionedSignedAggregateAndProof

	for _, aggAndProof := range set {
		aggAndProof, ok := aggAndProof.(core.VersionedSignedAggregateAndProof)
		if !ok {
			return nil, errors.New("invalid aggregate and proof")
		}

		resp = append(resp, &aggAndProof.VersionedSignedAggregateAndProof)
	}

	return &eth2api.SubmitAggregateAttestationsOpts{SignedAggregateAndProofs: resp}, nil
}

// setToPayloadAttestationMessages converts a set of signed data into payload attestation message submission options.
func setToPayloadAttestationMessages(set core.SignedDataSet) (*eth2api.SubmitPayloadAttestationMessagesOpts, error) {
	var resp []*eth2spec.VersionedPayloadAttestationMessage

	for _, msg := range set {
		msg, ok := msg.(core.VersionedPayloadAttestationMessage)
		if !ok {
			return nil, errors.New("invalid payload attestation message")
		}

		resp = append(resp, &msg.VersionedPayloadAttestationMessage)
	}

	return &eth2api.SubmitPayloadAttestationMessagesOpts{Messages: resp}, nil
}

// builderPreferencesEntries returns the builder preferences entries of the aggregated builder
// request auths: each auth is submitted for the configured builders it authorizes, identified by
// its auth data, which builders sharing a host share. The builder's URL and maximum execution
// payment come from charon's builder configuration, which is identical across the cluster.
func (b Broadcaster) builderPreferencesEntries(ctx context.Context, set core.SignedDataSet) ([]*gloas.BuilderPreferencesEntry, error) {
	var resp []*gloas.BuilderPreferencesEntry

	for pubkey, data := range set {
		auth, ok := data.(core.SignedBuilderRequestAuth)
		if !ok || auth.Message == nil {
			return nil, errors.New("invalid builder request auth")
		}

		builders := b.configuredBuilders(auth.Message.Data)
		if len(builders) == 0 {
			log.Warn(ctx, "Not submitting builder request auth of a builder that isn't configured", nil,
				z.Str("auth_data", string(auth.Message.Data)))

			continue
		}

		pubkeyBytes, err := pubkey.Bytes()
		if err != nil {
			return nil, err
		}

		for _, builder := range builders {
			resp = append(resp, &gloas.BuilderPreferencesEntry{
				ProposerPubkey:      eth2p0.BLSPubKey(pubkeyBytes),
				URL:                 builder.URL,
				Auth:                &auth.SignedBuilderRequestAuth,
				MaxExecutionPayment: builder.MaxExecutionPayment,
			})
		}
	}

	return resp, nil
}

// configuredBuilders returns the configured builder entries the auth data identifies, in
// configured order: several when builders share a host, e.g. on different ports.
func (b Broadcaster) configuredBuilders(authData []byte) []*gloas.BuilderEntry {
	if b.builderConfigFunc == nil {
		return nil
	}

	config := b.builderConfigFunc()
	if config == nil {
		return nil
	}

	var resp []*gloas.BuilderEntry

	for _, entry := range config.Builders {
		data, err := eth2util.BuilderAuthData(string(entry.URL))
		if err == nil && string(data) == string(authData) {
			resp = append(resp, entry)
		}
	}

	return resp
}

// handleBuilderPreferencesError handles a failed builder preferences submission. Like validator
// registrations, a rejected submission isn't retried: the beacon node submitted the other entries
// (400) or doesn't serve the endpoint (404), and the auth reaches the builder with the bid request
// at proposal time regardless. Any other error is returned for the caller to retry.
func handleBuilderPreferencesError(ctx context.Context, err error, entries []*gloas.BuilderPreferencesEntry) error {
	var apiErr *eth2api.Error
	if !errors.As(err, &apiErr) {
		return err
	}

	switch apiErr.StatusCode {
	case http.StatusBadRequest:
		for _, failure := range builderPreferencesFailures(apiErr.Data, entries) {
			log.Warn(ctx, "Builder rejected builder preferences", nil,
				z.Str("builder", failure.builder), z.Str("message", failure.message))
			builderPreferencesRejected.WithLabelValues(failure.builder).Inc()
		}

		return nil
	case http.StatusNotFound:
		log.Warn(ctx, "Beacon node doesn't support submitting builder preferences, builders only receive the request auth with the bid request", err)

		return nil
	default:
		return err
	}
}

// builderPreferencesFailure is a builder's rejection of its builder preferences entry.
type builderPreferencesFailure struct {
	builder string
	message string
}

// builderPreferencesFailures returns the failed entries of a builder preferences submission from
// the beacon node's indexed error message. If it can't be parsed, the whole submission is reported.
func builderPreferencesFailures(data []byte, entries []*gloas.BuilderPreferencesEntry) []builderPreferencesFailure {
	var indexed struct {
		Message  string `json:"message"`
		Failures []struct {
			Index   int    `json:"index"`
			Message string `json:"message"`
		} `json:"failures"`
	}

	if err := json.Unmarshal(data, &indexed); err != nil || len(indexed.Failures) == 0 {
		return []builderPreferencesFailure{{builder: "unknown", message: strings.TrimSpace(string(data))}}
	}

	var resp []builderPreferencesFailure

	for _, failure := range indexed.Failures {
		builder := "unknown"
		if failure.Index >= 0 && failure.Index < len(entries) {
			builder = string(entries[failure.Index].URL)
		}

		resp = append(resp, builderPreferencesFailure{builder: builder, message: failure.Message})
	}

	return resp
}

// setToProposerPreferences converts a set of signed data into a list of signed proposer preferences.
func setToProposerPreferences(set core.SignedDataSet) ([]*gloas.SignedProposerPreferences, error) {
	var resp []*gloas.SignedProposerPreferences

	for _, prefs := range set {
		prefs, ok := prefs.(core.SignedProposerPreferences)
		if !ok {
			return nil, errors.New("invalid proposer preferences")
		}

		resp = append(resp, &prefs.SignedProposerPreferences)
	}

	return resp, nil
}

// setToOne converts a set of signed data into a single signed data.
func setToOne(set core.SignedDataSet) (core.PubKey, core.SignedData, error) {
	if len(set) != 1 {
		return "", nil, errors.New("expected one item in set")
	}

	for pubkey, data := range set {
		return pubkey, data, nil
	}

	return "", nil, errors.New("expected one item in set")
}

// setToAttestations converts a set of signed data into a list of versioned attestations.
func setToAttestations(set core.SignedDataSet) ([]*eth2spec.VersionedAttestation, error) {
	var resp []*eth2spec.VersionedAttestation

	for _, att := range set {
		att, ok := att.(core.VersionedAttestation)
		if !ok {
			return nil, errors.New("invalid attestation")
		}

		resp = append(resp, &att.VersionedAttestation)
	}

	return resp, nil
}

// newDelayFunc returns a function that calculates the delay since the expected duty submission.
func newDelayFunc(ctx context.Context, eth2Cl eth2wrap.Client, forkSchedule func() eth2wrap.ForkForkSchedule) (func(slot uint64, duty core.DutyType) time.Duration, error) {
	genesisTime, err := eth2wrap.FetchGenesisTime(ctx, eth2Cl)
	if err != nil {
		return nil, err
	}

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, eth2Cl)
	if err != nil {
		return nil, err
	}

	slotOffsetFunc, err := core.NewSlotOffsetFunc(ctx, eth2Cl, forkSchedule)
	if err != nil {
		return nil, err
	}

	return func(slot uint64, duty core.DutyType) time.Duration {
		slotStart := genesisTime.Add(slotDuration * time.Duration(slot))

		// Note that sync message submissions are expected from the start of the slot, even though
		// the spec defines a deadline for them, since charon doesn't schedule them.
		var offset time.Duration

		switch duty {
		case core.DutyAttester, core.DutyAggregator, core.DutySyncContribution, core.DutyPayloadAttestation, core.DutyExecutionPayloadEnvelope:
			offset = slotOffsetFunc(core.Duty{Slot: slot, Type: duty})
		case core.DutyProposerPreferences:
			// Proposer preferences target a future proposal slot. They are computable from the
			// start of epoch E-1 for a proposal slot in epoch E, when the E-2 dependent root they
			// sign over is anchored, so report the delay since that earliest possible submission time.
			slotsIntoEpoch := slot % slotsPerEpoch
			offset = -time.Duration(slotsIntoEpoch+slotsPerEpoch) * slotDuration
		default:
		}

		return time.Since(slotStart.Add(offset))
	}, nil
}

// resolveActiveValidatorsIndices returns the active validators (including their validator index) for the slot.
func resolveActiveValidatorsIndices(ctx context.Context, eth2Cl eth2wrap.Client, epoch eth2p0.Epoch) ([]eth2p0.ValidatorIndex, error) {
	eth2Resp, err := eth2Cl.CompleteValidators(ctx)
	if err != nil {
		return nil, err
	}

	var indices []eth2p0.ValidatorIndex

	for index, val := range eth2Resp {
		if val == nil || val.Validator == nil {
			return nil, errors.New("validator data is nil")
		}

		// Check for active validators for the given epoch.
		// The activation epoch needs to be checked in cases where this function is called before the epoch starts.
		if !val.Status.IsActive() && val.Validator.ActivationEpoch != epoch {
			continue
		}

		indices = append(indices, index)
	}

	return indices, nil
}

// isEnvelopeBlockUnknown returns true if the beacon node rejected an execution payload envelope
// because it has not imported the envelope's beacon block. eth2http doesn't return structured
// errors, so this matches the rejection text of each beacon node.
func isEnvelopeBlockUnknown(err error) bool {
	for _, msg := range []string{
		"BlockRootUnknown",                      // Lighthouse
		"beacon block root is unknown",          // Prysm
		"Block not found for beacon block root", // Lodestar
		`Failed broadcast validation"`,          // Teku: its only result without a description, saved while the block is unknown
	} {
		if strings.Contains(err.Error(), msg) {
			return true
		}
	}

	return false
}
