// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi

import (
	"context"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2v1gloas "github.com/attestantio/go-eth2-client/api/v1/gloas"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/featureset"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/tracer"
	"github.com/obolnetwork/charon/app/version"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/signing"
	"github.com/obolnetwork/charon/tbls"
	"github.com/obolnetwork/charon/tbls/tblsconv"
)

const (
	defaultGasLimit = 30000000

	// statelessContentsTimeout bounds how long a stateless gloas proposal request waits for the
	// shared execution payload contents before being served the stateful form, the block alone:
	// the contents normally follow the decision within a few hundred milliseconds.
	statelessContentsTimeout = 500 * time.Millisecond
)

// SlotFromTimestamp returns the Ethereum slot associated to a timestamp, given the genesis configuration fetched
// from client.
func SlotFromTimestamp(ctx context.Context, client eth2wrap.Client, timestamp time.Time) (eth2p0.Slot, error) {
	genesisTime, err := eth2wrap.FetchGenesisTime(ctx, client)
	if err != nil {
		return 0, err
	}

	slotDuration, _, err := eth2wrap.FetchSlotsConfig(ctx, client)
	if err != nil {
		return 0, err
	}

	if timestamp.Before(genesisTime) {
		// if timestamp is in the past (can happen in testing scenarios, there's no strict form of checking on it), fall back on current timestamp.
		nextTimestamp := time.Now()

		log.Info(
			ctx,
			"timestamp before genesis, defaulting to current timestamp",
			z.I64("genesis_timestamp", genesisTime.Unix()),
			z.I64("overridden_timestamp", timestamp.Unix()),
			z.I64("new_timestamp", nextTimestamp.Unix()),
		)

		timestamp = nextTimestamp
	}

	delta := timestamp.Sub(genesisTime)

	return eth2p0.Slot(delta / slotDuration), nil
}

// NewComponentInsecure returns a new instance of the validator API core workflow component
// that does not perform signature verification.
func NewComponentInsecure(_ *testing.T, eth2Cl eth2wrap.Client, shareIdx int) (*Component, error) {
	return &Component{
		eth2Cl:         eth2Cl,
		shareIdx:       shareIdx,
		builderEnabled: false,
		insecureTest:   true,
	}, nil
}

// NewComponent returns a new instance of the validator API core workflow component.
func NewComponent(eth2Cl eth2wrap.Client, allPubSharesByKey map[core.PubKey]map[int]tbls.PublicKey,
	shareIdx int, feeRecipientFunc func(core.PubKey) string, builderEnabled bool, targetGasLimitFunc func() uint64, opts ...Option,
) (*Component, error) {
	var (
		sharesByKey     = make(map[eth2p0.BLSPubKey]eth2p0.BLSPubKey)
		keysByShare     = make(map[eth2p0.BLSPubKey]eth2p0.BLSPubKey)
		sharesByCoreKey = make(map[core.PubKey]tbls.PublicKey)
		coreSharesByKey = make(map[core.PubKey]core.PubKey)
	)

	for corePubkey, shares := range allPubSharesByKey {
		pubshare := shares[shareIdx]

		coreShare, err := core.PubKeyFromBytes(pubshare[:])
		if err != nil {
			return nil, err
		}

		cpBytes, err := corePubkey.Bytes()
		if err != nil {
			return nil, err
		}

		pubkey, err := tblsconv.PubkeyFromBytes(cpBytes)
		if err != nil {
			return nil, err
		}

		eth2Pubkey := eth2p0.BLSPubKey(pubkey)

		eth2Share := eth2p0.BLSPubKey(pubshare)
		sharesByCoreKey[corePubkey] = pubshare
		coreSharesByKey[corePubkey] = coreShare
		sharesByKey[eth2Pubkey] = eth2Share
		keysByShare[eth2Share] = eth2Pubkey
	}

	getVerifyShareFunc := func(pubkey core.PubKey) (tbls.PublicKey, error) {
		pubshare, ok := sharesByCoreKey[pubkey]
		if !ok {
			return tbls.PublicKey{}, errors.New("unknown public key")
		}

		return pubshare, nil
	}

	getPubShareFunc := func(pubkey eth2p0.BLSPubKey) (eth2p0.BLSPubKey, bool) {
		share, ok := sharesByKey[pubkey]

		return share, ok
	}

	getPubKeyFunc := func(share eth2p0.BLSPubKey) (eth2p0.BLSPubKey, error) {
		key, ok := keysByShare[share]
		if !ok {
			for _, shares := range allPubSharesByKey {
				for keyshareIdx, pubshare := range shares {
					if eth2p0.BLSPubKey(pubshare) == share {
						return eth2p0.BLSPubKey{}, errors.New("mismatching validator client key share index, Mth key share submitted to Nth charon peer",
							z.Int("key_share_index", keyshareIdx-1), z.Int("charon_peer_index", shareIdx-1)) // 0-indexed
					}
				}
			}

			return eth2p0.BLSPubKey{}, errors.New("unknown public key")
		}

		return key, nil
	}

	c := &Component{
		getVerifyShareFunc: getVerifyShareFunc,
		getPubShareFunc:    getPubShareFunc,
		getPubKeyFunc:      getPubKeyFunc,
		sharesByKey:        coreSharesByKey,
		eth2Cl:             eth2Cl,
		shareIdx:           shareIdx,
		feeRecipientFunc:   feeRecipientFunc,
		builderEnabled:     builderEnabled,
		targetGasLimitFunc: targetGasLimitFunc,
		swallowRegFilter:   log.Filter(),
	}

	for _, opt := range opts {
		opt(c)
	}

	return c, nil
}

// Option configures a Component.
type Option func(*Component)

// WithBuilderHostsFunc sets the func returning the hosts of the builders configured on this node, which the builder
// request auths the validator client submits are compared with.
func WithBuilderHostsFunc(hosts func() []string) Option {
	return func(c *Component) {
		c.builderHostsFunc = hosts
	}
}

type Component struct {
	eth2Cl             eth2wrap.Client
	shareIdx           int
	insecureTest       bool
	feeRecipientFunc   func(core.PubKey) string
	builderEnabled     bool
	targetGasLimitFunc func() uint64
	builderHostsFunc   func() []string
	swallowRegFilter   z.Field

	// getVerifyShareFunc maps public shares (what the VC thinks as its public key)
	// to public keys (the DV root public key)
	getVerifyShareFunc func(core.PubKey) (tbls.PublicKey, error)
	// getPubShareFunc returns the public share for a root public key.
	getPubShareFunc func(eth2p0.BLSPubKey) (eth2p0.BLSPubKey, bool)
	// getPubKeyFunc returns the root public key for a public share.
	getPubKeyFunc func(eth2p0.BLSPubKey) (eth2p0.BLSPubKey, error)
	// sharesByKey contains this node's public shares (value) by root public (key)
	sharesByKey map[core.PubKey]core.PubKey

	// Registered input functions
	pubKeyByAttFunc            func(ctx context.Context, slot, commIdx, valIdx uint64) (core.PubKey, error)
	awaitAttFunc               func(ctx context.Context, slot, commIdx uint64) (*eth2p0.AttestationData, error)
	awaitPayloadAttDataFunc    func(ctx context.Context, slot uint64) (*eth2spec.VersionedPayloadAttestationData, bool, error)
	awaitVersionedProposalFunc func(ctx context.Context, slot uint64) (core.VersionedProposal, error)
	awaitPayloadContentsFunc   func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error)
	awaitSyncContributionFunc  func(ctx context.Context, slot, subcommIdx uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error)
	awaitAggAttFunc            func(ctx context.Context, slot uint64, attestationRoot eth2p0.Root, committeeIndex eth2p0.CommitteeIndex) (*eth2spec.VersionedAttestation, error)
	awaitAggSigDBFunc          func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error)
	dutyDefFunc                func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error)
	subs                       []func(context.Context, core.Duty, core.ParSignedDataSet) error
}

// RegisterAwaitVersionedProposal registers a function to query agreed proposals by providing the slot.
// It supports a single function, since it is an input of the component.
func (c *Component) RegisterAwaitVersionedProposal(fn func(ctx context.Context, slot uint64) (core.VersionedProposal, error)) {
	c.awaitVersionedProposalFunc = fn
}

// awaitProposal blocks and returns the agreed pre-gloas proposal for the slot. It errors for
// gloas onwards proposals, which are served by awaitEPBSProposal.
func (c Component) awaitProposal(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
	proposal, err := c.awaitVersionedProposalFunc(ctx, slot)
	if err != nil {
		return nil, err
	}

	if proposal.Version >= eth2spec.DataVersionGloas {
		return nil, errors.New("gloas onwards proposals are served by the epbs endpoint",
			z.Str("version", proposal.Version.String()))
	}

	return &proposal.VersionedProposal, nil
}

// awaitEPBSProposal blocks and returns the agreed ePBS proposal for the slot, from the gloas fork
// onwards. It errors for pre-gloas proposals, which are served by awaitProposal.
func (c Component) awaitEPBSProposal(ctx context.Context, slot uint64) (*eth2api.VersionedEPBSProposal, error) {
	proposal, err := c.awaitVersionedProposalFunc(ctx, slot)
	if err != nil {
		return nil, err
	}

	if proposal.Version < eth2spec.DataVersionGloas {
		return nil, errors.New("pre-gloas proposals are served by the v3 endpoint",
			z.Str("version", proposal.Version.String()))
	}

	return proposal.EPBS, nil
}

// RegisterAwaitPayloadContents registers a function to query the execution payload contents of
// self-built ePBS proposals by slot and block root.
func (c *Component) RegisterAwaitPayloadContents(fn func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error)) {
	c.awaitPayloadContentsFunc = fn
}

// RegisterAwaitAttestation registers a function to query attestation data.
// It only supports a single function, since it is an input of the component.
func (c *Component) RegisterAwaitAttestation(fn func(ctx context.Context, slot, commIdx uint64) (*eth2p0.AttestationData, error)) {
	c.awaitAttFunc = fn
}

// RegisterAwaitPayloadAttestationData registers a function to query payload attestation data.
// It only supports a single function, since it is an input of the component.
func (c *Component) RegisterAwaitPayloadAttestationData(fn func(ctx context.Context, slot uint64) (*eth2spec.VersionedPayloadAttestationData, bool, error)) {
	c.awaitPayloadAttDataFunc = fn
}

// RegisterAwaitSyncContribution registers a function to query sync contribution data.
// It only supports a single function, since it is an input of the component.
func (c *Component) RegisterAwaitSyncContribution(fn func(ctx context.Context, slot, subcommIdx uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error)) {
	c.awaitSyncContributionFunc = fn
}

// RegisterPubKeyByAttestation registers a function to query pubkeys by attestation.
// It only supports a single function, since it is an input of the component.
func (c *Component) RegisterPubKeyByAttestation(fn func(ctx context.Context, slot, commIdx, valIdx uint64) (core.PubKey, error)) {
	c.pubKeyByAttFunc = fn
}

// RegisterGetDutyDefinition registers a function to query duty definitions.
// It supports a single function, since it is an input of the component.
func (c *Component) RegisterGetDutyDefinition(fn func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error)) {
	c.dutyDefFunc = fn
}

// RegisterAwaitAggAttestation registers a function to query an aggregated attestation.
// It supports a single function, since it is an input of the component.
func (c *Component) RegisterAwaitAggAttestation(fn func(ctx context.Context, slot uint64, attestationRoot eth2p0.Root, committeeIndex eth2p0.CommitteeIndex) (*eth2spec.VersionedAttestation, error)) {
	c.awaitAggAttFunc = fn
}

// RegisterAwaitAggSigDB registers a function to query aggregated signed data from aggSigDB.
func (c *Component) RegisterAwaitAggSigDB(fn func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error)) {
	c.awaitAggSigDBFunc = fn
}

// Subscribe registers a partial signed data set store function.
// It supports multiple functions since it is the output of the component.
func (c *Component) Subscribe(fn func(context.Context, core.Duty, core.ParSignedDataSet) error) {
	c.subs = append(c.subs, func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		// Clone before calling each subscriber.
		clone, err := set.Clone()
		if err != nil {
			return err
		}

		return fn(ctx, duty, clone)
	})
}

// AttestationData implements the eth2client.AttesterDutiesProvider for the router.
func (c Component) AttestationData(ctx context.Context, opts *eth2api.AttestationDataOpts) (*eth2api.Response[*eth2p0.AttestationData], error) {
	var span trace.Span

	duty := core.NewAttesterDuty(uint64(opts.Slot))
	ctx, span = core.StartDutyTrace(ctx, duty, "core/validatorapi.AttestationData")

	span.SetAttributes(attribute.Int64("committee_index", int64(opts.CommitteeIndex)))
	defer span.End()

	att, err := c.awaitAttFunc(ctx, uint64(opts.Slot), uint64(opts.CommitteeIndex))
	if err != nil {
		return nil, err
	}

	return wrapResponse(att), nil
}

// SubmitAttestations implements the eth2client.AttestationsSubmitter for the router.
func (c Component) SubmitAttestations(ctx context.Context, attestationOpts *eth2api.SubmitAttestationsOpts) error {
	var span trace.Span

	ctx, span = tracer.Start(ctx, "core/validatorapi.SubmitAttestations")

	span.SetAttributes(attribute.Int("num_attestations", len(attestationOpts.Attestations)))
	defer span.End()

	attestations := attestationOpts.Attestations
	setsBySlot := make(map[uint64]core.ParSignedDataSet)

	for _, att := range attestations {
		attData, err := att.Data()
		if err != nil {
			return errors.Wrap(err, "get attestation data")
		}

		slot := uint64(attData.Slot)

		attCommitteeIndex, err := att.CommitteeIndex()
		if err != nil {
			return errors.Wrap(err, "get attestation committee index")
		}

		var valIdx eth2p0.ValidatorIndex

		switch att.Version {
		// In pre-electra attestations ValidatorIndex is not part of the VersionedAttestation structure.
		// Try to fetch it by matching the aggregation bits and validator's committee index from the payload to an attester duty from the scheduler.
		case eth2spec.DataVersionPhase0, eth2spec.DataVersionAltair, eth2spec.DataVersionBellatrix, eth2spec.DataVersionCapella, eth2spec.DataVersionDeneb:
			dutyDefSet, err := c.dutyDefFunc(ctx, core.Duty{Slot: uint64(attData.Slot), Type: core.DutyAttester})
			if err != nil {
				return errors.Wrap(err, "duty def set")
			}

			for _, dutyDef := range dutyDefSet {
				attDef, ok := dutyDef.(core.AttesterDefinition)
				if !ok {
					return errors.New("parse duty definition to attester definition")
				}

				if attDef.CommitteeIndex != attData.Index {
					continue
				}

				aggBits, err := att.AggregationBits()
				if err != nil {
					return errors.Wrap(err, "get attestation aggregation bits")
				}

				indices := aggBits.BitIndices()
				if len(indices) != 1 {
					return errors.New("unexpected number of aggregation bits",
						z.Str("aggbits", fmt.Sprintf("%#x", []byte(aggBits))))
				}

				if attDef.ValidatorCommitteeIndex == uint64(indices[0]) {
					valIdx = attDef.ValidatorIndex
					break
				}
			}
		case eth2spec.DataVersionElectra:
			if att.ValidatorIndex == nil {
				return errors.New("missing attestation validator index from electra attestation")
			}

			valIdx = *att.ValidatorIndex
		case eth2spec.DataVersionFulu:
			if att.ValidatorIndex == nil {
				return errors.New("missing attestation validator index from fulu attestation")
			}

			valIdx = *att.ValidatorIndex
		case eth2spec.DataVersionGloas:
			if att.ValidatorIndex == nil {
				return errors.New("missing attestation validator index from gloas attestation")
			}

			valIdx = *att.ValidatorIndex
		default:
			return errors.New("invalid attestations version", z.Str("version", att.Version.String()))
		}

		var pubkey core.PubKey

		pubkey, err = c.pubKeyByAttFunc(ctx, slot, uint64(attCommitteeIndex), uint64(valIdx))
		if err != nil {
			return errors.Wrap(err, "find pubkey", z.U64("slot", slot),
				z.U64("commIdx", uint64(attCommitteeIndex)), z.U64("valIdx", uint64(valIdx)))
		}

		parSigData, err := core.NewPartialVersionedAttestation(att, c.shareIdx)
		if err != nil {
			return err
		}

		// Verify attestation signature
		err = c.verifyPartialSig(ctx, parSigData, pubkey)
		if err != nil {
			return err
		}

		// Encode partial signed data and add to a set
		set, ok := setsBySlot[slot]
		if !ok {
			set = make(core.ParSignedDataSet)
			setsBySlot[slot] = set
		}

		set[pubkey] = parSigData
	}

	// Send sets to subscriptions.
	for slot, set := range setsBySlot {
		duty := core.NewAttesterDuty(slot)
		ctx := log.WithCtx(ctx, z.Any("duty", duty))

		for _, sub := range c.subs {
			// No need to clone since sub auto clones.
			err := sub(ctx, duty, set)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (c Component) Proposal(ctx context.Context, opts *eth2api.ProposalOpts) (*eth2api.Response[*eth2api.VersionedProposal], error) {
	var span trace.Span

	ctx, span = core.StartDutyTrace(ctx, core.NewRandaoDuty(uint64(opts.Slot)), "core/validatorapi.Proposal")
	defer span.End()

	if err := c.submitRandao(ctx, opts.Slot, opts.RandaoReveal); err != nil {
		return nil, err
	}

	// Query unsigned proposal (this is blocking). Errors for gloas onwards proposals,
	// which are served by the v4 epbs endpoint.
	proposal, err := c.awaitProposal(ctx, uint64(opts.Slot))
	if err != nil {
		return nil, err
	}

	resp := *proposal

	// We do not persist this v3-specific data in the pipeline,
	// but to comply with the API, we need to return non-nil values,
	// and these should be unified across all nodes.
	resp.ConsensusValue = big.NewInt(1)
	resp.ExecutionValue = big.NewInt(1)

	return wrapResponse(&resp), nil
}

// EPBSProposal returns the gloas EPBS proposal agreed by the cluster for the provided
// options. The VC-supplied builder config is not used: the cluster proposal was fetched
// with charon's own builder configuration, which the proposer config file distributes
// to the VCs.
//
// The cluster agrees on the beacon block only, so the proposal is served in the stateful
// (payload-excluded) form, which validator clients request by default. For a self-built block
// the VC then retrieves the agreed execution payload envelope via ExecutionPayloadEnvelope,
// shared by the node that built it. A stateless request (IncludePayload) is served the
// self-built block with its contents if they are shared within statelessContentsTimeout, which
// delays the proposal, so it is warned about, and the stateful form otherwise. An external
// builder's payload is revealed by the builder.
func (c Component) EPBSProposal(ctx context.Context, opts *eth2api.EPBSProposalOpts) (*eth2api.Response[*eth2api.VersionedEPBSProposal], error) {
	var span trace.Span

	ctx, span = core.StartDutyTrace(ctx, core.NewRandaoDuty(uint64(opts.Slot)), "core/validatorapi.EPBSProposal")
	defer span.End()

	if err := c.submitRandao(ctx, opts.Slot, opts.RandaoReveal); err != nil {
		return nil, err
	}

	// The inline builder request auths are optional, so failing to forward them doesn't fail the proposal.
	if opts.BuilderConfig != nil {
		err := c.submitInlineBuilderRequestAuths(ctx, opts.Slot, opts.BuilderConfig)
		if err != nil {
			log.Warn(ctx, "Inline builder request auths not forwarded for aggregation", err, z.U64("slot", uint64(opts.Slot)))
		}
	}

	// Query unsigned proposal (this is blocking). Errors for pre-gloas proposals, which
	// are served by the v3 endpoint.
	proposal, err := c.awaitEPBSProposal(ctx, uint64(opts.Slot))
	if err != nil {
		return nil, err
	}

	if opts.IncludePayload == nil || !*opts.IncludePayload {
		proposalFormGauge.Set(proposalFormStateful)

		return wrapResponse(proposal), nil
	}

	proposalFormGauge.Set(proposalFormStateless)
	log.Warn(ctx, "Validator client requested a stateless gloas proposal, serving it with its execution payload contents if shared in time; validator clients in a distributed validator should request stateful proposals", nil,
		z.U64("slot", uint64(opts.Slot)))

	waitCtx, cancel := context.WithTimeout(ctx, statelessContentsTimeout)
	defer cancel()

	full, err := c.awaitAgreedPayloadContents(waitCtx, uint64(opts.Slot))
	if err == nil {
		return wrapResponse(full), nil
	}

	// The block is served without its contents rather than held up by them, whatever the error:
	// the VC retrieves the envelope once shared, like a stateful one. An external builder bid
	// has no contents.
	if !errors.Is(err, eth2client.ErrNoExecutionPayloadEnvelope) {
		log.Warn(ctx, "Execution payload contents not shared in time for a stateless gloas proposal, serving the stateful form", err,
			z.U64("slot", uint64(opts.Slot)))
	}

	return wrapResponse(proposal), nil
}

// submitRandao receives a VC partial randao reveal for the slot, verifies it and forwards
// it to subscribers. Once a threshold of VCs submit their reveals, they are aggregated and
// consensus produces the unsigned proposal that the await queries block on:
//   - Threshold number of VCs need to submit their partial randao reveals.
//   - These signatures will be exchanged and aggregated.
//   - The aggregated signature will be stored in AggSigDB.
//   - Scheduler (in the meantime) will schedule a DutyProposer (to create a unsigned block).
//   - Fetcher will then block waiting for an aggregated randao reveal.
//   - Once it is found, Fetcher will fetch an unsigned block from the beacon
//     node including the aggregated randao in the request.
//   - Consensus will agree upon the unsigned block and insert the resulting block in the DutyDB.
//   - Once inserted, an await query for the slot returns.
func (c Component) submitRandao(ctx context.Context, slot eth2p0.Slot, randaoReveal eth2p0.BLSSignature) error {
	duty := core.NewRandaoDuty(uint64(slot))

	// Get proposer pubkey (this is a blocking query).
	pubkey, err := c.getProposerPubkey(ctx, core.NewProposerDuty(uint64(slot)))
	if err != nil {
		return err
	}

	epoch, err := eth2util.EpochFromSlot(ctx, c.eth2Cl, slot)
	if err != nil {
		return err
	}

	sigEpoch := eth2util.SignedEpoch{
		Epoch:     epoch,
		Signature: randaoReveal,
	}

	parSig := core.NewPartialSignedRandao(sigEpoch.Epoch, sigEpoch.Signature, c.shareIdx)

	// Verify randao signature
	err = c.verifyPartialSig(ctx, parSig, pubkey)
	if err != nil {
		return err
	}

	for _, sub := range c.subs {
		// No need to clone since sub auto clones.
		parsigSet := core.ParSignedDataSet{
			pubkey: parSig,
		}

		err := sub(ctx, duty, parsigSet)
		if err != nil {
			return err
		}
	}

	return nil
}

// propDataMatchesDuty checks that the VC-signed proposal data and prop are the same.
func propDataMatchesDuty(opts *eth2api.SubmitProposalOpts, prop *eth2api.VersionedProposal) error {
	ourPropIdx, err := prop.ProposerIndex()
	if err != nil {
		return errors.Wrap(err, "fetch validator index from dutydb proposal")
	}

	vcPropIdx, err := opts.Proposal.ProposerIndex()
	if err != nil {
		return errors.Wrap(err, "fetch validator index from VC proposal")
	}

	if ourPropIdx != vcPropIdx {
		return errors.New(
			"dutydb and VC proposals have different index",
			z.U64("vc", uint64(vcPropIdx)),
			z.U64("dutydb", uint64(ourPropIdx)),
		)
	}

	if opts.Proposal.Blinded != prop.Blinded {
		return errors.New(
			"dutydb and VC proposals have different blinded value",
			z.Bool("vc", opts.Proposal.Blinded),
			z.Bool("dutydb", prop.Blinded),
		)
	}

	if opts.Proposal.Version != prop.Version {
		return errors.New(
			"dutydb and VC proposals have different version",
			z.Str("vc", opts.Proposal.Version.String()),
			z.Str("dutydb", prop.Version.String()),
		)
	}

	type hashRoot interface{ HashTreeRoot() ([32]byte, error) }

	checkHashes := func(d1, d2 hashRoot) error {
		ddb, err := d1.HashTreeRoot()
		if err != nil {
			return errors.Wrap(err, "hash tree root dutydb")
		}

		if d2 == nil {
			return errors.New("validator client proposal data for the associated dutydb proposal is nil")
		}

		vc, err := d2.HashTreeRoot()
		if err != nil {
			return errors.Wrap(err, "hash tree root dutydb")
		}

		if ddb != vc {
			return errors.New("dutydb and VC proposal data have different hash tree root")
		}

		return nil
	}

	switch prop.Version {
	case eth2spec.DataVersionPhase0:
		return checkHashes(prop.Phase0, opts.Proposal.Phase0.Message)
	case eth2spec.DataVersionAltair:
		return checkHashes(prop.Altair, opts.Proposal.Altair.Message)
	case eth2spec.DataVersionBellatrix:
		if prop.Blinded {
			return checkHashes(prop.BellatrixBlinded, opts.Proposal.BellatrixBlinded.Message)
		}

		return checkHashes(prop.Bellatrix, opts.Proposal.Bellatrix.Message)
	case eth2spec.DataVersionCapella:
		if prop.Blinded {
			return checkHashes(prop.CapellaBlinded, opts.Proposal.CapellaBlinded.Message)
		}

		return checkHashes(prop.Capella, opts.Proposal.Capella.Message)
	case eth2spec.DataVersionDeneb:
		if prop.Blinded {
			return checkHashes(prop.DenebBlinded, opts.Proposal.DenebBlinded.Message)
		}

		return checkHashes(prop.Deneb.Block, opts.Proposal.Deneb.SignedBlock.Message)
	case eth2spec.DataVersionElectra:
		if prop.Blinded {
			return checkHashes(prop.ElectraBlinded, opts.Proposal.ElectraBlinded.Message)
		}

		return checkHashes(prop.Electra.Block, opts.Proposal.Electra.SignedBlock.Message)
	case eth2spec.DataVersionFulu:
		if prop.Blinded {
			return checkHashes(prop.FuluBlinded, opts.Proposal.FuluBlinded.Message)
		}

		return checkHashes(prop.Fulu.Block, opts.Proposal.Fulu.SignedBlock.Message)
	default:
		return errors.New("unexpected block version", z.Str("version", prop.Version.String()))
	}
}

// epbsPropDataMatchesDuty checks that the VC-signed gloas proposal and the dutydb ePBS
// proposal are the same.
func epbsPropDataMatchesDuty(signed *eth2api.VersionedSignedProposal, prop *eth2api.VersionedEPBSProposal) error {
	if signed.Version != prop.Version {
		return errors.New(
			"dutydb and VC proposals have different version",
			z.Str("vc", signed.Version.String()),
			z.Str("dutydb", prop.Version.String()),
		)
	}

	type hashRoot interface{ HashTreeRoot() ([32]byte, error) }

	// checkHashes compares the hash tree roots of the dutydb block and the VC-signed block
	// message, both computed with the generated hasher the VC signs over.
	checkHashes := func(dutydbBlock, vcBlock hashRoot) error {
		ddb, err := dutydbBlock.HashTreeRoot()
		if err != nil {
			return errors.Wrap(err, "hash tree root dutydb")
		}

		vc, err := vcBlock.HashTreeRoot()
		if err != nil {
			return errors.Wrap(err, "hash tree root vc")
		}

		if ddb != vc {
			return errors.New("dutydb and VC proposal data have different hash tree root")
		}

		return nil
	}

	// Each fork from gloas onwards resolves the dutydb ePBS block (payload-included or
	// -excluded) and the VC-signed block for its version, then compares roots. New forks
	// add a case here.
	switch prop.Version {
	case eth2spec.DataVersionGloas:
		block := prop.Gloas
		if prop.ExecutionPayloadIncluded {
			if prop.GloasContents == nil {
				return errors.New("no gloas block contents in dutydb proposal")
			}

			block = prop.GloasContents.Block
		}

		if block == nil {
			return errors.New("no gloas block in dutydb proposal")
		}

		if signed.Gloas == nil {
			return errors.New("validator client proposal data for the associated dutydb proposal is nil")
		}

		return checkHashes(block, signed.Gloas.Message)
	default:
		return errors.New("unexpected epbs block version", z.Str("version", prop.Version.String()))
	}
}

func (c Component) SubmitProposal(ctx context.Context, opts *eth2api.SubmitProposalOpts) error {
	slot, err := opts.Proposal.Slot()
	if err != nil {
		return err
	}

	duty := core.NewProposerDuty(uint64(slot))

	var span trace.Span

	ctx, span = core.StartDutyTrace(ctx, duty, "core/validatorapi.SubmitProposal")
	defer span.End()

	pubkey, err := c.getProposerPubkey(ctx, duty)
	if err != nil {
		return err
	}

	if opts.Proposal.Version >= eth2spec.DataVersionGloas {
		prop, err := c.awaitEPBSProposal(ctx, uint64(slot))
		if err != nil {
			return errors.Wrap(err, "could not fetch block definition from dutydb")
		}

		if err := epbsPropDataMatchesDuty(opts.Proposal, prop); err != nil {
			return errors.Wrap(err, "consensus proposal and VC-submitted one do not match")
		}
	} else {
		prop, err := c.awaitProposal(ctx, uint64(slot))
		if err != nil {
			return errors.Wrap(err, "could not fetch block definition from dutydb")
		}

		if err := propDataMatchesDuty(opts, prop); err != nil {
			return errors.Wrap(err, "consensus proposal and VC-submitted one do not match")
		}
	}

	// Save Partially Signed Block to ParSigDB
	ctx = log.WithCtx(ctx, z.Any("duty", duty))

	signedData, err := core.NewPartialVersionedSignedProposal(opts.Proposal, c.shareIdx)
	if err != nil {
		return err
	}

	// Verify proposal signature
	err = c.verifyPartialSig(ctx, signedData, pubkey)
	if err != nil {
		return err
	}

	log.Debug(ctx, "Beacon block proposal received from validator client", z.Str("block_version", opts.Proposal.Version.String()))

	set := core.ParSignedDataSet{pubkey: signedData}
	for _, sub := range c.subs {
		// No need to clone since sub auto clones.
		err = sub(ctx, duty, set)
		if err != nil {
			return err
		}
	}

	return nil
}

func (c Component) SubmitBlindedProposal(ctx context.Context, opts *eth2api.SubmitBlindedProposalOpts) error {
	slot, err := opts.Proposal.Slot()
	if err != nil {
		return err
	}

	duty := core.NewProposerDuty(uint64(slot))

	var span trace.Span

	ctx, span = core.StartDutyTrace(ctx, duty, "core/validatorapi.SubmitBlindedProposal")
	defer span.End()

	ctx = log.WithCtx(ctx, z.Any("duty", duty))

	pubkey, err := c.getProposerPubkey(ctx, duty)
	if err != nil {
		return err
	}

	prop, err := c.awaitProposal(ctx, uint64(slot))
	if err != nil {
		return errors.Wrap(err, "could not fetch block definition from dutydb")
	}

	blindedOpts := &eth2api.SubmitProposalOpts{
		Common: opts.Common,
		Proposal: &eth2api.VersionedSignedProposal{
			Version:          opts.Proposal.Version,
			Blinded:          true,
			BellatrixBlinded: opts.Proposal.Bellatrix,
			CapellaBlinded:   opts.Proposal.Capella,
			DenebBlinded:     opts.Proposal.Deneb,
			ElectraBlinded:   opts.Proposal.Electra,
			FuluBlinded:      opts.Proposal.Fulu,
		},
		BroadcastValidation: opts.BroadcastValidation,
	}

	err = propDataMatchesDuty(blindedOpts, prop)
	if err != nil {
		return errors.Wrap(err, "consensus proposal and VC-submitted one do not match")
	}

	// Save Partially Signed Blinded Block to ParSigDB
	signedData, err := core.NewPartialVersionedSignedBlindedProposal(opts.Proposal, c.shareIdx)
	if err != nil {
		return err
	}

	// Verify Blinded block signature
	err = c.verifyPartialSig(ctx, signedData, pubkey)
	if err != nil {
		return err
	}

	log.Debug(ctx, "Blinded beacon block received from validator client")

	set := core.ParSignedDataSet{pubkey: signedData}
	for _, sub := range c.subs {
		// No need to clone since sub auto clones.
		err = sub(ctx, duty, set)
		if err != nil {
			return err
		}
	}

	return nil
}

// SubmitExecutionPayloadEnvelope receives a partially signed execution payload envelope from the
// validator client, verifies the partial signature against the consensus-agreed envelope and
// forwards it for threshold aggregation and broadcast. From the gloas fork, a self-building proposer
// reveals its execution payload by publishing this envelope separately from the beacon block that
// commits to it.
func (c Component) SubmitExecutionPayloadEnvelope(ctx context.Context, opts *eth2api.SubmitExecutionPayloadEnvelopeOpts) error {
	if opts == nil || opts.SignedExecutionPayloadEnvelope == nil {
		return errors.New("nil execution payload envelope")
	}

	versioned := opts.SignedExecutionPayloadEnvelope

	var signedEnvelope *gloas.SignedExecutionPayloadEnvelope

	switch versioned.Version {
	case eth2spec.DataVersionGloas:
		signedEnvelope = versioned.Gloas
	default:
		return badRequestError("unsupported execution payload envelope version",
			errors.New("unsupported version", z.Str("version", versioned.Version.String())))
	}

	if signedEnvelope == nil || signedEnvelope.Message == nil || signedEnvelope.Message.Payload == nil {
		return badRequestError("nil execution payload envelope message", nil)
	}

	slot := signedEnvelope.Message.Payload.SlotNumber

	duty := core.NewExecutionPayloadEnvelopeDuty(slot)

	var span trace.Span

	ctx, span = core.StartDutyTrace(ctx, duty, "core/validatorapi.SubmitExecutionPayloadEnvelope")
	defer span.End()

	ctx = log.WithCtx(ctx, z.Any("duty", duty))

	// The envelope is self-built, so it is signed by the block proposer for the slot.
	pubkey, err := c.getProposerPubkey(ctx, core.NewProposerDuty(slot))
	if err != nil {
		return err
	}

	// The validator client submits the signed envelope alone, see ExecutionPayloadEnvelope. It
	// must be the agreed one, as a submitted block must be the agreed block, and the blobs and
	// proofs it is published with come from the agreed contents.
	prop, err := c.awaitAgreedPayloadContents(ctx, slot)
	if errors.Is(err, eth2client.ErrNoExecutionPayloadEnvelope) {
		return errors.New("agreed proposal has no execution payload envelope to reveal")
	} else if err != nil {
		return err
	}

	if prop.GloasContents == nil || prop.GloasContents.ExecutionPayloadEnvelope == nil {
		return errors.New("agreed proposal has no execution payload envelope to reveal")
	}

	if err := envelopeMatchesAgreed(signedEnvelope.Message, prop.GloasContents.ExecutionPayloadEnvelope); err != nil {
		return errors.Wrap(err, "agreed execution payload envelope and VC-submitted one do not match")
	}

	// The partial carries the signed envelope alone, without the blobs and KZG proofs: its
	// signature covers only the envelope message, and every node already holds the agreed blobs
	// and proofs, which the broadcaster attaches to the aggregated envelope. Carrying them would
	// send every blob to every peer with each partial.
	contents := &eth2v1gloas.SignedExecutionPayloadEnvelopeContents{
		SignedExecutionPayloadEnvelope: signedEnvelope,
	}

	parSigData := core.NewPartialSignedExecutionPayloadEnvelope(contents, c.shareIdx)

	if err := c.verifyPartialSig(ctx, parSigData, pubkey); err != nil {
		return err
	}

	log.Debug(ctx, "Execution payload envelope received from validator client", z.U64("slot", slot))

	set := core.ParSignedDataSet{pubkey: parSigData}
	for _, sub := range c.subs {
		// No need to clone since sub auto clones.
		if err := sub(ctx, duty, set); err != nil {
			return err
		}
	}

	return nil
}

// envelopeMatchesAgreed returns an error unless the VC-submitted execution payload envelope is
// the agreed one, comparing their hash tree roots computed with the generated hasher the VC
// signs over, like epbsPropDataMatchesDuty does for blocks.
func envelopeMatchesAgreed(submitted, agreed *gloas.ExecutionPayloadEnvelope) error {
	submittedRoot, err := submitted.HashTreeRoot()
	if err != nil {
		return errors.Wrap(err, "hash tree root vc")
	}

	agreedRoot, err := agreed.HashTreeRoot()
	if err != nil {
		return errors.Wrap(err, "hash tree root dutydb")
	}

	if submittedRoot != agreedRoot {
		return errors.New("dutydb and VC execution payload envelopes have different hash tree root")
	}

	return nil
}

// ExecutionPayloadEnvelope returns the execution payload envelope of the agreed self-built
// proposal for the slot, which validator clients retrieve to sign since the agreed block is
// served without it. It blocks until the node that built the block shared its contents, rather
// than proxying to the beacon node: only the beacon node that built the proposal caches its
// envelope, and every validator client must sign the same agreed envelope.
func (c Component) ExecutionPayloadEnvelope(ctx context.Context, opts *eth2api.ExecutionPayloadEnvelopeOpts) (*eth2api.Response[*eth2spec.VersionedExecutionPayloadEnvelope], error) {
	prop, err := c.awaitAgreedPayloadContents(ctx, uint64(opts.Slot))
	if err != nil {
		return nil, err
	}

	// Each fork reads its envelope from the agreed contents; new forks add a case here. The envelope
	// commits to the agreed block, so a different root is a request for another block.
	resp := &eth2spec.VersionedExecutionPayloadEnvelope{Version: prop.Version}

	switch prop.Version {
	case eth2spec.DataVersionGloas:
		if prop.GloasContents == nil || prop.GloasContents.ExecutionPayloadEnvelope == nil {
			return nil, eth2client.ErrNoExecutionPayloadEnvelope
		}

		if prop.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot != opts.BeaconBlockRoot {
			return nil, eth2client.ErrNoExecutionPayloadEnvelope
		}

		resp.Gloas = prop.GloasContents.ExecutionPayloadEnvelope
	default:
		return nil, errors.New("unsupported execution payload envelope version", z.Str("version", prop.Version.String()))
	}

	return wrapResponse(resp), nil
}

// awaitAgreedPayloadContents blocks and returns the agreed self-built proposal for the slot with
// its execution payload contents, or ErrNoExecutionPayloadEnvelope if an external builder's bid
// was agreed, whose payload the builder reveals.
func (c Component) awaitAgreedPayloadContents(ctx context.Context, slot uint64) (*eth2api.VersionedEPBSProposal, error) {
	agreed, err := c.awaitEPBSProposal(ctx, slot)
	if err != nil {
		return nil, errors.Wrap(err, "could not fetch block definition from dutydb")
	}

	bid, err := core.EPBSBid(agreed)
	if err != nil {
		return nil, err
	}

	if bid.BuilderIndex != core.BuilderIndexSelfBuild {
		return nil, eth2client.ErrNoExecutionPayloadEnvelope
	}

	proposal, err := core.NewVersionedEPBSProposal(agreed)
	if err != nil {
		return nil, err
	}

	root, err := proposal.Root()
	if err != nil {
		return nil, err
	}

	prop, err := c.awaitPayloadContentsFunc(ctx, slot, root)
	if err != nil {
		return nil, errors.Wrap(err, "could not fetch execution payload contents from dutydb")
	}

	// The contents are verified against the agreed roots, their values are not, so serve the agreed ones.
	resp := *prop
	resp.ExecutionValue = agreed.ExecutionValue
	resp.ConsensusValue = agreed.ConsensusValue

	return &resp, nil
}

func (Component) SubmitValidatorRegistrations(ctx context.Context, _ []*eth2api.VersionedSignedValidatorRegistration) error {
	log.Info(ctx, "Submitting validator registrations is ignored. Charon submits validator registrations directly to the beacon node.")

	return nil
}

// SubmitVoluntaryExit receives the partially signed voluntary exit.
func (c Component) SubmitVoluntaryExit(ctx context.Context, exit *eth2p0.SignedVoluntaryExit) error {
	vals, err := c.eth2Cl.ActiveValidators(ctx)
	if err != nil {
		return err
	}

	eth2Pubkey, ok := vals[exit.Message.ValidatorIndex]
	if !ok {
		return errors.New("validator not found")
	}

	pubkey, err := core.PubKeyFromBytes(eth2Pubkey[:])
	if err != nil {
		return err
	}

	_, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, c.eth2Cl)
	if err != nil {
		return err
	}

	duty := core.NewVoluntaryExit(slotsPerEpoch * uint64(exit.Message.Epoch))
	ctx = log.WithCtx(ctx, z.Any("duty", duty))

	parSigData := core.NewPartialSignedVoluntaryExit(exit, c.shareIdx)

	// Verify voluntary exit signature
	err = c.verifyPartialSig(ctx, parSigData, pubkey)
	if err != nil {
		return err
	}

	log.Info(ctx, "Voluntary exit submitted by validator client")

	for _, sub := range c.subs {
		// No need to clone since sub auto clones.
		err := sub(ctx, duty, core.ParSignedDataSet{pubkey: parSigData})
		if err != nil {
			return err
		}
	}

	return nil
}

// BeaconCommitteeSelections returns aggregate beacon committee selection proofs.
func (c Component) BeaconCommitteeSelections(ctx context.Context, opts *eth2api.BeaconCommitteeSelectionsOpts) (*eth2api.Response[[]*eth2v1.BeaconCommitteeSelection], error) {
	vals, err := c.eth2Cl.ActiveValidators(ctx)
	if err != nil {
		return nil, err
	}

	psigsBySlot := make(map[eth2p0.Slot]core.ParSignedDataSet)

	for _, selection := range opts.Selections {
		eth2Pubkey, ok := vals[selection.ValidatorIndex]
		if !ok {
			return nil, errors.New("validator not found", z.Any("provided", selection.ValidatorIndex), z.Any("expected", vals.Indices()))
		}

		pubkey, err := core.PubKeyFromBytes(eth2Pubkey[:])
		if err != nil {
			return nil, err
		}

		parSigData := core.NewPartialSignedBeaconCommitteeSelection(selection, c.shareIdx)

		// Verify slot signature.
		err = c.verifyPartialSig(ctx, parSigData, pubkey)
		if err != nil {
			return nil, err
		}

		_, ok = psigsBySlot[selection.Slot]
		if !ok {
			psigsBySlot[selection.Slot] = make(core.ParSignedDataSet)
		}

		psigsBySlot[selection.Slot][pubkey] = parSigData
	}

	for slot, data := range psigsBySlot {
		duty := core.NewPrepareAggregatorDuty(uint64(slot))
		for _, sub := range c.subs {
			err = sub(ctx, duty, data)
			if err != nil {
				return nil, err
			}
		}
	}

	var resp []*eth2v1.BeaconCommitteeSelection

	for slot, data := range psigsBySlot {
		duty := core.NewPrepareAggregatorDuty(uint64(slot))
		for pk := range data {
			// Query aggregated subscription from aggsigdb for each duty and public key (this is blocking).
			s, err := c.awaitAggSigDBFunc(ctx, duty, pk, core.AwaitOpts{})
			if err != nil {
				return nil, err
			}

			sub, ok := s.(core.BeaconCommitteeSelection)
			if !ok {
				return nil, errors.New("invalid beacon committee selection")
			}

			resp = append(resp, &sub.BeaconCommitteeSelection)
		}
	}

	return wrapResponse(resp), nil
}

// AggregateAttestation returns the aggregate attestation for the given attestation root.
// It does a blocking query to DutyAggregator unsigned data from dutyDB.
func (c Component) AggregateAttestation(ctx context.Context, opts *eth2api.AggregateAttestationOpts) (*eth2api.Response[*eth2spec.VersionedAttestation], error) {
	var span trace.Span

	duty := core.NewAggregatorDuty(uint64(opts.Slot))
	ctx, span = core.StartDutyTrace(ctx, duty, "core/validatorapi.AggregateAttestation")

	span.SetAttributes(attribute.Int64("committee_index", int64(opts.CommitteeIndex)))
	defer span.End()

	aggAtt, err := c.awaitAggAttFunc(ctx, uint64(opts.Slot), opts.AttestationDataRoot, opts.CommitteeIndex)
	if err != nil {
		return nil, err
	}

	return wrapResponse(aggAtt), nil
}

// SubmitAggregateAttestations receives partially signed aggregateAndProofs.
// - It verifies partial signature on AggregateAndProof.
// - It then calls all the subscribers for further steps on partially signed aggregate and proof.
func (c Component) SubmitAggregateAttestations(ctx context.Context, opts *eth2api.SubmitAggregateAttestationsOpts) error {
	var span trace.Span

	ctx, span = tracer.Start(ctx, "core/validatorapi.SubmitAggregateAttestations")

	span.SetAttributes(attribute.Int("num_aggregates", len(opts.SignedAggregateAndProofs)))
	defer span.End()

	aggsAndProofs := opts.SignedAggregateAndProofs

	vals, err := c.eth2Cl.ActiveValidators(ctx)
	if err != nil {
		return err
	}

	psigsBySlot := make(map[eth2p0.Slot]core.ParSignedDataSet)

	for _, agg := range aggsAndProofs {
		slot, err := agg.Slot()
		if err != nil {
			return err
		}

		aggregatorIndex, err := agg.AggregatorIndex()
		if err != nil {
			return err
		}

		eth2Pubkey, ok := vals[aggregatorIndex]
		if !ok {
			return errors.New("validator not found")
		}

		pk, err := core.PubKeyFromBytes(eth2Pubkey[:])
		if err != nil {
			return err
		}

		// Verify inner selection proof (outcome of DutyPrepareAggregator).
		if !c.insecureTest {
			err = signing.VerifyAggregateAndProofSelection(ctx, c.eth2Cl, tbls.PublicKey(eth2Pubkey), agg)
			if err != nil {
				return err
			}
		}

		parSigData := core.NewPartialVersionedSignedAggregateAndProof(agg, c.shareIdx)

		// Verify outer partial signature.
		err = c.verifyPartialSig(ctx, parSigData, pk)
		if err != nil {
			return err
		}

		_, ok = psigsBySlot[slot]
		if !ok {
			psigsBySlot[slot] = make(core.ParSignedDataSet)
		}

		psigsBySlot[slot][pk] = parSigData
	}

	for slot, data := range psigsBySlot {
		duty := core.NewAggregatorDuty(uint64(slot))
		for _, sub := range c.subs {
			err = sub(ctx, duty, data)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// SyncCommitteeContribution returns sync committee contribution data for the given subcommittee and beacon block root.
func (c Component) SyncCommitteeContribution(ctx context.Context, opts *eth2api.SyncCommitteeContributionOpts) (*eth2api.Response[*altair.SyncCommitteeContribution], error) {
	contrib, err := c.awaitSyncContributionFunc(ctx, uint64(opts.Slot), opts.SubcommitteeIndex, opts.BeaconBlockRoot)
	if err != nil {
		return nil, err
	}

	return wrapResponse(contrib), nil
}

// SubmitSyncCommitteeMessages receives the partially signed altair.SyncCommitteeMessage.
func (c Component) SubmitSyncCommitteeMessages(ctx context.Context, messages []*altair.SyncCommitteeMessage) error {
	// Use complete validators rather than active ones: a validator that has exited remains
	// in its sync committee for the rest of the period and must keep producing sync messages,
	// but is no longer active. See https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#sync-committee.
	vals, err := c.eth2Cl.CompleteValidators(ctx)
	if err != nil {
		return err
	}

	psigsBySlot := make(map[eth2p0.Slot]core.ParSignedDataSet)

	for _, msg := range messages {
		slot := msg.Slot

		val, ok := vals[msg.ValidatorIndex]
		if !ok || val.Validator == nil {
			return errors.New("validator not found")
		}

		pk, err := core.PubKeyFromBytes(val.Validator.PublicKey[:])
		if err != nil {
			return err
		}

		parSigData := core.NewPartialSignedSyncMessage(msg, c.shareIdx)

		err = c.verifyPartialSig(ctx, parSigData, pk)
		if err != nil {
			return err
		}

		log.Debug(ctx, "Sync committee message received from validator client",
			z.U64("slot", uint64(msg.Slot)),
			z.Str("beacon_block_root", msg.BeaconBlockRoot.String()))

		_, ok = psigsBySlot[slot]
		if !ok {
			psigsBySlot[slot] = make(core.ParSignedDataSet)
		}

		psigsBySlot[slot][pk] = core.NewPartialSignedSyncMessage(msg, c.shareIdx)
	}

	for slot, data := range psigsBySlot {
		duty := core.NewSyncMessageDuty(uint64(slot))
		for _, sub := range c.subs {
			err = sub(ctx, duty, data)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// SubmitProposerPreferences receives partially signed gloas.SignedProposerPreferences from the
// validator client, verifies each partial signature and forwards them to subscribers grouped by
// proposal slot for threshold aggregation. Preferences are aggregated ungated (like sync committee
// messages): the call never waits for other shares; the submission completing the threshold
// synchronously triggers aggregation, like other VC-pushed duties.
func (c Component) SubmitProposerPreferences(ctx context.Context, opts *eth2api.SubmitProposerPreferencesOpts) error {
	if opts == nil {
		return badRequestError("no proposer preferences options", nil)
	}

	preferences := opts.Preferences

	// Use complete validators since preferences are submitted ahead of time: a validator
	// activating in the proposal epoch is a valid proposer but not yet active when submitting.
	vals, err := c.eth2Cl.CompleteValidators(ctx)
	if err != nil {
		return err
	}

	currentSlot, err := SlotFromTimestamp(ctx, c.eth2Cl, time.Now())
	if err != nil {
		return err
	}

	_, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, c.eth2Cl)
	if err != nil {
		return err
	}

	// MIN_SEED_LOOKAHEAD as per the consensus spec phase0 preset (identical on all networks).
	const minSeedLookahead = 1

	// The request body is defined as List[SignedProposerPreferences, (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH].
	// Enforce the list limit before any signature verification to bound memory and CPU.
	if uint64(len(preferences)) > (minSeedLookahead+1)*slotsPerEpoch {
		return badRequestError("too many proposer preferences",
			errors.New("too many proposer preferences", z.Int("count", len(preferences)), z.U64("limit", (minSeedLookahead+1)*slotsPerEpoch)))
	}

	// Preferences are only valid for future proposal slots within the proposer lookahead:
	// the current epoch up to MIN_SEED_LOOKAHEAD epochs ahead. Rejecting the rest bounds
	// the entries stored and exchanged with peers per valid share.
	maxSlot := eth2p0.Slot((uint64(currentSlot)/slotsPerEpoch + 1 + minSeedLookahead) * slotsPerEpoch)

	psigsBySlot := make(map[eth2p0.Slot]core.ParSignedDataSet)

	// Faulty entries are skipped with a warning instead of failing the whole batch: entries
	// target independent proposal slots, and the list limit above already bounds the work.
	for _, pref := range preferences {
		if pref == nil || pref.Message == nil {
			log.Warn(ctx, "Skipping nil proposer preferences message", nil)
			continue
		}

		slot := pref.Message.ProposalSlot
		if slot <= currentSlot || slot >= maxSlot {
			log.Warn(ctx, "Skipping proposer preferences with proposal slot outside lookahead window", nil,
				z.U64("proposal_slot", uint64(slot)), z.U64("current_slot", uint64(currentSlot)), z.U64("max_slot", uint64(maxSlot)))

			continue
		}

		val, ok := vals[pref.Message.ValidatorIndex]
		if !ok || val.Validator == nil {
			log.Warn(ctx, "Skipping proposer preferences for unknown validator", nil,
				z.U64("validator_index", uint64(pref.Message.ValidatorIndex)))

			continue
		}

		pk, err := core.PubKeyFromBytes(val.Validator.PublicKey[:])
		if err != nil {
			return err
		}

		parSigData := core.NewPartialSignedProposerPreferences(pref, c.shareIdx)

		err = c.verifyPartialSig(ctx, parSigData, pk)
		if err != nil {
			log.Warn(ctx, "Skipping proposer preferences with invalid partial signature", err,
				z.U64("proposal_slot", uint64(slot)), z.Any("pubkey", pk))

			continue
		}

		c.warnProposerPreferencesMismatch(ctx, pk, pref.Message)

		log.Debug(ctx, "Proposer preferences received from validator client",
			z.U64("proposal_slot", uint64(slot)),
			z.Str("fee_recipient", fmt.Sprintf("%#x", pref.Message.FeeRecipient)),
			z.U64("target_gas_limit", pref.Message.TargetGasLimit))

		if _, ok := psigsBySlot[slot]; !ok {
			psigsBySlot[slot] = make(core.ParSignedDataSet)
		}

		psigsBySlot[slot][pk] = parSigData
	}

	for slot, data := range psigsBySlot {
		duty := core.NewProposerPreferencesDuty(uint64(slot))
		for _, sub := range c.subs {
			err = sub(ctx, duty, data)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// SubmitBuilderPreferences receives the builder preferences of the validator client, verifies the
// partially signed builder request auth of each entry and forwards them to subscribers for
// threshold aggregation, grouped by proposal slot and builder since a proposer authorizes each
// builder separately. Only the auth is aggregated: the builder URL and maximum execution payment
// come from charon's own builder configuration, which is identical across the cluster.
func (c Component) SubmitBuilderPreferences(ctx context.Context, opts *eth2api.SubmitBuilderPreferencesOpts) error {
	if opts == nil {
		return badRequestError("no builder preferences options", nil)
	}

	currentSlot, err := SlotFromTimestamp(ctx, c.eth2Cl, time.Now())
	if err != nil {
		return err
	}

	_, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, c.eth2Cl)
	if err != nil {
		return err
	}

	const (
		// MIN_SEED_LOOKAHEAD as per the consensus spec phase0 preset (identical on all networks).
		minSeedLookahead = 1
		// MAX_BUILDER_ENTRIES as per the beacon-APIs gloas builder preferences.
		maxBuilderEntries = 64
	)

	// The request body is defined as
	// List[BuilderPreferencesEntry, MAX_BUILDER_ENTRIES * (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH].
	// Enforce the list limit before any signature verification to bound memory and CPU.
	limit := maxBuilderEntries * (minSeedLookahead + 1) * slotsPerEpoch
	if uint64(len(opts.Entries)) > limit {
		return badRequestError("too many builder preferences",
			errors.New("too many builder preferences", z.Int("count", len(opts.Entries)), z.U64("limit", limit)))
	}

	// Auths are only valid for future proposal slots within the proposer lookahead.
	maxSlot := eth2p0.Slot((uint64(currentSlot)/slotsPerEpoch + 1 + minSeedLookahead) * slotsPerEpoch)

	type groupKey struct {
		slot   eth2p0.Slot
		pubkey core.PubKey
	}

	var (
		groups       []groupKey
		authsByGroup = make(map[groupKey][]*gloas.SignedBuilderRequestAuth)
	)

	// Faulty entries are skipped with a warning instead of failing the whole batch: entries
	// target independent proposal slots and builders, and the list limit bounds the work.
	for _, entry := range opts.Entries {
		if entry == nil || entry.Auth == nil || entry.Auth.Message == nil {
			log.Warn(ctx, "Skipping builder preferences without request auth", nil)
			continue
		}

		slot := entry.Auth.Message.Slot
		if slot <= currentSlot || slot >= maxSlot {
			log.Warn(ctx, "Skipping builder preferences with proposal slot outside lookahead window", nil,
				z.U64("proposal_slot", uint64(slot)), z.U64("current_slot", uint64(currentSlot)), z.U64("max_slot", uint64(maxSlot)))

			continue
		}

		pubkey, err := c.getPubKeyFunc(entry.ProposerPubkey)
		if err != nil {
			log.Warn(ctx, "Skipping builder preferences for unknown public share", err)
			continue
		}

		pk, err := core.PubKeyFromBytes(pubkey[:])
		if err != nil {
			return err
		}

		key := groupKey{slot: slot, pubkey: pk}
		if _, ok := authsByGroup[key]; !ok {
			groups = append(groups, key)
		}

		authsByGroup[key] = append(authsByGroup[key], entry.Auth)
	}

	for _, key := range groups {
		err = c.forwardBuilderRequestAuths(ctx, key.slot, key.pubkey, authsByGroup[key])
		if err != nil {
			return err
		}
	}

	return nil
}

// submitInlineBuilderRequestAuths forwards the builder request auths a validator client sends
// inline with its block production request, instead of ahead of time as builder preferences.
// Builders without an auth have nothing to aggregate, and an auth for another slot is skipped.
func (c Component) submitInlineBuilderRequestAuths(ctx context.Context, slot eth2p0.Slot, config *gloas.BuilderConfig) error {
	var auths []*gloas.SignedBuilderRequestAuth

	for _, entry := range config.Builders {
		if entry == nil || entry.Auth == nil || entry.Auth.Message == nil {
			continue
		}

		if entry.Auth.Message.Slot != slot {
			log.Warn(ctx, "Skipping inline builder request auth for another slot", nil,
				z.U64("proposal_slot", uint64(slot)), z.U64("auth_slot", uint64(entry.Auth.Message.Slot)))

			continue
		}

		auths = append(auths, entry.Auth)
	}

	if len(auths) == 0 {
		return nil
	}

	pubkey, err := c.getProposerPubkey(ctx, core.NewProposerDuty(uint64(slot)))
	if err != nil {
		return err
	}

	return c.forwardBuilderRequestAuths(ctx, slot, pubkey, auths)
}

// forwardBuilderRequestAuths verifies the validator's partially signed builder request auths for
// the proposal slot and forwards each to the subscribers for threshold aggregation, since a
// proposer authorizes each builder separately. An invalid auth is skipped with a warning.
func (c Component) forwardBuilderRequestAuths(ctx context.Context, slot eth2p0.Slot, pubkey core.PubKey, auths []*gloas.SignedBuilderRequestAuth) error {
	duty := core.NewBuilderPreferencesDuty(uint64(slot))

	c.warnBuilderPreferencesMismatch(ctx, slot, pubkey, auths)

	for _, auth := range auths {
		parSigData := core.NewPartialSignedBuilderRequestAuth(auth, c.shareIdx)

		err := c.verifyPartialSig(ctx, parSigData, pubkey)
		if err != nil {
			log.Warn(ctx, "Skipping builder request auth with invalid partial signature", err,
				z.U64("proposal_slot", uint64(slot)), z.Any("pubkey", pubkey), z.Str("auth_data", string(auth.Message.Data)))

			continue
		}

		log.Debug(ctx, "Builder request auth received from validator client",
			z.U64("proposal_slot", uint64(slot)), z.Str("auth_data", string(auth.Message.Data)))

		for _, sub := range c.subs {
			err := sub(ctx, duty, core.ParSignedDataSet{pubkey: parSigData})
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// warnBuilderPreferencesMismatch logs a warning and increments a metric for each builder configured
// on this node that the validator client submitted no request auth for, and for each auth for a
// builder not configured on this node, e.g. of a stale validator client configuration. It compares
// the auths of a proposal slot and validator submitted together, and doesn't reject any: an auth
// only aggregates with the matching auths of the other nodes.
func (c Component) warnBuilderPreferencesMismatch(ctx context.Context, slot eth2p0.Slot, pubkey core.PubKey, auths []*gloas.SignedBuilderRequestAuth) {
	submitted := make(map[string]bool)
	for _, auth := range auths {
		submitted[string(auth.Message.Data)] = true
	}

	configured := make(map[string]bool)

	var hosts []string
	if c.builderHostsFunc != nil {
		hosts = c.builderHostsFunc()
	}

	for _, host := range hosts {
		configured[host] = true

		if !submitted[host] {
			log.Warn(ctx, "Validator client submitted no builder request auth for a configured builder", nil,
				z.U64("proposal_slot", uint64(slot)), z.Any("pubkey", pubkey), z.Str("builder", host))
			incBuilderPrefMismatch(host, "missing")
		}
	}

	for _, auth := range auths {
		host := string(auth.Message.Data)
		if configured[host] {
			continue
		}

		configured[host] = true // Report each unknown builder once.

		log.Warn(ctx, "Validator client submitted a builder request auth for a builder not configured on this node", nil,
			z.U64("proposal_slot", uint64(slot)), z.Any("pubkey", pubkey), z.Str("builder", host))
		incBuilderPrefMismatch(builderHostLabel(host), "unknown")
	}
}

// warnProposerPreferencesMismatch logs a warning and increments a metric when the VC-submitted fee
// recipient or target gas limit differs from the cluster-lock value. It does not reject the
// preference: aggregation proceeds on whatever value reaches threshold (so a staggered gas-limit
// change self-heals); the warning surfaces operator misconfiguration. Warn-only is intentional, see KNOWN_ISSUES.md.
func (c Component) warnProposerPreferencesMismatch(ctx context.Context, pubkey core.PubKey, msg *gloas.ProposerPreferences) {
	if c.feeRecipientFunc == nil {
		return
	}

	expectedFeeRecipient := c.feeRecipientFunc(pubkey)
	actualFeeRecipient := fmt.Sprintf("%#x", msg.FeeRecipient)

	if !strings.EqualFold(actualFeeRecipient, expectedFeeRecipient) {
		log.Warn(ctx, "Proposer preferences with unexpected fee recipient", nil,
			z.Any("pubkey", pubkey),
			z.Str("expected", expectedFeeRecipient),
			z.Str("actual", actualFeeRecipient))
		incProposerPrefMismatch("fee_recipient")
	}

	// TargetGasLimit is only checked when configured (non-zero).
	var targetGasLimit uint64
	if c.targetGasLimitFunc != nil {
		targetGasLimit = c.targetGasLimitFunc()
	}

	if targetGasLimit != 0 && msg.TargetGasLimit != targetGasLimit {
		log.Warn(ctx, "Proposer preferences with unexpected target gas limit", nil,
			z.Any("pubkey", pubkey),
			z.U64("expected", targetGasLimit),
			z.U64("actual", msg.TargetGasLimit))
		incProposerPrefMismatch("gas_limit")
	}
}

// PayloadAttestationData implements the eth2client.PayloadAttestationDataProvider for the router.
func (c Component) PayloadAttestationData(ctx context.Context, opts *eth2api.PayloadAttestationDataOpts) (*eth2api.Response[*eth2spec.VersionedPayloadAttestationData], error) {
	var span trace.Span

	duty := core.NewPayloadAttestationDuty(uint64(opts.Slot))
	ctx, span = core.StartDutyTrace(ctx, duty, "core/validatorapi.PayloadAttestationData")

	defer span.End()

	data, ok, err := c.awaitPayloadAttDataFunc(ctx, uint64(opts.Slot))
	if err != nil {
		return nil, err
	} else if !ok {
		// The cluster agreed there is no block to attest. The provider interface only has an
		// error to signal it, using the eth2 client's sentinel which the router maps to 204.
		return nil, eth2client.ErrNoPayloadAttestationData
	}

	return wrapResponse(data), nil
}

// SubmitPayloadAttestationMessages implements the eth2client.PayloadAttestationMessagesSubmitter for the router.
// - It verifies the partial signature on each message.
// - It then calls all the subscribers for further steps on the partially signed messages.
func (c Component) SubmitPayloadAttestationMessages(ctx context.Context, opts *eth2api.SubmitPayloadAttestationMessagesOpts) error {
	vals, err := c.eth2Cl.ActiveValidators(ctx)
	if err != nil {
		return err
	}

	psigsBySlot := make(map[eth2p0.Slot]core.ParSignedDataSet)

	for _, versioned := range opts.Messages {
		parSigData, err := core.NewPartialVersionedPayloadAttestationMessage(versioned, c.shareIdx)
		if err != nil {
			return err
		}

		valIdx, err := versioned.ValidatorIndex()
		if err != nil {
			return err
		}

		data, err := versioned.Data()
		if err != nil {
			return err
		}

		slot := data.Slot

		eth2Pubkey, ok := vals[valIdx]
		if !ok {
			return errors.New("validator not found")
		}

		pk, err := core.PubKeyFromBytes(eth2Pubkey[:])
		if err != nil {
			return err
		}

		err = c.verifyPartialSig(ctx, parSigData, pk)
		if err != nil {
			return err
		}

		log.Debug(ctx, "Payload attestation message received from validator client",
			z.U64("slot", uint64(slot)),
			z.Str("beacon_block_root", data.BeaconBlockRoot.String()),
			z.Bool("payload_present", data.PayloadPresent))

		_, ok = psigsBySlot[slot]
		if !ok {
			psigsBySlot[slot] = make(core.ParSignedDataSet)
		}

		psigsBySlot[slot][pk] = parSigData
	}

	for slot, data := range psigsBySlot {
		duty := core.NewPayloadAttestationDuty(uint64(slot))
		for _, sub := range c.subs {
			err = sub(ctx, duty, data)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// SubmitSyncCommitteeContributions receives partially signed altair.SignedContributionAndProof.
// - It verifies partial signature on ContributionAndProof.
// - It then calls all the subscribers for further steps on partially signed contribution and proof.
func (c Component) SubmitSyncCommitteeContributions(ctx context.Context, contributionAndProofs []*altair.SignedContributionAndProof) error {
	// Use complete validators rather than active ones: a validator that has exited remains in
	// its sync committee for the rest of the period and may still be a contribution aggregator.
	vals, err := c.eth2Cl.CompleteValidators(ctx)
	if err != nil {
		return err
	}

	// A validator can aggregate for multiple sync subcommittees in the same slot,
	// each with its own contribution. Group by (slot, subcommittee index) so a
	// validator's contributions don't collide on the pubkey-keyed set.
	psigsBySlotSubcomm := make(map[slotSubcomm]core.ParSignedDataSet)

	for _, contrib := range contributionAndProofs {
		var (
			slot       = contrib.Message.Contribution.Slot
			subcommIdx = core.SubcommitteeIndex(contrib.Message.Contribution.SubcommitteeIndex)
			vIdx       = contrib.Message.AggregatorIndex
		)

		val, ok := vals[vIdx]
		if !ok || val.Validator == nil {
			return errors.New("validator not found")
		}

		eth2Pubkey := val.Validator.PublicKey

		pk, err := core.PubKeyFromBytes(eth2Pubkey[:])
		if err != nil {
			return err
		}

		// Verify inner selection proof.
		if !c.insecureTest {
			msg := core.NewSyncContributionAndProof(contrib.Message)

			err = core.VerifyEth2SignedData(ctx, c.eth2Cl, msg, tbls.PublicKey(eth2Pubkey))
			if err != nil {
				return err
			}
		}

		// Verify outer partial signature.
		parSigData := core.NewPartialSignedSyncContributionAndProof(contrib, c.shareIdx)

		err = c.verifyPartialSig(ctx, parSigData, pk)
		if err != nil {
			return err
		}

		key := slotSubcomm{Slot: slot, SubcommIdx: subcommIdx}
		if _, ok := psigsBySlotSubcomm[key]; !ok {
			psigsBySlotSubcomm[key] = make(core.ParSignedDataSet)
		}

		psigsBySlotSubcomm[key][pk] = parSigData
	}

	for key, data := range psigsBySlotSubcomm {
		duty := core.NewSyncContributionDuty(uint64(key.Slot))
		for _, sub := range c.subs {
			err = sub(ctx, duty, data)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// SyncCommitteeSelections returns aggregate sync committee selection proofs.
func (c Component) SyncCommitteeSelections(ctx context.Context, opts *eth2api.SyncCommitteeSelectionsOpts) (*eth2api.Response[[]*eth2v1.SyncCommitteeSelection], error) {
	// Use complete validators rather than active ones: a validator that has exited remains in
	// its sync committee for the rest of the period and may still be a contribution aggregator.
	vals, err := c.eth2Cl.CompleteValidators(ctx)
	if err != nil {
		return nil, err
	}

	// A validator can occupy multiple sync subcommittees in the same slot, each
	// with its own selection. Group by (slot, subcommittee index) so a validator's
	// selections don't collide on the pubkey-keyed set.
	psigsBySlotSubcomm := make(map[slotSubcomm]core.ParSignedDataSet)

	// Resolve pubkeys upfront so the response can be built in request order.
	pubkeys := make([]core.PubKey, len(opts.Selections))

	for i, selection := range opts.Selections {
		val, ok := vals[selection.ValidatorIndex]
		if !ok || val.Validator == nil {
			return nil, errors.New("validator not found")
		}

		pubkey, err := core.PubKeyFromBytes(val.Validator.PublicKey[:])
		if err != nil {
			return nil, err
		}

		pubkeys[i] = pubkey

		parSigData := core.NewPartialSignedSyncCommitteeSelection(selection, c.shareIdx)

		// Verify selection proof.
		err = c.verifyPartialSig(ctx, parSigData, pubkey)
		if err != nil {
			return nil, err
		}

		key := slotSubcomm{Slot: selection.Slot, SubcommIdx: core.SubcommitteeIndex(selection.SubcommitteeIndex)}
		if _, ok := psigsBySlotSubcomm[key]; !ok {
			psigsBySlotSubcomm[key] = make(core.ParSignedDataSet)
		}

		psigsBySlotSubcomm[key][pubkey] = parSigData
	}

	for key, data := range psigsBySlotSubcomm {
		duty := core.NewPrepareSyncContributionDuty(uint64(key.Slot))
		for _, sub := range c.subs {
			err = sub(ctx, duty, data)
			if err != nil {
				return nil, err
			}
		}
	}

	// Build response in the same order as the request so index-matching VCs
	// (e.g. prysm) associate aggregated proofs with the correct subcommittee.
	resp := make([]*eth2v1.SyncCommitteeSelection, 0, len(opts.Selections))

	for i, selection := range opts.Selections {
		duty := core.NewPrepareSyncContributionDuty(uint64(selection.Slot))
		subcommIdx := core.SubcommitteeIndex(selection.SubcommitteeIndex)

		s, err := c.awaitAggSigDBFunc(ctx, duty, pubkeys[i], core.AwaitOpts{SubcommIdx: subcommIdx})
		if err != nil {
			return nil, err
		}

		sub, ok := s.(core.SyncCommitteeSelection)
		if !ok {
			return nil, errors.New("invalid sync committee selection")
		}

		resp = append(resp, &sub.SyncCommitteeSelection)
	}

	return wrapResponse(resp), nil
}

// slotSubcomm groups sync-committee aggregator partial signatures by slot and
// sync subcommittee index, so a validator occupying multiple subcommittees in a
// slot does not collide on the pubkey-keyed ParSignedDataSet.
type slotSubcomm struct {
	Slot       eth2p0.Slot
	SubcommIdx core.SubcommitteeIndex
}

// ProposerDuties obtains proposer duties for the given options.
func (c Component) ProposerDuties(ctx context.Context, opts *eth2api.ProposerDutiesOpts) (*eth2api.Response[[]*eth2v1.ProposerDuty], error) {
	var span trace.Span

	ctx, span = tracer.Start(ctx, "core/validatorapi.ProposerDuties")

	span.SetAttributes(attribute.Int64("epoch", int64(opts.Epoch)))
	defer span.End()

	var (
		duties   []*eth2v1.ProposerDuty
		metadata map[string]any
	)

	if featureset.Enabled(featureset.DisableDutiesCache) {
		eth2Resp, err := c.eth2Cl.ProposerDuties(ctx, opts)
		if err != nil {
			return nil, err
		}

		duties = eth2Resp.Data
		metadata = eth2Resp.Metadata
	} else {
		dutiesMeta, err := c.eth2Cl.ProposerDutiesCache(ctx, opts.Epoch, opts.Indices)
		if err != nil {
			return nil, err
		}

		duties = dutiesMeta.Duties
		metadata = dutiesMeta.Metadata
	}

	// Replace root public keys with public shares.
	for _, d := range duties {
		if d == nil {
			return nil, errors.New("nil proposer duty")
		}

		pubshare, ok := c.getPubShareFunc(d.PubKey)
		if !ok {
			// Ignore unknown validators since ProposerDuties returns ALL proposers for the epoch if validatorIndices is empty.
			continue
		}

		d.PubKey = pubshare
	}

	return wrapResponseWithMetadata(duties, metadata), nil
}

// ProposerDutiesV2 provides v2 proposer duties with pubkeys swapped to this node's
// public shares. The dependent root metadata passes through from the beacon node untouched,
// it is the E-2 shuffling anchor the VC signs into gloas proposer preferences. It is cached
// separately from v1 duties since the two endpoints return different dependent roots.
func (c Component) ProposerDutiesV2(ctx context.Context, opts *eth2api.ProposerDutiesOpts) (*eth2api.Response[[]*eth2v1.ProposerDuty], error) {
	var span trace.Span

	ctx, span = tracer.Start(ctx, "core/validatorapi.ProposerDutiesV2")

	span.SetAttributes(attribute.Int64("epoch", int64(opts.Epoch)))
	defer span.End()

	var (
		duties   []*eth2v1.ProposerDuty
		metadata map[string]any
	)

	if featureset.Enabled(featureset.DisableDutiesCache) {
		eth2Resp, err := c.eth2Cl.ProposerDutiesV2(ctx, opts)
		if err != nil {
			return nil, err
		}

		duties = eth2Resp.Data
		metadata = eth2Resp.Metadata
	} else {
		dutiesMeta, err := c.eth2Cl.ProposerDutiesV2Cache(ctx, opts.Epoch, opts.Indices)
		if err != nil {
			return nil, err
		}

		duties = dutiesMeta.Duties
		metadata = dutiesMeta.Metadata
	}

	// Replace root public keys with public shares.
	for _, d := range duties {
		if d == nil {
			return nil, errors.New("nil proposer duty")
		}

		pubshare, ok := c.getPubShareFunc(d.PubKey)
		if !ok {
			// Ignore unknown validators since proposer duties contain ALL proposers for the epoch.
			continue
		}

		d.PubKey = pubshare
	}

	return wrapResponseWithMetadata(duties, metadata), nil
}

func (c Component) AttesterDuties(ctx context.Context, opts *eth2api.AttesterDutiesOpts) (*eth2api.Response[[]*eth2v1.AttesterDuty], error) {
	var span trace.Span

	ctx, span = tracer.Start(ctx, "core/validatorapi.AttesterDuties")

	span.SetAttributes(attribute.Int64("epoch", int64(opts.Epoch)))
	defer span.End()

	var (
		duties   []*eth2v1.AttesterDuty
		metadata map[string]any
	)

	if featureset.Enabled(featureset.DisableDutiesCache) {
		eth2Resp, err := c.eth2Cl.AttesterDuties(ctx, opts)
		if err != nil {
			return nil, err
		}

		duties = eth2Resp.Data
		metadata = eth2Resp.Metadata
	} else {
		dutiesMeta, err := c.eth2Cl.AttesterDutiesCache(ctx, opts.Epoch, opts.Indices)
		if err != nil {
			return nil, err
		}

		duties = dutiesMeta.Duties
		metadata = dutiesMeta.Metadata
	}

	// Replace root public keys with public shares.
	for _, d := range duties {
		if d == nil {
			return nil, errors.New("attester duty cannot be nil")
		}

		pubshare, ok := c.getPubShareFunc(d.PubKey)
		if !ok {
			return nil, errors.New("pubshare not found", z.Str("pubkey", d.PubKey.String()))
		}

		d.PubKey = pubshare
	}

	return wrapResponseWithMetadata(duties, metadata), nil
}

// PTCDuties obtains payload timeliness committee duties with the root public keys replaced by public shares.
func (c Component) PTCDuties(ctx context.Context, opts *eth2api.PTCDutiesOpts) (*eth2api.Response[[]*eth2v1.PTCDuty], error) {
	var span trace.Span

	ctx, span = tracer.Start(ctx, "core/validatorapi.PTCDuties")

	span.SetAttributes(attribute.Int64("epoch", int64(opts.Epoch)))
	defer span.End()

	eth2Resp, err := c.eth2Cl.PTCDuties(ctx, opts)
	if err != nil {
		return nil, err
	}

	duties := eth2Resp.Data

	// Replace root public keys with public shares.
	for _, d := range duties {
		if d == nil {
			return nil, errors.New("ptc duty cannot be nil")
		}

		pubshare, ok := c.getPubShareFunc(d.PubKey)
		if !ok {
			return nil, errors.New("pubshare not found", z.Str("pubkey", d.PubKey.String()))
		}

		d.PubKey = pubshare
	}

	return wrapResponseWithMetadata(duties, eth2Resp.Metadata), nil
}

// SyncCommitteeDuties obtains sync committee duties. If validatorIndices is nil it will return all duties for the given epoch.
func (c Component) SyncCommitteeDuties(ctx context.Context, opts *eth2api.SyncCommitteeDutiesOpts) (*eth2api.Response[[]*eth2v1.SyncCommitteeDuty], error) {
	var duties []*eth2v1.SyncCommitteeDuty

	if featureset.Enabled(featureset.DisableDutiesCache) {
		eth2Resp, err := c.eth2Cl.SyncCommitteeDuties(ctx, opts)
		if err != nil {
			return nil, err
		}

		duties = eth2Resp.Data
	} else {
		dutiesMeta, err := c.eth2Cl.SyncCommDutiesCache(ctx, opts.Epoch, opts.Indices)
		if err != nil {
			return nil, err
		}

		duties = dutiesMeta.Duties
	}

	// Replace root public keys with public shares.
	for _, d := range duties {
		if d == nil {
			return nil, errors.New("sync committee duty cannot be nil")
		}

		pubshare, ok := c.getPubShareFunc(d.PubKey)
		if !ok {
			return nil, errors.New("pubshare not found", z.Str("pubkey", d.PubKey.String()))
		}

		d.PubKey = pubshare
	}

	return wrapResponse(duties), nil
}

func (c Component) Validators(ctx context.Context, opts *eth2api.ValidatorsOpts) (*eth2api.Response[map[eth2p0.ValidatorIndex]*eth2v1.Validator], error) {
	var span trace.Span

	ctx, span = tracer.Start(ctx, "core/validatorapi.Validators")

	span.SetAttributes(attribute.String("state", opts.State))
	defer span.End()

	if len(opts.PubKeys) == 0 && len(opts.Indices) == 0 {
		// fetch all validators
		eth2Resp, err := c.eth2Cl.Validators(ctx, opts)
		if err != nil {
			return nil, err
		}

		convertedVals, err := c.convertValidators(eth2Resp.Data, len(opts.Indices) == 0)
		if err != nil {
			return nil, err
		}

		return wrapResponse(convertedVals), nil
	}

	// The cache holds the validators of the head state, those of other states are fetched from the beacon node.
	var cachedValidators eth2wrap.CompleteValidators

	if opts.State == "head" {
		var err error

		cachedValidators, err = c.eth2Cl.CompleteValidators(ctx)
		if err != nil {
			return nil, errors.Wrap(err, "can't fetch complete validators cache")
		}
	}

	// Match pubshares to the associated full validator public key
	var pubkeys []eth2p0.BLSPubKey

	for _, pubshare := range opts.PubKeys {
		pubkey, err := c.getPubKeyFunc(pubshare)
		if err != nil {
			return nil, err
		}

		pubkeys = append(pubkeys, pubkey)
	}

	var (
		nonCachedPubkeys []eth2p0.BLSPubKey
		ret              = make(map[eth2p0.ValidatorIndex]*eth2v1.Validator)
	)

	// Index cached validators by their pubkey for quicker lookup
	cvMap := make(map[eth2p0.BLSPubKey]eth2p0.ValidatorIndex)
	for vIdx, cpubkey := range cachedValidators {
		cvMap[cpubkey.Validator.PublicKey] = vIdx
	}

	// Check if any of the pubkeys passed as argument are already cached
	for _, ncVal := range pubkeys {
		vIdx, ok := cvMap[ncVal]
		if !ok {
			nonCachedPubkeys = append(nonCachedPubkeys, ncVal)
			continue
		}

		ret[vIdx] = cachedValidators[vIdx]
	}

	if len(nonCachedPubkeys) != 0 || len(opts.Indices) > 0 {
		log.Debug(ctx, "Requesting validators to upstream beacon node", z.Int("non_cached_pubkeys_amount", len(nonCachedPubkeys)), z.Int("indices", len(opts.Indices)))

		opts.PubKeys = nonCachedPubkeys

		eth2Resp, err := c.eth2Cl.Validators(ctx, opts)
		if err != nil {
			return nil, errors.Wrap(err, "fetching non-cached validators from BN")
		}

		maps.Copy(ret, eth2Resp.Data)
	} else {
		log.Debug(ctx, "All validators requested were cached", z.Int("amount_requested", len(opts.PubKeys)))
	}

	convertedVals, err := c.convertValidators(ret, len(opts.Indices) == 0)
	if err != nil {
		return nil, err
	}

	return wrapResponse(convertedVals), nil
}

// NodeVersion returns the current version of charon.
func (Component) NodeVersion(context.Context, *eth2api.NodeVersionOpts) (*eth2api.Response[string], error) {
	commitSHA, _ := version.GitCommit()
	charonVersion := fmt.Sprintf("obolnetwork/charon/%v-%s/%s-%s", version.Version, commitSHA, runtime.GOARCH, runtime.GOOS)

	return wrapResponse(charonVersion), nil
}

// convertValidators returns the validator map with root public keys replaced by public shares for all validators that are part of the cluster.
func (c Component) convertValidators(vals map[eth2p0.ValidatorIndex]*eth2v1.Validator, ignoreNotFound bool) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
	resp := make(map[eth2p0.ValidatorIndex]*eth2v1.Validator)

	for vIdx, rawVal := range vals {
		if rawVal == nil || rawVal.Validator == nil {
			return nil, errors.New("validator data cannot be nil")
		}

		innerVal := *rawVal.Validator

		pubshare, ok := c.getPubShareFunc(innerVal.PublicKey)
		if !ok && !ignoreNotFound {
			return nil, errors.New("pubshare not found")
		} else if ok {
			innerVal.PublicKey = pubshare
		}

		var val eth2v1.Validator

		val.Index = rawVal.Index
		val.Status = rawVal.Status
		val.Balance = rawVal.Balance
		val.Validator = &innerVal

		resp[vIdx] = &val
	}

	return resp, nil
}

func (c Component) getProposerPubkey(ctx context.Context, duty core.Duty) (core.PubKey, error) {
	// Get proposer pubkey (this is a blocking query).
	defSet, err := c.dutyDefFunc(ctx, duty)
	if err != nil {
		return "", err
	} else if len(defSet) != 1 {
		return "", errors.New("unexpected amount of proposer duties")
	}

	// There should be single duty proposer for the slot
	var pubkey core.PubKey
	for pk := range defSet {
		pubkey = pk
	}

	return pubkey, nil
}

func (c Component) verifyPartialSig(ctx context.Context, parSig core.ParSignedData, pubkey core.PubKey) error {
	if c.insecureTest {
		return nil
	}

	pubshare, err := c.getVerifyShareFunc(pubkey)
	if err != nil {
		return err
	}

	eth2Signed, ok := parSig.SignedData.(core.Eth2SignedData)
	if !ok {
		return errors.New("invalid eth2 signed data")
	}

	return core.VerifyEth2SignedData(ctx, c.eth2Cl, eth2Signed, pubshare)
}

func (c Component) Proxy(ctx context.Context, req *http.Request) (*http.Response, error) {
	return c.eth2Cl.Proxy(ctx, req)
}

func (c Component) Address() string {
	return c.eth2Cl.Address()
}

func (c Component) Headers() map[string]string {
	return c.eth2Cl.Headers()
}

// wrapResponse wraps the provided data into an API Response and returns the response.
func wrapResponse[T any](data T) *eth2api.Response[T] {
	return &eth2api.Response[T]{Data: data}
}

// wrapResponseWithMetadata wraps the provided data and metadata into an API Response and returns the response.
func wrapResponseWithMetadata[T any](data T, metadata map[string]any) *eth2api.Response[T] {
	return &eth2api.Response[T]{Data: data, Metadata: metadata}
}
