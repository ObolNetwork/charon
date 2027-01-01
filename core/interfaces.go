// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core

import (
	"context"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/libp2p/go-libp2p/core/protocol"
)

//go:generate mockery --name=Consensus --output=mocks --outpkg=mocks --case=underscore

// Scheduler triggers the start of a duty workflow.
type Scheduler interface {
	// SubscribeDuties subscribes a callback function for triggered duties.
	SubscribeDuties(func(context.Context, Duty, DutyDefinitionSet) error)

	// SubscribeSlots subscribes a callback function for triggered slots.
	SubscribeSlots(func(context.Context, Slot) error)

	// GetDutyDefinition returns the definition set for a duty if already resolved.
	GetDutyDefinition(context.Context, Duty) (DutyDefinitionSet, error)

	// RegisterFetcherFetchOnly registers the fetcher's FetchOnly method.
	RegisterFetcherFetchOnly(func(context.Context, Duty, DutyDefinitionSet, string, eth2p0.Root) error)
}

// Fetcher fetches proposed unsigned duty data.
type Fetcher interface {
	// Fetch triggers fetching of a proposed duty data set.
	Fetch(context.Context, Duty, DutyDefinitionSet) error

	// FetchOnly fetches attestation data and caches it without triggering subscribers.
	FetchOnly(context.Context, Duty, DutyDefinitionSet, string, eth2p0.Root) error

	// Subscribe registers a callback for proposed unsigned duty data sets.
	Subscribe(func(context.Context, Duty, UnsignedDataSet) error)

	// SubscribePayloadContents registers a callback for the execution payload envelope, blobs and
	// KZG proofs of fetched self-built gloas proposals, which are proposed without them.
	SubscribePayloadContents(func(context.Context, VersionedProposal) error)

	// RegisterAggSigDB registers a function to get resolved aggregated
	// signed data from the AggSigDB (e.g., randao reveals), see AwaitOpts.
	RegisterAggSigDB(func(context.Context, Duty, PubKey, AwaitOpts) (SignedData, error))

	// RegisterAwaitAttData registers a function to get attestation data from DutyDB.
	RegisterAwaitAttData(func(ctx context.Context, slot uint64, commIdx uint64) (*eth2p0.AttestationData, error))
}

// DutyDB persists unsigned duty data sets and makes it available for querying. It also acts as slashing database.
type DutyDB interface {
	// Store stores the unsigned duty data set.
	Store(context.Context, Duty, UnsignedDataSet) error

	// AwaitVersionedProposal blocks and returns the agreed proposal for the slot when available,
	// in charon's versioned form of any fork: the embedded eth2 proposal before the gloas fork
	// and the EPBS proposal from it, carrying the payload contents roots of a self-built block
	// agreed without its execution payload contents.
	AwaitVersionedProposal(ctx context.Context, slot uint64) (VersionedProposal, error)

	// StorePayloadContents stores the execution payload envelope, blobs and KZG proofs of the
	// agreed self-built gloas proposal of their slot, by slot and block root. It refuses contents
	// of a slot without an agreed proposal yet, and contents whose block root or payload contents
	// roots differ from the agreed proposal's, so it only ever holds agreed data.
	StorePayloadContents(context.Context, VersionedProposal) error

	// AwaitPayloadContents blocks and returns the self-built gloas proposal with its execution
	// payload envelope, blobs and KZG proofs for the slot and block root when available.
	AwaitPayloadContents(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error)

	// AwaitAttestation blocks and returns the attestation data
	// for the slot and committee index when available.
	AwaitAttestation(ctx context.Context, slot, commIdx uint64) (*eth2p0.AttestationData, error)

	// AwaitPayloadAttestationData blocks until the payload attestation data for the slot is
	// available and returns it with ok true, or ok false once no payload data was stored for
	// the slot, i.e. the cluster agreed there is no block to attest.
	AwaitPayloadAttestationData(ctx context.Context, slot uint64) (data *eth2spec.VersionedPayloadAttestationData, ok bool, err error)

	// PubKeyByAttestation returns the validator PubKey for the provided attestation data
	// slot, committee index and validator index. This allows mapping of attestation
	// data response to validator.
	PubKeyByAttestation(ctx context.Context, slot, commIdx, valIdx uint64) (PubKey, error)

	// AwaitAggAttestation blocks and returns the aggregated attestation for the slot
	// and attestation when available.
	AwaitAggAttestation(ctx context.Context, slot uint64, attestationRoot eth2p0.Root, committeeIndex eth2p0.CommitteeIndex) (*eth2spec.VersionedAttestation, error)

	// AwaitSyncContribution blocks and returns the sync committee contribution data for the slot and
	// the subcommittee and the beacon block root when available.
	AwaitSyncContribution(ctx context.Context, slot, subcommIdx uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error)
}

// P2PProtocol defines an arbitrary libp2p protocol.
type P2PProtocol interface {
	// ProtocolID returns the protocol ID.
	ProtocolID() protocol.ID

	// Start registers libp2p handler and runs internal routines until the context is cancelled.
	// The protocol must be unregistered when the context is cancelled.
	Start(context.Context)
}

// Consensus comes to consensus on proposed duty data.
type Consensus interface {
	P2PProtocol

	// Participate run the duty's consensus instance without a proposed value (if Propose not called yet).
	Participate(context.Context, Duty) error

	// Propose provides the consensus instance proposed value (and run it if Participate not called yet).
	Propose(context.Context, Duty, UnsignedDataSet) error

	// Subscribe registers a callback for resolved (reached consensus) duty unsigned data set.
	Subscribe(func(context.Context, Duty, UnsignedDataSet) error)

	// SubscribeDecided registers a callback for the decided round and the round 1 leader's peer
	// index of each duty that reached consensus.
	SubscribeDecided(func(ctx context.Context, duty Duty, round int64, firstLeader int64))
}

// PayloadEx exchanges the execution payload contents (envelope, blobs and KZG proofs) of agreed
// self-built gloas proposals between the node that built the block and its peers. Consensus
// agrees on such a proposal without its contents, committed to by its payload contents roots.
type PayloadEx interface {
	// StoreCandidate holds this node's candidate execution payload contents, those of the
	// self-built block it proposes, until the proposer duty deadline, to share them if the block
	// is agreed. It is subscribed to the fetcher's payload contents.
	StoreCandidate(context.Context, VersionedProposal) error

	// Exchange awaits the agreed proposal of the duty and, for a self-built gloas block, stores
	// and pushes its contents to all peers if they are this node's candidate, or pulls them from
	// the peers if the proposer's push doesn't arrive. It is subscribed to the scheduler's duties
	// and returns without waiting.
	Exchange(context.Context, Duty, DutyDefinitionSet) error

	// RegisterAwaitVersionedProposal registers a function to await agreed proposals by slot.
	RegisterAwaitVersionedProposal(func(ctx context.Context, slot uint64) (VersionedProposal, error))

	// RegisterAwaitPayloadContents registers a function to await the agreed execution payload contents.
	RegisterAwaitPayloadContents(func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error))

	// RegisterStorePayloadContents registers a function to store the agreed execution payload contents.
	RegisterStorePayloadContents(func(context.Context, VersionedProposal) error)
}

// ConsensusController manages consensus instances.
type ConsensusController interface {
	// Start starts the consensus controller lifecycle.
	// The function is not thread safe, must be called once.
	Start(context.Context)

	// DefaultConsensus returns the default consensus instance.
	// The default consensus must be QBFT v2.0, since it is supported by all charon versions.
	// It is used for Priority protocol as well as the fallback protocol when no other protocol is selected.
	// Multiple calls to DefaultConsensus must return the same instance.
	DefaultConsensus() Consensus

	// CurrentConsensus returns the currently selected consensus instance.
	// The instance is selected by the Priority protocol and can be changed by SetCurrentConsensusForProtocol().
	// Before SetCurrentConsensusForProtocol() is called, CurrentConsensus() points to DefaultConsensus().
	CurrentConsensus() Consensus

	// SetCurrentConsensusForProtocol handles Priority protocol outcome and changes the CurrentConsensus() accordingly.
	// The function is not thread safe.
	SetCurrentConsensusForProtocol(context.Context, protocol.ID) error
}

// ValidatorAPI provides a beacon node API to validator clients. It serves duty data from the DutyDB and stores partial signed data in the ParSigDB.
type ValidatorAPI interface {
	// RegisterAwaitVersionedProposal registers a function to query agreed proposals by providing the slot.
	RegisterAwaitVersionedProposal(func(ctx context.Context, slot uint64) (VersionedProposal, error))

	// RegisterAwaitPayloadContents registers a function to query the execution payload contents of
	// self-built ePBS proposals by providing the slot and block root.
	RegisterAwaitPayloadContents(func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error))

	// RegisterAwaitAttestation registers a function to query attestation data.
	RegisterAwaitAttestation(func(ctx context.Context, slot, commIdx uint64) (*eth2p0.AttestationData, error))

	// RegisterAwaitPayloadAttestationData registers a function to query payload attestation data.
	RegisterAwaitPayloadAttestationData(func(ctx context.Context, slot uint64) (*eth2spec.VersionedPayloadAttestationData, bool, error))

	// RegisterAwaitSyncContribution registers a function to query sync contribution data.
	RegisterAwaitSyncContribution(func(ctx context.Context, slot, subcommIdx uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error))

	// RegisterPubKeyByAttestation registers a function to query validator by attestation.
	RegisterPubKeyByAttestation(func(ctx context.Context, slot, commIdx, valIdx uint64) (PubKey, error))

	// RegisterGetDutyDefinition registers a function to query duty definitions.
	RegisterGetDutyDefinition(func(context.Context, Duty) (DutyDefinitionSet, error))

	// RegisterAwaitAggAttestation registers a function to query aggregated attestation.
	RegisterAwaitAggAttestation(fn func(ctx context.Context, slot uint64, attestationDataRoot eth2p0.Root, committeeIndex eth2p0.CommitteeIndex) (*eth2spec.VersionedAttestation, error))

	// RegisterAwaitAggSigDB registers a function to query aggregated signed data from aggSigDB.
	// The SubcommitteeIndex selects the sync subcommittee for sync-committee aggregator duties
	// (DutyPrepareSyncContribution, DutySyncContribution), where a validator can have a distinct
	// aggregated signature per subcommittee in a slot; it is 0 for all other duties.
	RegisterAwaitAggSigDB(func(context.Context, Duty, PubKey, AwaitOpts) (SignedData, error))

	// Subscribe registers a function to store partially signed data sets.
	Subscribe(func(context.Context, Duty, ParSignedDataSet) error)
}

// ParSigDB persists partial signatures and sends them to the
// partial signature exchange and aggregation.
type ParSigDB interface {
	// StoreInternal stores an internally received partially signed duty data set.
	StoreInternal(context.Context, Duty, ParSignedDataSet) error

	// StoreExternal stores an externally received partially signed duty data set.
	StoreExternal(context.Context, Duty, ParSignedDataSet) error

	// SubscribeInternal registers a callback when an internal
	// partially signed duty set is stored.
	SubscribeInternal(func(context.Context, Duty, ParSignedDataSet) error)

	// SubscribeThreshold registers a callback when *threshold*
	// partially signed duty is reached for the set of DVs.
	SubscribeThreshold(func(context.Context, Duty, map[PubKey][]ParSignedData) error)
}

// ParSigEx exchanges partially signed duty data sets.
type ParSigEx interface {
	// Broadcast broadcasts the partially signed duty data set to all peers.
	Broadcast(context.Context, Duty, ParSignedDataSet) error

	// Subscribe registers a callback when a partially signed duty set
	// is received from a peer.
	Subscribe(func(context.Context, Duty, ParSignedDataSet) error)
}

// SigAgg aggregates threshold partial signatures.
type SigAgg interface {
	// Aggregate aggregates the partially signed duty datas for the set of DVs.
	Aggregate(context.Context, Duty, map[PubKey][]ParSignedData) error

	// Subscribe registers a callback for aggregated signed duty data set.
	Subscribe(func(context.Context, Duty, SignedDataSet) error)
}

// AwaitOpts identifies the awaited aggregate for duty families with several aggregates per duty
// and validator. The zero value addresses the single aggregate of all other duties.
type AwaitOpts struct {
	// SubcommIdx selects the sync subcommittee for the sync-committee aggregator duties
	// (DutyPrepareSyncContribution, DutySyncContribution), where a validator can have a
	// distinct aggregate per subcommittee in a slot (see IsSyncSubcommitteeDuty).
	SubcommIdx SubcommitteeIndex
	// BuilderHost selects the builder for DutyBuilderPreferences, where a proposer has a
	// distinct aggregated request auth per builder it authorizes. It is the builder's
	// hostname as signed in the auth, e.g. "relay-a.example.com".
	BuilderHost string
}

// AggSigDB persists aggregated signed duty data.
type AggSigDB interface {
	// Store stores aggregated signed duty data set.
	Store(context context.Context, duty Duty, data SignedDataSet) error

	// Await blocks and returns the aggregated signed duty data when available. The opts
	// identify the aggregate of duty families with several per duty and validator, see AwaitOpts.
	Await(context context.Context, duty Duty, pubKey PubKey, awaitOpts AwaitOpts) (SignedData, error)

	// Run runs AggSigDB lifecycle until context is cancelled.
	Run(context context.Context)
}

// Broadcaster broadcasts aggregated signed duty data set to the beacon node.
type Broadcaster interface {
	Broadcast(context.Context, Duty, SignedDataSet) error

	// RegisterAwaitVersionedProposal registers a function to query this node's agreed proposals by
	// slot, whose builder URL a gloas proposal is published with.
	RegisterAwaitVersionedProposal(func(ctx context.Context, slot uint64) (VersionedProposal, error))

	// RegisterAwaitPayloadContents registers a function to query the agreed execution payload
	// contents by slot and block root, whose blobs and KZG proofs an execution payload envelope is
	// published with.
	RegisterAwaitPayloadContents(func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error))
}

// InclusionChecker checks whether submitted duties have been included on-chain.
// TODO(corver): Merge this with tracker below as a compose multi tracker.
type InclusionChecker interface {
	// Submitted is called when a duty set has been submitted.
	Submitted(Duty, SignedDataSet) error
}

// Tracker sends core component events for further analysis and instrumentation.
type Tracker interface {
	// FetcherFetched sends Fetcher component's events to tracker.
	FetcherFetched(Duty, DutyDefinitionSet, error, StepTimes)

	// ConsensusProposed sends Consensus component's events to tracker.
	ConsensusProposed(Duty, UnsignedDataSet, error, StepTimes)

	// DutyDBStored sends DutyDB component's store events to tracker.
	DutyDBStored(Duty, UnsignedDataSet, error, StepTimes)

	// ParSigDBStoredInternal sends ParSigDB component's store internal events to tracker.
	ParSigDBStoredInternal(Duty, ParSignedDataSet, error, StepTimes)

	// ParSigExBroadcasted sends ParSigEx component's broadcast events to tracker.
	ParSigExBroadcasted(Duty, ParSignedDataSet, error, StepTimes)

	// ParSigDBStoredExternal sends ParSigDB component's store external events to tracker.
	ParSigDBStoredExternal(Duty, ParSignedDataSet, error, StepTimes)

	// SigAggAggregated sends SigAgg component's aggregate events to tracker.
	SigAggAggregated(Duty, map[PubKey][]ParSignedData, error, StepTimes)

	// AggSigDBStored sends AggSigDB component's store events to tracker.
	AggSigDBStored(Duty, SignedDataSet, error, StepTimes)

	// BroadcasterBroadcast sends Broadcaster component's broadcast events to tracker.
	BroadcasterBroadcast(Duty, SignedDataSet, error, StepTimes)

	// ConsensusDecided sends Consensus component's decided round and round 1 leader to tracker.
	ConsensusDecided(ctx context.Context, duty Duty, round int64, firstLeader int64)

	// InclusionChecked sends InclusionChecker component's check events to tracker.
	InclusionChecked(Duty, PubKey, SignedData, error)
}

// wireFuncs defines the core workflow components as a list of input and output functions
// instead as interfaces, since functions are easier to wrap than interfaces.
type wireFuncs struct {
	SchedulerSubscribeDuties           func(func(context.Context, Duty, DutyDefinitionSet) error)
	SchedulerSubscribeSlots            func(func(context.Context, Slot) error)
	SchedulerGetDutyDefinition         func(context.Context, Duty) (DutyDefinitionSet, error)
	SchedulerRegisterFetcherFetchOnly  func(func(context.Context, Duty, DutyDefinitionSet, string, eth2p0.Root) error)
	FetcherFetch                       func(context.Context, Duty, DutyDefinitionSet) error
	FetcherFetchOnly                   func(context.Context, Duty, DutyDefinitionSet, string, eth2p0.Root) error
	FetcherSubscribe                   func(func(context.Context, Duty, UnsignedDataSet) error)
	FetcherSubscribePayloadContents    func(func(context.Context, VersionedProposal) error)
	FetcherRegisterAggSigDB            func(func(context.Context, Duty, PubKey, AwaitOpts) (SignedData, error))
	FetcherRegisterAwaitAttData        func(func(ctx context.Context, slot uint64, commIdx uint64) (*eth2p0.AttestationData, error))
	ConsensusParticipate               func(context.Context, Duty) error
	ConsensusPropose                   func(context.Context, Duty, UnsignedDataSet) error
	ConsensusSubscribe                 func(func(context.Context, Duty, UnsignedDataSet) error)
	DutyDBStore                        func(context.Context, Duty, UnsignedDataSet) error
	DutyDBAwaitVersionedProposal       func(ctx context.Context, slot uint64) (VersionedProposal, error)
	DutyDBStorePayloadContents         func(context.Context, VersionedProposal) error
	DutyDBAwaitPayloadContents         func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error)
	DutyDBAwaitAttestation             func(ctx context.Context, slot, commIdx uint64) (*eth2p0.AttestationData, error)
	DutyDBPubKeyByAttestation          func(ctx context.Context, slot, commIdx, valIdx uint64) (PubKey, error)
	DutyDBAwaitAggAttestation          func(ctx context.Context, slot uint64, attestationRoot eth2p0.Root, committeeIndex eth2p0.CommitteeIndex) (*eth2spec.VersionedAttestation, error)
	DutyDBAwaitSyncContribution        func(ctx context.Context, slot, subcommIdx uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error)
	DutyDBAwaitPayloadAttestation      func(ctx context.Context, slot uint64) (*eth2spec.VersionedPayloadAttestationData, bool, error)
	PayloadExStoreCandidate            func(context.Context, VersionedProposal) error
	PayloadExExchange                  func(context.Context, Duty, DutyDefinitionSet) error
	PayloadExRegisterAwaitProposal     func(func(ctx context.Context, slot uint64) (VersionedProposal, error))
	PayloadExRegisterAwaitContents     func(func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error))
	PayloadExRegisterStoreContents     func(func(context.Context, VersionedProposal) error)
	VAPIRegisterAwaitAttestation       func(func(ctx context.Context, slot, commIdx uint64) (*eth2p0.AttestationData, error))
	VAPIRegisterAwaitSyncContribution  func(func(ctx context.Context, slot, subcommIdx uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error))
	VAPIRegisterAwaitVersionedProposal func(func(ctx context.Context, slot uint64) (VersionedProposal, error))
	VAPIRegisterAwaitPayloadContents   func(func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error))
	VAPIRegisterGetDutyDefinition      func(func(context.Context, Duty) (DutyDefinitionSet, error))
	VAPIRegisterPubKeyByAttestation    func(func(ctx context.Context, slot, commIdx, valIdx uint64) (PubKey, error))
	VAPIRegisterAwaitAggAttestation    func(func(ctx context.Context, slot uint64, attestationRoot eth2p0.Root, committeeIndex eth2p0.CommitteeIndex) (*eth2spec.VersionedAttestation, error))
	VAPIRegisterAwaitAggSigDB          func(func(context.Context, Duty, PubKey, AwaitOpts) (SignedData, error))
	VAPIRegisterAwaitPayloadAttData    func(func(ctx context.Context, slot uint64) (*eth2spec.VersionedPayloadAttestationData, bool, error))
	VAPISubscribe                      func(func(context.Context, Duty, ParSignedDataSet) error)
	ParSigDBStoreInternal              func(context.Context, Duty, ParSignedDataSet) error
	ParSigDBStoreExternal              func(context.Context, Duty, ParSignedDataSet) error
	ParSigDBSubscribeInternal          func(func(context.Context, Duty, ParSignedDataSet) error)
	ParSigDBSubscribeThreshold         func(func(context.Context, Duty, map[PubKey][]ParSignedData) error)
	ParSigExBroadcast                  func(context.Context, Duty, ParSignedDataSet) error
	ParSigExSubscribe                  func(func(context.Context, Duty, ParSignedDataSet) error)
	SigAggAggregate                    func(context.Context, Duty, map[PubKey][]ParSignedData) error
	SigAggSubscribe                    func(func(context.Context, Duty, SignedDataSet) error)
	AggSigDBStore                      func(context.Context, Duty, SignedDataSet) error
	AggSigDBAwait                      func(context.Context, Duty, PubKey, AwaitOpts) (SignedData, error)
	BroadcasterBroadcast               func(context.Context, Duty, SignedDataSet) error
	BroadcasterRegisterAwaitProposal   func(func(ctx context.Context, slot uint64) (VersionedProposal, error))
	BroadcasterRegisterAwaitContents   func(func(ctx context.Context, slot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error))
}

// WireOption defines a functional option to configure wiring.
type WireOption func(*wireFuncs)

// Wire wires the workflow components together.
func Wire(sched Scheduler,
	fetch Fetcher,
	cons Consensus,
	dutyDB DutyDB,
	payloadEx PayloadEx,
	vapi ValidatorAPI,
	parSigDB ParSigDB,
	parSigEx ParSigEx,
	sigAgg SigAgg,
	aggSigDB AggSigDB,
	bcast Broadcaster,
	opts ...WireOption,
) {
	w := wireFuncs{
		SchedulerSubscribeDuties:           sched.SubscribeDuties,
		SchedulerSubscribeSlots:            sched.SubscribeSlots,
		SchedulerGetDutyDefinition:         sched.GetDutyDefinition,
		SchedulerRegisterFetcherFetchOnly:  sched.RegisterFetcherFetchOnly,
		FetcherFetch:                       fetch.Fetch,
		FetcherFetchOnly:                   fetch.FetchOnly,
		FetcherSubscribe:                   fetch.Subscribe,
		FetcherSubscribePayloadContents:    fetch.SubscribePayloadContents,
		FetcherRegisterAggSigDB:            fetch.RegisterAggSigDB,
		FetcherRegisterAwaitAttData:        fetch.RegisterAwaitAttData,
		ConsensusParticipate:               cons.Participate,
		ConsensusPropose:                   cons.Propose,
		ConsensusSubscribe:                 cons.Subscribe,
		DutyDBStore:                        dutyDB.Store,
		DutyDBAwaitAttestation:             dutyDB.AwaitAttestation,
		DutyDBAwaitVersionedProposal:       dutyDB.AwaitVersionedProposal,
		DutyDBStorePayloadContents:         dutyDB.StorePayloadContents,
		DutyDBAwaitPayloadContents:         dutyDB.AwaitPayloadContents,
		DutyDBPubKeyByAttestation:          dutyDB.PubKeyByAttestation,
		DutyDBAwaitAggAttestation:          dutyDB.AwaitAggAttestation,
		DutyDBAwaitSyncContribution:        dutyDB.AwaitSyncContribution,
		DutyDBAwaitPayloadAttestation:      dutyDB.AwaitPayloadAttestationData,
		PayloadExStoreCandidate:            payloadEx.StoreCandidate,
		PayloadExExchange:                  payloadEx.Exchange,
		PayloadExRegisterAwaitProposal:     payloadEx.RegisterAwaitVersionedProposal,
		PayloadExRegisterAwaitContents:     payloadEx.RegisterAwaitPayloadContents,
		PayloadExRegisterStoreContents:     payloadEx.RegisterStorePayloadContents,
		VAPIRegisterAwaitVersionedProposal: vapi.RegisterAwaitVersionedProposal,
		VAPIRegisterAwaitPayloadContents:   vapi.RegisterAwaitPayloadContents,
		VAPIRegisterAwaitAttestation:       vapi.RegisterAwaitAttestation,
		VAPIRegisterAwaitSyncContribution:  vapi.RegisterAwaitSyncContribution,
		VAPIRegisterGetDutyDefinition:      vapi.RegisterGetDutyDefinition,
		VAPIRegisterPubKeyByAttestation:    vapi.RegisterPubKeyByAttestation,
		VAPIRegisterAwaitAggAttestation:    vapi.RegisterAwaitAggAttestation,
		VAPIRegisterAwaitAggSigDB:          vapi.RegisterAwaitAggSigDB,
		VAPIRegisterAwaitPayloadAttData:    vapi.RegisterAwaitPayloadAttestationData,
		VAPISubscribe:                      vapi.Subscribe,
		ParSigDBStoreInternal:              parSigDB.StoreInternal,
		ParSigDBStoreExternal:              parSigDB.StoreExternal,
		ParSigDBSubscribeInternal:          parSigDB.SubscribeInternal,
		ParSigDBSubscribeThreshold:         parSigDB.SubscribeThreshold,
		ParSigExBroadcast:                  parSigEx.Broadcast,
		ParSigExSubscribe:                  parSigEx.Subscribe,
		SigAggAggregate:                    sigAgg.Aggregate,
		SigAggSubscribe:                    sigAgg.Subscribe,
		AggSigDBStore:                      aggSigDB.Store,
		AggSigDBAwait:                      aggSigDB.Await,
		BroadcasterBroadcast:               bcast.Broadcast,
		BroadcasterRegisterAwaitProposal:   bcast.RegisterAwaitVersionedProposal,
		BroadcasterRegisterAwaitContents:   bcast.RegisterAwaitPayloadContents,
	}

	for _, opt := range opts {
		opt(&w)
	}

	w.SchedulerSubscribeDuties(w.FetcherFetch)
	w.SchedulerSubscribeDuties(w.PayloadExExchange)
	w.SchedulerSubscribeDuties(func(ctx context.Context, duty Duty, _ DutyDefinitionSet) error {
		return w.ConsensusParticipate(ctx, duty)
	})
	w.SchedulerRegisterFetcherFetchOnly(w.FetcherFetchOnly) // TODO(post-gloas): remove the pre-gloas early attestation fetch.
	w.FetcherSubscribe(w.ConsensusPropose)
	w.FetcherSubscribePayloadContents(w.PayloadExStoreCandidate)
	w.FetcherRegisterAggSigDB(w.AggSigDBAwait)
	w.FetcherRegisterAwaitAttData(w.DutyDBAwaitAttestation)
	w.ConsensusSubscribe(w.DutyDBStore)
	w.PayloadExRegisterAwaitProposal(w.DutyDBAwaitVersionedProposal)
	w.PayloadExRegisterAwaitContents(w.DutyDBAwaitPayloadContents)
	w.PayloadExRegisterStoreContents(w.DutyDBStorePayloadContents)
	w.VAPIRegisterAwaitVersionedProposal(w.DutyDBAwaitVersionedProposal)
	w.BroadcasterRegisterAwaitProposal(w.DutyDBAwaitVersionedProposal)
	w.BroadcasterRegisterAwaitContents(w.DutyDBAwaitPayloadContents)
	w.VAPIRegisterAwaitPayloadContents(w.DutyDBAwaitPayloadContents)
	w.VAPIRegisterAwaitAttestation(w.DutyDBAwaitAttestation)
	w.VAPIRegisterAwaitSyncContribution(w.DutyDBAwaitSyncContribution)
	w.VAPIRegisterAwaitPayloadAttData(w.DutyDBAwaitPayloadAttestation)
	w.VAPIRegisterGetDutyDefinition(w.SchedulerGetDutyDefinition)
	w.VAPIRegisterPubKeyByAttestation(w.DutyDBPubKeyByAttestation)
	w.VAPIRegisterAwaitAggAttestation(w.DutyDBAwaitAggAttestation)
	w.VAPIRegisterAwaitAggSigDB(w.AggSigDBAwait)
	w.VAPISubscribe(w.ParSigDBStoreInternal)
	w.ParSigDBSubscribeInternal(w.ParSigExBroadcast)
	w.ParSigExSubscribe(w.ParSigDBStoreExternal)
	w.ParSigDBSubscribeThreshold(w.SigAggAggregate)
	w.SigAggSubscribe(w.AggSigDBStore)
	w.SigAggSubscribe(w.BroadcasterBroadcast)
}
