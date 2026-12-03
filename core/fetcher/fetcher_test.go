// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package fetcher_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OffchainLabs/go-bitfield"
	eth2client "github.com/attestantio/go-eth2-client"
	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/eth2wrap/mocks"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/fetcher"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

func TestFetchAttester(t *testing.T) {
	ctx := context.Background()

	const (
		slot    = 1
		vIdxA   = 2
		vIdxB   = 3
		notZero = 99 // Validation require non-zero values
	)

	pubkeysByIdx := map[eth2p0.ValidatorIndex]core.PubKey{
		vIdxA: testutil.RandomCorePubKey(t),
		vIdxB: testutil.RandomCorePubKey(t),
	}

	dutyA := eth2v1.AttesterDuty{
		Slot:             slot,
		ValidatorIndex:   vIdxA,
		CommitteeIndex:   vIdxA,
		CommitteeLength:  notZero,
		CommitteesAtSlot: notZero,
	}

	dutyB := eth2v1.AttesterDuty{
		Slot:             slot,
		ValidatorIndex:   vIdxB,
		CommitteeIndex:   vIdxB,
		CommitteeLength:  notZero,
		CommitteesAtSlot: notZero,
	}

	defSet := core.DutyDefinitionSet{
		pubkeysByIdx[vIdxA]: core.NewAttesterDefinition(&dutyA),
		pubkeysByIdx[vIdxB]: core.NewAttesterDefinition(&dutyB),
	}
	duty := core.NewAttesterDuty(slot)
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	fetch := mustCreateFetcher(t, bmock)
	fetch.Subscribe(func(ctx context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
		require.Equal(t, duty, resDuty)
		require.Len(t, resDataSet, 2)

		dutyDataA := resDataSet[pubkeysByIdx[vIdxA]].(core.AttestationData)
		require.EqualValues(t, slot, dutyDataA.Data.Slot)
		require.EqualValues(t, vIdxA, dutyDataA.Data.Index)
		require.Equal(t, dutyA, dutyDataA.Duty)

		dutyDataB := resDataSet[pubkeysByIdx[vIdxB]].(core.AttestationData)
		require.EqualValues(t, slot, dutyDataB.Data.Slot)
		require.EqualValues(t, vIdxB, dutyDataB.Data.Index)
		require.Equal(t, dutyB, dutyDataB.Duty)

		return nil
	})

	err = fetch.Fetch(ctx, duty, defSet)
	require.NoError(t, err)
}

func TestFetchAttesterGloas(t *testing.T) {
	ctx := context.Background()

	const (
		slot    = 1
		vIdxA   = 2
		vIdxB   = 3
		notZero = 99 // Validation require non-zero values
	)

	pubkeyA := testutil.RandomCorePubKey(t)
	pubkeyB := testutil.RandomCorePubKey(t)

	defSet := core.DutyDefinitionSet{
		pubkeyA: core.NewAttesterDefinition(&eth2v1.AttesterDuty{
			Slot:             slot,
			ValidatorIndex:   vIdxA,
			CommitteeIndex:   vIdxA,
			CommitteeLength:  notZero,
			CommitteesAtSlot: notZero,
		}),
		pubkeyB: core.NewAttesterDefinition(&eth2v1.AttesterDuty{
			Slot:             slot,
			ValidatorIndex:   vIdxB,
			CommitteeIndex:   vIdxB,
			CommitteeLength:  notZero,
			CommitteesAtSlot: notZero,
		}),
	}

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	// From gloas data.index carries the beacon node's payload availability bit, so the
	// fetcher must fetch once per slot regardless of committee indices and feature flags.
	var fetches int

	bmock.AttestationDataFunc = func(_ context.Context, reqSlot eth2p0.Slot, commIdx eth2p0.CommitteeIndex) (*eth2p0.AttestationData, error) {
		fetches++

		require.EqualValues(t, 0, commIdx)

		data := testutil.RandomAttestationDataPhase0()
		data.Slot = reqSlot
		data.Index = 1 // Payload availability vote set by the beacon node.

		return data, nil
	}

	fetch, err := fetcher.New(t.Context(), bmock, nil, false, &fetcher.GraffitiBuilder{},
		func() eth2wrap.ForkForkSchedule { return eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}} }, 1, func() *gloas.BuilderConfig { return &gloas.BuilderConfig{} }, zeroFeeRecipient, false)
	require.NoError(t, err)

	fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
		require.Len(t, resDataSet, 2)

		for _, pubkey := range []core.PubKey{pubkeyA, pubkeyB} {
			data := resDataSet[pubkey].(core.AttestationData)
			require.EqualValues(t, slot, data.Data.Slot)
			require.EqualValues(t, 1, data.Data.Index)
		}

		return nil
	})

	require.NoError(t, fetch.Fetch(ctx, core.NewAttesterDuty(slot), defSet))
	require.Equal(t, 1, fetches)
}

func TestFetchAggregator(t *testing.T) {
	ctx := context.Background()

	const (
		slot                = 1
		vIdxA               = 2
		vIdxB               = 3
		commLenAggregator   = 0
		commLenNoAggregator = math.MaxUint64
	)

	nilAggregate := false

	duty := core.NewAggregatorDuty(slot)

	pubkeysByIdx := map[eth2p0.ValidatorIndex]core.PubKey{
		vIdxA: testutil.RandomCorePubKey(t),
		vIdxB: testutil.RandomCorePubKey(t),
	}

	attA := testutil.RandomDenebVersionedAttestation()
	attB := testutil.RandomDenebVersionedAttestation()
	attByCommIdx := map[uint64]*eth2spec.VersionedAttestation{
		uint64(attA.Deneb.Data.Index): attA,
		uint64(attB.Deneb.Data.Index): attB,
	}

	newDefSet := func(commLength uint64, sameCommitteeIndex bool) core.DutyDefinitionSet {
		dutyA := testutil.RandomAttestationDuty(t)
		dutyA.CommitteeLength = commLength
		dutyA.CommitteeIndex = attA.Deneb.Data.Index
		dutyB := testutil.RandomAttestationDuty(t)
		dutyB.CommitteeLength = commLength
		dutyB.CommitteeIndex = attB.Deneb.Data.Index

		if sameCommitteeIndex {
			dutyB.CommitteeIndex = attA.Deneb.Data.Index
			attB.Deneb.Data.Index = attA.Deneb.Data.Index
		}

		return map[core.PubKey]core.DutyDefinition{
			pubkeysByIdx[vIdxA]: core.NewAttesterDefinition(dutyA),
			pubkeysByIdx[vIdxB]: core.NewAttesterDefinition(dutyB),
		}
	}

	signedCommSubByPubKey := map[core.PubKey]core.SignedData{
		pubkeysByIdx[vIdxA]: testutil.RandomCoreBeaconCommitteeSelection(),
		pubkeysByIdx[vIdxB]: testutil.RandomCoreBeaconCommitteeSelection(),
	}

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	var aggAttCallCount int

	bmock.AggregateAttestationFunc = func(ctx context.Context, slot eth2p0.Slot, root eth2p0.Root) (*eth2spec.VersionedAttestation, error) {
		aggAttCallCount--

		if nilAggregate {
			return nil, nil //nolint:nilnil // This reproduces what go-eth2-client does
		}

		for _, att := range attByCommIdx {
			dataRoot, err := att.Deneb.Data.HashTreeRoot()
			require.NoError(t, err)

			if dataRoot == root {
				return att, nil
			}
		}

		return nil, errors.New("expected unknown root")
	}

	fetch := mustCreateFetcher(t, bmock)
	fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
		require.Equal(t, core.NewPrepareAggregatorDuty(slot), duty)

		return signedCommSubByPubKey[key], nil
	})

	fetch.RegisterAwaitAttData(func(ctx context.Context, slot uint64, commIdx uint64) (*eth2p0.AttestationData, error) {
		return attByCommIdx[commIdx].Deneb.Data, nil
	})

	done := errors.New("done")

	fetch.Subscribe(func(ctx context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
		require.Equal(t, duty, resDuty)
		require.Len(t, resDataSet, 2)

		for _, aggAtt := range resDataSet {
			aggregated, ok := aggAtt.(core.VersionedAggregatedAttestation)
			require.True(t, ok)

			aggData, err := aggregated.Data()
			require.NoError(t, err)

			att, ok := attByCommIdx[uint64(aggData.Index)]
			require.True(t, ok)
			require.Equal(t, aggregated.Deneb, att.Deneb)
		}

		return done
	})

	tests := []struct {
		name            string
		aggAttCallCount int // Number of time aggregate attestation is queried from beacon node.
		sameCommittee   bool
		nilAggregate    bool
		commLen         uint64
		expectedErr     string
	}{
		{
			name:            "aggregator with different committee index",
			commLen:         commLenAggregator,
			aggAttCallCount: 2,
			expectedErr:     "done",
		},
		{
			name:            "aggregator with same committee index",
			sameCommittee:   true,
			commLen:         commLenAggregator,
			aggAttCallCount: 1,
			expectedErr:     "done",
		},
		{
			name:    "no aggregator",
			commLen: commLenNoAggregator,
		},
		{
			name:            "nil aggregate attestation response",
			aggAttCallCount: 1,
			nilAggregate:    true,
			expectedErr:     "aggregate attestation not found by root (retryable)",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			nilAggregate = test.nilAggregate
			aggAttCallCount = test.aggAttCallCount
			err = fetch.Fetch(ctx, duty, newDefSet(test.commLen, test.sameCommittee))

			if test.expectedErr != "" {
				require.ErrorContains(t, err, test.expectedErr)
			} else {
				require.NoError(t, err)
			}

			require.Equal(t, 0, aggAttCallCount)
		})
	}
}

func TestFetchBlocks(t *testing.T) {
	ctx := context.Background()

	const (
		slot             = 1
		vIdxA            = 2
		vIdxB            = 3
		feeRecipientAddr = "0x0000000000000000000000000000000000000000"
	)

	var (
		graffitiAString = "testA"
		graffitiABytes  = [32]byte{'t', 'e', 's', 't', 'A'}
		graffitiBString = "testB"
		graffitiBBytes  = [32]byte{'t', 'e', 's', 't', 'B'}
	)

	pubkeysByIdx := map[eth2p0.ValidatorIndex]core.PubKey{
		vIdxA: testutil.RandomCorePubKey(t),
		vIdxB: testutil.RandomCorePubKey(t),
	}

	dutyA := eth2v1.ProposerDuty{
		Slot:           slot,
		ValidatorIndex: vIdxA,
	}
	dutyB := eth2v1.ProposerDuty{
		Slot:           slot,
		ValidatorIndex: vIdxB,
	}
	defSet := core.DutyDefinitionSet{
		pubkeysByIdx[vIdxA]: core.NewProposerDefinition(&dutyA),
		pubkeysByIdx[vIdxB]: core.NewProposerDefinition(&dutyB),
	}

	randaoA := testutil.RandomCoreSignature()
	randaoB := testutil.RandomCoreSignature()
	randaoByPubKey := map[core.PubKey]core.SignedData{
		pubkeysByIdx[vIdxA]: randaoA,
		pubkeysByIdx[vIdxB]: randaoB,
	}

	eth2Cl := mocks.NewClient(t)
	eth2Cl.On("NodeVersion", mock.Anything, mock.Anything).Return(&eth2api.Response[string]{Data: ""}, nil).Once()
	graffitiBuilder, err := fetcher.NewGraffitiBuilder(
		[]core.PubKey{pubkeysByIdx[vIdxA], pubkeysByIdx[vIdxB]},
		[]string{graffitiAString, graffitiBString},
		true, eth2Cl,
	)
	require.NoError(t, err)

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	t.Run("fetch DutyProposer", func(t *testing.T) {
		duty := core.NewProposerDuty(slot)
		fetch := mustCreateFetcherWithAddressAndGraffiti(t, bmock, feeRecipientAddr, graffitiBuilder)

		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			return randaoByPubKey[key], nil
		})

		fetch.Subscribe(func(ctx context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
			require.Equal(t, duty, resDuty)
			require.Len(t, resDataSet, 2)

			dutyDataA := resDataSet[pubkeysByIdx[vIdxA]].(core.VersionedProposal)
			slotA, err := dutyDataA.Slot()
			require.NoError(t, err)
			require.EqualValues(t, slot, slotA)

			if dutyDataA.Blinded {
				require.Equal(t, feeRecipientAddr, fmt.Sprintf("%#x", dutyDataA.CapellaBlinded.Body.ExecutionPayloadHeader.FeeRecipient))
			} else {
				require.Equal(t, feeRecipientAddr, fmt.Sprintf("%#x", dutyDataA.Capella.Body.ExecutionPayload.FeeRecipient))
			}

			assertRandao(t, randaoByPubKey[pubkeysByIdx[vIdxA]].Signature().ToETH2(), dutyDataA)
			graffitiDutyA, err := dutyDataA.Graffiti()
			require.NoError(t, err)
			require.Equal(t, graffitiABytes, graffitiDutyA)

			dutyDataB := resDataSet[pubkeysByIdx[vIdxB]].(core.VersionedProposal)
			slotB, err := dutyDataB.Slot()
			require.NoError(t, err)
			require.EqualValues(t, slot, slotB)

			if dutyDataB.Blinded {
				require.Equal(t, feeRecipientAddr, fmt.Sprintf("%#x", dutyDataB.CapellaBlinded.Body.ExecutionPayloadHeader.FeeRecipient))
			} else {
				require.Equal(t, feeRecipientAddr, fmt.Sprintf("%#x", dutyDataB.Capella.Body.ExecutionPayload.FeeRecipient))
			}

			assertRandao(t, randaoByPubKey[pubkeysByIdx[vIdxB]].Signature().ToETH2(), dutyDataB)
			graffitiDutyB, err := dutyDataB.Graffiti()
			require.NoError(t, err)
			require.Equal(t, graffitiBBytes, graffitiDutyB)

			return nil
		})

		err = fetch.Fetch(ctx, duty, defSet)
		require.NoError(t, err)
	})
}

func TestFetchEPBSBlocks(t *testing.T) {
	ctx := context.Background()

	const (
		slot  = 1
		vIdxA = 2
	)

	pubkey := testutil.RandomCorePubKey(t)
	defSet := core.DutyDefinitionSet{
		pubkey: core.NewProposerDefinition(&eth2v1.ProposerDuty{
			Slot:           slot,
			ValidatorIndex: vIdxA,
		}),
	}

	randao := testutil.RandomCoreSignature()

	newFetcher := func(t *testing.T, bmock beaconmock.Mock) *fetcher.Fetcher {
		t.Helper()

		// Gloas active from epoch zero, so the EPBS path is taken.
		fetch, err := fetcher.New(t.Context(), bmock, func(core.PubKey) string {
			return "0x0000000000000000000000000000000000000000"
		}, false, &fetcher.GraffitiBuilder{},
			func() eth2wrap.ForkForkSchedule { return eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}} }, 1, func() *gloas.BuilderConfig { return &gloas.BuilderConfig{} }, zeroFeeRecipient, false)
		require.NoError(t, err)

		fetch.RegisterAggSigDB(func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error) {
			return randao, nil
		})

		return fetch
	}

	t.Run("payload included", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := newFetcher(t, bmock)

		var contents []core.VersionedProposal

		fetch.SubscribePayloadContents(func(_ context.Context, proposal core.VersionedProposal) error {
			contents = append(contents, proposal)
			return nil
		})

		var proposals []core.VersionedProposal

		fetch.Subscribe(func(_ context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
			require.Equal(t, core.NewProposerDuty(slot), resDuty)
			require.Len(t, resDataSet, 1)

			proposal, ok := resDataSet[pubkey].(core.VersionedProposal)
			require.True(t, ok)

			proposals = append(proposals, proposal)

			return nil
		})

		require.NoError(t, fetch.Fetch(ctx, core.NewProposerDuty(slot), defSet))

		// Consensus agrees on the bare self-built block.
		require.Len(t, proposals, 1)
		proposal := proposals[0]
		require.Equal(t, eth2spec.DataVersionGloas, proposal.Version)
		require.False(t, proposal.Blinded)
		require.False(t, proposal.EPBS.ExecutionPayloadIncluded)
		require.Nil(t, proposal.EPBS.GloasContents)

		resSlot, err := proposal.Slot()
		require.NoError(t, err)
		require.EqualValues(t, slot, resSlot)
		require.Equal(t, randao.Signature().ToETH2(), proposal.EPBS.Gloas.Body.RANDAOReveal)

		// Its execution payload envelope, blobs and proofs go to the payload contents subscriber.
		require.Len(t, contents, 1)
		require.True(t, contents[0].EPBS.ExecutionPayloadIncluded)
		require.NotNil(t, contents[0].EPBS.GloasContents.ExecutionPayloadEnvelope)
		require.Equal(t, proposal.EPBS.Gloas, contents[0].EPBS.GloasContents.Block)

		proposalRoot, err := proposal.Root()
		require.NoError(t, err)
		contentsRoot, err := contents[0].Root()
		require.NoError(t, err)
		require.Equal(t, proposalRoot, contentsRoot)

		// The bare proposal commits to the contents.
		payloadRoots, err := core.NewPayloadContentsRoots(contents[0])
		require.NoError(t, err)
		require.Equal(t, payloadRoots, proposal.PayloadContentsRoots)
	})

	t.Run("payload excluded", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		// An external builder bid comes back payload-excluded regardless of what was asked.
		bmock.EPBSProposalFunc = func(_ context.Context, opts *eth2api.EPBSProposalOpts) (*eth2api.VersionedEPBSProposal, error) {
			require.NotNil(t, opts.IncludePayload)
			require.True(t, *opts.IncludePayload)
			require.NotNil(t, opts.BuilderConfig)

			block := testutil.RandomGloasBeaconBlock()
			block.Slot = opts.Slot
			block.Body.RANDAOReveal = opts.RandaoReveal

			return &eth2api.VersionedEPBSProposal{
				Version: eth2spec.DataVersionGloas,
				Gloas:   block,
			}, nil
		}

		fetch := newFetcher(t, bmock)

		// A builder bid's payload is revealed by its builder, there are no contents to keep.
		fetch.SubscribePayloadContents(func(context.Context, core.VersionedProposal) error {
			require.Fail(t, "unexpected payload contents for a builder bid")
			return nil
		})

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			proposal, ok := resDataSet[pubkey].(core.VersionedProposal)
			require.True(t, ok)
			require.Equal(t, eth2spec.DataVersionGloas, proposal.Version)
			// The pre-gloas blinded flag does not apply to gloas proposals.
			require.False(t, proposal.Blinded)
			require.False(t, proposal.EPBS.ExecutionPayloadIncluded)
			require.Equal(t, randao.Signature().ToETH2(), proposal.EPBS.Gloas.Body.RANDAOReveal)

			return nil
		})

		require.NoError(t, fetch.Fetch(ctx, core.NewProposerDuty(slot), defSet))
	})
}

func TestFetchSyncContribution(t *testing.T) {
	ctx := context.Background()

	const (
		slot        = 1
		vIdxA       = 2
		vIdxB       = 3
		subCommIdxA = 0
		subCommIdxB = 1
		// subcommitteeSize is SYNC_COMMITTEE_SIZE / SYNC_COMMITTEE_SUBNET_COUNT
		// (512 / 4) for the mainnet spec used by beaconmock. A sync committee
		// position maps to subcommittee = position / subcommitteeSize.
		subcommitteeSize = 128
	)

	var (
		duty             = core.NewSyncContributionDuty(slot)
		beaconBlockRootA = testutil.RandomRoot()
		beaconBlockRootB = testutil.RandomRoot()
	)

	pubkeysByIdx := map[eth2p0.ValidatorIndex]core.PubKey{
		vIdxA: testutil.RandomCorePubKey(t),
		vIdxB: testutil.RandomCorePubKey(t),
	}

	// Construct duty definition set with sync committee positions that map to each
	// validator's subcommittee (position / subcommitteeSize).
	dutyA := testutil.RandomSyncCommitteeDuty(t)
	dutyA.ValidatorIndex = vIdxA
	dutyA.ValidatorSyncCommitteeIndices = []eth2p0.CommitteeIndex{eth2p0.CommitteeIndex(subCommIdxA * subcommitteeSize)}
	dutyB := testutil.RandomSyncCommitteeDuty(t)
	dutyB.ValidatorIndex = vIdxB
	dutyB.ValidatorSyncCommitteeIndices = []eth2p0.CommitteeIndex{eth2p0.CommitteeIndex(subCommIdxB * subcommitteeSize)}

	defSet := map[core.PubKey]core.DutyDefinition{
		pubkeysByIdx[vIdxA]: core.NewSyncCommitteeDefinition(dutyA),
		pubkeysByIdx[vIdxB]: core.NewSyncCommitteeDefinition(dutyB),
	}

	var (
		// Signatures corresponding to aggregators. Refer https://github.com/OffchainLabs/prysm/blob/39a7988e9edbed5b517229b4d66c2a8aab7c7b4d/beacon-chain/sync/validate_sync_contribution_proof_test.go#L460.
		sigA = "a9dbd88a49a7269e91b8ef1296f1e07f87fed919d51a446b67122bfdfd61d23f3f929fc1cd5209bd6862fd60f739b27213fb0a8d339f7f081fc84281f554b190bb49cc97a6b3364e622af9e7ca96a97fe2b766f9e746dead0b33b58473d91562"
		sigB = "99e60f20dde4d4872b048d703f1943071c20213d504012e7e520c229da87661803b9f139b9a0c5be31de3cef6821c080125aed38ebaf51ba9a2e9d21d7fbf2903577983109d097a8599610a92c0305408d97c1fd4b0b2d1743fb4eedf5443f99"
	)
	// Construct sync committee selections.
	selectionA := &eth2v1.SyncCommitteeSelection{
		ValidatorIndex:    vIdxA,
		Slot:              slot,
		SubcommitteeIndex: subCommIdxA,
		SelectionProof:    blsSigFromHex(t, sigA),
	}

	selectionB := &eth2v1.SyncCommitteeSelection{
		ValidatorIndex:    vIdxB,
		Slot:              slot,
		SubcommitteeIndex: subCommIdxB,
		SelectionProof:    blsSigFromHex(t, sigB),
	}
	commSelectionsByPubkey := map[core.PubKey]core.SignedData{
		pubkeysByIdx[vIdxA]: core.NewSyncCommitteeSelection(selectionA),
		pubkeysByIdx[vIdxB]: core.NewSyncCommitteeSelection(selectionB),
	}

	// Construct sync committee messages.
	msgA := testutil.RandomSyncCommitteeMessage()
	msgA.BeaconBlockRoot = beaconBlockRootA
	msgB := testutil.RandomSyncCommitteeMessage()
	msgB.BeaconBlockRoot = beaconBlockRootB
	syncMsgsByPubkey := map[core.PubKey]core.SignedData{
		pubkeysByIdx[vIdxA]: core.NewSignedSyncMessage(msgA),
		pubkeysByIdx[vIdxB]: core.NewSignedSyncMessage(msgB),
	}

	t.Run("contribution aggregator", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		bmock.SyncCommitteeContributionFunc = func(ctx context.Context, resSlot eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			require.Equal(t, eth2p0.Slot(slot), resSlot)

			var (
				signedMsg       core.SignedSyncMessage
				signedSelection core.SyncCommitteeSelection
			)

			for _, msg := range syncMsgsByPubkey {
				m, ok := msg.(core.SignedSyncMessage)
				require.True(t, ok)

				if m.BeaconBlockRoot == beaconBlockRoot {
					signedMsg = m
				}
			}

			require.NotNil(t, signedMsg)

			for _, selection := range commSelectionsByPubkey {
				s, ok := selection.(core.SyncCommitteeSelection)
				require.True(t, ok)

				if s.SubcommitteeIndex == subcommitteeIndex {
					signedSelection = s
				}
			}

			require.NotNil(t, signedSelection)

			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   testutil.RandomBitVec128(),
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		fetch := mustCreateFetcher(t, bmock)
		// All peers on v1.11+ -> plural SyncContributions encoding.
		fetch.RegisterSyncContributionV2(func(uint64) bool { return true })
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				require.Equal(t, core.NewPrepareSyncContributionDuty(slot), duty)
				return commSelectionsByPubkey[key], nil
			}

			if duty.Type == core.DutySyncMessage {
				require.Equal(t, core.NewSyncMessageDuty(slot), duty)
				return syncMsgsByPubkey[key], nil
			}

			return nil, errors.New("unsupported duty")
		})

		fetch.Subscribe(func(ctx context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
			require.Equal(t, duty, resDuty)
			require.Len(t, resDataSet, 2)

			for pubkey, data := range resDataSet {
				contributions, ok := data.(core.SyncContributions)
				require.True(t, ok)
				require.Len(t, contributions, 1) // Each validator aggregates a single subcommittee here.

				contribution := contributions[0]
				require.Equal(t, eth2p0.Slot(slot), contribution.Slot)

				selection, ok := commSelectionsByPubkey[pubkey].(core.SyncCommitteeSelection)
				require.True(t, ok)

				for vIdx, pk := range pubkeysByIdx {
					if pubkey == pk {
						require.Equal(t, selection.ValidatorIndex, vIdx)
					}
				}

				require.Equal(t, eth2p0.Slot(slot), selection.Slot)
				require.Equal(t, contribution.SubcommitteeIndex, selection.SubcommitteeIndex)

				if selection.ValidatorIndex == eth2p0.ValidatorIndex(vIdxA) {
					require.Equal(t, uint64(subCommIdxA), selection.SubcommitteeIndex)
				} else if selection.ValidatorIndex == eth2p0.ValidatorIndex(vIdxB) {
					require.Equal(t, uint64(subCommIdxB), selection.SubcommitteeIndex)
				}

				message, ok := syncMsgsByPubkey[pubkey].(core.SignedSyncMessage)
				require.True(t, ok)
				require.Equal(t, message.BeaconBlockRoot, contribution.BeaconBlockRoot)
			}

			return nil
		})

		err = fetch.Fetch(ctx, duty, defSet)
		require.NoError(t, err)
	})

	t.Run("aggregator without sync message", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		bmock.SyncCommitteeContributionFunc = func(_ context.Context, _ eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   testutil.RandomBitVec128(),
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterSyncContributionV2(func(uint64) bool { return true })
		// The sync message of validator B is never aggregated.
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				return commSelectionsByPubkey[key], nil
			}

			if key == pubkeysByIdx[vIdxB] {
				<-ctx.Done()
				return nil, ctx.Err()
			}

			return syncMsgsByPubkey[key], nil
		})

		var fetched core.UnsignedDataSet

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			fetched = resDataSet
			return nil
		})

		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		// Validator A's contribution isn't held up by validator B's missing sync message.
		require.NoError(t, fetch.Fetch(ctx, duty, defSet))
		require.Len(t, fetched, 1)
		require.Contains(t, fetched, pubkeysByIdx[vIdxA])
	})

	t.Run("aggregator without selection", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		bmock.SyncCommitteeContributionFunc = func(_ context.Context, _ eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   testutil.RandomBitVec128(),
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterSyncContributionV2(func(uint64) bool { return true })
		// The selection of validator B is never aggregated.
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutySyncMessage {
				return syncMsgsByPubkey[key], nil
			}

			if key == pubkeysByIdx[vIdxB] {
				<-ctx.Done()
				return nil, ctx.Err()
			}

			return commSelectionsByPubkey[key], nil
		})

		var fetched core.UnsignedDataSet

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			fetched = resDataSet
			return nil
		})

		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		require.NoError(t, fetch.Fetch(ctx, duty, defSet))
		require.Len(t, fetched, 1)
		require.Contains(t, fetched, pubkeysByIdx[vIdxA])
	})

	t.Run("sync message error", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)
		// An error other than the sync message not being aggregated in time fails the fetch.
		fetch.RegisterAggSigDB(func(_ context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				return commSelectionsByPubkey[key], nil
			}

			return nil, errors.New("aggsigdb stopped")
		})

		require.ErrorContains(t, fetch.Fetch(ctx, duty, defSet), "aggsigdb stopped")
	})

	t.Run("aggregator without sync message, single contribution", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		bmock.SyncCommitteeContributionFunc = func(_ context.Context, _ eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   testutil.RandomBitVec128(),
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		// No RegisterSyncContributionV2 -> single SyncContribution per validator.
		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				return commSelectionsByPubkey[key], nil
			}

			if key == pubkeysByIdx[vIdxB] {
				<-ctx.Done()
				return nil, ctx.Err()
			}

			return syncMsgsByPubkey[key], nil
		})

		var fetched core.UnsignedDataSet

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			fetched = resDataSet
			return nil
		})

		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		require.NoError(t, fetch.Fetch(ctx, duty, defSet))
		require.Len(t, fetched, 1)

		_, ok := fetched[pubkeysByIdx[vIdxA]].(core.SyncContribution)
		require.True(t, ok)
	})

	t.Run("shared contribution fetched once", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		var queries atomic.Int32

		bmock.SyncCommitteeContributionFunc = func(_ context.Context, _ eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			queries.Add(1)

			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   testutil.RandomBitVec128(),
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		// Both validators aggregate subcommittee A for the same beacon block root.
		dutyB := testutil.RandomSyncCommitteeDuty(t)
		dutyB.ValidatorIndex = vIdxB
		dutyB.ValidatorSyncCommitteeIndices = []eth2p0.CommitteeIndex{eth2p0.CommitteeIndex(subCommIdxA*subcommitteeSize + 1)}

		sameSubcomm := map[core.PubKey]core.DutyDefinition{
			pubkeysByIdx[vIdxA]: core.NewSyncCommitteeDefinition(dutyA),
			pubkeysByIdx[vIdxB]: core.NewSyncCommitteeDefinition(dutyB),
		}

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterSyncContributionV2(func(uint64) bool { return true })
		fetch.RegisterAggSigDB(func(_ context.Context, duty core.Duty, _ core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				return commSelectionsByPubkey[pubkeysByIdx[vIdxA]], nil
			}

			return syncMsgsByPubkey[pubkeysByIdx[vIdxA]], nil
		})

		var fetched core.UnsignedDataSet

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			fetched = resDataSet
			return nil
		})

		require.NoError(t, fetch.Fetch(ctx, duty, sameSubcomm))
		require.Len(t, fetched, 2)
		require.Equal(t, fetched[pubkeysByIdx[vIdxA]], fetched[pubkeysByIdx[vIdxB]])
		require.EqualValues(t, 1, queries.Load())
	})

	t.Run("duty expires", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				return commSelectionsByPubkey[key], nil
			}

			<-ctx.Done()

			return nil, ctx.Err()
		})

		// The duty expiring while waiting isn't reported as a sync message not aggregated in time.
		ctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()

		err = fetch.Fetch(ctx, duty, defSet)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NotContains(t, err.Error(), "not aggregated in time")
	})

	t.Run("no sync messages", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				return commSelectionsByPubkey[key], nil
			}

			<-ctx.Done()

			return nil, ctx.Err()
		})

		fetch.Subscribe(func(context.Context, core.Duty, core.UnsignedDataSet) error {
			require.Fail(t, "unexpected fetched data")
			return nil
		})

		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		require.ErrorContains(t, fetch.Fetch(ctx, duty, defSet), "not aggregated in time")
	})

	t.Run("backwards compatible single contribution", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		bmock.SyncCommitteeContributionFunc = func(_ context.Context, _ eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   testutil.RandomBitVec128(),
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		fetch := mustCreateFetcher(t, bmock)
		// No RegisterSyncContribV2 → gate off → single (pre-v1.11) encoding.
		fetch.RegisterAggSigDB(func(_ context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				return commSelectionsByPubkey[key], nil
			}

			if duty.Type == core.DutySyncMessage {
				return syncMsgsByPubkey[key], nil
			}

			return nil, errors.New("unsupported duty")
		})

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			require.Len(t, resDataSet, 2)

			for _, data := range resDataSet {
				// Single SyncContribution, not the plural SyncContributions.
				_, ok := data.(core.SyncContribution)
				require.True(t, ok)
			}

			return nil
		})

		err = fetch.Fetch(ctx, duty, defSet)
		require.NoError(t, err)
	})

	t.Run("aggregator in multiple subcommittees", func(t *testing.T) {
		// The bug scenario: a single validator occupies two sync subcommittees in
		// the same slot and must produce a distinct contribution for each.
		pubkey := pubkeysByIdx[vIdxA]

		multiDuty := testutil.RandomSyncCommitteeDuty(t)
		multiDuty.ValidatorIndex = vIdxA
		multiDuty.ValidatorSyncCommitteeIndices = []eth2p0.CommitteeIndex{
			eth2p0.CommitteeIndex(subCommIdxA * subcommitteeSize), // subcommittee 0
			eth2p0.CommitteeIndex(subCommIdxB * subcommitteeSize), // subcommittee 1
		}
		multiDefSet := map[core.PubKey]core.DutyDefinition{
			pubkey: core.NewSyncCommitteeDefinition(multiDuty),
		}

		// An aggregator selection proof per subcommittee (both sigA and sigB are aggregators).
		selectionsBySubcomm := map[core.SubcommitteeIndex]core.SignedData{
			subCommIdxA: core.NewSyncCommitteeSelection(&eth2v1.SyncCommitteeSelection{
				ValidatorIndex: vIdxA, Slot: slot, SubcommitteeIndex: subCommIdxA, SelectionProof: blsSigFromHex(t, sigA),
			}),
			subCommIdxB: core.NewSyncCommitteeSelection(&eth2v1.SyncCommitteeSelection{
				ValidatorIndex: vIdxA, Slot: slot, SubcommitteeIndex: subCommIdxB, SelectionProof: blsSigFromHex(t, sigB),
			}),
		}

		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		bmock.SyncCommitteeContributionFunc = func(_ context.Context, _ eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   testutil.RandomBitVec128(),
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterSyncContributionV2(func(uint64) bool { return true }) // Plural encoding.
		fetch.RegisterAggSigDB(func(_ context.Context, duty core.Duty, _ core.PubKey, awaitOpts core.AwaitOpts) (core.SignedData, error) {
			switch duty.Type {
			case core.DutyPrepareSyncContribution:
				return selectionsBySubcomm[awaitOpts.SubcommIdx], nil
			case core.DutySyncMessage:
				return syncMsgsByPubkey[pubkey], nil
			default:
				return nil, errors.New("unsupported duty")
			}
		})

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			require.Len(t, resDataSet, 1)

			contribs, ok := resDataSet[pubkey].(core.SyncContributions)
			require.True(t, ok)
			require.Len(t, contribs, 2) // One contribution per subcommittee - the fix.

			require.ElementsMatch(t, []uint64{subCommIdxA, subCommIdxB},
				[]uint64{contribs[0].SubcommitteeIndex, contribs[1].SubcommitteeIndex})

			return nil
		})

		err = fetch.Fetch(ctx, duty, multiDefSet)
		require.NoError(t, err)
	})

	t.Run("aggregator in multiple subcommittees, one without selection", func(t *testing.T) {
		pubkey := pubkeysByIdx[vIdxA]

		multiDuty := testutil.RandomSyncCommitteeDuty(t)
		multiDuty.ValidatorIndex = vIdxA
		multiDuty.ValidatorSyncCommitteeIndices = []eth2p0.CommitteeIndex{
			eth2p0.CommitteeIndex(subCommIdxA * subcommitteeSize), // subcommittee 0
			eth2p0.CommitteeIndex(subCommIdxB * subcommitteeSize), // subcommittee 1
		}
		multiDefSet := map[core.PubKey]core.DutyDefinition{
			pubkey: core.NewSyncCommitteeDefinition(multiDuty),
		}

		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		bmock.SyncCommitteeContributionFunc = func(_ context.Context, _ eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   testutil.RandomBitVec128(),
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterSyncContributionV2(func(uint64) bool { return true })
		// The selection for subcommittee 1 is never aggregated.
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, _ core.PubKey, awaitOpts core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutySyncMessage {
				return syncMsgsByPubkey[pubkey], nil
			}

			if awaitOpts.SubcommIdx == subCommIdxB {
				<-ctx.Done()
				return nil, ctx.Err()
			}

			return commSelectionsByPubkey[pubkey], nil
		})

		var fetched core.UnsignedDataSet

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			fetched = resDataSet
			return nil
		})

		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		// The contribution for subcommittee 0 is kept.
		require.NoError(t, fetch.Fetch(ctx, duty, multiDefSet))
		require.Len(t, fetched, 1)

		contribs, ok := fetched[pubkey].(core.SyncContributions)
		require.True(t, ok)
		require.Len(t, contribs, 1)
		require.EqualValues(t, subCommIdxA, contribs[0].SubcommitteeIndex)
	})

	t.Run("not contribution aggregator", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			if duty.Type == core.DutyPrepareSyncContribution {
				require.Equal(t, core.NewPrepareSyncContributionDuty(slot), duty)

				// Signature corresponding to a non-aggregator. Refer https://github.com/OffchainLabs/prysm/blob/39a7988e9edbed5b517229b4d66c2a8aab7c7b4d/beacon-chain/sync/validate_sync_contribution_proof_test.go#L336
				sig := "b9251a82040d4620b8c5665f328ee6c2eaa02d31d71d153f4abba31a7922a981e541e85283f0ced387d26e86aef9386d18c6982b9b5f8759882fe7f25a328180d86e146994ef19d28bc1432baf29751dec12b5f3d65dbbe224d72cf900c6831a"
				resp := blsSigFromHex(t, sig)
				selection := &eth2v1.SyncCommitteeSelection{
					SelectionProof: resp,
				}

				return core.NewSyncCommitteeSelection(selection), nil
			}

			return nil, errors.New("unsupported duty")
		})

		err = fetch.Fetch(ctx, duty, defSet)
		require.NoError(t, err)
	})

	// A contribution is identified by its subcommittee and beacon block root, so
	// aggregators sharing both must reuse one beacon node query. Querying per validator
	// returns a different aggregate each time, since a beacon node aggregates sync
	// committee messages as they arrive.
	t.Run("aggregators sharing a subcommittee query beacon node once", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		sharedRoot := testutil.RandomRoot()

		// Both validators hold a position in subcommittee 0.
		aggDutyA := testutil.RandomSyncCommitteeDuty(t)
		aggDutyA.ValidatorIndex = vIdxA
		aggDutyA.ValidatorSyncCommitteeIndices = []eth2p0.CommitteeIndex{0}
		aggDutyB := testutil.RandomSyncCommitteeDuty(t)
		aggDutyB.ValidatorIndex = vIdxB
		aggDutyB.ValidatorSyncCommitteeIndices = []eth2p0.CommitteeIndex{1}

		sharedDefSet := core.DutyDefinitionSet{
			pubkeysByIdx[vIdxA]: core.NewSyncCommitteeDefinition(aggDutyA),
			pubkeysByIdx[vIdxB]: core.NewSyncCommitteeDefinition(aggDutyB),
		}

		// Both validators are aggregators for subcommittee 0.
		selectionsByPubkey := map[core.PubKey]core.SignedData{
			pubkeysByIdx[vIdxA]: core.NewSyncCommitteeSelection(&eth2v1.SyncCommitteeSelection{
				ValidatorIndex: vIdxA, Slot: slot, SubcommitteeIndex: subCommIdxA, SelectionProof: blsSigFromHex(t, sigA),
			}),
			pubkeysByIdx[vIdxB]: core.NewSyncCommitteeSelection(&eth2v1.SyncCommitteeSelection{
				ValidatorIndex: vIdxB, Slot: slot, SubcommitteeIndex: subCommIdxA, SelectionProof: blsSigFromHex(t, sigB),
			}),
		}

		// Both validators agree on the head, so both resolve to the same block root.
		sharedMsgA := testutil.RandomSyncCommitteeMessage()
		sharedMsgA.BeaconBlockRoot = sharedRoot
		sharedMsgB := testutil.RandomSyncCommitteeMessage()
		sharedMsgB.BeaconBlockRoot = sharedRoot
		sharedMsgsByPubkey := map[core.PubKey]core.SignedData{
			pubkeysByIdx[vIdxA]: core.NewSignedSyncMessage(sharedMsgA),
			pubkeysByIdx[vIdxB]: core.NewSignedSyncMessage(sharedMsgB),
		}

		var queries int

		bmock.SyncCommitteeContributionFunc = func(_ context.Context, _ eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			queries++

			// Return a distinct aggregate per query, growing as a real beacon node's would.
			aggBits := bitfield.NewBitvector128()
			for i := range queries {
				aggBits.SetBitAt(uint64(i), true)
			}

			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				BeaconBlockRoot:   beaconBlockRoot,
				SubcommitteeIndex: subcommitteeIndex,
				AggregationBits:   aggBits,
				Signature:         testutil.RandomEth2Signature(),
			}, nil
		}

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterSyncContributionV2(func(uint64) bool { return true })
		fetch.RegisterAggSigDB(func(_ context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			switch duty.Type {
			case core.DutyPrepareSyncContribution:
				return selectionsByPubkey[key], nil
			case core.DutySyncMessage:
				return sharedMsgsByPubkey[key], nil
			default:
				return nil, errors.New("unsupported duty")
			}
		})

		fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
			require.Len(t, resDataSet, 2)

			contribA, ok := resDataSet[pubkeysByIdx[vIdxA]].(core.SyncContributions)
			require.True(t, ok)
			require.Len(t, contribA, 1)

			contribB, ok := resDataSet[pubkeysByIdx[vIdxB]].(core.SyncContributions)
			require.True(t, ok)
			require.Len(t, contribB, 1)

			// Both aggregators carry the identical contribution, so DutyDB stores it
			// without contention.
			require.Equal(t, contribA[0], contribB[0])
			require.EqualValues(t, subCommIdxA, contribA[0].SubcommitteeIndex)

			return nil
		})

		err = fetch.Fetch(ctx, duty, sharedDefSet)
		require.NoError(t, err)
		require.Equal(t, 1, queries)
	})

	t.Run("fetch contribution data error", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)
		fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, key core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
			return nil, errors.New("error")
		})

		err = fetch.Fetch(ctx, duty, defSet)
		require.Error(t, err)
		require.ErrorContains(t, err, "fetch contribution data")
		require.ErrorContains(t, err, "error")
	})
}

func mustCreateFetcher(t *testing.T, bmock beaconmock.Mock) *fetcher.Fetcher {
	t.Helper()

	fetch, err := fetcher.New(t.Context(), bmock, nil, true, &fetcher.GraffitiBuilder{},
		func() eth2wrap.ForkForkSchedule { return eth2wrap.ForkForkSchedule{eth2wrap.Electra: {Epoch: 5}} }, 1, func() *gloas.BuilderConfig { return &gloas.BuilderConfig{} }, zeroFeeRecipient, false)
	require.NoError(t, err)

	return fetch
}

func mustCreateFetcherWithAddressAndGraffiti(t *testing.T, bmock beaconmock.Mock, addr string, graffitiBuilder *fetcher.GraffitiBuilder) *fetcher.Fetcher {
	t.Helper()

	fetch, err := fetcher.New(t.Context(), bmock, func(core.PubKey) string {
		return addr
	}, true, graffitiBuilder, func() eth2wrap.ForkForkSchedule { return eth2wrap.ForkForkSchedule{eth2wrap.Electra: {Epoch: 5}} }, 1, func() *gloas.BuilderConfig { return &gloas.BuilderConfig{} }, zeroFeeRecipient, false)
	require.NoError(t, err)

	return fetch
}

func assertRandao(t *testing.T, randao eth2p0.BLSSignature, block core.VersionedProposal) {
	t.Helper()

	switch block.Version {
	case eth2spec.DataVersionPhase0:
		require.Equal(t, randao, block.Phase0.Body.RANDAOReveal)
	case eth2spec.DataVersionAltair:
		require.Equal(t, randao, block.Altair.Body.RANDAOReveal)
	case eth2spec.DataVersionBellatrix:
		if block.Blinded {
			require.Equal(t, randao, block.BellatrixBlinded.Body.RANDAOReveal)
		} else {
			require.Equal(t, randao, block.Bellatrix.Body.RANDAOReveal)
		}
	case eth2spec.DataVersionCapella:
		if block.Blinded {
			require.Equal(t, randao, block.CapellaBlinded.Body.RANDAOReveal)
		} else {
			require.Equal(t, randao, block.Capella.Body.RANDAOReveal)
		}
	case eth2spec.DataVersionDeneb:
		if block.Blinded {
			require.Equal(t, randao, block.DenebBlinded.Body.RANDAOReveal)
		} else {
			require.Equal(t, randao, block.Deneb.Block.Body.RANDAOReveal)
		}
	case eth2spec.DataVersionElectra:
		if block.Blinded {
			require.Equal(t, randao, block.ElectraBlinded.Body.RANDAOReveal)
		} else {
			require.Equal(t, randao, block.Electra.Block.Body.RANDAOReveal)
		}
	case eth2spec.DataVersionFulu:
		if block.Blinded {
			require.Equal(t, randao, block.FuluBlinded.Body.RANDAOReveal)
		} else {
			require.Equal(t, randao, block.Fulu.Block.Body.RANDAOReveal)
		}
	default:
		require.Fail(t, "invalid block")
	}
}

func TestFetchPayloadAttestation(t *testing.T) {
	const slot = 1

	pubkeyA := testutil.RandomCorePubKey(t)
	pubkeyB := testutil.RandomCorePubKey(t)

	defSet := core.DutyDefinitionSet{
		pubkeyA: core.NewPTCDefinition(&eth2v1.PTCDuty{Slot: slot, ValidatorIndex: 2}),
		pubkeyB: core.NewPTCDefinition(&eth2v1.PTCDuty{Slot: slot, ValidatorIndex: 3}),
	}
	duty := core.NewPayloadAttestationDuty(slot)

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	attData := testutil.RandomPayloadAttestationData()
	attData.Slot = slot

	bmock.PayloadAttestationDataFunc = func(context.Context, eth2p0.Slot) (*eth2spec.VersionedPayloadAttestationData, error) {
		return &eth2spec.VersionedPayloadAttestationData{
			Version: eth2spec.DataVersionGloas,
			Gloas:   attData,
		}, nil
	}

	fetch := mustCreateFetcher(t, bmock)

	var subCalled bool

	fetch.Subscribe(func(_ context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
		subCalled = true

		require.Equal(t, duty, resDuty)
		require.Len(t, resDataSet, 2)

		// All committee members attest to the same per-slot data.
		for _, pubkey := range []core.PubKey{pubkeyA, pubkeyB} {
			data, ok := resDataSet[pubkey].(core.VersionedPayloadAttestationData)
			require.True(t, ok)
			require.Equal(t, eth2spec.DataVersionGloas, data.Version)
			require.Equal(t, attData, data.Gloas)
		}

		return nil
	})

	require.NoError(t, fetch.Fetch(t.Context(), duty, defSet))
	require.True(t, subCalled)
}

// TestFetchPayloadAttestationNoPayload asserts that a beacon node reporting no block for the
// slot (204 No Content) results in the no payload data being proposed, so the cluster agrees
// on the no-block outcome instead of each node deciding on its own view.
func TestFetchPayloadAttestationNoPayload(t *testing.T) {
	const slot = 1

	defSet := core.DutyDefinitionSet{
		testutil.RandomCorePubKey(t): core.NewPTCDefinition(&eth2v1.PTCDuty{Slot: slot, ValidatorIndex: 2}),
	}
	duty := core.NewPayloadAttestationDuty(slot)

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	bmock.PayloadAttestationDataFunc = func(context.Context, eth2p0.Slot) (*eth2spec.VersionedPayloadAttestationData, error) {
		return nil, eth2client.ErrNoPayloadAttestationData
	}

	// The no-block data is versioned as the fork active at the slot, gloas here.
	fetch, err := fetcher.New(t.Context(), bmock, nil, true, &fetcher.GraffitiBuilder{},
		func() eth2wrap.ForkForkSchedule { return eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}} }, 1, func() *gloas.BuilderConfig { return &gloas.BuilderConfig{} }, zeroFeeRecipient, false)
	require.NoError(t, err)

	var (
		proposed    bool
		proposedSet core.UnsignedDataSet
	)

	fetch.Subscribe(func(_ context.Context, subDuty core.Duty, set core.UnsignedDataSet) error {
		require.Equal(t, duty, subDuty)

		proposed = true
		proposedSet = set

		return nil
	})

	err = fetch.Fetch(t.Context(), duty, defSet)
	require.NoError(t, err)
	require.True(t, proposed, "no payload data must be proposed")
	require.Len(t, proposedSet, len(defSet))

	// Each validator of the duty gets the no payload data of the slot.
	expected, err := core.NewNoPayloadAttestationData(eth2spec.DataVersionGloas, slot)
	require.NoError(t, err)

	for pubkey := range defSet {
		require.Equal(t, expected, proposedSet[pubkey])
	}
}

func TestFetchPayloadAttestationError(t *testing.T) {
	const slot = 1

	defSet := core.DutyDefinitionSet{
		testutil.RandomCorePubKey(t): core.NewPTCDefinition(&eth2v1.PTCDuty{Slot: slot, ValidatorIndex: 2}),
	}
	duty := core.NewPayloadAttestationDuty(slot)

	tests := []struct {
		name        string
		dataFunc    func(context.Context, eth2p0.Slot) (*eth2spec.VersionedPayloadAttestationData, error)
		errContains string
	}{
		{
			name: "nil data",
			dataFunc: func(context.Context, eth2p0.Slot) (*eth2spec.VersionedPayloadAttestationData, error) {
				return nil, nil //nolint:nilnil // Mimics a beacon node responding 200 with an empty body.
			},
			errContains: "payload attestation data is nil",
		},
		{
			name: "invalid version",
			dataFunc: func(context.Context, eth2p0.Slot) (*eth2spec.VersionedPayloadAttestationData, error) {
				return &eth2spec.VersionedPayloadAttestationData{Version: eth2spec.DataVersionElectra}, nil
			},
			errContains: "unknown version",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bmock, err := beaconmock.New(t.Context())
			require.NoError(t, err)

			bmock.PayloadAttestationDataFunc = test.dataFunc

			fetch := mustCreateFetcher(t, bmock)
			fetch.Subscribe(func(context.Context, core.Duty, core.UnsignedDataSet) error {
				require.Fail(t, "unexpected subscriber call")
				return nil
			})

			err = fetch.Fetch(t.Context(), duty, defSet)
			require.ErrorContains(t, err, test.errContains)
		})
	}
}

// blsSigFromHex returns the BLS signature from the input hex signature.
func blsSigFromHex(t *testing.T, sig string) eth2p0.BLSSignature {
	t.Helper()

	s, err := hex.DecodeString(sig)
	require.NoError(t, err)

	var resp eth2p0.BLSSignature
	copy(resp[:], s)

	return resp
}

func TestFetchOnly(t *testing.T) {
	ctx := context.Background()

	const (
		slot    = 1
		vIdxA   = 2
		vIdxB   = 3
		notZero = 99 // Validation require non-zero values
	)

	pubkeysByIdx := map[eth2p0.ValidatorIndex]core.PubKey{
		vIdxA: testutil.RandomCorePubKey(t),
		vIdxB: testutil.RandomCorePubKey(t),
	}

	dutyA := eth2v1.AttesterDuty{
		Slot:             slot,
		ValidatorIndex:   vIdxA,
		CommitteeIndex:   vIdxA,
		CommitteeLength:  notZero,
		CommitteesAtSlot: notZero,
	}

	dutyB := eth2v1.AttesterDuty{
		Slot:             slot,
		ValidatorIndex:   vIdxB,
		CommitteeIndex:   vIdxB,
		CommitteeLength:  notZero,
		CommitteesAtSlot: notZero,
	}

	defSet := core.DutyDefinitionSet{
		pubkeysByIdx[vIdxA]: core.NewAttesterDefinition(&dutyA),
		pubkeysByIdx[vIdxB]: core.NewAttesterDefinition(&dutyB),
	}
	duty := core.NewAttesterDuty(slot)

	t.Run("happy path", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)

		// FetchOnly should not trigger subscribers
		subscriberCalled := false

		fetch.Subscribe(func(ctx context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
			subscriberCalled = true
			return nil
		})

		// FetchOnly should cache the attestation data without triggering subscribers
		err = fetch.FetchOnly(ctx, duty, defSet, bmock.Address(), earlyHeadRoot(ctx, t, bmock, slot))
		require.NoError(t, err)
		require.False(t, subscriberCalled, "FetchOnly should not trigger subscribers")

		// Now call Fetch, which should use the cached data
		fetch.Subscribe(func(ctx context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
			require.Equal(t, duty, resDuty)
			require.Len(t, resDataSet, 2)

			dutyDataA := resDataSet[pubkeysByIdx[vIdxA]].(core.AttestationData)
			require.EqualValues(t, slot, dutyDataA.Data.Slot)
			require.EqualValues(t, vIdxA, dutyDataA.Data.Index)
			require.Equal(t, dutyA, dutyDataA.Duty)

			dutyDataB := resDataSet[pubkeysByIdx[vIdxB]].(core.AttestationData)
			require.EqualValues(t, slot, dutyDataB.Data.Slot)
			require.EqualValues(t, vIdxB, dutyDataB.Data.Index)
			require.Equal(t, dutyB, dutyDataB.Duty)

			return nil
		})

		err = fetch.Fetch(ctx, duty, defSet)
		require.NoError(t, err)
	})

	t.Run("non-attester duty", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)

		proposerDuty := core.NewProposerDuty(slot)
		err = fetch.FetchOnly(ctx, proposerDuty, defSet, bmock.Address(), eth2p0.Root{})
		require.Error(t, err)
		require.Contains(t, err.Error(), "unsupported duty")
	})

	t.Run("invalid cache entry", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)

		// FetchOnly should cache the data
		err = fetch.FetchOnly(ctx, duty, defSet, bmock.Address(), earlyHeadRoot(ctx, t, bmock, slot))
		require.NoError(t, err)

		// Now call Fetch with the cached data - should work fine
		fetch.Subscribe(func(ctx context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
			require.Equal(t, duty, resDuty)
			require.Len(t, resDataSet, 2)

			return nil
		})

		err = fetch.Fetch(ctx, duty, defSet)
		require.NoError(t, err)
	})

	t.Run("head mismatch skips cache", func(t *testing.T) {
		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch := mustCreateFetcher(t, bmock)

		// FetchOnly with a head root that doesn't match the fetched data must not cache it.
		err = fetch.FetchOnly(ctx, duty, defSet, bmock.Address(), eth2p0.Root{0xde, 0xad})
		require.NoError(t, err)

		// Fetch falls back to re-fetching fresh data (cache was not populated).
		called := false

		fetch.Subscribe(func(ctx context.Context, resDuty core.Duty, resDataSet core.UnsignedDataSet) error {
			called = true

			require.Len(t, resDataSet, 2)

			return nil
		})

		err = fetch.Fetch(ctx, duty, defSet)
		require.NoError(t, err)
		require.True(t, called)
	})
}

// earlyHeadRoot returns the beacon block root the beacon mock votes for at the given slot,
// used as the expected head root for FetchOnly's verification.
func earlyHeadRoot(ctx context.Context, t *testing.T, bmock beaconmock.Mock, slot uint64) eth2p0.Root {
	t.Helper()

	resp, err := bmock.AttestationData(ctx, &eth2api.AttestationDataOpts{Slot: eth2p0.Slot(slot), CommitteeIndex: 0})
	require.NoError(t, err)

	return resp.Data.BeaconBlockRoot
}

func TestFetchOnlyReorgInvalidatesCache(t *testing.T) {
	ctx := context.Background()

	const (
		slot    = 1
		vIdx    = 2
		notZero = 99
	)

	pubkey := testutil.RandomCorePubKey(t)
	attDuty := eth2v1.AttesterDuty{
		Slot:             slot,
		ValidatorIndex:   vIdx,
		CommitteeIndex:   vIdx,
		CommitteeLength:  notZero,
		CommitteesAtSlot: notZero,
	}
	defSet := core.DutyDefinitionSet{pubkey: core.NewAttesterDefinition(&attDuty)}
	duty := core.NewAttesterDuty(slot)

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	// The beacon node returns originalRoot as head until a reorg, then sentinel (the new canonical head).
	var returnSentinel bool

	originalRoot := eth2p0.Root{0x11}
	sentinel := eth2p0.Root{0xaa}
	bmock.AttestationDataFunc = func(_ context.Context, s eth2p0.Slot, idx eth2p0.CommitteeIndex) (*eth2p0.AttestationData, error) {
		root := originalRoot
		if returnSentinel {
			root = sentinel
		}

		return &eth2p0.AttestationData{
			Slot:            s,
			Index:           idx,
			BeaconBlockRoot: root,
			Source:          &eth2p0.Checkpoint{Root: eth2p0.Root{0x01}},
			Target:          &eth2p0.Checkpoint{Root: eth2p0.Root{0x02}},
		}, nil
	}

	fetch := mustCreateFetcher(t, bmock)

	// Early-fetch and cache the attestation data for the slot.
	err = fetch.FetchOnly(ctx, duty, defSet, bmock.Address(), earlyHeadRoot(ctx, t, bmock, slot))
	require.NoError(t, err)

	// A reorg invalidates the cache, and the beacon node now serves a different (post-reorg) head.
	fetch.HandleChainReorg(ctx, 0)

	returnSentinel = true

	// Fetch must re-fetch fresh data (cache was cleared), returning the new head rather than the stale cached one.
	called := false

	fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
		called = true
		attData, ok := resDataSet[pubkey].(core.AttestationData)
		require.True(t, ok)
		require.Equal(t, sentinel, attData.Data.BeaconBlockRoot)

		return nil
	})

	err = fetch.Fetch(ctx, duty, defSet)
	require.NoError(t, err)
	require.True(t, called)
}

func TestFetchOnlyEvictsStaleSlots(t *testing.T) {
	ctx := context.Background()

	const (
		slot1   = 1
		slot2   = 2
		vIdx    = 2
		notZero = 99
	)

	pubkey := testutil.RandomCorePubKey(t)
	defSetForSlot := func(slot uint64) core.DutyDefinitionSet {
		return core.DutyDefinitionSet{pubkey: core.NewAttesterDefinition(&eth2v1.AttesterDuty{
			Slot:             eth2p0.Slot(slot),
			ValidatorIndex:   vIdx,
			CommitteeIndex:   vIdx,
			CommitteeLength:  notZero,
			CommitteesAtSlot: notZero,
		})}
	}

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	// The beacon node returns originalRoot as head until toggled, then sentinel.
	var returnSentinel bool

	originalRoot := eth2p0.Root{0x11}
	sentinel := eth2p0.Root{0xaa}
	bmock.AttestationDataFunc = func(_ context.Context, s eth2p0.Slot, idx eth2p0.CommitteeIndex) (*eth2p0.AttestationData, error) {
		root := originalRoot
		if returnSentinel {
			root = sentinel
		}

		return &eth2p0.AttestationData{
			Slot:            s,
			Index:           idx,
			BeaconBlockRoot: root,
			Source:          &eth2p0.Checkpoint{Root: eth2p0.Root{0x01}},
			Target:          &eth2p0.Checkpoint{Root: eth2p0.Root{0x02}},
		}, nil
	}

	fetch := mustCreateFetcher(t, bmock)

	// Early-fetch and cache slot1.
	err = fetch.FetchOnly(ctx, core.NewAttesterDuty(slot1), defSetForSlot(slot1), bmock.Address(), earlyHeadRoot(ctx, t, bmock, slot1))
	require.NoError(t, err)

	// A later head event (slot2) must evict the stale slot1 entry.
	returnSentinel = true
	err = fetch.FetchOnly(ctx, core.NewAttesterDuty(slot2), defSetForSlot(slot2), bmock.Address(), earlyHeadRoot(ctx, t, bmock, slot2))
	require.NoError(t, err)

	// Fetching slot1 must re-fetch fresh (its cache was evicted), returning the new head, not the stale one.
	called := false

	fetch.Subscribe(func(_ context.Context, _ core.Duty, resDataSet core.UnsignedDataSet) error {
		called = true
		attData, ok := resDataSet[pubkey].(core.AttestationData)
		require.True(t, ok)
		require.Equal(t, sentinel, attData.Data.BeaconBlockRoot)

		return nil
	})

	err = fetch.Fetch(ctx, core.NewAttesterDuty(slot1), defSetForSlot(slot1))
	require.NoError(t, err)
	require.True(t, called)
}

// TestFetchEPBSBuilderAuths verifies that the configured builders are requested with their
// aggregated builder request auths, and that a builder whose aggregate doesn't resolve in time is
// left out rather than delaying the proposal.
func TestFetchEPBSBuilderAuths(t *testing.T) {
	const slot = 1

	pubkey := testutil.RandomCorePubKey(t)
	defSet := core.DutyDefinitionSet{
		pubkey: core.NewProposerDefinition(&eth2v1.ProposerDuty{Slot: slot, ValidatorIndex: 2}),
	}

	template := &gloas.BuilderConfig{
		MinBid:             3,
		BuilderBoostFactor: 90,
		Builders: []*gloas.BuilderEntry{
			{URL: []byte("https://Relay-A.example.com/gloas"), MaxExecutionPayment: 7, MinBid: 3, BuilderBoostFactor: 90},
			{URL: []byte("https://relay-b.example.com"), MaxExecutionPayment: 7, MinBid: 3, BuilderBoostFactor: 90},
		},
	}

	authA := core.NewSignedBuilderRequestAuth(&gloas.SignedBuilderRequestAuth{
		Message:   &gloas.BuilderRequestAuth{Data: []byte("relay-a.example.com"), Slot: slot},
		Signature: testutil.RandomEth2Signature(),
	})

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	var requested *gloas.BuilderConfig

	bmock.EPBSProposalFunc = func(_ context.Context, opts *eth2api.EPBSProposalOpts) (*eth2api.VersionedEPBSProposal, error) {
		requested = opts.BuilderConfig

		block := testutil.RandomGloasBeaconBlock()
		block.Slot = opts.Slot
		block.Body.RANDAOReveal = opts.RandaoReveal

		return &eth2api.VersionedEPBSProposal{Version: eth2spec.DataVersionGloas, Gloas: block}, nil
	}

	fetch, err := fetcher.New(t.Context(), bmock, func(core.PubKey) string {
		return "0x0000000000000000000000000000000000000000"
	}, false, &fetcher.GraffitiBuilder{},
		func() eth2wrap.ForkForkSchedule { return eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}} }, 1, func() *gloas.BuilderConfig { return template }, zeroFeeRecipient, false)
	require.NoError(t, err)

	// Only builder A's aggregate resolves, builder B's never does.
	fetch.RegisterAggSigDB(func(ctx context.Context, duty core.Duty, pk core.PubKey, awaitOpts core.AwaitOpts) (core.SignedData, error) {
		if duty.Type != core.DutyBuilderPreferences {
			return testutil.RandomCoreSignature(), nil
		}

		require.Equal(t, core.NewBuilderPreferencesDuty(slot), duty)
		require.Equal(t, pubkey, pk)

		if awaitOpts.BuilderHost == "relay-a.example.com" {
			return authA, nil
		}

		<-ctx.Done()

		return nil, ctx.Err()
	})

	fetch.Subscribe(func(context.Context, core.Duty, core.UnsignedDataSet) error { return nil })

	require.NoError(t, fetch.Fetch(t.Context(), core.NewProposerDuty(slot), defSet))

	require.NotNil(t, requested)
	require.EqualValues(t, 3, requested.MinBid)
	require.EqualValues(t, 90, requested.BuilderBoostFactor)
	require.Len(t, requested.Builders, 1)
	require.Equal(t, []byte("https://Relay-A.example.com/gloas"), requested.Builders[0].URL)
	require.EqualValues(t, 7, requested.Builders[0].MaxExecutionPayment)
	require.Equal(t, &authA.SignedBuilderRequestAuth, requested.Builders[0].Auth)

	// The template is left untouched for later proposals.
	require.Nil(t, template.Builders[0].Auth)
	require.Len(t, template.Builders, 2)
}

// zeroFeeRecipient is the fee recipient func of tests that don't check it.
func zeroFeeRecipient(core.PubKey) string {
	return "0x0000000000000000000000000000000000000000"
}

// TestFetchEPBSProposerBuilderConfigReload verifies that each proposal is requested with the builder
// configuration the func returns at that time.
func TestFetchEPBSProposerBuilderConfigReload(t *testing.T) {
	const slot = 1

	pubkey := testutil.RandomCorePubKey(t)
	defSet := core.DutyDefinitionSet{
		pubkey: core.NewProposerDefinition(&eth2v1.ProposerDuty{Slot: slot, ValidatorIndex: 2}),
	}

	cfgA := &gloas.BuilderConfig{MinBid: 1, BuilderBoostFactor: 100}
	cfgB := &gloas.BuilderConfig{MinBid: 2, BuilderBoostFactor: 150}
	current := cfgA

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	var requested []*gloas.BuilderConfig

	bmock.EPBSProposalFunc = func(_ context.Context, opts *eth2api.EPBSProposalOpts) (*eth2api.VersionedEPBSProposal, error) {
		requested = append(requested, opts.BuilderConfig)

		block := testutil.RandomGloasBeaconBlock()
		block.Slot = opts.Slot
		block.Body.RANDAOReveal = opts.RandaoReveal

		return &eth2api.VersionedEPBSProposal{Version: eth2spec.DataVersionGloas, Gloas: block}, nil
	}

	fetch, err := fetcher.New(t.Context(), bmock, zeroFeeRecipient, false, &fetcher.GraffitiBuilder{},
		func() eth2wrap.ForkForkSchedule { return eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}} }, 1,
		func() *gloas.BuilderConfig { return current }, zeroFeeRecipient, false)
	require.NoError(t, err)

	fetch.RegisterAggSigDB(func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error) {
		return testutil.RandomCoreSignature(), nil
	})
	fetch.Subscribe(func(context.Context, core.Duty, core.UnsignedDataSet) error { return nil })

	require.NoError(t, fetch.Fetch(t.Context(), core.NewProposerDuty(slot), defSet))

	current = cfgB

	require.NoError(t, fetch.Fetch(t.Context(), core.NewProposerDuty(slot), defSet))

	require.Len(t, requested, 2)
	require.EqualValues(t, 1, requested[0].MinBid)
	require.EqualValues(t, 2, requested[1].MinBid)
	require.EqualValues(t, 150, requested[1].BuilderBoostFactor)
}

// TestFetchEPBSProposerValues verifies that the execution and consensus values of a fetched proposal
// reach the nodes that didn't fetch it, which decode it from the wire.
func TestFetchEPBSProposerValues(t *testing.T) {
	const slot = 1

	pubkey := testutil.RandomCorePubKey(t)
	defSet := core.DutyDefinitionSet{
		pubkey: core.NewProposerDefinition(&eth2v1.ProposerDuty{Slot: slot, ValidatorIndex: 2}),
	}

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	bmock.EPBSProposalFunc = func(_ context.Context, opts *eth2api.EPBSProposalOpts) (*eth2api.VersionedEPBSProposal, error) {
		block := testutil.RandomGloasBeaconBlock()
		block.Slot = opts.Slot
		block.Body.RANDAOReveal = opts.RandaoReveal

		return &eth2api.VersionedEPBSProposal{
			Version:        eth2spec.DataVersionGloas,
			Gloas:          block,
			ExecutionValue: big.NewInt(1234),
			ConsensusValue: big.NewInt(42),
		}, nil
	}

	fetch, err := fetcher.New(t.Context(), bmock, zeroFeeRecipient, false, &fetcher.GraffitiBuilder{},
		func() eth2wrap.ForkForkSchedule { return eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}} }, 1,
		func() *gloas.BuilderConfig { return &gloas.BuilderConfig{} }, zeroFeeRecipient, false)
	require.NoError(t, err)

	fetch.RegisterAggSigDB(func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error) {
		return testutil.RandomCoreSignature(), nil
	})

	var fetched core.UnsignedDataSet

	fetch.Subscribe(func(_ context.Context, _ core.Duty, set core.UnsignedDataSet) error {
		fetched = set

		return nil
	})

	require.NoError(t, fetch.Fetch(t.Context(), core.NewProposerDuty(slot), defSet))

	wire, err := core.UnsignedDataSetToProto(fetched)
	require.NoError(t, err)

	decoded, err := core.UnsignedDataSetFromProto(core.DutyProposer, wire)
	require.NoError(t, err)

	proposal, ok := decoded[pubkey].(core.VersionedProposal)
	require.True(t, ok)
	require.Equal(t, big.NewInt(1234), proposal.EPBS.ExecutionValue)
	require.Equal(t, big.NewInt(42), proposal.EPBS.ConsensusValue)
}

// TestFetchFeeRecipientSplit verifies that the pre-gloas proposal path consults the registration fee
// recipient func and the EPBS path the proposer config one.
func TestFetchFeeRecipientSplit(t *testing.T) {
	const slot = 1

	pubkey := testutil.RandomCorePubKey(t)
	defSet := core.DutyDefinitionSet{
		pubkey: core.NewProposerDefinition(&eth2v1.ProposerDuty{Slot: slot, ValidatorIndex: 2}),
	}

	run := func(t *testing.T, schedule eth2wrap.ForkForkSchedule) (regCalls, epbsCalls int) {
		t.Helper()

		bmock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		fetch, err := fetcher.New(t.Context(), bmock, func(core.PubKey) string {
			regCalls++
			return zeroFeeRecipient(pubkey)
		}, false, &fetcher.GraffitiBuilder{},
			func() eth2wrap.ForkForkSchedule { return schedule }, 1,
			func() *gloas.BuilderConfig { return &gloas.BuilderConfig{} }, func(core.PubKey) string {
				epbsCalls++
				return zeroFeeRecipient(pubkey)
			}, false)
		require.NoError(t, err)

		fetch.RegisterAggSigDB(func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error) {
			return testutil.RandomCoreSignature(), nil
		})
		fetch.Subscribe(func(context.Context, core.Duty, core.UnsignedDataSet) error { return nil })
		fetch.SubscribePayloadContents(func(context.Context, core.VersionedProposal) error { return nil })

		require.NoError(t, fetch.Fetch(t.Context(), core.NewProposerDuty(slot), defSet))

		return regCalls, epbsCalls
	}

	reg, epbs := run(t, eth2wrap.ForkForkSchedule{eth2wrap.Electra: {Epoch: 5}})
	require.Positive(t, reg)
	require.Zero(t, epbs)

	reg, epbs = run(t, eth2wrap.ForkForkSchedule{eth2wrap.Gloas: {Epoch: 0}})
	require.Zero(t, reg)
	require.Positive(t, epbs)
}
