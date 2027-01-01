// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package bcast_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2capella "github.com/attestantio/go-eth2-client/api/v1/capella"
	eth2gloasapi "github.com/attestantio/go-eth2-client/api/v1/gloas"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/deneb"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/bcast"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

type test struct {
	name     string          // Name of the test
	aggData  core.SignedData // Aggregated signed duty data object that needs to be broadcasted
	duty     core.DutyType   // Duty type
	bcastCnt int             // The no of times Broadcast() needs to be called
	asserted chan struct{}   // Closed when test output asserted
}

func TestBroadcast(t *testing.T) {
	testFuncs := []func(*testing.T, *beaconmock.Mock) test{
		attData,                   // Attestation
		proposalData,              // BeaconBlock
		blindedProposalData,       // BlindedBlock
		validatorExitData,         // ValidatorExit
		aggregateAttestationData,  // AggregateAttestation
		beaconCommitteeSelections, // BeaconCommitteeSelections
		syncCommitteeMessage,      // SyncCommitteeMessage
		syncCommitteeContribution, // SyncCommitteeContribution
		payloadAttestationMessage, // PayloadAttestationMessage
		proposerPreferences,       // ProposerPreferences
		executionPayloadEnvelope,  // ExecutionPayloadEnvelope
	}

	for _, testFunc := range testFuncs {
		mock, err := beaconmock.New(t.Context())
		require.NoError(t, err)

		test := testFunc(t, &mock)
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()

			bcaster, err := bcast.New(ctx, mock, func() eth2wrap.ForkForkSchedule { return nil })
			require.NoError(t, err)

			for range test.bcastCnt {
				err := bcaster.Broadcast(ctx,
					core.Duty{Type: test.duty}, core.SignedDataSet{
						testutil.RandomCorePubKey(t): test.aggData,
					},
				)
				require.NoError(t, err)
			}

			require.NotNil(t, test.asserted)

			select {
			case <-test.asserted:
			default:
				require.Fail(t, "Asserted channel not closed")
			}
		})
	}
}

func TestBroadcastOtherDuties(t *testing.T) {
	mock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	bcaster, err := bcast.New(context.Background(), mock, func() eth2wrap.ForkForkSchedule { return nil })
	require.NoError(t, err)

	err = bcaster.Broadcast(context.Background(), core.Duty{Type: core.DutyBuilderProposer}, nil)
	require.ErrorIs(t, err, core.ErrDeprecatedDutyBuilderProposer)

	err = bcaster.Broadcast(context.Background(), core.Duty{Type: core.DutyRandao}, nil)
	require.NoError(t, err)

	err = bcaster.Broadcast(context.Background(), core.Duty{Type: core.DutyPrepareAggregator}, nil)
	require.NoError(t, err)

	err = bcaster.Broadcast(context.Background(), core.Duty{Type: core.DutyPrepareSyncContribution}, nil)
	require.NoError(t, err)

	err = bcaster.Broadcast(context.Background(), core.Duty{Type: core.DutyUnknown}, nil)
	require.ErrorContains(t, err, "unsupported duty type")
}

func attData(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	aggData := testutil.RandomDenebCoreVersionedAttestation()
	asserted := make(chan struct{})

	var submitted int

	mock.SubmitAttestationsFunc = func(ctx context.Context, attestations *eth2api.SubmitAttestationsOpts) error {
		require.Len(t, attestations.Attestations, 1)
		require.Equal(t, aggData.VersionedAttestation, *attestations.Attestations[0])

		submitted++
		if submitted == 1 {
			return nil
		}

		close(asserted)
		// Non-idempotent error returned by lighthouse but swallowed by bcast.
		return errors.New("Verification: PriorAttestationKnown")
	}

	return test{
		name:     "Broadcast Attestation",
		aggData:  aggData,
		duty:     core.DutyAttester,
		bcastCnt: 2,
		asserted: asserted,
	}
}

func proposalData(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})

	proposal1 := eth2api.VersionedSignedProposal{
		Version: eth2spec.DataVersionPhase0,
		Phase0: &eth2p0.SignedBeaconBlock{
			Message:   testutil.RandomPhase0BeaconBlock(),
			Signature: testutil.RandomEth2Signature(),
		},
	}

	aggData := core.VersionedSignedProposal{VersionedSignedProposal: proposal1}

	mock.SubmitProposalFunc = func(ctx context.Context, opts *eth2api.SubmitProposalOpts) error {
		require.Equal(t, proposal1, *opts.Proposal)
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Beacon Block Proposal",
		aggData:  aggData,
		duty:     core.DutyProposer,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func blindedProposalData(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})

	proposal1 := eth2api.VersionedSignedProposal{
		Version: eth2spec.DataVersionPhase0,
		CapellaBlinded: &eth2capella.SignedBlindedBeaconBlock{
			Message:   testutil.RandomCapellaBlindedBeaconBlock(),
			Signature: testutil.RandomEth2Signature(),
		},
	}

	aggData := core.VersionedSignedProposal{VersionedSignedProposal: proposal1}

	mock.SubmitProposalFunc = func(ctx context.Context, opts *eth2api.SubmitProposalOpts) error {
		require.Equal(t, proposal1, *opts.Proposal)
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Blinded Block Proposal",
		aggData:  aggData,
		duty:     core.DutyProposer,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func validatorExitData(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})

	aggData := core.SignedVoluntaryExit{SignedVoluntaryExit: *testutil.RandomExit()}

	mock.SubmitVoluntaryExitFunc = func(ctx context.Context, exit2 *eth2p0.SignedVoluntaryExit) error {
		require.Equal(t, aggData.SignedVoluntaryExit, *exit2)
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Validator Exit",
		aggData:  aggData,
		duty:     core.DutyExit,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func aggregateAttestationData(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})
	aggAndProof := testutil.RandomDenebVersionedSignedAggregateAndProof()
	aggData := core.VersionedSignedAggregateAndProof{
		VersionedSignedAggregateAndProof: *aggAndProof,
	}

	mock.SubmitAggregateAttestationsFunc = func(ctx context.Context, aggregateAndProofs *eth2api.SubmitAggregateAttestationsOpts) error {
		require.Equal(t, aggAndProof, aggregateAndProofs.SignedAggregateAndProofs[0])
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Aggregate Attestation",
		aggData:  aggData,
		duty:     core.DutyAggregator,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func beaconCommitteeSelections(t *testing.T, _ *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})
	close(asserted)

	return test{
		name:     "Broadcast Beacon Committee Selections",
		aggData:  testutil.RandomCoreBeaconCommitteeSelection(),
		duty:     core.DutyPrepareAggregator,
		bcastCnt: 0,
		asserted: asserted,
	}
}

func syncCommitteeMessage(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})
	msg := core.NewSignedSyncMessage(testutil.RandomSyncCommitteeMessage())
	mock.SubmitSyncCommitteeMessagesFunc = func(ctx context.Context, messages []*altair.SyncCommitteeMessage) error {
		require.Equal(t, msg.SyncCommitteeMessage, *messages[0])
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Sync Committee Message",
		aggData:  msg,
		duty:     core.DutySyncMessage,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func payloadAttestationMessage(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})

	msg, err := core.NewVersionedPayloadAttestationMessage(testutil.RandomVersionedPayloadAttestationMessage())
	require.NoError(t, err)

	mock.SubmitPayloadAttestationMessagesFunc = func(_ context.Context, opts *eth2api.SubmitPayloadAttestationMessagesOpts) error {
		require.Len(t, opts.Messages, 1)
		require.Equal(t, msg.VersionedPayloadAttestationMessage, *opts.Messages[0])
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Payload Attestation Message",
		aggData:  msg,
		duty:     core.DutyPayloadAttestation,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func proposerPreferences(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})
	prefs := core.NewSignedProposerPreferences(testutil.RandomProposerPreferences())

	mock.SubmitProposerPreferencesFunc = func(_ context.Context, opts *eth2api.SubmitProposerPreferencesOpts) error {
		preferences := opts.Preferences
		require.Len(t, preferences, 1)
		require.Equal(t, prefs.SignedProposerPreferences, *preferences[0])
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Proposer Preferences",
		aggData:  prefs,
		duty:     core.DutyProposerPreferences,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func executionPayloadEnvelope(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})
	envelope := core.NewSignedExecutionPayloadEnvelope(testutil.RandomExecutionPayloadEnvelope())

	mock.SubmitExecutionPayloadEnvelopeFunc = func(_ context.Context, opts *eth2api.SubmitExecutionPayloadEnvelopeOpts) error {
		require.Equal(t, eth2spec.DataVersionGloas, opts.SignedExecutionPayloadEnvelope.Version)
		require.Equal(t, envelope.SignedExecutionPayloadEnvelope, opts.SignedExecutionPayloadEnvelope.Gloas)
		require.Equal(t, envelope.Blobs, opts.Blobs)
		require.Equal(t, envelope.KZGProofs, opts.KZGProofs)
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Execution Payload Envelope",
		aggData:  envelope,
		duty:     core.DutyExecutionPayloadEnvelope,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func syncCommitteeContribution(t *testing.T, mock *beaconmock.Mock) test {
	t.Helper()

	asserted := make(chan struct{})
	contribution := core.NewSignedSyncContributionAndProof(testutil.RandomSignedSyncContributionAndProof())
	mock.SubmitSyncCommitteeContributionsFunc = func(ctx context.Context, contributionAndProofs []*altair.SignedContributionAndProof) error {
		require.Equal(t, contribution.SignedContributionAndProof, *contributionAndProofs[0])
		close(asserted)

		return nil
	}

	return test{
		name:     "Broadcast Sync Committee Contribution",
		aggData:  contribution,
		duty:     core.DutySyncContribution,
		bcastCnt: 1,
		asserted: asserted,
	}
}

func TestBroadcastBuilderPreferences(t *testing.T) {
	builderConfig := &gloas.BuilderConfig{
		Builders: []*gloas.BuilderEntry{
			{URL: []byte("https://Relay-A.example.com/gloas"), MaxExecutionPayment: 7},
			{URL: []byte("https://relay-b.example.com"), MaxExecutionPayment: 7},
			// A second builder on the same host, e.g. on another port, is authorized by the same auth.
			{URL: []byte("https://relay-b.example.com:8443"), MaxExecutionPayment: 9},
		},
	}

	pubkey := testutil.RandomCorePubKey(t)
	pubkeyBytes, err := pubkey.Bytes()
	require.NoError(t, err)

	newAuth := func(data string) core.SignedBuilderRequestAuth {
		return core.NewSignedBuilderRequestAuth(&gloas.SignedBuilderRequestAuth{
			Message:   &gloas.BuilderRequestAuth{Data: []byte(data), Slot: 1},
			Signature: testutil.RandomEth2Signature(),
		})
	}

	tests := []struct {
		name      string
		auth      core.SignedBuilderRequestAuth
		submitErr error
		builders  []int // Indexes of the configured builders expected to be submitted.
		err       bool
	}{
		{
			name:     "configured builder",
			auth:     newAuth("relay-a.example.com"),
			builders: []int{0},
		},
		{
			name:     "builders sharing a host",
			auth:     newAuth("relay-b.example.com"),
			builders: []int{1, 2},
		},
		{
			name: "unconfigured builder",
			auth: newAuth("relay-z.example.com"),
		},
		{
			// The beacon node submitted the other entries, so retrying would resubmit them.
			name:      "builder rejected",
			auth:      newAuth("relay-a.example.com"),
			submitErr: &eth2api.Error{StatusCode: http.StatusBadRequest, Data: []byte(`{"code":400,"message":"some entries failed","failures":[{"index":0,"message":"unknown proposer"}]}`)},
			builders:  []int{0},
		},
		{
			// The beacon node doesn't forward builder preferences, the auth still reaches the
			// builder with the bid request at proposal time.
			name:      "unsupported by beacon node",
			auth:      newAuth("relay-a.example.com"),
			submitErr: &eth2api.Error{StatusCode: http.StatusNotFound},
			builders:  []int{0},
		},
		{
			name:      "beacon node error",
			auth:      newAuth("relay-a.example.com"),
			submitErr: &eth2api.Error{StatusCode: http.StatusInternalServerError},
			builders:  []int{0},
			err:       true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, err := beaconmock.New(t.Context())
			require.NoError(t, err)

			var submitted []*gloas.BuilderPreferencesEntry

			mock.SubmitBuilderPreferencesFunc = func(_ context.Context, opts *eth2api.SubmitBuilderPreferencesOpts) error {
				submitted = append(submitted, opts.Entries...)

				return test.submitErr
			}

			bcaster, err := bcast.New(t.Context(), mock, func() eth2wrap.ForkForkSchedule { return nil }, bcast.WithBuilderConfigFunc(func() *gloas.BuilderConfig { return builderConfig }))
			require.NoError(t, err)

			err = bcaster.Broadcast(t.Context(), core.NewBuilderPreferencesDuty(1), core.SignedDataSet{pubkey: test.auth})
			if test.err {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			if len(test.builders) == 0 {
				require.Empty(t, submitted)
				return
			}

			var expected []*gloas.BuilderPreferencesEntry
			for _, i := range test.builders {
				expected = append(expected, &gloas.BuilderPreferencesEntry{
					ProposerPubkey:      eth2p0.BLSPubKey(pubkeyBytes),
					URL:                 builderConfig.Builders[i].URL,
					Auth:                &test.auth.SignedBuilderRequestAuth,
					MaxExecutionPayment: builderConfig.Builders[i].MaxExecutionPayment,
				})
			}

			require.Equal(t, expected, submitted)
		})
	}
}

func TestBroadcastEnvelopeUnknownBlock(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		retryable bool
	}{
		{
			name:      "lighthouse unknown block root",
			err:       errors.New(`POST failed with status 400: {"code":400,"message":"BAD_REQUEST: BlockRootUnknown { block_root: 0x01 }"}`),
			retryable: true,
		},
		{
			name:      "prysm unknown block root",
			err:       errors.New(`POST failed with status 400: {"message":"gossip validation failed: envelope beacon block root is unknown","code":400}`),
			retryable: true,
		},
		{
			name:      "lodestar unknown block root",
			err:       errors.New(`POST failed with status 404: {"code":404,"message":"Block not found for beacon block root 0x01"}`),
			retryable: true,
		},
		{
			name:      "teku unknown block root",
			err:       errors.New(`POST failed with status 400: {"code":400,"message":"Failed broadcast validation"}`),
			retryable: true,
		},
		{
			name: "teku other broadcast validation failure",
			err:  errors.New(`POST failed with status 400: {"code":400,"message":"Failed broadcast validation: Invalid parent beacon block root"}`),
		},
		{
			name: "other rejection",
			err:  errors.New(`POST failed with status 400: {"code":400,"message":"BAD_REQUEST: BadSignature"}`),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()

			mock, err := beaconmock.New(ctx)
			require.NoError(t, err)

			mock.SubmitExecutionPayloadEnvelopeFunc = func(context.Context, *eth2api.SubmitExecutionPayloadEnvelopeOpts) error {
				return test.err
			}

			bcaster, err := bcast.New(ctx, mock, func() eth2wrap.ForkForkSchedule { return nil })
			require.NoError(t, err)

			err = bcaster.Broadcast(ctx, core.Duty{Type: core.DutyExecutionPayloadEnvelope}, core.SignedDataSet{
				testutil.RandomCorePubKey(t): core.NewSignedExecutionPayloadEnvelope(testutil.RandomExecutionPayloadEnvelope()),
			})
			require.ErrorIs(t, err, test.err)
			require.Equal(t, test.retryable, strings.Contains(err.Error(), "retryable"))
		})
	}
}

// TestBuilderPreferencesReload verifies that the builders are read from the func at each broadcast.
func TestBuilderPreferencesReload(t *testing.T) {
	configs := []*gloas.BuilderConfig{
		{Builders: []*gloas.BuilderEntry{{URL: []byte("https://relay-a.example.com")}}},
		{Builders: []*gloas.BuilderEntry{{URL: []byte("https://relay-b.example.com")}}},
	}
	current := configs[0]

	mock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	var submitted []string

	mock.SubmitBuilderPreferencesFunc = func(_ context.Context, opts *eth2api.SubmitBuilderPreferencesOpts) error {
		for _, entry := range opts.Entries {
			submitted = append(submitted, string(entry.URL))
		}

		return nil
	}

	bcaster, err := bcast.New(t.Context(), mock, func() eth2wrap.ForkForkSchedule { return nil },
		bcast.WithBuilderConfigFunc(func() *gloas.BuilderConfig { return current }))
	require.NoError(t, err)

	pubkey := testutil.RandomCorePubKey(t)

	broadcast := func(host string) {
		auth := core.NewSignedBuilderRequestAuth(&gloas.SignedBuilderRequestAuth{
			Message:   &gloas.BuilderRequestAuth{Data: []byte(host), Slot: 1},
			Signature: testutil.RandomEth2Signature(),
		})
		require.NoError(t, bcaster.Broadcast(t.Context(), core.NewBuilderPreferencesDuty(1), core.SignedDataSet{pubkey: auth}))
	}

	// The auth of the removed builder A matches nothing after the reload.
	broadcast("relay-a.example.com")

	current = configs[1]

	broadcast("relay-a.example.com")
	broadcast("relay-b.example.com")

	require.Equal(t, []string{"https://relay-a.example.com", "https://relay-b.example.com"}, submitted)
}

// TestBroadcastEnvelopeAttachesAgreedBlobs verifies that an envelope aggregated from partial
// signatures without blobs is published with the blobs and KZG proofs of this node's agreed
// contents of its block, and never with the contents of another envelope.
func TestBroadcastEnvelopeAttachesAgreedBlobs(t *testing.T) {
	const slot = 123

	full := testutil.RandomExecutionPayloadEnvelope()
	full.Blobs = []deneb.Blob{{0x01}, {0x02}}
	full.KZGProofs = []deneb.KZGProof{{0x03}, {0x04}}
	agreed := &eth2api.VersionedEPBSProposal{
		Version:                  eth2spec.DataVersionGloas,
		ExecutionPayloadIncluded: true,
		GloasContents: &eth2gloasapi.BlockContents{
			ExecutionPayloadEnvelope: full.SignedExecutionPayloadEnvelope.Message,
			KZGProofs:                full.KZGProofs,
			Blobs:                    full.Blobs,
		},
	}
	require.NotEmpty(t, full.Blobs)

	// Partial signatures carry the signed envelope alone, so the aggregate has no blobs.
	aggregated := core.NewSignedExecutionPayloadEnvelope(&eth2gloasapi.SignedExecutionPayloadEnvelopeContents{
		SignedExecutionPayloadEnvelope: full.SignedExecutionPayloadEnvelope,
	})

	t.Run("attached", func(t *testing.T) {
		ctx := t.Context()

		mock, err := beaconmock.New(ctx)
		require.NoError(t, err)

		var submitted *eth2api.SubmitExecutionPayloadEnvelopeOpts

		mock.SubmitExecutionPayloadEnvelopeFunc = func(_ context.Context, opts *eth2api.SubmitExecutionPayloadEnvelopeOpts) error {
			submitted = opts
			return nil
		}

		bcaster, err := bcast.New(ctx, mock, func() eth2wrap.ForkForkSchedule { return nil })
		require.NoError(t, err)

		bcaster.RegisterAwaitPayloadContents(func(_ context.Context, gotSlot uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
			require.EqualValues(t, slot, gotSlot)
			require.Equal(t, full.SignedExecutionPayloadEnvelope.Message.BeaconBlockRoot, root)

			return agreed, nil
		})

		err = bcaster.Broadcast(ctx, core.Duty{Slot: slot, Type: core.DutyExecutionPayloadEnvelope}, core.SignedDataSet{
			testutil.RandomCorePubKey(t): aggregated,
		})
		require.NoError(t, err)
		require.NotNil(t, submitted)
		require.Equal(t, full.SignedExecutionPayloadEnvelope, submitted.SignedExecutionPayloadEnvelope.Gloas)
		require.Equal(t, full.Blobs, submitted.Blobs)
		require.Equal(t, full.KZGProofs, submitted.KZGProofs)
	})

	t.Run("already carried", func(t *testing.T) {
		ctx := t.Context()

		mock, err := beaconmock.New(ctx)
		require.NoError(t, err)

		var submitted *eth2api.SubmitExecutionPayloadEnvelopeOpts

		mock.SubmitExecutionPayloadEnvelopeFunc = func(_ context.Context, opts *eth2api.SubmitExecutionPayloadEnvelopeOpts) error {
			submitted = opts
			return nil
		}

		bcaster, err := bcast.New(ctx, mock, func() eth2wrap.ForkForkSchedule { return nil })
		require.NoError(t, err)

		bcaster.RegisterAwaitPayloadContents(func(context.Context, uint64, eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
			require.Fail(t, "an envelope aggregated with its blobs doesn't wait for the agreed contents")
			return nil, errors.New("unexpected await")
		})

		// An aggregate of partials from nodes that still send the blobs.
		err = bcaster.Broadcast(ctx, core.Duty{Slot: slot, Type: core.DutyExecutionPayloadEnvelope}, core.SignedDataSet{
			testutil.RandomCorePubKey(t): core.NewSignedExecutionPayloadEnvelope(full),
		})
		require.NoError(t, err)
		require.Equal(t, full.Blobs, submitted.Blobs)
	})

	t.Run("other envelope", func(t *testing.T) {
		ctx := t.Context()

		mock, err := beaconmock.New(ctx)
		require.NoError(t, err)

		mock.SubmitExecutionPayloadEnvelopeFunc = func(context.Context, *eth2api.SubmitExecutionPayloadEnvelopeOpts) error {
			require.Fail(t, "an envelope without matching agreed contents isn't published")
			return nil
		}

		bcaster, err := bcast.New(ctx, mock, func() eth2wrap.ForkForkSchedule { return nil })
		require.NoError(t, err)

		other := testutil.RandomExecutionPayloadEnvelope()

		bcaster.RegisterAwaitPayloadContents(func(context.Context, uint64, eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
			return &eth2api.VersionedEPBSProposal{
				Version:                  eth2spec.DataVersionGloas,
				ExecutionPayloadIncluded: true,
				GloasContents: &eth2gloasapi.BlockContents{
					ExecutionPayloadEnvelope: other.SignedExecutionPayloadEnvelope.Message,
					KZGProofs:                other.KZGProofs,
					Blobs:                    other.Blobs,
				},
			}, nil
		})

		err = bcaster.Broadcast(ctx, core.Duty{Slot: slot, Type: core.DutyExecutionPayloadEnvelope}, core.SignedDataSet{
			testutil.RandomCorePubKey(t): aggregated,
		})
		require.ErrorContains(t, err, "aggregated and agreed execution payload envelopes differ")
	})

	t.Run("agreed contents unavailable", func(t *testing.T) {
		ctx := t.Context()

		mock, err := beaconmock.New(ctx)
		require.NoError(t, err)

		mock.SubmitExecutionPayloadEnvelopeFunc = func(context.Context, *eth2api.SubmitExecutionPayloadEnvelopeOpts) error {
			require.Fail(t, "an envelope without its blobs isn't published")
			return nil
		}

		bcaster, err := bcast.New(ctx, mock, func() eth2wrap.ForkForkSchedule { return nil })
		require.NoError(t, err)

		bcaster.RegisterAwaitPayloadContents(func(context.Context, uint64, eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
			return nil, context.DeadlineExceeded
		})

		err = bcaster.Broadcast(ctx, core.Duty{Slot: slot, Type: core.DutyExecutionPayloadEnvelope}, core.SignedDataSet{
			testutil.RandomCorePubKey(t): aggregated,
		})
		require.ErrorContains(t, err, "await agreed execution payload contents")
	})
}
