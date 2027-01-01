// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package validatorapi_test

import (
	"context"
	"fmt"
	"maps"
	"math/big"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OffchainLabs/go-bitfield"
	eth2client "github.com/attestantio/go-eth2-client"
	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2bellatrix "github.com/attestantio/go-eth2-client/api/v1/bellatrix"
	eth2capella "github.com/attestantio/go-eth2-client/api/v1/capella"
	eth2deneb "github.com/attestantio/go-eth2-client/api/v1/deneb"
	eth2electra "github.com/attestantio/go-eth2-client/api/v1/electra"
	eth2fulu "github.com/attestantio/go-eth2-client/api/v1/fulu"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/capella"
	"github.com/attestantio/go-eth2-client/spec/deneb"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/validatorapi"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/signing"
	"github.com/obolnetwork/charon/tbls"
	"github.com/obolnetwork/charon/tbls/tblsconv"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
	"github.com/obolnetwork/charon/testutil/validatormock"
)

func TestComponent_ValidSubmitAttestations(t *testing.T) {
	const (
		slot        = 123
		commIdx     = 456
		vIdxA       = 1
		vIdxB       = 2
		valCommIdxA = 4
		valCommIdxB = 5
		commLen     = 8
	)

	valIdxAMut := eth2p0.ValidatorIndex(uint64(vIdxA))
	valIdxBMut := eth2p0.ValidatorIndex(uint64(vIdxB))

	aggBitsA := bitfield.NewBitlist(commLen)
	aggBitsA.SetBitAt(valCommIdxA, true)

	aggBitsB := bitfield.NewBitlist(commLen)
	aggBitsB.SetBitAt(valCommIdxB, true)

	commBitsA := bitfield.NewBitvector64()
	commBitsA.SetBitAt(valCommIdxA, true)

	commBitsB := bitfield.NewBitvector64()
	commBitsB.SetBitAt(valCommIdxB, true)

	tests := []struct {
		name string
		attA *eth2spec.VersionedAttestation
		attB *eth2spec.VersionedAttestation
		err  error
	}{
		{
			name: "deneb",
			attA: &eth2spec.VersionedAttestation{
				Version:        eth2spec.DataVersionDeneb,
				ValidatorIndex: nil,
				Deneb: &eth2p0.Attestation{
					AggregationBits: aggBitsA,
					Data: &eth2p0.AttestationData{
						Slot:   slot,
						Index:  commIdx,
						Source: &eth2p0.Checkpoint{},
						Target: &eth2p0.Checkpoint{},
					},
					Signature: eth2p0.BLSSignature{},
				},
			},
			attB: &eth2spec.VersionedAttestation{
				Version:        eth2spec.DataVersionDeneb,
				ValidatorIndex: nil,
				Deneb: &eth2p0.Attestation{
					AggregationBits: aggBitsB,
					Data: &eth2p0.AttestationData{
						Slot:   slot,
						Index:  commIdx,
						Source: &eth2p0.Checkpoint{},
						Target: &eth2p0.Checkpoint{},
					},
					Signature: eth2p0.BLSSignature{},
				},
			},
			err: nil,
		},
		{
			name: "electra",
			attA: &eth2spec.VersionedAttestation{
				Version:        eth2spec.DataVersionElectra,
				ValidatorIndex: &valIdxAMut,
				Electra: &electra.Attestation{
					AggregationBits: bitfield.NewBitlist(0),
					Data: &eth2p0.AttestationData{
						Slot:   slot,
						Index:  0,
						Source: &eth2p0.Checkpoint{},
						Target: &eth2p0.Checkpoint{},
					},
					CommitteeBits: commBitsA,
					Signature:     eth2p0.BLSSignature{},
				},
			},
			attB: &eth2spec.VersionedAttestation{
				Version:        eth2spec.DataVersionElectra,
				ValidatorIndex: &valIdxBMut,
				Electra: &electra.Attestation{
					AggregationBits: bitfield.NewBitlist(0),
					Data: &eth2p0.AttestationData{
						Slot:   slot,
						Index:  0,
						Source: &eth2p0.Checkpoint{},
						Target: &eth2p0.Checkpoint{},
					},
					CommitteeBits: commBitsB,
					Signature:     eth2p0.BLSSignature{},
				},
			},
			err: nil,
		},
		{
			name: "fulu",
			attA: &eth2spec.VersionedAttestation{
				Version:        eth2spec.DataVersionFulu,
				ValidatorIndex: &valIdxAMut,
				Fulu: &electra.Attestation{
					AggregationBits: bitfield.NewBitlist(0),
					Data: &eth2p0.AttestationData{
						Slot:   slot,
						Index:  0,
						Source: &eth2p0.Checkpoint{},
						Target: &eth2p0.Checkpoint{},
					},
					CommitteeBits: commBitsA,
					Signature:     eth2p0.BLSSignature{},
				},
			},
			attB: &eth2spec.VersionedAttestation{
				Version:        eth2spec.DataVersionFulu,
				ValidatorIndex: &valIdxBMut,
				Fulu: &electra.Attestation{
					AggregationBits: bitfield.NewBitlist(0),
					Data: &eth2p0.AttestationData{
						Slot:   slot,
						Index:  0,
						Source: &eth2p0.Checkpoint{},
						Target: &eth2p0.Checkpoint{},
					},
					CommitteeBits: commBitsB,
					Signature:     eth2p0.BLSSignature{},
				},
			},
			err: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			eth2Cl, err := beaconmock.New(t.Context())
			require.NoError(t, err)

			vPKA := testutil.RandomCorePubKey(t)
			vPKB := testutil.RandomCorePubKey(t)

			pubkeysByIdx := map[eth2p0.ValidatorIndex]core.PubKey{
				vIdxA: vPKA,
				vIdxB: vPKB,
			}

			component, err := validatorapi.NewComponentInsecure(t, eth2Cl, 0)
			require.NoError(t, err)

			atts := []*eth2spec.VersionedAttestation{test.attA, test.attB}

			component.RegisterPubKeyByAttestation(func(ctx context.Context, slot, commIdx, valIdx uint64) (core.PubKey, error) {
				return pubkeysByIdx[eth2p0.ValidatorIndex(valIdx)], nil
			})

			component.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
				return map[core.PubKey]core.DutyDefinition{
					vPKA: core.AttesterDefinition{
						AttesterDuty: eth2v1.AttesterDuty{
							PubKey:                  eth2p0.BLSPubKey{}, // not used in the test
							Slot:                    slot,
							ValidatorIndex:          vIdxA,
							CommitteeIndex:          commIdx,
							CommitteeLength:         commLen,
							CommitteesAtSlot:        0, // not used in the test
							ValidatorCommitteeIndex: valCommIdxA,
						},
					},
					vPKB: core.AttesterDefinition{
						AttesterDuty: eth2v1.AttesterDuty{
							PubKey:                  eth2p0.BLSPubKey{}, // not used in the test
							Slot:                    slot,
							ValidatorIndex:          vIdxB,
							CommitteeIndex:          commIdx,
							CommitteeLength:         commLen,
							CommitteesAtSlot:        0, // not used in the test
							ValidatorCommitteeIndex: valCommIdxB,
						},
					},
				}, nil
			})

			component.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
				require.Equal(t, core.DutyAttester, duty.Type)
				require.Equal(t, uint64(slot), duty.Slot)

				parSignedDataA := set[pubkeysByIdx[vIdxA]]
				actAttA, ok := parSignedDataA.SignedData.(core.VersionedAttestation)
				require.True(t, ok)
				require.Equal(t, *test.attA, actAttA.VersionedAttestation)

				parSignedDataB := set[pubkeysByIdx[vIdxB]]
				actAttB, ok := parSignedDataB.SignedData.(core.VersionedAttestation)
				require.True(t, ok)
				require.Equal(t, *test.attB, actAttB.VersionedAttestation)

				return nil
			})

			err = component.SubmitAttestations(ctx, &eth2api.SubmitAttestationsOpts{Attestations: atts})
			require.NoError(t, err)
		})
	}
}

func TestComponent_InvalidSubmitAttestations(t *testing.T) {
	ctx := context.Background()
	eth2Cl, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	const (
		slot       = 123
		commIdx    = 456
		vIdx       = 1
		valCommIdx = 3
		commLen    = 8
	)

	component, err := validatorapi.NewComponentInsecure(t, eth2Cl, vIdx)
	require.NoError(t, err)

	aggBits := bitfield.NewBitlist(commLen)
	aggBits.SetBitAt(valCommIdx, true)
	aggBits.SetBitAt(valCommIdx+1, true)

	att := &eth2p0.Attestation{
		AggregationBits: aggBits,
		Data: &eth2p0.AttestationData{
			Slot:   slot,
			Index:  commIdx,
			Source: &eth2p0.Checkpoint{},
			Target: &eth2p0.Checkpoint{},
		},
		Signature: eth2p0.BLSSignature{},
	}

	atts := &eth2api.SubmitAttestationsOpts{
		Attestations: []*eth2spec.VersionedAttestation{
			{
				Deneb: att,
			},
		},
	}

	err = component.SubmitAttestations(ctx, atts)
	require.Error(t, err)
}

func TestSubmitAttestations_Verify(t *testing.T) {
	ctx := context.Background()

	// Create keys (just use normal keys, not split tbls)
	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	// Configure validator
	const (
		vIdx     = 1
		shareIdx = 1
	)

	validator := beaconmock.ValidatorSetA[vIdx]
	validator.Validator.PublicKey = eth2p0.BLSPubKey(pubkey)

	require.NoError(t, err)

	// Convert pubkey
	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	// Configure beacon mock
	bmock, err := beaconmock.New(
		t.Context(),
		beaconmock.WithValidatorSet(beaconmock.ValidatorSet{vIdx: validator}),
		beaconmock.WithDeterministicAttesterDuties(0), // All duties in first slot of epoch.
	)
	require.NoError(t, err)

	epochSlot, err := bmock.SlotsPerEpoch(ctx)
	require.NoError(t, err)

	// Construct the validator api component
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	vapi.RegisterPubKeyByAttestation(func(ctx context.Context, slot, commIdx, valIdx uint64) (core.PubKey, error) {
		require.Equal(t, slot, epochSlot)
		require.EqualValues(t, commIdx, vIdx)
		require.EqualValues(t, valIdx, vIdx)

		return corePubKey, nil
	})

	// Collect submitted partial signature.
	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Len(t, set, 1)
		_, ok := set[corePubKey]
		require.True(t, ok)

		return nil
	})

	// Configure beacon mock to call validator API for submissions
	bmock.SubmitAttestationsFunc = vapi.SubmitAttestations

	signer, err := validatormock.NewSigner(secret)
	require.NoError(t, err)

	// Run attestation using validator mock
	attester := validatormock.NewSlotAttester(
		bmock,
		eth2p0.Slot(epochSlot),
		signer,
		[]eth2p0.BLSPubKey{validator.Validator.PublicKey},
	)

	require.NoError(t, attester.Prepare(ctx))
	require.NoError(t, attester.Attest(ctx))
}

// TestSignAndVerify signs and verifies the signature.
// Test input and output obtained from prysm/validator/client/attest_test.go#TestSignAttestation.
func TestSignAndVerify(t *testing.T) {
	ctx := context.Background()

	// Create key pair
	secretKey := *(*tbls.PrivateKey)(padTo([]byte{1}, 32))

	// Setup beaconmock
	forkSchedule := `{"data": [{
        	"previous_version": "0x61626364",
			"current_version": "0x64656666",
        	"epoch": "0"
      	}]}`
	bmock, err := beaconmock.New(
		t.Context(),
		beaconmock.WithEndpoint("/eth/v1/config/fork_schedule", forkSchedule),
		beaconmock.WithGenesisValidatorsRoot([32]byte{0x01, 0x02}))
	require.NoError(t, err)

	// Get and assert domain
	domain, err := signing.GetDomain(ctx, bmock, signing.DomainBeaconAttester, 0)
	require.NoError(t, err)
	require.Equal(t, "0x0100000011b4296f38fa573d05f00854d452e120725b4d24b5587a472c6c4258", fmt.Sprintf("%#x", domain))

	// Define attestation data to sign
	blockRoot := padTo([]byte("blockRoot"), 32)

	var eth2Root eth2p0.Root
	copy(eth2Root[:], blockRoot)

	slot := eth2p0.Slot(999)
	committeeIndex := eth2p0.CommitteeIndex(0)
	validatorCommitteeIndex := uint64(0)
	committeeLen := uint64(1)
	attData := eth2p0.AttestationData{
		Slot:            slot,
		Index:           committeeIndex,
		BeaconBlockRoot: eth2Root,
		Source:          &eth2p0.Checkpoint{Epoch: 100},
		Target:          &eth2p0.Checkpoint{Epoch: 200},
	}

	// Assert attestation data
	attRoot, err := attData.HashTreeRoot()
	require.NoError(t, err)
	require.Equal(t, "0xeee68bd8e94662122695d04afa5fd5c30ae385c9f39d98aa840062f43221d0d0", fmt.Sprintf("%#x", attRoot))

	// Create and assert signing data
	sigData := eth2p0.SigningData{ObjectRoot: attRoot, Domain: domain}
	sigDataBytes, err := sigData.HashTreeRoot()
	require.NoError(t, err)
	require.Equal(t, "0x02bbdb88056d6cbafd6e94575540e74b8cf2c0f2c1b79b8e17e7b21ed1694305", fmt.Sprintf("%#x", sigDataBytes))

	// Get pubkey
	pubkey, err := tbls.SecretToPublicKey(secretKey)
	require.NoError(t, err)

	eth2Pubkey := eth2p0.BLSPubKey(pubkey)

	signer, err := validatormock.NewSigner(secretKey)
	require.NoError(t, err)

	// Sign
	sig, err := signer(eth2Pubkey, sigDataBytes[:])
	require.NoError(t, err)

	// Assert signature
	require.Equal(t, "0xb6a60f8497bd328908be83634d045dd7a32f5e246b2c4031fc2f316983f362e36fc27fd3d6d5a2b15b4dbff38804ffb10b1719b7ebc54e9cbf3293fd37082bc0fc91f79d70ce5b04ff13de3c8e10bb41305bfdbe921a43792c12624f225ee865",
		fmt.Sprintf("%#x", sig))

	// Convert pubkey
	shareIdx := 1
	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	// Setup validatorapi component.
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)
	vapi.RegisterPubKeyByAttestation(func(context.Context, uint64, uint64, uint64) (core.PubKey, error) {
		return core.PubKeyFromBytes(pubkey[:])
	})
	vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
		return map[core.PubKey]core.DutyDefinition{
			corePubKey: core.AttesterDefinition{
				AttesterDuty: eth2v1.AttesterDuty{
					PubKey:                  eth2p0.BLSPubKey{}, // not used in the test
					Slot:                    slot,
					ValidatorIndex:          eth2p0.ValidatorIndex(1),
					CommitteeIndex:          committeeIndex,
					CommitteeLength:         committeeLen,
					CommitteesAtSlot:        0, // not used in the test
					ValidatorCommitteeIndex: validatorCommitteeIndex,
				},
			},
		}, nil
	})

	// Assert output
	var wg sync.WaitGroup
	wg.Add(1)
	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.DutyAttester, duty.Type)
		require.Len(t, set, 1)
		wg.Done()

		return nil
	})

	// Create and submit attestation.
	aggBits := bitfield.NewBitlist(committeeLen)
	aggBits.SetBitAt(validatorCommitteeIndex, true)
	att := eth2spec.VersionedAttestation{
		Version: eth2spec.DataVersionDeneb,
		Deneb: &eth2p0.Attestation{
			AggregationBits: aggBits,
			Data:            &attData,
			Signature:       sig,
		},
	}
	err = vapi.SubmitAttestations(ctx, &eth2api.SubmitAttestationsOpts{Attestations: []*eth2spec.VersionedAttestation{&att}})
	require.NoError(t, err)
	wg.Wait()
}

// padTo pads a byte slice to the given size.
// It was copied from prysm/encoding/bytesutil/bytes.go.
func padTo(b []byte, size int) []byte {
	if len(b) > size {
		return b
	}

	return append(b, make([]byte, size-len(b))...)
}

func TestComponent_Proposal(t *testing.T) {
	ctx := context.Background()
	eth2Cl, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	const (
		slot = 123
		vIdx = 1
	)

	slotsPerEpoch, err := eth2Cl.SlotsPerEpoch(context.Background())
	require.NoError(t, err)

	epoch := eth2p0.Epoch(uint64(slot) / slotsPerEpoch)

	component, err := validatorapi.NewComponentInsecure(t, eth2Cl, vIdx)
	require.NoError(t, err)

	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pk, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	msg := []byte("randao reveal")
	sig, err := tbls.Sign(secret, msg)
	require.NoError(t, err)

	randao := eth2p0.BLSSignature(sig)
	pubkey, err := core.PubKeyFromBytes(pk[:])
	require.NoError(t, err)

	block1 := &eth2api.VersionedProposal{
		Version: eth2spec.DataVersionPhase0,
		Phase0:  testutil.RandomPhase0BeaconBlock(),
	}
	block1.Phase0.Slot = slot
	block1.Phase0.ProposerIndex = vIdx
	block1.Phase0.Body.RANDAOReveal = randao

	component.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{pubkey: nil}, nil
	})

	registerAwaitProposal(component, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
		return block1, nil
	})

	component.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, set, core.ParSignedDataSet{
			pubkey: core.NewPartialSignedRandao(epoch, randao, vIdx),
		})
		require.Equal(t, duty, core.NewRandaoDuty(slot))

		return nil
	})

	opts := &eth2api.ProposalOpts{
		Slot:         slot,
		RandaoReveal: randao,
		Graffiti:     [32]byte{},
	}
	eth2Resp2, err := component.Proposal(ctx, opts)
	require.NoError(t, err)

	block2 := eth2Resp2.Data

	// The component returns a copy carrying the unified consensus and execution values,
	// leaving the stored proposal untouched.
	expected := *block1
	expected.ConsensusValue = big.NewInt(1)
	expected.ExecutionValue = big.NewInt(1)
	require.Equal(t, &expected, block2)
}

func TestComponent_SubmitProposalsWithWrongVCData(t *testing.T) {
	ctx := context.Background()

	// Create keys (just use normal keys, not split tbls)
	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	const (
		vIdx     = 1
		shareIdx = 1
		slot     = 123
		epoch    = eth2p0.Epoch(3)
	)

	// Convert pubkey
	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	// Configure beacon mock
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	// Construct the validator api component
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	t.Run("full block fails", func(t *testing.T) {
		unsignedBlock := &eth2spec.VersionedBeaconBlock{
			Version: eth2spec.DataVersionCapella,
			Capella: testutil.RandomCapellaBeaconBlock(),
		}

		vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
			return core.DutyDefinitionSet{corePubKey: nil}, nil
		})

		registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
			unsignedBlock := &eth2spec.VersionedBeaconBlock{
				Version: eth2spec.DataVersionCapella,
				Capella: testutil.RandomCapellaBeaconBlock(),
			}

			return &eth2api.VersionedProposal{
				Version: unsignedBlock.Version,
				Capella: unsignedBlock.Capella,
			}, nil
		})

		err = vapi.SubmitProposal(ctx, &eth2api.SubmitProposalOpts{
			Proposal: &eth2api.VersionedSignedProposal{
				Version: unsignedBlock.Version,
				Capella: &capella.SignedBeaconBlock{
					Message:   unsignedBlock.Capella,
					Signature: eth2p0.BLSSignature{},
				},
			},
		})
		require.ErrorContains(t, err, "consensus proposal and VC-submitted one do not match: dutydb and VC proposal data have different hash tree root")
	})

	t.Run("blinded block fails", func(t *testing.T) {
		unsignedBlindedBlock := testutil.RandomCapellaBlindedBeaconBlock()

		vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
			return core.DutyDefinitionSet{corePubKey: nil}, nil
		})

		signedBlindedBlock := &eth2api.VersionedSignedBlindedProposal{
			Version: eth2spec.DataVersionCapella,
			Capella: &eth2capella.SignedBlindedBeaconBlock{
				Message:   unsignedBlindedBlock,
				Signature: eth2p0.BLSSignature{},
			},
		}

		registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
			p := &eth2api.VersionedProposal{
				Blinded:        true,
				Version:        eth2spec.DataVersionCapella,
				CapellaBlinded: testutil.RandomCapellaBlindedBeaconBlock(),
			}

			p.CapellaBlinded.ProposerIndex = signedBlindedBlock.Capella.Message.ProposerIndex

			return p, nil
		})

		err = vapi.SubmitBlindedProposal(ctx, &eth2api.SubmitBlindedProposalOpts{
			Proposal: signedBlindedBlock,
		})

		require.ErrorContains(t, err, "consensus proposal and VC-submitted one do not match: dutydb and VC proposal data have different hash tree root")
	})
}

func TestComponent_SubmitProposal(t *testing.T) {
	ctx := context.Background()

	const (
		vIdx     = 1
		shareIdx = 1
		slot     = 123
		epoch    = eth2p0.Epoch(3)
	)

	tests := []struct {
		version              eth2spec.DataVersion
		versionedSignedBlock *eth2spec.VersionedSignedBeaconBlock
		unsignedBlockFunc    func(eth2p0.BLSSignature) *eth2spec.VersionedBeaconBlock
		signedBlockFunc      func(*eth2spec.VersionedBeaconBlock, [96]byte) *eth2api.VersionedSignedProposal
		awaitBlockFunc       func(*eth2spec.VersionedBeaconBlock, *eth2api.VersionedSignedProposal) *eth2api.VersionedProposal
	}{
		{
			version:              eth2spec.DataVersionCapella,
			versionedSignedBlock: testutil.RandomCapellaVersionedSignedBeaconBlock(),
			unsignedBlockFunc: func(randao eth2p0.BLSSignature) *eth2spec.VersionedBeaconBlock {
				unsignedBlock := &eth2spec.VersionedBeaconBlock{
					Version: eth2spec.DataVersionCapella,
					Capella: testutil.RandomCapellaBeaconBlock(),
				}
				unsignedBlock.Capella.Body.RANDAOReveal = randao
				unsignedBlock.Capella.Slot = slot
				unsignedBlock.Capella.ProposerIndex = vIdx

				return unsignedBlock
			},
			signedBlockFunc: func(unsignedBlock *eth2spec.VersionedBeaconBlock, s [96]byte) *eth2api.VersionedSignedProposal {
				return &eth2api.VersionedSignedProposal{
					Version: eth2spec.DataVersionCapella,
					Capella: &capella.SignedBeaconBlock{
						Message:   unsignedBlock.Capella,
						Signature: eth2p0.BLSSignature(s),
					},
				}
			},
			awaitBlockFunc: func(unsignedBlock *eth2spec.VersionedBeaconBlock, signedBlock *eth2api.VersionedSignedProposal) *eth2api.VersionedProposal {
				return &eth2api.VersionedProposal{
					Version: signedBlock.Version,
					Capella: unsignedBlock.Capella,
				}
			},
		},
		{
			version:              eth2spec.DataVersionDeneb,
			versionedSignedBlock: testutil.RandomDenebVersionedSignedBeaconBlock(),
			unsignedBlockFunc: func(randao eth2p0.BLSSignature) *eth2spec.VersionedBeaconBlock {
				unsignedBlock := &eth2spec.VersionedBeaconBlock{
					Version: eth2spec.DataVersionDeneb,
					Deneb:   testutil.RandomDenebBeaconBlock(),
				}
				unsignedBlock.Deneb.Body.RANDAOReveal = randao
				unsignedBlock.Deneb.Slot = slot
				unsignedBlock.Deneb.ProposerIndex = vIdx

				return unsignedBlock
			},
			signedBlockFunc: func(unsignedBlock *eth2spec.VersionedBeaconBlock, s [96]byte) *eth2api.VersionedSignedProposal {
				return &eth2api.VersionedSignedProposal{
					Version: eth2spec.DataVersionDeneb,
					Deneb: &eth2deneb.SignedBlockContents{
						SignedBlock: &deneb.SignedBeaconBlock{
							Message:   unsignedBlock.Deneb,
							Signature: eth2p0.BLSSignature(s),
						},
						KZGProofs: []deneb.KZGProof{},
						Blobs:     []deneb.Blob{},
					},
				}
			},
			awaitBlockFunc: func(unsignedBlock *eth2spec.VersionedBeaconBlock, signedBlock *eth2api.VersionedSignedProposal) *eth2api.VersionedProposal {
				return &eth2api.VersionedProposal{
					Version: signedBlock.Version,
					Deneb: &eth2deneb.BlockContents{
						Block:     unsignedBlock.Deneb,
						KZGProofs: []deneb.KZGProof{},
						Blobs:     []deneb.Blob{},
					},
				}
			},
		},
		{
			version:              eth2spec.DataVersionElectra,
			versionedSignedBlock: testutil.RandomElectraVersionedSignedBeaconBlock(),
			unsignedBlockFunc: func(randao eth2p0.BLSSignature) *eth2spec.VersionedBeaconBlock {
				unsignedBlock := &eth2spec.VersionedBeaconBlock{
					Version: eth2spec.DataVersionElectra,
					Electra: testutil.RandomElectraBeaconBlock(),
				}
				unsignedBlock.Electra.Body.RANDAOReveal = randao
				unsignedBlock.Electra.Slot = slot
				unsignedBlock.Electra.ProposerIndex = vIdx

				return unsignedBlock
			},
			signedBlockFunc: func(unsignedBlock *eth2spec.VersionedBeaconBlock, s [96]byte) *eth2api.VersionedSignedProposal {
				return &eth2api.VersionedSignedProposal{
					Version: eth2spec.DataVersionElectra,
					Electra: &eth2electra.SignedBlockContents{
						SignedBlock: &electra.SignedBeaconBlock{
							Message:   unsignedBlock.Electra,
							Signature: eth2p0.BLSSignature(s),
						},
						KZGProofs: []deneb.KZGProof{},
						Blobs:     []deneb.Blob{},
					},
				}
			},
			awaitBlockFunc: func(unsignedBlock *eth2spec.VersionedBeaconBlock, signedBlock *eth2api.VersionedSignedProposal) *eth2api.VersionedProposal {
				return &eth2api.VersionedProposal{
					Version: signedBlock.Version,
					Electra: &eth2electra.BlockContents{
						Block:     unsignedBlock.Electra,
						KZGProofs: []deneb.KZGProof{},
						Blobs:     []deneb.Blob{},
					},
				}
			},
		},
		{
			version:              eth2spec.DataVersionFulu,
			versionedSignedBlock: testutil.RandomFuluVersionedSignedBeaconBlock(),
			unsignedBlockFunc: func(randao eth2p0.BLSSignature) *eth2spec.VersionedBeaconBlock {
				unsignedBlock := &eth2spec.VersionedBeaconBlock{
					Version: eth2spec.DataVersionFulu,
					Fulu:    testutil.RandomElectraBeaconBlock(),
				}
				unsignedBlock.Fulu.Body.RANDAOReveal = randao
				unsignedBlock.Fulu.Slot = slot
				unsignedBlock.Fulu.ProposerIndex = vIdx

				return unsignedBlock
			},
			signedBlockFunc: func(unsignedBlock *eth2spec.VersionedBeaconBlock, s [96]byte) *eth2api.VersionedSignedProposal {
				return &eth2api.VersionedSignedProposal{
					Version: eth2spec.DataVersionFulu,
					Fulu: &eth2fulu.SignedBlockContents{
						SignedBlock: &electra.SignedBeaconBlock{
							Message:   unsignedBlock.Fulu,
							Signature: eth2p0.BLSSignature(s),
						},
						KZGProofs: []deneb.KZGProof{},
						Blobs:     []deneb.Blob{},
					},
				}
			},
			awaitBlockFunc: func(unsignedBlock *eth2spec.VersionedBeaconBlock, signedBlock *eth2api.VersionedSignedProposal) *eth2api.VersionedProposal {
				return &eth2api.VersionedProposal{
					Version: signedBlock.Version,
					Fulu: &eth2fulu.BlockContents{
						Block:     unsignedBlock.Fulu,
						KZGProofs: []deneb.KZGProof{},
						Blobs:     []deneb.Blob{},
					},
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.version.String(), func(t *testing.T) {
			// Create keys (just use normal keys, not split tbls)
			secret, err := tbls.GenerateSecretKey()
			require.NoError(t, err)

			pubkey, err := tbls.SecretToPublicKey(secret)
			require.NoError(t, err)

			// Convert pubkey
			corePubKey, err := core.PubKeyFromBytes(pubkey[:])
			require.NoError(t, err)

			allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

			// Configure beacon mock
			bmock, err := beaconmock.New(t.Context())
			require.NoError(t, err)

			// Construct the validator api component
			vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
			require.NoError(t, err)

			// Prepare unsigned beacon block
			msg := []byte("randao reveal")
			sig, err := tbls.Sign(secret, msg)
			require.NoError(t, err)

			randao := eth2p0.BLSSignature(sig)
			unsignedBlock := test.unsignedBlockFunc(randao)

			vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
				return core.DutyDefinitionSet{corePubKey: nil}, nil
			})

			// Sign beacon block
			sigRoot, err := unsignedBlock.Root()
			require.NoError(t, err)

			domain, err := signing.GetDomain(ctx, bmock, signing.DomainBeaconProposer, epoch)
			require.NoError(t, err)

			sigData, err := (&eth2p0.SigningData{ObjectRoot: sigRoot, Domain: domain}).HashTreeRoot()
			require.NoError(t, err)

			s, err := tbls.Sign(secret, sigData[:])
			require.NoError(t, err)

			signedBlock := test.signedBlockFunc(unsignedBlock, s)

			registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
				return test.awaitBlockFunc(unsignedBlock, signedBlock), nil
			})

			// Register subscriber
			vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
				block, ok := set[corePubKey].SignedData.(core.VersionedSignedProposal)
				require.True(t, ok)
				require.Equal(t, *signedBlock, block.VersionedSignedProposal)

				return nil
			})

			err = vapi.SubmitProposal(ctx, &eth2api.SubmitProposalOpts{
				Proposal: signedBlock,
			})
			require.NoError(t, err)
		})
	}
}

func TestComponent_SubmitExecutionPayloadEnvelope(t *testing.T) {
	ctx := context.Background()

	const (
		shareIdx = 1
		slot     = 123
		epoch    = eth2p0.Epoch(3)
	)

	// Use normal keys (not split tbls); map the share to itself.
	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}}

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	// Agreed self-built gloas proposal with a consistent envelope keyed to the proposal slot.
	contents := testutil.RandomGloasBlockContents()
	contents.Blobs = []deneb.Blob{{0x01}, {0x02}}
	contents.KZGProofs = []deneb.KZGProof{{0x03}, {0x04}}
	contents.ExecutionPayloadEnvelope.Payload.SlotNumber = slot

	vapi.RegisterGetDutyDefinition(func(context.Context, core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{corePubKey: nil}, nil
	})
	// Consensus agreed on the bare block, its contents were shared separately.
	registerAwaitEPBSProposal(vapi, func(context.Context, uint64) (*eth2api.VersionedEPBSProposal, error) {
		return &eth2api.VersionedEPBSProposal{
			Version: eth2spec.DataVersionGloas,
			Gloas:   contents.Block,
		}, nil
	})

	blockRoot, err := contents.Block.HashTreeRoot()
	require.NoError(t, err)

	vapi.RegisterAwaitPayloadContents(func(_ context.Context, s uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
		require.EqualValues(t, slot, s)
		require.Equal(t, eth2p0.Root(blockRoot), root)

		return &eth2api.VersionedEPBSProposal{
			Version:                  eth2spec.DataVersionGloas,
			ExecutionPayloadIncluded: true,
			GloasContents:            contents,
		}, nil
	})

	// Sign the agreed envelope message under DOMAIN_BEACON_BUILDER.
	sigRoot, err := contents.ExecutionPayloadEnvelope.HashTreeRoot()
	require.NoError(t, err)

	domain, err := signing.GetDomain(ctx, bmock, signing.DomainBeaconBuilder, epoch)
	require.NoError(t, err)

	sigData, err := (&eth2p0.SigningData{ObjectRoot: sigRoot, Domain: domain}).HashTreeRoot()
	require.NoError(t, err)

	s, err := tbls.Sign(secret, sigData[:])
	require.NoError(t, err)

	var submitted bool

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.DutyExecutionPayloadEnvelope, duty.Type)
		require.EqualValues(t, slot, duty.Slot)

		envelope, ok := set[corePubKey].SignedData.(core.SignedExecutionPayloadEnvelope)
		require.True(t, ok)
		require.Equal(t, contents.ExecutionPayloadEnvelope, envelope.SignedExecutionPayloadEnvelope.Message)

		// The partial carries the signed envelope alone: the broadcaster attaches the agreed blobs
		// and proofs, so peers aren't sent every blob with each partial.
		require.Empty(t, envelope.Blobs)
		require.Empty(t, envelope.KZGProofs)

		partial, err := envelope.MarshalSSZ()
		require.NoError(t, err)

		bare, err := envelope.SignedExecutionPayloadEnvelope.MarshalSSZ()
		require.NoError(t, err)
		require.Less(t, len(partial), len(bare)+64, "the partial is about the size of the signed envelope")
		require.Less(t, len(partial), len(contents.Blobs[0]), "the partial is smaller than one blob")

		submitted = true

		return nil
	})

	// The VC submits the bare signed envelope, the blobs and proofs come from the shared contents.
	err = vapi.SubmitExecutionPayloadEnvelope(ctx, &eth2api.SubmitExecutionPayloadEnvelopeOpts{
		SignedExecutionPayloadEnvelope: &eth2spec.VersionedSignedExecutionPayloadEnvelope{
			Version: eth2spec.DataVersionGloas,
			Gloas: &gloas.SignedExecutionPayloadEnvelope{
				Message:   contents.ExecutionPayloadEnvelope,
				Signature: eth2p0.BLSSignature(s),
			},
		},
	})
	require.NoError(t, err)
	require.True(t, submitted)

	// A validator client that signed another envelope than the agreed one is rejected before
	// its signature is checked.
	other := testutil.RandomGloasBlockContents().ExecutionPayloadEnvelope
	other.Payload.SlotNumber = slot

	err = vapi.SubmitExecutionPayloadEnvelope(ctx, &eth2api.SubmitExecutionPayloadEnvelopeOpts{
		SignedExecutionPayloadEnvelope: &eth2spec.VersionedSignedExecutionPayloadEnvelope{
			Version: eth2spec.DataVersionGloas,
			Gloas: &gloas.SignedExecutionPayloadEnvelope{
				Message:   other,
				Signature: eth2p0.BLSSignature(s),
			},
		},
	})
	require.ErrorContains(t, err, "do not match")
}

func TestComponent_ExecutionPayloadEnvelope(t *testing.T) {
	const slot = 123

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponent(bmock, nil, 1, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	contents := testutil.RandomGloasBlockContents()

	blockRoot, err := contents.Block.HashTreeRoot()
	require.NoError(t, err)

	// Consensus agreed on the bare self-built block.
	agreed := &eth2api.VersionedEPBSProposal{
		Version: eth2spec.DataVersionGloas,
		Gloas:   contents.Block,
	}

	registerAwaitEPBSProposal(vapi, func(_ context.Context, s uint64) (*eth2api.VersionedEPBSProposal, error) {
		require.EqualValues(t, slot, s)
		return agreed, nil
	})

	// The shared contents are awaited by the agreed block root.
	var awaited int

	vapi.RegisterAwaitPayloadContents(func(_ context.Context, s uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
		require.EqualValues(t, slot, s)
		require.Equal(t, eth2p0.Root(blockRoot), root)

		awaited++

		return &eth2api.VersionedEPBSProposal{
			Version:                  eth2spec.DataVersionGloas,
			ExecutionPayloadIncluded: true,
			GloasContents:            contents,
		}, nil
	})

	// The agreed envelope is served for its block root.
	resp, err := vapi.ExecutionPayloadEnvelope(t.Context(), &eth2api.ExecutionPayloadEnvelopeOpts{
		Slot:            slot,
		BeaconBlockRoot: contents.ExecutionPayloadEnvelope.BeaconBlockRoot,
	})
	require.NoError(t, err)
	require.Equal(t, eth2spec.DataVersionGloas, resp.Data.Version)
	require.Equal(t, contents.ExecutionPayloadEnvelope, resp.Data.Gloas)

	// A different block root has no envelope.
	_, err = vapi.ExecutionPayloadEnvelope(t.Context(), &eth2api.ExecutionPayloadEnvelopeOpts{
		Slot:            slot,
		BeaconBlockRoot: testutil.RandomRoot(),
	})
	require.ErrorIs(t, err, eth2client.ErrNoExecutionPayloadEnvelope)

	require.Equal(t, 2, awaited)

	// A fork without an envelope case is not served.
	agreed = &eth2api.VersionedEPBSProposal{
		Version: eth2spec.DataVersionGloas + 1,
		Gloas:   contents.Block,
	}

	_, err = vapi.ExecutionPayloadEnvelope(t.Context(), &eth2api.ExecutionPayloadEnvelopeOpts{
		Slot:            slot,
		BeaconBlockRoot: contents.ExecutionPayloadEnvelope.BeaconBlockRoot,
	})
	require.ErrorContains(t, err, "unknown epbs proposal version")

	// An external builder bid has no envelope, without awaiting contents that never come.
	bidBlock := testutil.RandomGloasBeaconBlock()
	agreed = &eth2api.VersionedEPBSProposal{
		Version: eth2spec.DataVersionGloas,
		Gloas:   bidBlock,
	}

	_, err = vapi.ExecutionPayloadEnvelope(t.Context(), &eth2api.ExecutionPayloadEnvelopeOpts{
		Slot:            slot,
		BeaconBlockRoot: contents.ExecutionPayloadEnvelope.BeaconBlockRoot,
	})
	require.ErrorIs(t, err, eth2client.ErrNoExecutionPayloadEnvelope)
	require.Equal(t, 2, awaited)
}

// func TestComponent_SubmitProposal_Gnosis(t *testing.T) {
// 	ctx := context.Background()

// 	featureset.EnableForT(t, featureset.GnosisBlockHotfix)
// 	defer featureset.DisableForT(t, featureset.GnosisBlockHotfix)

// 	// Create keys (just use normal keys, not split tbls)
// 	secret, err := tbls.GenerateSecretKey()
// 	require.NoError(t, err)

// 	pubkey, err := tbls.SecretToPublicKey(secret)
// 	require.NoError(t, err)

// 	const (
// 		vIdx     = 1
// 		shareIdx = 1
// 		slot     = 123
// 		epoch    = eth2p0.Epoch(3)
// 	)

// 	// Convert pubkey
// 	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
// 	require.NoError(t, err)
// 	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

// 	// Configure beacon mock
// 	bmock, err := beaconmock.New(t.Context())
// 	require.NoError(t, err)

// Construct the validator api component
// vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
// require.NoError(t, err)

// 	// Prepare unsigned beacon block
// 	msg := []byte("randao reveal")
// 	sig, err := tbls.Sign(secret, msg)
// 	require.NoError(t, err)

// 	randao := eth2p0.BLSSignature(sig)
// 	unsignedBlock := &eth2spec.VersionedBeaconBlock{
// 		Version: eth2spec.DataVersionDeneb,
// 		Deneb:   testutil.RandomDenebBeaconBlock(),
// 	}
// 	unsignedBlock.Deneb.Body.RANDAOReveal = randao
// 	unsignedBlock.Deneb.Slot = slot
// 	unsignedBlock.Deneb.ProposerIndex = vIdx

// 	vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
// 		return core.DutyDefinitionSet{corePubKey: nil}, nil
// 	})

// 	gnosisBlock := deneb.BeaconBlockToGnosis(*unsignedBlock.Deneb)
// 	// Sign beacon block
// 	sigRoot, err := gnosisBlock.HashTreeRoot()
// 	require.NoError(t, err)

// 	domain, err := signing.GetDomain(ctx, bmock, signing.DomainBeaconProposer, epoch)
// 	require.NoError(t, err)

// 	sigData, err := (&eth2p0.SigningData{ObjectRoot: sigRoot, Domain: domain}).HashTreeRoot()
// 	require.NoError(t, err)

// 	s, err := tbls.Sign(secret, sigData[:])
// 	require.NoError(t, err)

// 	signedBlock := &eth2api.VersionedSignedProposal{
// 		Version: unsignedBlock.Version,
// 		Deneb: &eth2deneb.SignedBlockContents{
// 			SignedBlock: &deneb.SignedBeaconBlock{
// 				Message:   unsignedBlock.Deneb,
// 				Signature: eth2p0.BLSSignature(s),
// 			},
// 		},
// 	}

// 	// Register subscriber
// 	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
// 		block, ok := set[corePubKey].SignedData.(core.VersionedSignedProposal)
// 		require.True(t, ok)
// 		require.Equal(t, *signedBlock, block.VersionedSignedProposal)

// 		return nil
// 	})

// 	registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
// 		return &eth2api.VersionedProposal{
// 			Version: signedBlock.Version,
// 			Deneb: &eth2deneb.BlockContents{
// 				Block:     signedBlock.Deneb.SignedBlock.Message,
// 				KZGProofs: signedBlock.Deneb.KZGProofs,
// 				Blobs:     signedBlock.Deneb.Blobs,
// 			},
// 		}, nil
// 	})

// 	err = vapi.SubmitProposal(ctx, &eth2api.SubmitProposalOpts{
// 		Proposal: signedBlock,
// 	})
// 	require.NoError(t, err)
// }

func TestComponent_SubmitProposalInvalidSignature(t *testing.T) {
	ctx := context.Background()

	// Create keys (just use normal keys, not split tbls)
	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	const (
		vIdx     = 1
		shareIdx = 1
		slot     = 123
	)

	// Convert pubkey
	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	// Configure beacon mock
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	// Construct the validator api component
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	// Prepare unsigned beacon block
	msg := []byte("randao reveal")
	sig, err := tbls.Sign(secret, msg)
	require.NoError(t, err)

	vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{corePubKey: nil}, nil
	})

	// Add invalid Signature to beacon block
	s, err := tbls.Sign(secret, []byte("invalid msg"))
	require.NoError(t, err)

	unsignedBlock := testutil.RandomCapellaBeaconBlock()
	unsignedBlock.Body.RANDAOReveal = eth2p0.BLSSignature(sig)
	unsignedBlock.Slot = slot
	unsignedBlock.ProposerIndex = vIdx

	signedBlock := &eth2api.VersionedSignedProposal{
		Version: eth2spec.DataVersionCapella,
		Capella: &capella.SignedBeaconBlock{
			Message:   unsignedBlock,
			Signature: eth2p0.BLSSignature(s),
		},
	}

	registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
		return &eth2api.VersionedProposal{
			Version: signedBlock.Version,
			Capella: signedBlock.Capella.Message,
		}, nil
	})

	// Register subscriber
	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		block, ok := set[corePubKey].SignedData.(core.VersionedSignedProposal)
		require.True(t, ok)
		require.Equal(t, signedBlock, block)

		return nil
	})

	err = vapi.SubmitProposal(ctx, &eth2api.SubmitProposalOpts{
		Proposal: signedBlock,
	})
	require.ErrorContains(t, err, "signature not verified")
}

func TestComponent_SubmitProposalInvalidBlock(t *testing.T) {
	ctx := context.Background()
	shareIdx := 1
	// Create keys (just use normal keys, not split tbls)
	pubkey := testutil.RandomCorePubKey(t)

	pkb, err := pubkey.Bytes()
	require.NoError(t, err)

	tblsPubkey := *(*tbls.PublicKey)(pkb)

	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{pubkey: {shareIdx: tblsPubkey}} // Maps self to self since not tbls

	// Configure beacon mock
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	// Construct the validator api component
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{pubkey: nil}, nil
	})

	// invalid block scenarios
	tests := []struct {
		name   string
		block  *eth2api.VersionedSignedProposal
		errMsg string
	}{
		// phase0 and altair are not supported by attestantio
		{
			name:   "no bellatrix block",
			block:  &eth2api.VersionedSignedProposal{Version: eth2spec.DataVersionBellatrix},
			errMsg: "data missing",
		},
		{
			name:   "no capella block",
			block:  &eth2api.VersionedSignedProposal{Version: eth2spec.DataVersionCapella},
			errMsg: "data missing",
		},
		{
			name:   "no deneb block",
			block:  &eth2api.VersionedSignedProposal{Version: eth2spec.DataVersionDeneb},
			errMsg: "data missing",
		},
		{
			name:   "none",
			block:  &eth2api.VersionedSignedProposal{Version: eth2spec.DataVersion(999)},
			errMsg: "unsupported version",
		},
		{
			name: "no bellatrix sig",
			block: &eth2api.VersionedSignedProposal{
				Version: eth2spec.DataVersionBellatrix,
				Bellatrix: &bellatrix.SignedBeaconBlock{
					Message:   &bellatrix.BeaconBlock{Slot: eth2p0.Slot(123), Body: testutil.RandomBellatrixBeaconBlockBody()},
					Signature: eth2p0.BLSSignature{},
				},
			},
			errMsg: "no signature found",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			b := test.block
			proposal := &eth2api.VersionedProposal{
				Version:        b.Version,
				Blinded:        b.Blinded,
				ConsensusValue: b.ConsensusValue,
				ExecutionValue: b.ExecutionValue,
			}

			if b.Phase0 != nil {
				proposal.Phase0 = b.Phase0.Message
			}

			if b.Altair != nil {
				proposal.Altair = b.Altair.Message
			}

			if b.Bellatrix != nil {
				proposal.Bellatrix = b.Bellatrix.Message
			}

			if b.BellatrixBlinded != nil {
				proposal.BellatrixBlinded = b.BellatrixBlinded.Message
			}

			if b.Capella != nil {
				proposal.Capella = b.Capella.Message
			}

			if b.CapellaBlinded != nil {
				proposal.CapellaBlinded = b.CapellaBlinded.Message
			}

			if b.Deneb != nil {
				proposal.Deneb = &eth2deneb.BlockContents{
					Block:     test.block.Deneb.SignedBlock.Message,
					KZGProofs: test.block.Deneb.KZGProofs,
					Blobs:     test.block.Deneb.Blobs,
				}
			}

			if b.DenebBlinded != nil {
				proposal.DenebBlinded = b.DenebBlinded.Message
			}

			registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
				return proposal, nil
			})

			err = vapi.SubmitProposal(ctx, &eth2api.SubmitProposalOpts{
				Proposal: b,
			})
			require.ErrorContains(t, err, test.errMsg)
		})
	}
}

func TestComponent_SubmitBlindedProposal(t *testing.T) {
	ctx := context.Background()

	const (
		vIdx     = 1
		shareIdx = 1
		slot     = 123
		epoch    = eth2p0.Epoch(3)
	)

	tests := []struct {
		version                  eth2spec.DataVersion
		versionedSignedBlock     *eth2spec.VersionedSignedBeaconBlock
		unsignedBlockSigRootFunc func(tbls.Signature) (any, [32]byte, error)
		signedBlockFunc          func(any, [96]byte) *eth2api.VersionedSignedBlindedProposal
		awaitBlockFunc           func(*eth2api.VersionedSignedBlindedProposal) *eth2api.VersionedProposal
	}{
		{
			version: eth2spec.DataVersionCapella,
			unsignedBlockSigRootFunc: func(sig tbls.Signature) (any, [32]byte, error) {
				unsignedBlindedBlock := testutil.RandomCapellaBlindedBeaconBlock()
				unsignedBlindedBlock.Body.RANDAOReveal = eth2p0.BLSSignature(sig)
				unsignedBlindedBlock.Slot = slot
				unsignedBlindedBlock.ProposerIndex = vIdx
				hash, err := unsignedBlindedBlock.HashTreeRoot()

				return unsignedBlindedBlock, hash, err
			},
			signedBlockFunc: func(unsignedBlock any, s [96]byte) *eth2api.VersionedSignedBlindedProposal {
				parsed := unsignedBlock.(*eth2capella.BlindedBeaconBlock)

				return &eth2api.VersionedSignedBlindedProposal{
					Version: eth2spec.DataVersionCapella,
					Capella: &eth2capella.SignedBlindedBeaconBlock{
						Message:   parsed,
						Signature: eth2p0.BLSSignature(s),
					},
				}
			},
			awaitBlockFunc: func(signedBlock *eth2api.VersionedSignedBlindedProposal) *eth2api.VersionedProposal {
				return &eth2api.VersionedProposal{
					Version:        signedBlock.Version,
					Blinded:        true,
					CapellaBlinded: signedBlock.Capella.Message,
				}
			},
		},
		{
			version: eth2spec.DataVersionDeneb,
			unsignedBlockSigRootFunc: func(sig tbls.Signature) (any, [32]byte, error) {
				unsignedBlindedBlock := testutil.RandomDenebBlindedBeaconBlock()
				unsignedBlindedBlock.Body.RANDAOReveal = eth2p0.BLSSignature(sig)
				unsignedBlindedBlock.Slot = slot
				unsignedBlindedBlock.ProposerIndex = vIdx
				hash, err := unsignedBlindedBlock.HashTreeRoot()

				return unsignedBlindedBlock, hash, err
			},
			signedBlockFunc: func(unsignedBlock any, s [96]byte) *eth2api.VersionedSignedBlindedProposal {
				parsed := unsignedBlock.(*eth2deneb.BlindedBeaconBlock)

				return &eth2api.VersionedSignedBlindedProposal{
					Version: eth2spec.DataVersionDeneb,
					Deneb: &eth2deneb.SignedBlindedBeaconBlock{
						Message:   parsed,
						Signature: eth2p0.BLSSignature(s),
					},
				}
			},
			awaitBlockFunc: func(signedBlock *eth2api.VersionedSignedBlindedProposal) *eth2api.VersionedProposal {
				return &eth2api.VersionedProposal{
					Version:      signedBlock.Version,
					Blinded:      true,
					DenebBlinded: signedBlock.Deneb.Message,
				}
			},
		},
		{
			version: eth2spec.DataVersionElectra,
			unsignedBlockSigRootFunc: func(sig tbls.Signature) (any, [32]byte, error) {
				unsignedBlindedBlock := testutil.RandomElectraBlindedBeaconBlock()
				unsignedBlindedBlock.Body.RANDAOReveal = eth2p0.BLSSignature(sig)
				unsignedBlindedBlock.Slot = slot
				unsignedBlindedBlock.ProposerIndex = vIdx
				hash, err := unsignedBlindedBlock.HashTreeRoot()

				return unsignedBlindedBlock, hash, err
			},
			signedBlockFunc: func(unsignedBlock any, s [96]byte) *eth2api.VersionedSignedBlindedProposal {
				parsed := unsignedBlock.(*eth2electra.BlindedBeaconBlock)

				return &eth2api.VersionedSignedBlindedProposal{
					Version: eth2spec.DataVersionElectra,
					Electra: &eth2electra.SignedBlindedBeaconBlock{
						Message:   parsed,
						Signature: eth2p0.BLSSignature(s),
					},
				}
			},
			awaitBlockFunc: func(signedBlock *eth2api.VersionedSignedBlindedProposal) *eth2api.VersionedProposal {
				return &eth2api.VersionedProposal{
					Version:        signedBlock.Version,
					Blinded:        true,
					ElectraBlinded: signedBlock.Electra.Message,
				}
			},
		},
		{
			version: eth2spec.DataVersionFulu,
			unsignedBlockSigRootFunc: func(sig tbls.Signature) (any, [32]byte, error) {
				unsignedBlindedBlock := testutil.RandomElectraBlindedBeaconBlock()
				unsignedBlindedBlock.Body.RANDAOReveal = eth2p0.BLSSignature(sig)
				unsignedBlindedBlock.Slot = slot
				unsignedBlindedBlock.ProposerIndex = vIdx
				hash, err := unsignedBlindedBlock.HashTreeRoot()

				return unsignedBlindedBlock, hash, err
			},
			signedBlockFunc: func(unsignedBlock any, s [96]byte) *eth2api.VersionedSignedBlindedProposal {
				parsed := unsignedBlock.(*eth2electra.BlindedBeaconBlock)

				return &eth2api.VersionedSignedBlindedProposal{
					Version: eth2spec.DataVersionFulu,
					Fulu: &eth2electra.SignedBlindedBeaconBlock{
						Message:   parsed,
						Signature: eth2p0.BLSSignature(s),
					},
				}
			},
			awaitBlockFunc: func(signedBlock *eth2api.VersionedSignedBlindedProposal) *eth2api.VersionedProposal {
				return &eth2api.VersionedProposal{
					Version:     signedBlock.Version,
					Blinded:     true,
					FuluBlinded: signedBlock.Fulu.Message,
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.version.String(), func(t *testing.T) {
			// Create keys (just use normal keys, not split tbls)
			secret, err := tbls.GenerateSecretKey()
			require.NoError(t, err)

			pubkey, err := tbls.SecretToPublicKey(secret)
			require.NoError(t, err)

			// Convert pubkey
			corePubKey, err := core.PubKeyFromBytes(pubkey[:])
			require.NoError(t, err)

			allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

			// Configure beacon mock
			bmock, err := beaconmock.New(t.Context())
			require.NoError(t, err)

			// Construct the validator api component
			vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, true, func() uint64 { return 30000000 })
			require.NoError(t, err)

			// Prepare unsigned beacon block
			msg := []byte("randao reveal")
			sig, err := tbls.Sign(secret, msg)
			require.NoError(t, err)

			vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
				return core.DutyDefinitionSet{corePubKey: nil}, nil
			})

			// Sign blinded beacon block
			unsignedBlindedBlock, sigRoot, err := test.unsignedBlockSigRootFunc(sig)
			require.NoError(t, err)

			domain, err := signing.GetDomain(ctx, bmock, signing.DomainBeaconProposer, epoch)
			require.NoError(t, err)

			sigData, err := (&eth2p0.SigningData{ObjectRoot: sigRoot, Domain: domain}).HashTreeRoot()
			require.NoError(t, err)

			s, err := tbls.Sign(secret, sigData[:])
			require.NoError(t, err)

			signedBlindedBlock := test.signedBlockFunc(unsignedBlindedBlock, s)

			registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
				return test.awaitBlockFunc(signedBlindedBlock), nil
			})

			// Register subscriber
			vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
				block, ok := set[corePubKey].SignedData.(core.VersionedSignedProposal)
				require.True(t, ok)

				blindedBlock, err := block.ToBlinded()
				require.NoError(t, err)
				require.Equal(t, *signedBlindedBlock, blindedBlock)

				return nil
			})

			err = vapi.SubmitBlindedProposal(ctx, &eth2api.SubmitBlindedProposalOpts{
				Proposal: signedBlindedBlock,
			})
			require.NoError(t, err)
		})
	}
}

func TestComponent_SubmitBlindedProposalInvalidSignature(t *testing.T) {
	ctx := context.Background()

	// Create keys (just use normal keys, not split tbls)
	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	const (
		vIdx     = 1
		shareIdx = 1
		slot     = 123
	)

	// Convert pubkey
	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	// Configure beacon mock
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	// Construct the validator api component
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, true, func() uint64 { return 30000000 })
	require.NoError(t, err)

	// Prepare unsigned beacon block
	msg := []byte("randao reveal")
	sig, err := tbls.Sign(secret, msg)
	require.NoError(t, err)

	unsignedBlindedBlock := testutil.RandomCapellaBlindedBeaconBlock()
	unsignedBlindedBlock.Body.RANDAOReveal = eth2p0.BLSSignature(sig)
	unsignedBlindedBlock.Slot = slot
	unsignedBlindedBlock.ProposerIndex = vIdx

	vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{corePubKey: nil}, nil
	})

	// Add invalid Signature to blinded beacon block

	s, err := tbls.Sign(secret, []byte("invalid msg"))
	require.NoError(t, err)

	signedBlindedBlock := &eth2api.VersionedSignedBlindedProposal{
		Version: eth2spec.DataVersionCapella,
		Capella: &eth2capella.SignedBlindedBeaconBlock{
			Message:   unsignedBlindedBlock,
			Signature: eth2p0.BLSSignature(s),
		},
	}

	// Register subscriber
	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		block, ok := set[corePubKey].SignedData.(core.VersionedSignedProposal)
		require.True(t, ok)
		require.Equal(t, signedBlindedBlock, block)

		blindedBlock, err := block.ToBlinded()
		require.NoError(t, err)
		require.Equal(t, signedBlindedBlock, blindedBlock)

		return nil
	})

	registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
		return &eth2api.VersionedProposal{
			Version:        signedBlindedBlock.Version,
			Blinded:        true,
			CapellaBlinded: signedBlindedBlock.Capella.Message,
		}, nil
	})

	err = vapi.SubmitBlindedProposal(ctx, &eth2api.SubmitBlindedProposalOpts{
		Proposal: signedBlindedBlock,
	})
	require.ErrorContains(t, err, "signature not verified")
}

func TestComponent_SubmitBlindedProposalInvalidBlock(t *testing.T) {
	ctx := context.Background()
	shareIdx := 1
	// Create keys (just use normal keys, not split tbls)
	pubkey := testutil.RandomCorePubKey(t)

	// Convert pubkey
	pkb, err := pubkey.Bytes()
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{pubkey: {shareIdx: *(*tbls.PublicKey)(pkb)}} // Maps self to self since not tbls

	// Configure beacon mock
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	// Construct the validator api component
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, true, func() uint64 { return 30000000 })
	require.NoError(t, err)

	vapi.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{pubkey: nil}, nil
	})

	// invalid block scenarios
	tests := []struct {
		name   string
		block  *eth2api.VersionedSignedBlindedProposal
		errMsg string
	}{
		{
			name:   "no bellatrix block",
			block:  &eth2api.VersionedSignedBlindedProposal{Version: eth2spec.DataVersionBellatrix},
			errMsg: "data missing",
		},
		{
			name:   "no deneb block",
			block:  &eth2api.VersionedSignedBlindedProposal{Version: eth2spec.DataVersionDeneb},
			errMsg: "data missing",
		},
		{
			name:   "none",
			block:  &eth2api.VersionedSignedBlindedProposal{Version: eth2spec.DataVersion(999)},
			errMsg: "unsupported version",
		},
		{
			name: "no bellatrix sig",
			block: &eth2api.VersionedSignedBlindedProposal{
				Version: eth2spec.DataVersionBellatrix,
				Bellatrix: &eth2bellatrix.SignedBlindedBeaconBlock{
					Message:   &eth2bellatrix.BlindedBeaconBlock{Slot: eth2p0.Slot(123), Body: testutil.RandomBellatrixBlindedBeaconBlockBody()},
					Signature: eth2p0.BLSSignature{},
				},
			},
			errMsg: "no signature found",
		},
		{
			name: "no capella sig",
			block: &eth2api.VersionedSignedBlindedProposal{
				Version: eth2spec.DataVersionCapella,
				Capella: &eth2capella.SignedBlindedBeaconBlock{
					Message:   &eth2capella.BlindedBeaconBlock{Slot: eth2p0.Slot(123), Body: testutil.RandomCapellaBlindedBeaconBlockBody()},
					Signature: eth2p0.BLSSignature{},
				},
			},
			errMsg: "no signature found",
		},
		{
			name: "no deneb sig",
			block: &eth2api.VersionedSignedBlindedProposal{
				Version: eth2spec.DataVersionDeneb,
				Deneb: &eth2deneb.SignedBlindedBeaconBlock{
					Message: &eth2deneb.BlindedBeaconBlock{
						Slot: eth2p0.Slot(123),
						Body: testutil.RandomDenebBlindedBeaconBlockBody(),
					},
					Signature: eth2p0.BLSSignature{},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			b := test.block
			proposal := &eth2api.VersionedProposal{
				Version: b.Version,
				Blinded: true,
			}

			if b.Bellatrix != nil {
				proposal.BellatrixBlinded = b.Bellatrix.Message
			}

			if b.Capella != nil {
				proposal.CapellaBlinded = b.Capella.Message
			}

			if b.Deneb != nil {
				proposal.DenebBlinded = b.Deneb.Message
			}

			registerAwaitProposal(vapi, func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error) {
				return proposal, nil
			})

			err = vapi.SubmitBlindedProposal(ctx, &eth2api.SubmitBlindedProposalOpts{
				Proposal: b,
			})
			require.ErrorContains(t, err, test.errMsg)
		})
	}
}

func TestComponent_SubmitVoluntaryExit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create keys (just use normal keys, not split tbls)
	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	const (
		vIdx     = 2
		shareIdx = 1
		epoch    = 10
	)

	// Convert pubkey
	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	// Prep beacon mock validators
	validator := beaconmock.ValidatorSetA[vIdx]
	validator.Validator.PublicKey = eth2p0.BLSPubKey(pubkey)

	require.NoError(t, err)

	// Configure beacon mock
	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	// Construct the validator api component
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	// Prepare unsigned voluntary exit
	exit := &eth2p0.VoluntaryExit{
		Epoch:          epoch,
		ValidatorIndex: vIdx,
	}

	// sign voluntary exit
	sigRoot, err := exit.HashTreeRoot()
	require.NoError(t, err)

	domain, err := signing.GetDomain(ctx, bmock, signing.DomainExit, epoch)
	require.NoError(t, err)

	sigData, err := (&eth2p0.SigningData{ObjectRoot: sigRoot, Domain: domain}).HashTreeRoot()
	require.NoError(t, err)

	sig, err := tbls.Sign(secret, sigData[:])
	require.NoError(t, err)

	signedExit := &eth2p0.SignedVoluntaryExit{
		Message:   exit,
		Signature: eth2p0.BLSSignature(sig),
	}

	// Register subscriber
	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		signedExit2, ok := set[corePubKey].SignedData.(core.SignedVoluntaryExit)
		require.True(t, ok)
		require.Equal(t, *signedExit, signedExit2.SignedVoluntaryExit)
		cancel()

		return ctx.Err()
	})

	err = vapi.SubmitVoluntaryExit(ctx, signedExit)
	require.ErrorIs(t, err, context.Canceled)
}

func TestComponent_SubmitVoluntaryExitInvalidSignature(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const (
		vIdx     = 2
		shareIdx = 1
	)

	// Create keys (just use normal keys, not split tbls)
	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	validator := beaconmock.ValidatorSetA[vIdx]
	validator.Validator.PublicKey = eth2p0.BLSPubKey(pubkey)

	require.NoError(t, err)

	// Configure beacon mock
	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	// Construct the validator api component
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	// Register subscriber
	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		cancel()
		return ctx.Err()
	})

	sig, err := tbls.Sign(secret, []byte("invalid message"))
	require.NoError(t, err)

	exit := testutil.RandomExit()
	exit.Message.ValidatorIndex = vIdx
	exit.Signature = eth2p0.BLSSignature(sig)

	err = vapi.SubmitVoluntaryExit(ctx, exit)
	require.ErrorContains(t, err, "signature not verified")
}

func TestComponent_Duties(t *testing.T) {
	ctx := context.Background()

	// Configure validator
	const (
		vIdx     = 123
		shareIdx = 1
		epch     = 456
	)

	// Create pubkey and pubshare
	eth2Pubkey := testutil.RandomEth2PubKey(t)
	eth2Share := testutil.RandomEth2PubKey(t)

	pubshare := tbls.PublicKey(eth2Share)
	pubkey := tbls.PublicKey(eth2Pubkey)
	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubshare}}
	// Configure beacon mock
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	t.Run("proposer_duties", func(t *testing.T) {
		bmock.ProposerDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))
			require.Equal(t, []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)}, indices)

			return []*eth2v1.ProposerDuty{{
				PubKey:         eth2Pubkey,
				ValidatorIndex: vIdx,
			}}, nil
		}

		bmock.CachedProposerDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) (eth2wrap.ProposerDutyWithMeta, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))
			require.Equal(t, []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)}, indices)

			return eth2wrap.ProposerDutyWithMeta{
				Duties: []*eth2v1.ProposerDuty{{
					PubKey:         eth2Pubkey,
					ValidatorIndex: vIdx,
				}},
				Metadata: nil,
			}, nil
		}

		// Construct the validator api component
		vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
		require.NoError(t, err)

		opts := &eth2api.ProposerDutiesOpts{
			Epoch:   eth2p0.Epoch(epch),
			Indices: []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)},
		}
		eth2Resp, err := vapi.ProposerDuties(ctx, opts)
		require.NoError(t, err)

		duties := eth2Resp.Data
		require.Len(t, duties, 1)
		require.Equal(t, duties[0].PubKey, eth2Share)
	})

	t.Run("proposer_duties_v2", func(t *testing.T) {
		bmock.ProposerDutiesV2Func = func(_ context.Context, epoch eth2p0.Epoch, _ []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))

			return []*eth2v1.ProposerDuty{{
				PubKey:         eth2Pubkey,
				ValidatorIndex: vIdx,
			}}, nil
		}

		bmock.CachedProposerDutiesV2Func = func(_ context.Context, epoch eth2p0.Epoch, _ []eth2p0.ValidatorIndex) (eth2wrap.ProposerDutyWithMeta, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))

			return eth2wrap.ProposerDutyWithMeta{
				Duties: []*eth2v1.ProposerDuty{{
					PubKey:         eth2Pubkey,
					ValidatorIndex: vIdx,
				}},
				Metadata: map[string]any{"dependent_root": eth2p0.Root{}},
			}, nil
		}

		// Construct the validator api component
		vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
		require.NoError(t, err)

		opts := &eth2api.ProposerDutiesOpts{Epoch: eth2p0.Epoch(epch)}

		resp, err := vapi.ProposerDutiesV2(ctx, opts)
		require.NoError(t, err)

		// The pubkey is swapped to the pubshare, the metadata passes through untouched.
		require.Len(t, resp.Data, 1)
		require.Equal(t, eth2Share, resp.Data[0].PubKey)
		require.Contains(t, resp.Metadata, "dependent_root")
	})

	t.Run("attester_duties", func(t *testing.T) {
		bmock.AttesterDutiesFunc = func(_ context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.AttesterDuty, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))
			require.Equal(t, []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)}, indices)

			return []*eth2v1.AttesterDuty{{
				PubKey:         eth2Pubkey,
				ValidatorIndex: vIdx,
			}}, nil
		}

		bmock.CachedAttesterDutiesFunc = func(_ context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) (eth2wrap.AttesterDutyWithMeta, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))
			require.Equal(t, []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)}, indices)

			return eth2wrap.AttesterDutyWithMeta{
				Duties: []*eth2v1.AttesterDuty{{
					PubKey:         eth2Pubkey,
					ValidatorIndex: vIdx,
				}},
				Metadata: nil,
			}, nil
		}

		// Construct the validator api component
		vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
		require.NoError(t, err)

		opts := &eth2api.AttesterDutiesOpts{
			Epoch:   eth2p0.Epoch(epch),
			Indices: []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)},
		}
		resp, err := vapi.AttesterDuties(ctx, opts)
		require.NoError(t, err)

		duties := resp.Data
		require.Len(t, duties, 1)
		require.Equal(t, duties[0].PubKey, eth2Share)
	})

	t.Run("ptc_duties", func(t *testing.T) {
		bmock.PTCDutiesFunc = func(_ context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.PTCDuty, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))
			require.Equal(t, []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)}, indices)

			return []*eth2v1.PTCDuty{{
				PubKey:         eth2Pubkey,
				ValidatorIndex: vIdx,
			}}, nil
		}

		// Construct the validator api component
		vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
		require.NoError(t, err)

		opts := &eth2api.PTCDutiesOpts{
			Epoch:   eth2p0.Epoch(epch),
			Indices: []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)},
		}
		resp, err := vapi.PTCDuties(ctx, opts)
		require.NoError(t, err)

		duties := resp.Data
		require.Len(t, duties, 1)
		require.Equal(t, duties[0].PubKey, eth2Share)
	})

	t.Run("sync_committee_duties", func(t *testing.T) {
		bmock.SyncCommitteeDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.SyncCommitteeDuty, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))
			require.Equal(t, []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)}, indices)

			return []*eth2v1.SyncCommitteeDuty{{
				PubKey:         eth2Pubkey,
				ValidatorIndex: vIdx,
			}}, nil
		}

		bmock.CachedSyncCommDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) (eth2wrap.SyncDutyWithMeta, error) {
			require.Equal(t, epoch, eth2p0.Epoch(epch))
			require.Equal(t, []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)}, indices)

			return eth2wrap.SyncDutyWithMeta{
				Duties: []*eth2v1.SyncCommitteeDuty{{
					PubKey:         eth2Pubkey,
					ValidatorIndex: vIdx,
				}},
				Metadata: nil,
			}, nil
		}

		// Construct the validator api component
		vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
		require.NoError(t, err)

		opts := &eth2api.SyncCommitteeDutiesOpts{
			Epoch:   eth2p0.Epoch(epch),
			Indices: []eth2p0.ValidatorIndex{eth2p0.ValidatorIndex(vIdx)},
		}
		eth2Resp, err := vapi.SyncCommitteeDuties(ctx, opts)
		require.NoError(t, err)

		duties := eth2Resp.Data
		require.Len(t, duties, 1)
		require.Equal(t, duties[0].PubKey, eth2Share)
	})
}

func TestComponent_AggregateBeaconCommitteeSelections(t *testing.T) {
	ctx := context.Background()

	const slot = 99

	valSet := beaconmock.ValidatorSetA
	eth2Cl, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(valSet))
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponentInsecure(t, eth2Cl, 0)
	require.NoError(t, err)

	selections := []*eth2v1.BeaconCommitteeSelection{
		{
			ValidatorIndex: valSet[1].Index,
			Slot:           slot,
			SelectionProof: testutil.RandomEth2Signature(),
		}, {
			ValidatorIndex: valSet[2].Index,
			Slot:           slot,
			SelectionProof: testutil.RandomEth2Signature(),
		},
	}

	vapi.RegisterAwaitAggSigDB(func(_ context.Context, duty core.Duty, pk core.PubKey, _ core.AwaitOpts) (core.SignedData, error) {
		require.Equal(t, core.NewPrepareAggregatorDuty(slot), duty)

		for _, val := range valSet {
			pkEth2, err := pk.ToETH2()
			require.NoError(t, err)

			if pkEth2 != val.Validator.PublicKey {
				continue
			}

			for _, selection := range selections {
				if selection.ValidatorIndex == val.Index {
					return core.NewBeaconCommitteeSelection(selection), nil
				}
			}
		}

		return nil, errors.New("unknown public key")
	})

	eth2Resp, err := vapi.BeaconCommitteeSelections(ctx, &eth2api.BeaconCommitteeSelectionsOpts{Selections: selections})
	require.NoError(t, err)

	actual := eth2Resp.Data

	// Sort by VIdx before comparing
	sort.Slice(actual, func(i, j int) bool {
		return actual[i].ValidatorIndex < actual[j].ValidatorIndex
	})
	require.Equal(t, selections, actual)
}

func TestComponent_SubmitAggregateAttestations(t *testing.T) {
	ctx := context.Background()

	const vIdx = 1

	agg := &eth2spec.VersionedSignedAggregateAndProof{
		Version: eth2spec.DataVersionDeneb,
		Deneb: &eth2p0.SignedAggregateAndProof{
			Message: &eth2p0.AggregateAndProof{
				AggregatorIndex: vIdx,
				Aggregate:       testutil.RandomPhase0Attestation(),
				SelectionProof:  testutil.RandomEth2Signature(),
			},
			Signature: testutil.RandomEth2Signature(),
		},
	}

	slot, err := agg.Slot()
	require.NoError(t, err)

	pubkey := beaconmock.ValidatorSetA[vIdx].Validator.PublicKey

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.NewAggregatorDuty(uint64(slot)), duty)

		pk, err := core.PubKeyFromBytes(pubkey[:])
		require.NoError(t, err)

		data, ok := set[pk]
		require.True(t, ok)
		require.Equal(t, core.NewPartialVersionedSignedAggregateAndProof(agg, 0), data)

		return nil
	})

	require.NoError(t, vapi.SubmitAggregateAttestations(ctx, &eth2api.SubmitAggregateAttestationsOpts{SignedAggregateAndProofs: []*eth2spec.VersionedSignedAggregateAndProof{agg}}))
}

func TestComponent_SubmitSyncCommitteeMessages(t *testing.T) {
	const vIdx = 1

	var (
		ctx    = context.Background()
		msg    = testutil.RandomSyncCommitteeMessage()
		pubkey = beaconmock.ValidatorSetA[vIdx].Validator.PublicKey
		count  = 0 // No of times the subscription function is called.
	)

	msg.ValidatorIndex = vIdx

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.NewSyncMessageDuty(uint64(msg.Slot)), duty)

		pk, err := core.PubKeyFromBytes(pubkey[:])
		require.NoError(t, err)

		data, ok := set[pk]
		require.True(t, ok)
		require.Equal(t, core.NewPartialSignedSyncMessage(msg, 0), data)

		count++

		return nil
	})

	require.NoError(t, vapi.SubmitSyncCommitteeMessages(ctx, []*altair.SyncCommitteeMessage{msg}))
	require.Equal(t, count, 1)
}

// TestComponent_SubmitSyncCommitteeMessagesExitedValidator verifies that sync committee
// messages are accepted for a validator that has exited but is still serving in the
// current sync committee period. Such a validator is absent from ActiveValidators but
// still present in CompleteValidators, and the beacon node keeps assigning it sync duties.
func TestComponent_SubmitSyncCommitteeMessagesExitedValidator(t *testing.T) {
	const vIdx = 1

	var (
		ctx    = context.Background()
		msg    = testutil.RandomSyncCommitteeMessage()
		pubkey = beaconmock.ValidatorSetA[vIdx].Validator.PublicKey
		count  = 0 // No of times the subscription function is called.
	)

	msg.ValidatorIndex = vIdx

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	// Model an exited-but-still-in-sync-committee validator: absent from the active set,
	// present in the complete set.
	exited := beaconmock.ValidatorSetA[vIdx]
	bmock.CachedValidatorsFunc = func(context.Context) (eth2wrap.ActiveValidators, eth2wrap.CompleteValidators, error) {
		return eth2wrap.ActiveValidators{}, eth2wrap.CompleteValidators{vIdx: exited}, nil
	}

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.NewSyncMessageDuty(uint64(msg.Slot)), duty)

		pk, err := core.PubKeyFromBytes(pubkey[:])
		require.NoError(t, err)

		data, ok := set[pk]
		require.True(t, ok)
		require.Equal(t, core.NewPartialSignedSyncMessage(msg, 0), data)

		count++

		return nil
	})

	require.NoError(t, vapi.SubmitSyncCommitteeMessages(ctx, []*altair.SyncCommitteeMessage{msg}))
	require.Equal(t, 1, count)
}

func TestComponent_SubmitProposerPreferences(t *testing.T) {
	const vIdx = 1

	var (
		ctx    = context.Background()
		pref   = testutil.RandomProposerPreferences()
		pubkey = beaconmock.ValidatorSetA[vIdx].Validator.PublicKey
		count  = 0 // No of times the subscription function is called.
	)

	pref.Message.ValidatorIndex = vIdx

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	// Preferences are only accepted for future slots within the proposer lookahead.
	currentSlot, err := validatorapi.SlotFromTimestamp(ctx, bmock, time.Now())
	require.NoError(t, err)

	pref.Message.ProposalSlot = currentSlot + 1

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.NewProposerPreferencesDuty(uint64(pref.Message.ProposalSlot)), duty)

		pk, err := core.PubKeyFromBytes(pubkey[:])
		require.NoError(t, err)

		data, ok := set[pk]
		require.True(t, ok)
		require.Equal(t, core.NewPartialSignedProposerPreferences(pref, 0), data)

		count++

		return nil
	})

	require.NoError(t, vapi.SubmitProposerPreferences(ctx, &eth2api.SubmitProposerPreferencesOpts{Preferences: []*gloas.SignedProposerPreferences{pref}}))
	require.Equal(t, count, 1)

	// Faulty entries are skipped with a warning, not forwarded and not failing the batch:
	// already-started slots, far-future slots, unknown validators and nil entries.
	pref.Message.ProposalSlot = currentSlot
	require.NoError(t, vapi.SubmitProposerPreferences(ctx, &eth2api.SubmitProposerPreferencesOpts{Preferences: []*gloas.SignedProposerPreferences{pref}}))

	pref.Message.ProposalSlot = currentSlot + 100_000
	require.NoError(t, vapi.SubmitProposerPreferences(ctx, &eth2api.SubmitProposerPreferencesOpts{Preferences: []*gloas.SignedProposerPreferences{pref}}))

	pref.Message.ProposalSlot = currentSlot + 1
	pref.Message.ValidatorIndex = 99_999
	require.NoError(t, vapi.SubmitProposerPreferences(ctx, &eth2api.SubmitProposerPreferencesOpts{Preferences: []*gloas.SignedProposerPreferences{pref}}))

	require.NoError(t, vapi.SubmitProposerPreferences(ctx, &eth2api.SubmitProposerPreferencesOpts{Preferences: []*gloas.SignedProposerPreferences{nil}}))

	require.Equal(t, count, 1) // Subscriber not called for any skipped entry.

	// Requests exceeding the spec list limit are rejected.
	_, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, bmock)
	require.NoError(t, err)

	tooMany := make([]*gloas.SignedProposerPreferences, 2*slotsPerEpoch+1)
	for i := range tooMany {
		tooMany[i] = testutil.RandomProposerPreferences()
	}

	require.ErrorContains(t, vapi.SubmitProposerPreferences(ctx, &eth2api.SubmitProposerPreferencesOpts{Preferences: tooMany}), "too many proposer preferences")
}

func TestComponent_SubmitSyncCommitteeContributions(t *testing.T) {
	const vIdx = 1

	var (
		count        = 0 // No of times the subscription function is called.
		ctx          = context.Background()
		contrib      = testutil.RandomSignedSyncContributionAndProof()
		pubkey       = beaconmock.ValidatorSetA[vIdx].Validator.PublicKey
		expectedDuty = core.NewSyncContributionDuty(uint64(contrib.Message.Contribution.Slot))
	)

	contrib.Message.AggregatorIndex = vIdx

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, expectedDuty, duty)

		pk, err := core.PubKeyFromBytes(pubkey[:])
		require.NoError(t, err)

		// Contributions are grouped by subcommittee, so the set is keyed by plain pubkey.
		data, ok := set[pk]
		require.True(t, ok)
		require.Equal(t, core.NewPartialSignedSyncContributionAndProof(contrib, 0), data)

		count++

		return nil
	})

	require.NoError(t, vapi.SubmitSyncCommitteeContributions(ctx, []*altair.SignedContributionAndProof{contrib}))
	require.Equal(t, count, 1)
}

// TestComponent_SubmitSyncCommitteeContributionsExitedValidator verifies that sync committee
// contributions are accepted for an aggregator that has exited but is still serving in the
// current sync committee period (present in CompleteValidators, absent from ActiveValidators).
func TestComponent_SubmitSyncCommitteeContributionsExitedValidator(t *testing.T) {
	const vIdx = 1

	var (
		count        = 0 // No of times the subscription function is called.
		ctx          = context.Background()
		contrib      = testutil.RandomSignedSyncContributionAndProof()
		pubkey       = beaconmock.ValidatorSetA[vIdx].Validator.PublicKey
		expectedDuty = core.NewSyncContributionDuty(uint64(contrib.Message.Contribution.Slot))
	)

	contrib.Message.AggregatorIndex = vIdx

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	exited := beaconmock.ValidatorSetA[vIdx]
	bmock.CachedValidatorsFunc = func(context.Context) (eth2wrap.ActiveValidators, eth2wrap.CompleteValidators, error) {
		return eth2wrap.ActiveValidators{}, eth2wrap.CompleteValidators{vIdx: exited}, nil
	}

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, expectedDuty, duty)

		pk, err := core.PubKeyFromBytes(pubkey[:])
		require.NoError(t, err)

		data, ok := set[pk]
		require.True(t, ok)
		require.Equal(t, core.NewPartialSignedSyncContributionAndProof(contrib, 0), data)

		count++

		return nil
	})

	require.NoError(t, vapi.SubmitSyncCommitteeContributions(ctx, []*altair.SignedContributionAndProof{contrib}))
	require.Equal(t, 1, count)
}

func TestComponent_SubmitSyncCommitteeContributionsVerify(t *testing.T) {
	const shareIdx = 1

	var (
		ctx        = context.Background()
		val        = testutil.RandomValidator(t)
		slot       = eth2p0.Slot(50)
		subcommIdx = uint64(1)
	)

	// Create keys (just use normal keys, not split tbls).
	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	val.Validator.PublicKey = eth2p0.BLSPubKey(pubkey)

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSet{val.Index: val}))
	require.NoError(t, err)

	// Create contribution and proof.
	contribAndProof := &altair.ContributionAndProof{
		AggregatorIndex: val.Index,
		Contribution:    testutil.RandomSyncCommitteeContribution(),
	}
	contribAndProof.Contribution.Slot = slot
	contribAndProof.Contribution.SubcommitteeIndex = subcommIdx
	contribAndProof.SelectionProof = syncCommSelectionProof(t, bmock, secret, slot, subcommIdx)

	signedContribAndProof := &altair.SignedContributionAndProof{
		Message:   contribAndProof,
		Signature: signContributionAndProof(t, bmock, secret, contribAndProof),
	}

	// Construct validatorapi component.
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	done := make(chan struct{})
	// Collect submitted partial signature.
	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Len(t, set, 1)
		_, ok := set[core.PubKeyFrom48Bytes(val.Validator.PublicKey)]
		require.True(t, ok)
		close(done)

		return nil
	})

	err = vapi.SubmitSyncCommitteeContributions(ctx, []*altair.SignedContributionAndProof{signedContribAndProof})
	require.NoError(t, err)
	<-done
}

func TestComponent_ValidatorCache(t *testing.T) {
	baseValSet := testutil.RandomValidatorSet(t, 10)

	var (
		allPubSharesByKey = make(map[core.PubKey]map[int]tbls.PublicKey)
		keyByPubshare     = make(map[tbls.PublicKey]core.PubKey)
		valByPubkey       = make(map[eth2p0.BLSPubKey]*eth2v1.Validator)

		complete  = make(eth2wrap.CompleteValidators)
		pubshares []eth2p0.BLSPubKey
		singleVal eth2v1.Validator
	)

	for idx, val := range baseValSet {
		complete[idx] = val
		valByPubkey[val.Validator.PublicKey] = val
	}

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(baseValSet))
	require.NoError(t, err)

	bmock.CachedValidatorsFunc = func(ctx context.Context) (eth2wrap.ActiveValidators, eth2wrap.CompleteValidators, error) {
		cc := make(eth2wrap.CompleteValidators)
		maps.Copy(cc, complete)

		return nil, cc, nil
	}

	var valEndpointInvocations int

	var valEndpointState string

	bmock.ValidatorsFunc = func(ctx context.Context, opts *eth2api.ValidatorsOpts) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
		valEndpointInvocations += len(opts.PubKeys) + len(opts.Indices)
		valEndpointState = opts.State

		ret := make(map[eth2p0.ValidatorIndex]*eth2v1.Validator)

		for _, pk := range opts.PubKeys {
			if val, ok := valByPubkey[pk]; ok {
				ret[val.Index] = val
			}
		}

		return ret, nil
	}

	i := 4
	for _, val := range baseValSet {
		i--

		pubshare, err := tblsconv.PubkeyFromCore(testutil.RandomCorePubKey(t))
		require.NoError(t, err)

		pubshares = append(pubshares, eth2p0.BLSPubKey(pubshare))

		corePubkey := core.PubKeyFrom48Bytes(val.Validator.PublicKey)
		allPubSharesByKey[corePubkey] = make(map[int]tbls.PublicKey)
		allPubSharesByKey[core.PubKeyFrom48Bytes(val.Validator.PublicKey)][1] = pubshare
		keyByPubshare[pubshare] = corePubkey

		if i == 0 {
			singleVal = *val
			break
		}
	}

	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, 1, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	// request validators that are completely cached
	ret, err := vapi.Validators(context.Background(), &eth2api.ValidatorsOpts{
		State:   "head",
		PubKeys: pubshares,
	})
	require.NoError(t, err)
	require.Equal(t, 0, valEndpointInvocations)
	require.Len(t, ret.Data, len(pubshares))

	// request validators that are not cached at all by removing singleVal from the cache
	delete(complete, singleVal.Index)

	share := allPubSharesByKey[core.PubKeyFrom48Bytes(singleVal.Validator.PublicKey)][1]

	ret, err = vapi.Validators(context.Background(), &eth2api.ValidatorsOpts{
		State:   "head",
		PubKeys: []eth2p0.BLSPubKey{eth2p0.BLSPubKey(share)},
	})
	require.NoError(t, err)
	require.Equal(t, 1, valEndpointInvocations)
	require.Len(t, ret.Data, 1)

	// request half-half validators
	ret, err = vapi.Validators(context.Background(), &eth2api.ValidatorsOpts{
		State:   "head",
		PubKeys: pubshares,
	})
	require.NoError(t, err)
	require.Equal(t, 2, valEndpointInvocations)
	require.Len(t, ret.Data, len(pubshares))

	// request validators of a state other than head, which the cache doesn't serve
	for _, state := range []string{"finalized", "justified", "322", "0x0000000000000000000000000000000000000000000000000000000000000000"} {
		valEndpointInvocations = 0

		ret, err = vapi.Validators(context.Background(), &eth2api.ValidatorsOpts{
			State:   state,
			PubKeys: pubshares,
		})
		require.NoError(t, err)
		require.Equal(t, len(pubshares), valEndpointInvocations)
		require.Equal(t, state, valEndpointState)
		require.Len(t, ret.Data, len(pubshares))
	}

	// request validators of a state other than head by index
	valEndpointInvocations = 0

	_, err = vapi.Validators(context.Background(), &eth2api.ValidatorsOpts{
		State:   "finalized",
		Indices: []eth2p0.ValidatorIndex{singleVal.Index},
	})
	require.NoError(t, err)
	require.Equal(t, 1, valEndpointInvocations)
	require.Equal(t, "finalized", valEndpointState)
}

func TestComponent_GetAllValidators(t *testing.T) {
	const (
		totalVals      = 10
		numClusterVals = 4
		shareIdx       = 1
	)

	validatorSet := testutil.RandomValidatorSet(t, totalVals)

	// Pick numClusterVals from validator set.
	var (
		clusterVals       []*eth2v1.Validator
		allPubSharesByKey = make(map[core.PubKey]map[int]tbls.PublicKey)
		keyByPubshare     = make(map[tbls.PublicKey]core.PubKey)
	)

	i := numClusterVals
	for _, val := range validatorSet {
		i--

		clusterVals = append(clusterVals, val)
		pubshare, err := tblsconv.PubkeyFromCore(testutil.RandomCorePubKey(t))
		require.NoError(t, err)

		corePubkey := core.PubKeyFrom48Bytes(val.Validator.PublicKey)
		allPubSharesByKey[corePubkey] = make(map[int]tbls.PublicKey)
		allPubSharesByKey[core.PubKeyFrom48Bytes(val.Validator.PublicKey)][shareIdx] = pubshare
		keyByPubshare[pubshare] = corePubkey

		if i == 0 {
			break
		}
	}

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(validatorSet))
	require.NoError(t, err)

	// Construct validatorapi component.
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	opts := &eth2api.ValidatorsOpts{
		State: "head",
	}
	resp, err := vapi.Validators(context.Background(), opts)
	require.NoError(t, err)

	vals := resp.Data
	require.Len(t, vals, totalVals)

	for _, val := range clusterVals {
		pubshare, err := tblsconv.PubkeyFromBytes(vals[val.Index].Validator.PublicKey[:])
		require.NoError(t, err)

		eth2Pubkey, err := keyByPubshare[pubshare].ToETH2()
		require.NoError(t, err)
		require.Equal(t, validatorSet[val.Index].Validator.PublicKey, eth2Pubkey)
	}
}

func TestComponent_GetClusterValidatorsWithError(t *testing.T) {
	const (
		numClusterVals = 4
		shareIdx       = 1
	)

	validatorSet := testutil.RandomValidatorSet(t, numClusterVals)

	var indices []eth2p0.ValidatorIndex
	for vidx := range validatorSet {
		indices = append(indices, vidx)
	}

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(validatorSet))
	require.NoError(t, err)

	// Construct validatorapi component.
	vapi, err := validatorapi.NewComponent(bmock, make(map[core.PubKey]map[int]tbls.PublicKey), shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	opts := &eth2api.ValidatorsOpts{
		State:   "head",
		Indices: indices,
	}
	_, err = vapi.Validators(context.Background(), opts)
	require.ErrorContains(t, err, "pubshare not found")
}

func TestComponent_AggregateSyncCommitteeSelectionsVerify(t *testing.T) {
	const (
		slot     = 0
		shareIdx = 1
		vIdxA    = 1
		vIdxB    = 2
	)

	var (
		ctx    = context.Background()
		valSet = beaconmock.ValidatorSetA
	)

	// Sync committee selection 1.
	secret1, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey1, err := tbls.SecretToPublicKey(secret1)
	require.NoError(t, err)

	pk1, err := core.PubKeyFromBytes(pubkey1[:])
	require.NoError(t, err)

	valSet[vIdxA].Validator.PublicKey = eth2p0.BLSPubKey(pubkey1)

	selection1 := testutil.RandomSyncCommitteeSelection()
	selection1.ValidatorIndex = valSet[1].Index
	selection1.Slot = slot

	// Sync committee selection 2.
	secret2, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey2, err := tbls.SecretToPublicKey(secret2)
	require.NoError(t, err)

	pk2, err := core.PubKeyFromBytes(pubkey2[:])
	require.NoError(t, err)

	valSet[vIdxB].Validator.PublicKey = eth2p0.BLSPubKey(pubkey2)

	selection2 := testutil.RandomSyncCommitteeSelection()
	selection2.ValidatorIndex = valSet[2].Index
	selection2.Slot = slot

	// Construct beaconmock.
	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(valSet))
	require.NoError(t, err)

	selection1.SelectionProof = syncCommSelectionProof(t, bmock, secret1, slot, selection1.SubcommitteeIndex)
	selection2.SelectionProof = syncCommSelectionProof(t, bmock, secret2, slot, selection2.SubcommitteeIndex)

	selections := []*eth2v1.SyncCommitteeSelection{selection1, selection2}

	// Populate all pubshares map.
	corePubKey1, err := core.PubKeyFromBytes(pubkey1[:])
	require.NoError(t, err)
	corePubKey2, err := core.PubKeyFromBytes(pubkey2[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{
		corePubKey1: {shareIdx: pubkey1},
		corePubKey2: {shareIdx: pubkey2},
	}

	// Construct the validator api component.
	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	vapi.RegisterAwaitAggSigDB(func(ctx context.Context, duty core.Duty, pubkey core.PubKey, awaitOpts core.AwaitOpts) (core.SignedData, error) {
		require.Equal(t, core.NewPrepareSyncContributionDuty(slot), duty)

		for _, val := range valSet {
			pkEth2, err := pubkey.ToETH2()
			require.NoError(t, err)

			if pkEth2 != val.Validator.PublicKey {
				continue
			}

			for _, selection := range selections {
				if selection.ValidatorIndex == val.Index {
					require.Equal(t, eth2p0.Slot(slot), selection.Slot)
					require.EqualValues(t, selection.SubcommitteeIndex, awaitOpts.SubcommIdx)

					return core.NewSyncCommitteeSelection(selection), nil
				}
			}
		}

		return nil, errors.New("unknown public key")
	})

	// A validator's selections are grouped by subcommittee, so subscribers are
	// called once per subcommittee. Accumulate across calls and assert the union.
	merged := core.ParSignedDataSet{}

	vapi.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, duty, core.NewPrepareSyncContributionDuty(slot))

		maps.Copy(merged, set)

		return nil
	})

	eth2Resp, err := vapi.SyncCommitteeSelections(ctx, &eth2api.SyncCommitteeSelectionsOpts{Selections: selections})
	require.NoError(t, err)

	expect := core.ParSignedDataSet{
		pk1: core.NewPartialSignedSyncCommitteeSelection(selection1, shareIdx),
		pk2: core.NewPartialSignedSyncCommitteeSelection(selection2, shareIdx),
	}
	require.Equal(t, expect, merged)

	// Response must preserve request order (prysm matches by index).
	require.Equal(t, selections, eth2Resp.Data)
}

// TestComponent_SyncCommitteeSelectionsExitedValidator verifies that sync committee
// selections are accepted for an aggregator that has exited but is still serving in the
// current sync committee period (present in CompleteValidators, absent from ActiveValidators).
func TestComponent_SyncCommitteeSelectionsExitedValidator(t *testing.T) {
	const (
		slot = 0
		vIdx = 1
	)

	ctx := context.Background()

	sel := testutil.RandomSyncCommitteeSelection()
	sel.ValidatorIndex = vIdx
	sel.Slot = slot
	sel.SubcommitteeIndex = 0
	selections := []*eth2v1.SyncCommitteeSelection{sel}

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	exited := beaconmock.ValidatorSetA[vIdx]
	bmock.CachedValidatorsFunc = func(context.Context) (eth2wrap.ActiveValidators, eth2wrap.CompleteValidators, error) {
		return eth2wrap.ActiveValidators{}, eth2wrap.CompleteValidators{vIdx: exited}, nil
	}

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.RegisterAwaitAggSigDB(func(context.Context, core.Duty, core.PubKey, core.AwaitOpts) (core.SignedData, error) {
		return core.NewSyncCommitteeSelection(sel), nil
	})

	count := 0

	vapi.Subscribe(func(_ context.Context, duty core.Duty, _ core.ParSignedDataSet) error {
		require.Equal(t, core.NewPrepareSyncContributionDuty(slot), duty)

		count++

		return nil
	})

	_, err = vapi.SyncCommitteeSelections(ctx, &eth2api.SyncCommitteeSelectionsOpts{Selections: selections})
	require.NoError(t, err)
	require.Equal(t, 1, count)
}

// TestComponent_SyncCommitteeSelectionsMultiSubcommittee exercises the bug scenario:
// a single validator submitting selections for two different sync subcommittees in
// the same slot. Both must survive rather than colliding on (slot, pubkey).
func TestComponent_SyncCommitteeSelectionsMultiSubcommittee(t *testing.T) {
	const (
		slot     = 0
		shareIdx = 1
		vIdx     = 1
		subcommA = 0
		subcommB = 1
	)

	ctx := context.Background()
	valSet := beaconmock.ValidatorSetA

	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	pk, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	valSet[vIdx].Validator.PublicKey = eth2p0.BLSPubKey(pubkey)

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(valSet))
	require.NoError(t, err)

	// Two selections for the SAME validator in two different subcommittees.
	newSelection := func(subcommIdx uint64) *eth2v1.SyncCommitteeSelection {
		sel := testutil.RandomSyncCommitteeSelection()
		sel.ValidatorIndex = valSet[vIdx].Index
		sel.Slot = slot
		sel.SubcommitteeIndex = subcommIdx
		sel.SelectionProof = syncCommSelectionProof(t, bmock, secret, slot, subcommIdx)

		return sel
	}
	selections := []*eth2v1.SyncCommitteeSelection{newSelection(subcommA), newSelection(subcommB)}

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{pk: {shareIdx: pubkey}}

	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	vapi.RegisterAwaitAggSigDB(func(_ context.Context, duty core.Duty, gotPk core.PubKey, awaitOpts core.AwaitOpts) (core.SignedData, error) {
		require.Equal(t, core.NewPrepareSyncContributionDuty(slot), duty)
		require.Equal(t, pk, gotPk)

		for _, sel := range selections {
			if sel.SubcommitteeIndex == uint64(awaitOpts.SubcommIdx) {
				return core.NewSyncCommitteeSelection(sel), nil
			}
		}

		return nil, errors.New("selection not found")
	})

	// Selections are grouped by subcommittee, so subscribers are called once per
	// subcommittee. Collect all stored entries and assert both survived.
	stored := make(map[uint64]core.ParSignedData)

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.NewPrepareSyncContributionDuty(slot), duty)
		require.Len(t, set, 1) // A single validator, keyed by plain pubkey per subcommittee group.

		data, ok := set[pk]
		require.True(t, ok)

		sel, ok := data.SignedData.(core.SyncCommitteeSelection)
		require.True(t, ok)

		stored[sel.SubcommitteeIndex] = data

		return nil
	})

	eth2Resp, err := vapi.SyncCommitteeSelections(ctx, &eth2api.SyncCommitteeSelectionsOpts{Selections: selections})
	require.NoError(t, err)

	// Pre-fix these collided into a single entry; both must now be present.
	require.Len(t, stored, 2)
	require.Contains(t, stored, uint64(subcommA))
	require.Contains(t, stored, uint64(subcommB))

	// Response must preserve request order (prysm matches by index).
	require.Equal(t, selections, eth2Resp.Data)
}

// TestComponent_SyncCommitteeSelectionsResponseOrder verifies that the response
// preserves request order. Prysm matches response[i] to request[i] by index;
// Go map iteration randomises order, so the response must be built from the
// request slice, not from the internal map.
func TestComponent_SyncCommitteeSelectionsResponseOrder(t *testing.T) {
	const (
		slot     = 0
		shareIdx = 1
		vIdx     = 1
	)

	ctx := context.Background()

	valSet, err := beaconmock.ValidatorSetA.Clone()
	require.NoError(t, err)

	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	pk, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	valSet[vIdx].Validator.PublicKey = eth2p0.BLSPubKey(pubkey)

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(valSet))
	require.NoError(t, err)

	newSelection := func(subcommIdx uint64) *eth2v1.SyncCommitteeSelection {
		sel := testutil.RandomSyncCommitteeSelection()
		sel.ValidatorIndex = valSet[vIdx].Index
		sel.Slot = slot
		sel.SubcommitteeIndex = subcommIdx
		sel.SelectionProof = syncCommSelectionProof(t, bmock, secret, slot, subcommIdx)

		return sel
	}

	// Send subcommittees in REVERSE order (3,2,1,0) — any iteration over a
	// map keyed by ascending subcommittee index would produce 0,1,2,3.
	selections := []*eth2v1.SyncCommitteeSelection{
		newSelection(3), newSelection(2), newSelection(1), newSelection(0),
	}

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{pk: {shareIdx: pubkey}}

	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	vapi.RegisterAwaitAggSigDB(func(_ context.Context, duty core.Duty, gotPk core.PubKey, awaitOpts core.AwaitOpts) (core.SignedData, error) {
		for _, sel := range selections {
			if sel.SubcommitteeIndex == uint64(awaitOpts.SubcommIdx) {
				return core.NewSyncCommitteeSelection(sel), nil
			}
		}

		return nil, errors.New("selection not found")
	})

	vapi.Subscribe(func(context.Context, core.Duty, core.ParSignedDataSet) error {
		return nil
	})

	eth2Resp, err := vapi.SyncCommitteeSelections(ctx, &eth2api.SyncCommitteeSelectionsOpts{Selections: selections})
	require.NoError(t, err)

	for i, got := range eth2Resp.Data {
		require.Equal(t, selections[i].SubcommitteeIndex, got.SubcommitteeIndex,
			"response[%d]: expected subcommittee %d, got %d", i, selections[i].SubcommitteeIndex, got.SubcommitteeIndex)
	}
}

// syncCommSelectionProof returns the selection_proof corresponding to the provided altair.ContributionAndProof.
// Refer get_sync_committee_selection_proof from https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#aggregation-selection.
func syncCommSelectionProof(t *testing.T, eth2Cl eth2wrap.Client, secret tbls.PrivateKey, slot eth2p0.Slot, subcommIdx uint64) eth2p0.BLSSignature {
	t.Helper()

	epoch, err := eth2util.EpochFromSlot(context.Background(), eth2Cl, slot)
	require.NoError(t, err)

	data := altair.SyncAggregatorSelectionData{
		Slot:              slot,
		SubcommitteeIndex: subcommIdx,
	}

	sigRoot, err := data.HashTreeRoot()
	require.NoError(t, err)

	return sign(t, eth2Cl, secret, signing.DomainSyncCommitteeSelectionProof, epoch, sigRoot)
}

// signContributionAndProof signs the provided altair.SignedContributionAndProof and returns the signature.
// Refer get_contribution_and_proof_signature from https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#broadcast-sync-committee-contribution
func signContributionAndProof(t *testing.T, eth2Cl eth2wrap.Client, secret tbls.PrivateKey, contrib *altair.ContributionAndProof) eth2p0.BLSSignature {
	t.Helper()

	epoch, err := eth2util.EpochFromSlot(context.Background(), eth2Cl, contrib.Contribution.Slot)
	require.NoError(t, err)

	sigRoot, err := contrib.HashTreeRoot()
	require.NoError(t, err)

	return sign(t, eth2Cl, secret, signing.DomainContributionAndProof, epoch, sigRoot)
}

func sign(t *testing.T, eth2Cl eth2wrap.Client, secret tbls.PrivateKey, domain signing.DomainName, epoch eth2p0.Epoch, dataRoot eth2p0.Root) eth2p0.BLSSignature {
	t.Helper()

	ctx := context.Background()

	signingRoot, err := signing.GetDataRoot(ctx, eth2Cl, domain, epoch, dataRoot)
	require.NoError(t, err)

	sig, err := tbls.Sign(secret, signingRoot[:])
	require.NoError(t, err)

	return eth2p0.BLSSignature(sig)
}

func TestSlotFromTimestamp(t *testing.T) {
	tests := []struct {
		name      string
		network   string
		timestamp time.Time
		genesis   time.Time
		want      eth2p0.Slot
		wantErr   bool
	}{
		{
			name:      "goerli_slot0",
			want:      0,
			network:   "goerli",
			timestamp: time.Unix(1616508000, 0).UTC(),
			wantErr:   false,
		},
		{
			name:      "goerli_slot1",
			want:      1,
			network:   "goerli",
			timestamp: time.Unix(1616508000, 0).UTC().Add(time.Second * 12),
			wantErr:   false,
		},
		{
			name:      "sepolia_slot0",
			want:      0,
			network:   "sepolia",
			timestamp: time.Unix(1655733600, 0).UTC(),
			wantErr:   false,
		},
		{
			name:      "sepolia_slot1",
			want:      1,
			network:   "sepolia",
			timestamp: time.Unix(1655733600, 0).UTC().Add(time.Second * 12),
			wantErr:   false,
		},
		{
			name:      "gnosis_slot0",
			want:      0,
			network:   "gnosis",
			timestamp: time.Unix(1638993340, 0).UTC(),
			wantErr:   false,
		},
		{
			name:      "gnosis_slot1",
			want:      1,
			network:   "gnosis",
			timestamp: time.Unix(1638993340, 0).UTC().Add(time.Second * 12),
			wantErr:   false,
		},
		{
			name:      "mainnet_slot0",
			want:      0,
			network:   "mainnet",
			timestamp: time.Unix(1606824023, 0).UTC(),
			wantErr:   false,
		},
		{
			name:      "mainnet_slot1",
			want:      1,
			network:   "mainnet",
			timestamp: time.Unix(1606824023, 0).UTC().Add(time.Second * 12),
			wantErr:   false,
		},
		{
			name:      "timestamp before genesis",
			want:      0,
			network:   "mainnet",
			timestamp: time.Unix(1606824023, 0).UTC().Add(time.Second * -12),
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			genesis, err := eth2util.NetworkToGenesisTime(tt.network)
			require.NoError(t, err)

			ctx := context.Background()
			eth2Cl, err := beaconmock.New(t.Context(), beaconmock.WithGenesisTime(genesis))
			require.NoError(t, err)

			got, err := validatorapi.SlotFromTimestamp(ctx, eth2Cl, tt.timestamp)
			if tt.wantErr {
				require.Error(t, err)
				require.Equal(t, 0, got)

				return
			}

			require.NoError(t, err)
			require.GreaterOrEqual(t, got, tt.want)
		})
	}
}

func TestComponent_PayloadAttestationData(t *testing.T) {
	ctx := context.Background()

	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	expected := testutil.RandomVersionedPayloadAttestationData()
	expected.Gloas.Slot = 42

	vapi.RegisterAwaitPayloadAttestationData(func(_ context.Context, slot uint64) (*eth2spec.VersionedPayloadAttestationData, bool, error) {
		require.Equal(t, uint64(42), slot)

		return expected, true, nil
	})

	resp, err := vapi.PayloadAttestationData(ctx, &eth2api.PayloadAttestationDataOpts{Slot: 42})
	require.NoError(t, err)
	require.Equal(t, eth2spec.DataVersionGloas, resp.Data.Version)
	require.Equal(t, expected, resp.Data)
}

// TestComponent_PayloadAttestationDataNoBlock asserts that an agreed no-block outcome is
// reported with the eth2 client sentinel error, which the router maps to 204 No Content.
func TestComponent_PayloadAttestationDataNoBlock(t *testing.T) {
	bmock, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.RegisterAwaitPayloadAttestationData(func(context.Context, uint64) (*eth2spec.VersionedPayloadAttestationData, bool, error) {
		return nil, false, nil
	})

	_, err = vapi.PayloadAttestationData(t.Context(), &eth2api.PayloadAttestationDataOpts{Slot: 42})
	require.ErrorIs(t, err, eth2client.ErrNoPayloadAttestationData)
}

func TestComponent_SubmitPayloadAttestationMessages(t *testing.T) {
	const vIdx = 1

	var (
		ctx    = context.Background()
		msg    = testutil.RandomPayloadAttestationMessage()
		pubkey = beaconmock.ValidatorSetA[vIdx].Validator.PublicKey
		count  = 0 // No of times the subscription function is called.
	)

	msg.ValidatorIndex = vIdx

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponentInsecure(t, bmock, 0)
	require.NoError(t, err)

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.NewPayloadAttestationDuty(uint64(msg.Data.Slot)), duty)

		pk, err := core.PubKeyFromBytes(pubkey[:])
		require.NoError(t, err)

		data, ok := set[pk]
		require.True(t, ok)

		expected, err := core.NewPartialVersionedPayloadAttestationMessage(
			&eth2spec.VersionedPayloadAttestationMessage{Version: eth2spec.DataVersionGloas, Gloas: msg}, 0)
		require.NoError(t, err)
		require.Equal(t, expected, data)

		count++

		return nil
	})

	require.NoError(t, vapi.SubmitPayloadAttestationMessages(ctx, &eth2api.SubmitPayloadAttestationMessagesOpts{
		Messages: []*eth2spec.VersionedPayloadAttestationMessage{{Version: eth2spec.DataVersionGloas, Gloas: msg}},
	}))
	require.Equal(t, 1, count)
}

func TestComponent_EPBSProposal(t *testing.T) {
	ctx := context.Background()

	var logBuf zaptest.Buffer
	log.InitLogfmtForT(t, &logBuf)

	eth2Cl, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	const (
		slot = 123
		vIdx = 1
	)

	component, err := validatorapi.NewComponentInsecure(t, eth2Cl, vIdx)
	require.NoError(t, err)

	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pk, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	sig, err := tbls.Sign(secret, []byte("randao reveal"))
	require.NoError(t, err)

	randao := eth2p0.BLSSignature(sig)
	pubkey, err := core.PubKeyFromBytes(pk[:])
	require.NoError(t, err)

	component.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{pubkey: nil}, nil
	})

	// Consensus agrees on the bare self-built block, committing to its contents.
	contents := testutil.RandomGloasBlockContents()
	contents.Block.Slot = slot

	blockRoot, err := contents.Block.HashTreeRoot()
	require.NoError(t, err)

	agreed := &eth2api.VersionedEPBSProposal{
		Version: eth2spec.DataVersionGloas,
		Gloas:   contents.Block,
	}

	registerAwaitEPBSProposal(component, func(ctx context.Context, slot uint64) (*eth2api.VersionedEPBSProposal, error) {
		return agreed, nil
	})

	var awaited int

	component.RegisterAwaitPayloadContents(func(_ context.Context, s uint64, root eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
		require.EqualValues(t, slot, s)
		require.Equal(t, eth2p0.Root(blockRoot), root)

		awaited++

		return &eth2api.VersionedEPBSProposal{
			Version:                  eth2spec.DataVersionGloas,
			ExecutionPayloadIncluded: true,
			GloasContents:            contents,
		}, nil
	})

	propose := func(includePayload *bool) *eth2api.VersionedEPBSProposal {
		resp, err := component.EPBSProposal(ctx, &eth2api.EPBSProposalOpts{
			Slot:           slot,
			RandaoReveal:   randao,
			IncludePayload: includePayload,
		})
		require.NoError(t, err)

		return resp.Data
	}

	// A stateful request, the form validator clients use by default, is served the agreed block
	// at once, the VC then retrieves the envelope separately.
	stateful := false

	for _, includePayload := range []*bool{nil, &stateful} {
		proposal := propose(includePayload)
		require.False(t, proposal.ExecutionPayloadIncluded)
		require.Equal(t, contents.Block, proposal.Gloas)
	}

	require.Zero(t, awaited)
	require.NotContains(t, logBuf.String(), "stateless")

	// A stateless request waits for the shared contents and is served the full proposal, with a
	// warning since it delays the proposal.
	stateless := true

	proposal := propose(&stateless)
	require.True(t, proposal.ExecutionPayloadIncluded)
	require.Equal(t, contents, proposal.GloasContents)
	require.Equal(t, 1, awaited)
	require.Contains(t, logBuf.String(), "stateless")

	// Contents not shared in time are not waited for: the stateful form is served instead, the VC
	// retrieving the envelope once shared.
	component.RegisterAwaitPayloadContents(func(ctx context.Context, _ uint64, _ eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})

	proposal = propose(&stateless)
	require.False(t, proposal.ExecutionPayloadIncluded)
	require.Equal(t, contents.Block, proposal.Gloas)
	require.Contains(t, logBuf.String(), "serving the stateful form")

	// Also if the request itself ends first.
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()

	resp, err := component.EPBSProposal(requestCtx, &eth2api.EPBSProposalOpts{
		Slot:           slot,
		RandaoReveal:   randao,
		IncludePayload: &stateless,
	})
	require.NoError(t, err)
	require.False(t, resp.Data.ExecutionPayloadIncluded)
	require.Equal(t, contents.Block, resp.Data.Gloas)

	// An external builder bid has no contents to wait for, its block is served as is.
	bidBlock := testutil.RandomGloasBeaconBlock()
	bidBlock.Slot = slot
	agreed = &eth2api.VersionedEPBSProposal{
		Version: eth2spec.DataVersionGloas,
		Gloas:   bidBlock,
	}

	// The bid is known from the agreed block, so the contents aren't awaited: no timeout, no warning.
	warnings := strings.Count(logBuf.String(), "serving the stateful form")

	proposal = propose(&stateless)
	require.False(t, proposal.ExecutionPayloadIncluded)
	require.Equal(t, bidBlock, proposal.Gloas)
	require.Equal(t, warnings, strings.Count(logBuf.String(), "serving the stateful form"))
}

func TestComponent_SubmitProposalGloas(t *testing.T) {
	ctx := context.Background()
	eth2Cl, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	const (
		slot = 123
		vIdx = 1
	)

	component, err := validatorapi.NewComponentInsecure(t, eth2Cl, vIdx)
	require.NoError(t, err)

	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pk, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	pubkey, err := core.PubKeyFromBytes(pk[:])
	require.NoError(t, err)

	block := testutil.RandomGloasBeaconBlock()
	block.Slot = slot
	block.ProposerIndex = vIdx

	proposal, err := core.NewVersionedEPBSProposal(&eth2api.VersionedEPBSProposal{
		Version: eth2spec.DataVersionGloas,
		Gloas:   block,
	})
	require.NoError(t, err)

	signed := &eth2api.VersionedSignedProposal{
		Version: eth2spec.DataVersionGloas,
		Gloas: &gloas.SignedBeaconBlock{
			Message:   block,
			Signature: testutil.RandomEth2Signature(),
		},
	}

	component.RegisterGetDutyDefinition(func(ctx context.Context, duty core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{pubkey: nil}, nil
	})

	registerAwaitEPBSProposal(component, func(ctx context.Context, slot uint64) (*eth2api.VersionedEPBSProposal, error) {
		return proposal.EPBS, nil
	})

	var subCalled bool

	component.Subscribe(func(ctx context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		require.Equal(t, core.NewProposerDuty(slot), duty)

		data, ok := set[pubkey].SignedData.(core.VersionedSignedProposal)
		require.True(t, ok)
		require.Equal(t, eth2spec.DataVersionGloas, data.Version)

		subCalled = true

		return nil
	})

	require.NoError(t, component.SubmitProposal(ctx, &eth2api.SubmitProposalOpts{Proposal: signed}))
	require.True(t, subCalled)

	// A VC proposal not matching the dutydb one is rejected.
	otherBlock := testutil.RandomGloasBeaconBlock()
	otherBlock.Slot = slot
	otherBlock.ProposerIndex = vIdx

	err = component.SubmitProposal(ctx, &eth2api.SubmitProposalOpts{Proposal: &eth2api.VersionedSignedProposal{
		Version: eth2spec.DataVersionGloas,
		Gloas: &gloas.SignedBeaconBlock{
			Message:   otherBlock,
			Signature: testutil.RandomEth2Signature(),
		},
	}})
	require.ErrorContains(t, err, "different hash tree root")
}

// registerAwaitProposal registers the pre-gloas proposals the function returns as the agreed
// proposals, in the versioned form the DutyDB serves them in.
func registerAwaitProposal(c *validatorapi.Component, fn func(ctx context.Context, slot uint64) (*eth2api.VersionedProposal, error)) {
	c.RegisterAwaitVersionedProposal(func(ctx context.Context, slot uint64) (core.VersionedProposal, error) {
		proposal, err := fn(ctx, slot)
		if err != nil {
			return core.VersionedProposal{}, err
		}

		return core.VersionedProposal{VersionedProposal: *proposal}, nil
	})
}

// TestComponent_EPBSProposalValues tests the execution and consensus values a gloas proposal is
// served with: those agreed with it, as they are.
func TestComponent_EPBSProposalValues(t *testing.T) {
	const slot = 123

	bidWei, ok := new(big.Int).SetString("170090526000000000", 10)
	require.True(t, ok)

	tests := []struct {
		name          string
		builderIndex  gloas.BuilderIndex
		bidValue      eth2p0.Gwei
		agreedExec    *big.Int
		agreedCons    *big.Int
		stateless     bool
		wantExecution *big.Int
		wantConsensus *big.Int
	}{
		{
			name:          "builder bid, agreed values",
			builderIndex:  7,
			bidValue:      170_090_526,
			agreedExec:    new(big.Int).Add(bidWei, big.NewInt(1)),
			agreedCons:    big.NewInt(42),
			wantExecution: new(big.Int).Add(bidWei, big.NewInt(1)),
			wantConsensus: big.NewInt(42),
		},
		{
			name:          "builder bid, unknown execution value",
			builderIndex:  7,
			bidValue:      170_090_526,
			agreedCons:    big.NewInt(42),
			wantConsensus: big.NewInt(42),
		},
		{
			name:          "self-built, agreed values",
			builderIndex:  core.BuilderIndexSelfBuild,
			agreedExec:    big.NewInt(1234),
			agreedCons:    big.NewInt(42),
			wantExecution: big.NewInt(1234),
			wantConsensus: big.NewInt(42),
		},
		{
			name:         "self-built, unknown values",
			builderIndex: core.BuilderIndexSelfBuild,
		},
		{
			name:          "stateless, agreed values",
			builderIndex:  core.BuilderIndexSelfBuild,
			agreedExec:    big.NewInt(1234),
			agreedCons:    big.NewInt(42),
			stateless:     true,
			wantExecution: big.NewInt(1234),
			wantConsensus: big.NewInt(42),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			eth2Cl, err := beaconmock.New(t.Context())
			require.NoError(t, err)

			component, err := validatorapi.NewComponentInsecure(t, eth2Cl, 1)
			require.NoError(t, err)

			secret, err := tbls.GenerateSecretKey()
			require.NoError(t, err)

			pk, err := tbls.SecretToPublicKey(secret)
			require.NoError(t, err)

			sig, err := tbls.Sign(secret, []byte("randao reveal"))
			require.NoError(t, err)

			pubkey, err := core.PubKeyFromBytes(pk[:])
			require.NoError(t, err)

			component.RegisterGetDutyDefinition(func(context.Context, core.Duty) (core.DutyDefinitionSet, error) {
				return core.DutyDefinitionSet{pubkey: nil}, nil
			})

			contents := testutil.RandomGloasBlockContents()
			contents.Block.Slot = slot
			contents.Block.Body.SignedExecutionPayloadBid.Message.BuilderIndex = test.builderIndex
			contents.Block.Body.SignedExecutionPayloadBid.Message.Value = test.bidValue

			agreed := &eth2api.VersionedEPBSProposal{
				Version:        eth2spec.DataVersionGloas,
				Gloas:          contents.Block,
				ExecutionValue: test.agreedExec,
				ConsensusValue: test.agreedCons,
			}

			registerAwaitEPBSProposal(component, func(context.Context, uint64) (*eth2api.VersionedEPBSProposal, error) {
				return agreed, nil
			})

			// The shared contents are only verified against the agreed roots, so their values are not served.
			component.RegisterAwaitPayloadContents(func(context.Context, uint64, eth2p0.Root) (*eth2api.VersionedEPBSProposal, error) {
				return &eth2api.VersionedEPBSProposal{
					Version:                  eth2spec.DataVersionGloas,
					ExecutionPayloadIncluded: true,
					GloasContents:            contents,
					ExecutionValue:           big.NewInt(666),
					ConsensusValue:           big.NewInt(666),
				}, nil
			})

			resp, err := component.EPBSProposal(t.Context(), &eth2api.EPBSProposalOpts{
				Slot:           slot,
				RandaoReveal:   eth2p0.BLSSignature(sig),
				IncludePayload: &test.stateless,
			})
			require.NoError(t, err)
			require.Equal(t, test.stateless, resp.Data.ExecutionPayloadIncluded)
			require.Equal(t, test.wantExecution, resp.Data.ExecutionValue)
			require.Equal(t, test.wantConsensus, resp.Data.ConsensusValue)
		})
	}
}

// registerAwaitEPBSProposal registers the ePBS proposals the function returns as the agreed
// proposals, in the versioned form the DutyDB serves them in.
func registerAwaitEPBSProposal(c *validatorapi.Component, fn func(ctx context.Context, slot uint64) (*eth2api.VersionedEPBSProposal, error)) {
	c.RegisterAwaitVersionedProposal(func(ctx context.Context, slot uint64) (core.VersionedProposal, error) {
		proposal, err := fn(ctx, slot)
		if err != nil {
			return core.VersionedProposal{}, err
		}

		return core.VersionedProposal{Version: proposal.Version, EPBS: proposal}, nil
	})
}

func TestComponent_SubmitBuilderPreferences(t *testing.T) {
	ctx := context.Background()

	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	const shareIdx = 1

	corePubKey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	allPubSharesByKey := map[core.PubKey]map[int]tbls.PublicKey{corePubKey: {shareIdx: pubkey}} // Maps self to self since not tbls

	bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(beaconmock.ValidatorSetA))
	require.NoError(t, err)

	vapi, err := validatorapi.NewComponent(bmock, allPubSharesByKey, shareIdx, nil, false, func() uint64 { return 30000000 })
	require.NoError(t, err)

	currentSlot, err := validatorapi.SlotFromTimestamp(ctx, bmock, time.Now())
	require.NoError(t, err)

	newEntry := func(data string, slot eth2p0.Slot) *gloas.BuilderPreferencesEntry {
		auth := &gloas.BuilderRequestAuth{Data: []byte(data), Slot: slot}

		root, err := auth.HashTreeRoot()
		require.NoError(t, err)

		sigData, err := signing.GetDataRoot(ctx, bmock, signing.DomainBuilderRequestAuth, 0, root)
		require.NoError(t, err)

		sig, err := tbls.Sign(secret, sigData[:])
		require.NoError(t, err)

		return &gloas.BuilderPreferencesEntry{
			ProposerPubkey:      eth2p0.BLSPubKey(pubkey),
			URL:                 []byte("https://" + data),
			Auth:                &gloas.SignedBuilderRequestAuth{Message: auth, Signature: eth2p0.BLSSignature(sig)},
			MaxExecutionPayment: 7,
		}
	}

	type submission struct {
		duty core.Duty
		set  core.ParSignedDataSet
	}

	var submitted []submission

	vapi.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		submitted = append(submitted, submission{duty: duty, set: set})

		return nil
	})

	submit := func(entries ...*gloas.BuilderPreferencesEntry) error {
		return vapi.SubmitBuilderPreferences(ctx, &eth2api.SubmitBuilderPreferencesOpts{Entries: entries})
	}

	// Each builder's auth is forwarded on its own, keyed by the proposal slot.
	slot := currentSlot + 1
	entryA := newEntry("relay-a.example.com", slot)
	entryB := newEntry("relay-b.example.com", slot)
	require.NoError(t, submit(entryA, entryB))
	require.Len(t, submitted, 2)

	for i, entry := range []*gloas.BuilderPreferencesEntry{entryA, entryB} {
		require.Equal(t, core.NewBuilderPreferencesDuty(uint64(slot)), submitted[i].duty)
		require.Equal(t, core.ParSignedDataSet{corePubKey: core.NewPartialSignedBuilderRequestAuth(entry.Auth, shareIdx)}, submitted[i].set)
	}

	// Faulty entries are skipped with a warning, not forwarded and not failing the batch:
	// already-started and far-future slots, invalid signatures, unknown keys and nil entries.
	invalidSig := newEntry("relay-a.example.com", slot)
	invalidSig.Auth.Message.Data = []byte("relay-c.example.com")

	unknownKey := newEntry("relay-a.example.com", slot)
	unknownKey.ProposerPubkey = testutil.RandomEth2PubKey(t)

	require.NoError(t, submit(
		newEntry("relay-a.example.com", currentSlot),
		newEntry("relay-a.example.com", currentSlot+100_000),
		invalidSig,
		unknownKey,
		&gloas.BuilderPreferencesEntry{},
		nil,
	))
	require.Len(t, submitted, 2)

	// Requests exceeding the spec list limit are rejected.
	_, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, bmock)
	require.NoError(t, err)

	tooMany := make([]*gloas.BuilderPreferencesEntry, 64*2*slotsPerEpoch+1)
	require.ErrorContains(t, submit(tooMany...), "too many builder preferences")
}

func TestComponent_EPBSProposalBuilderRequestAuths(t *testing.T) {
	ctx := context.Background()

	eth2Cl, err := beaconmock.New(t.Context())
	require.NoError(t, err)

	const (
		slot     = 123
		shareIdx = 1
	)

	component, err := validatorapi.NewComponentInsecure(t, eth2Cl, shareIdx)
	require.NoError(t, err)

	pubkey := testutil.RandomCorePubKey(t)

	component.RegisterGetDutyDefinition(func(context.Context, core.Duty) (core.DutyDefinitionSet, error) {
		return core.DutyDefinitionSet{pubkey: nil}, nil
	})

	block := testutil.RandomGloasBeaconBlock()
	block.Slot = slot

	registerAwaitEPBSProposal(component, func(context.Context, uint64) (*eth2api.VersionedEPBSProposal, error) {
		return &eth2api.VersionedEPBSProposal{Version: eth2spec.DataVersionGloas, Gloas: block}, nil
	})

	newAuth := func(data string, authSlot eth2p0.Slot) *gloas.SignedBuilderRequestAuth {
		return &gloas.SignedBuilderRequestAuth{
			Message:   &gloas.BuilderRequestAuth{Data: []byte(data), Slot: authSlot},
			Signature: testutil.RandomEth2Signature(),
		}
	}

	authA := newAuth("relay-a.example.com", slot)
	authB := newAuth("relay-b.example.com", slot)

	var submitted []core.ParSignedDataSet

	component.Subscribe(func(_ context.Context, duty core.Duty, set core.ParSignedDataSet) error {
		if duty.Type == core.DutyBuilderPreferences {
			require.Equal(t, core.NewBuilderPreferencesDuty(slot), duty)

			submitted = append(submitted, set)
		}

		return nil
	})

	// A validator client without ahead-of-time builder preferences authorizes the builders
	// inline in the block production request. Entries without an auth, or with an auth for
	// another slot, are skipped without failing the proposal.
	_, err = component.EPBSProposal(ctx, &eth2api.EPBSProposalOpts{
		Slot:         slot,
		RandaoReveal: testutil.RandomEth2Signature(),
		BuilderConfig: &gloas.BuilderConfig{Builders: []*gloas.BuilderEntry{
			{URL: []byte("https://relay-a.example.com"), Auth: authA},
			{URL: []byte("https://relay-b.example.com"), Auth: authB},
			{URL: []byte("https://relay-c.example.com")},
			{URL: []byte("https://relay-d.example.com"), Auth: newAuth("relay-d.example.com", slot+1)},
		}},
	})
	require.NoError(t, err)

	require.Equal(t, []core.ParSignedDataSet{
		{pubkey: core.NewPartialSignedBuilderRequestAuth(authA, shareIdx)},
		{pubkey: core.NewPartialSignedBuilderRequestAuth(authB, shareIdx)},
	}, submitted)

	// The inline auths are optional, so a subscriber failing on them doesn't fail the proposal.
	component.Subscribe(func(_ context.Context, duty core.Duty, _ core.ParSignedDataSet) error {
		if duty.Type == core.DutyBuilderPreferences {
			return errors.New("subscriber error")
		}

		return nil
	})

	_, err = component.EPBSProposal(ctx, &eth2api.EPBSProposalOpts{
		Slot:          slot,
		RandaoReveal:  testutil.RandomEth2Signature(),
		BuilderConfig: &gloas.BuilderConfig{Builders: []*gloas.BuilderEntry{{URL: []byte("https://relay-a.example.com"), Auth: authA}}},
	})
	require.NoError(t, err)
}
