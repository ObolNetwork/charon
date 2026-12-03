// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core_test

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	bitfield "github.com/OffchainLabs/go-bitfield"
	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/deneb"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/testutil"
)

func TestUnsignedDataClone(t *testing.T) {
	tests := []struct {
		name string
		data core.UnsignedData
	}{
		{
			name: "attestation data",
			data: testutil.RandomCoreAttestationData(t),
		},
		{
			name: "versioned beacon block bellatrix",
			data: testutil.RandomBellatrixCoreVersionedProposal(),
		},
		{
			name: "versioned blinded beacon block bellatrix",
			data: testutil.RandomBellatrixVersionedBlindedProposal(),
		},
		{
			name: "versioned beacon block capella",
			data: testutil.RandomCapellaCoreVersionedProposal(),
		},
		{
			name: "versioned blinded beacon block capella",
			data: testutil.RandomCapellaVersionedBlindedProposal(),
		},
		{
			name: "aggregated attestation",
			data: testutil.RandomDenebCoreVersionedAggregateAttestation(),
		},
		{
			name: "sync contribution",
			data: testutil.RandomCoreSyncContribution(),
		},
		{
			name: "versioned epbs proposal gloas",
			data: testutil.RandomGloasCoreVersionedEPBSProposal(),
		},
		{
			name: "versioned epbs proposal gloas with payload",
			data: testutil.RandomGloasCoreVersionedEPBSProposalWithPayload(),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clone, err := test.data.Clone()
			require.NoError(t, err)
			require.Equal(t, test.data, clone)
		})
	}
}

func TestNewVersionedProposal(t *testing.T) {
	type testCase struct {
		error   string
		version eth2spec.DataVersion
		blinded bool
	}

	tests := []testCase{
		{
			error:   "unknown version",
			version: eth2spec.DataVersion(999),
		},
		{
			error:   "no phase0 block",
			version: eth2spec.DataVersionPhase0,
		},
		{
			error:   "no altair block",
			version: eth2spec.DataVersionAltair,
		},
		{
			error:   "no bellatrix block",
			version: eth2spec.DataVersionBellatrix,
		},
		{
			error:   "no capella block",
			version: eth2spec.DataVersionCapella,
		},
		{
			error:   "no deneb block",
			version: eth2spec.DataVersionDeneb,
		},
		{
			error:   "no electra block",
			version: eth2spec.DataVersionElectra,
		},
		{
			error:   "no fulu block",
			version: eth2spec.DataVersionFulu,
		},
		{
			error:   "no bellatrix blinded block",
			version: eth2spec.DataVersionBellatrix,
			blinded: true,
		},
		{
			error:   "no capella blinded block",
			version: eth2spec.DataVersionCapella,
			blinded: true,
		},
		{
			error:   "no deneb blinded block",
			version: eth2spec.DataVersionDeneb,
			blinded: true,
		},
		{
			error:   "no electra blinded block",
			version: eth2spec.DataVersionElectra,
			blinded: true,
		},
		{
			error:   "no fulu blinded block",
			version: eth2spec.DataVersionFulu,
			blinded: true,
		},
	}

	for _, test := range tests {
		t.Run(test.error, func(t *testing.T) {
			_, err := core.NewVersionedProposal(&eth2api.VersionedProposal{
				Version: test.version,
				Blinded: test.blinded,
			})
			require.ErrorContains(t, err, test.error)
		})
	}

	t.Run("happy path", func(t *testing.T) {
		proposal := testutil.RandomBellatrixCoreVersionedProposal()

		p, err := core.NewVersionedProposal(&proposal.VersionedProposal)
		require.NoError(t, err)
		require.Equal(t, proposal, p)
	})
}

func TestNewVersionedAggregatedAttestation(t *testing.T) {
	type testCase struct {
		error   string
		version eth2spec.DataVersion
	}

	tests := []testCase{
		{
			error:   "unknown version",
			version: eth2spec.DataVersion(999),
		},
		{
			error:   "no phase0 attestation",
			version: eth2spec.DataVersionPhase0,
		},
		{
			error:   "no altair attestation",
			version: eth2spec.DataVersionAltair,
		},
		{
			error:   "no bellatrix attestation",
			version: eth2spec.DataVersionBellatrix,
		},
		{
			error:   "no capella attestation",
			version: eth2spec.DataVersionCapella,
		},
		{
			error:   "no deneb attestation",
			version: eth2spec.DataVersionDeneb,
		},
		{
			error:   "no electra attestation",
			version: eth2spec.DataVersionElectra,
		},
		{
			error:   "no fulu attestation",
			version: eth2spec.DataVersionFulu,
		},
		{
			error:   "no gloas attestation",
			version: eth2spec.DataVersionGloas,
		},
	}

	for _, test := range tests {
		t.Run(test.error, func(t *testing.T) {
			_, err := core.NewVersionedAggregatedAttestation(&eth2spec.VersionedAttestation{
				Version: test.version,
			})
			require.ErrorContains(t, err, test.error)
		})
	}

	t.Run("happy path electra", func(t *testing.T) {
		attestation := testutil.RandomElectraCoreVersionedAttestation()

		p, err := core.NewVersionedAggregatedAttestation(&attestation.VersionedAttestation)
		require.NoError(t, err)
		require.Equal(t, attestation.VersionedAttestation, p.VersionedAttestation)
	})

	t.Run("happy path fulu", func(t *testing.T) {
		attestation := testutil.RandomFuluCoreVersionedAttestation()

		p, err := core.NewVersionedAggregatedAttestation(&attestation.VersionedAttestation)
		require.NoError(t, err)
		require.Equal(t, attestation.VersionedAttestation, p.VersionedAttestation)
	})

	t.Run("happy path gloas", func(t *testing.T) {
		attestation := testutil.RandomGloasCoreVersionedAttestation()

		p, err := core.NewVersionedAggregatedAttestation(&attestation.VersionedAttestation)
		require.NoError(t, err)
		require.Equal(t, attestation.VersionedAttestation, p.VersionedAttestation)
	})
}

func TestNewVersionedPayloadAttestationData(t *testing.T) {
	type testCase struct {
		error   string
		version eth2spec.DataVersion
	}

	tests := []testCase{
		{
			error:   "unknown version",
			version: eth2spec.DataVersion(999),
		},
		{
			error:   "unknown version",
			version: eth2spec.DataVersionFulu, // Payload attestation data only exists from gloas onwards.
		},
		{
			error:   "no gloas payload attestation data",
			version: eth2spec.DataVersionGloas,
		},
	}

	for _, test := range tests {
		t.Run(test.error, func(t *testing.T) {
			_, err := core.NewVersionedPayloadAttestationData(&eth2spec.VersionedPayloadAttestationData{
				Version: test.version,
			})
			require.ErrorContains(t, err, test.error)
		})
	}

	t.Run("happy path gloas", func(t *testing.T) {
		data := testutil.RandomVersionedPayloadAttestationData()

		p, err := core.NewVersionedPayloadAttestationData(data)
		require.NoError(t, err)
		require.Equal(t, *data, p.VersionedPayloadAttestationData)
	})
}

func TestVersionedAggregatedAttestationUtilFunctions(t *testing.T) {
	data := testutil.RandomAttestationDataPhase0()
	aggregationBits := testutil.RandomBitList(64)

	type testCase struct {
		name                 string
		versionedAttestation core.VersionedAggregatedAttestation
	}

	tests := []testCase{
		{
			name: "phase0",
			versionedAttestation: core.VersionedAggregatedAttestation{
				VersionedAttestation: eth2spec.VersionedAttestation{
					Version: eth2spec.DataVersionPhase0,
					Phase0: &eth2p0.Attestation{
						AggregationBits: aggregationBits,
						Data:            data,
						Signature:       testutil.RandomEth2Signature(),
					},
				},
			},
		},
		{
			name: "altair",
			versionedAttestation: core.VersionedAggregatedAttestation{
				VersionedAttestation: eth2spec.VersionedAttestation{
					Version: eth2spec.DataVersionAltair,
					Altair: &eth2p0.Attestation{
						AggregationBits: aggregationBits,
						Data:            data,
						Signature:       testutil.RandomEth2Signature(),
					},
				},
			},
		},
		{
			name: "bellatrix",
			versionedAttestation: core.VersionedAggregatedAttestation{
				VersionedAttestation: eth2spec.VersionedAttestation{
					Version: eth2spec.DataVersionBellatrix,
					Bellatrix: &eth2p0.Attestation{
						AggregationBits: aggregationBits,
						Data:            data,
						Signature:       testutil.RandomEth2Signature(),
					},
				},
			},
		},
		{
			name: "capella",
			versionedAttestation: core.VersionedAggregatedAttestation{
				VersionedAttestation: eth2spec.VersionedAttestation{
					Version: eth2spec.DataVersionCapella,
					Capella: &eth2p0.Attestation{
						AggregationBits: aggregationBits,
						Data:            data,
						Signature:       testutil.RandomEth2Signature(),
					},
				},
			},
		},
		{
			name: "deneb",
			versionedAttestation: core.VersionedAggregatedAttestation{
				VersionedAttestation: eth2spec.VersionedAttestation{
					Version: eth2spec.DataVersionDeneb,
					Deneb: &eth2p0.Attestation{
						AggregationBits: aggregationBits,
						Data:            data,
						Signature:       testutil.RandomEth2Signature(),
					},
				},
			},
		},
		{
			name: "electra",
			versionedAttestation: core.VersionedAggregatedAttestation{
				VersionedAttestation: eth2spec.VersionedAttestation{
					Version: eth2spec.DataVersionElectra,
					Electra: &electra.Attestation{
						AggregationBits: aggregationBits,
						Data:            data,
						Signature:       testutil.RandomEth2Signature(),
						CommitteeBits:   testutil.RandomBitVec64(),
					},
				},
			},
		},
		{
			name: "fulu",
			versionedAttestation: core.VersionedAggregatedAttestation{
				VersionedAttestation: eth2spec.VersionedAttestation{
					Version: eth2spec.DataVersionFulu,
					Fulu: &electra.Attestation{
						AggregationBits: aggregationBits,
						Data:            data,
						Signature:       testutil.RandomEth2Signature(),
						CommitteeBits:   testutil.RandomBitVec64(),
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hash, err := test.versionedAttestation.HashTreeRoot()
			require.NoError(t, err)
			require.NotNil(t, hash)

			attJSON, err := test.versionedAttestation.MarshalJSON()
			require.NoError(t, err)
			require.NotNil(t, attJSON)
		})
	}
}

func TestVersionedProposal(t *testing.T) {
	type testCase struct {
		name     string
		proposal eth2api.VersionedProposal
		err      string
	}

	tests := []testCase{
		{
			name: "unknown version",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionUnknown,
			},
			err: "unknown version",
		},
		{
			name: "phase0",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionPhase0,
				Phase0:  testutil.RandomPhase0BeaconBlock(),
			},
		},
		{
			name: "phase0 blinded error",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionPhase0,
				Phase0:  testutil.RandomPhase0BeaconBlock(),
				Blinded: true,
			},
			err: "phase0 blocks do not support blinding",
		},
		{
			name: "gloas error",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionGloas,
			},
			err: "gloas proposals must be constructed from an EPBS proposal",
		},
		{
			name: "altair",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionAltair,
				Altair:  testutil.RandomAltairBeaconBlock(),
			},
		},
		{
			name: "altair blinded error",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionAltair,
				Altair:  testutil.RandomAltairBeaconBlock(),
				Blinded: true,
			},
			err: "altair blocks do not support blinding",
		},
		{
			name: "bellatrix",
			proposal: eth2api.VersionedProposal{
				Version:   eth2spec.DataVersionBellatrix,
				Bellatrix: testutil.RandomBellatrixBeaconBlock(),
			},
		},
		{
			name: "bellatrix blinded",
			proposal: eth2api.VersionedProposal{
				Version:          eth2spec.DataVersionBellatrix,
				BellatrixBlinded: testutil.RandomBellatrixBlindedBeaconBlock(),
				Blinded:          true,
			},
		},
		{
			name: "capella",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionCapella,
				Capella: testutil.RandomCapellaBeaconBlock(),
			},
		},
		{
			name: "capella blinded",
			proposal: eth2api.VersionedProposal{
				Version:        eth2spec.DataVersionCapella,
				CapellaBlinded: testutil.RandomCapellaBlindedBeaconBlock(),
				Blinded:        true,
			},
		},
		{
			name: "deneb",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionDeneb,
				Deneb:   testutil.RandomDenebVersionedProposal().Deneb,
			},
		},
		{
			name: "deneb blinded",
			proposal: eth2api.VersionedProposal{
				Version:      eth2spec.DataVersionDeneb,
				DenebBlinded: testutil.RandomDenebBlindedBeaconBlock(),
				Blinded:      true,
			},
		},
		{
			name: "electra",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionElectra,
				Electra: testutil.RandomElectraVersionedProposal().Electra,
			},
		},
		{
			name: "electra blinded",
			proposal: eth2api.VersionedProposal{
				Version:        eth2spec.DataVersionElectra,
				ElectraBlinded: testutil.RandomElectraBlindedBeaconBlock(),
				Blinded:        true,
			},
		},
		{
			name: "fulu",
			proposal: eth2api.VersionedProposal{
				Version: eth2spec.DataVersionFulu,
				Fulu:    testutil.RandomFuluVersionedProposal().Fulu,
			},
		},
		{
			name: "fulu blinded",
			proposal: eth2api.VersionedProposal{
				Version:     eth2spec.DataVersionFulu,
				FuluBlinded: testutil.RandomElectraBlindedBeaconBlock(),
				Blinded:     true,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, err := core.NewVersionedProposal(&test.proposal)
			if err != nil {
				require.ErrorContains(t, err, test.err)

				return
			}

			clone, err := p.Clone()
			if test.err != "" {
				require.ErrorContains(t, err, test.err)
			} else {
				require.NoError(t, err)
				require.Equal(t, p, clone)

				js, err := p.MarshalJSON()
				require.NoError(t, err)

				p2 := &core.VersionedProposal{}
				err = p2.UnmarshalJSON(js)
				require.NoError(t, err)
				require.Equal(t, p, *p2)

				// Malformed data
				err = p2.UnmarshalJSON([]byte("malformed"))
				require.ErrorContains(t, err, "unmarshal block")

				if test.proposal.Version != eth2spec.DataVersionUnknown {
					js := fmt.Sprintf(`{"version":%d,"blinded":%v,"block":123}`, test.proposal.Version-1, test.proposal.Blinded)
					err = p2.UnmarshalJSON([]byte(js))
					require.ErrorContains(t, err, "unmarshal "+test.proposal.Version.String())
				}
			}
		})
	}
}

func TestAggregatedAttestationMarshalSSZ(t *testing.T) {
	tests := []struct {
		name     string
		value    core.AggregatedAttestation
		expected string
	}{
		{
			name: "sentinel_only/slot10",
			value: core.NewAggregatedAttestation(&eth2p0.Attestation{
				AggregationBits: bitfield.Bitlist{0x01},
				Data: &eth2p0.AttestationData{
					Slot:   10,
					Index:  0,
					Source: new(eth2p0.Checkpoint),
					Target: new(eth2p0.Checkpoint),
				},
			}),
			expected: "0xe40000000a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
		},
		{
			name: "one_bit_set/slot42",
			value: core.NewAggregatedAttestation(&eth2p0.Attestation{
				AggregationBits: bitfield.Bitlist{0x03},
				Data: &eth2p0.AttestationData{
					Slot:   42,
					Index:  3,
					Source: new(eth2p0.Checkpoint),
					Target: new(eth2p0.Checkpoint),
				},
			}),
			expected: "0xe40000002a0000000000000003000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := tt.value.MarshalSSZ()
			require.NoError(t, err)
			require.Equal(t, tt.expected, "0x"+hex.EncodeToString(b))

			var got core.AggregatedAttestation
			require.NoError(t, got.UnmarshalSSZ(b))
			require.Equal(t, tt.value, got)
		})
	}
}

func TestSyncContributionMarshalSSZ(t *testing.T) {
	allBitsSet := bitfield.NewBitvector128()
	for i := range 16 {
		allBitsSet.SetBitAt(uint64(i), true)
	}

	tests := []struct {
		name     string
		value    core.SyncContribution
		expected string
	}{
		{
			name: "zeros",
			value: core.NewSyncContribution(&altair.SyncCommitteeContribution{
				Slot:              1,
				SubcommitteeIndex: 0,
				AggregationBits:   bitfield.NewBitvector128(),
			}),
			expected: "0x01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		},
		{
			name: "slot100_subcommittee2_all_bits",
			value: core.NewSyncContribution(&altair.SyncCommitteeContribution{
				Slot:              100,
				SubcommitteeIndex: 2,
				AggregationBits:   allBitsSet,
			}),
			expected: "0x640000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000ffff0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := tt.value.MarshalSSZ()
			require.NoError(t, err)
			require.Equal(t, tt.expected, "0x"+hex.EncodeToString(b))

			var got core.SyncContribution
			require.NoError(t, got.UnmarshalSSZ(b))
			require.Equal(t, tt.value, got)
		})
	}
}

func TestNewVersionedEPBSProposal(t *testing.T) {
	t.Run("payload excluded", func(t *testing.T) {
		proposal, err := core.NewVersionedEPBSProposal(&eth2api.VersionedEPBSProposal{
			Version: eth2spec.DataVersionGloas,
			Gloas:   testutil.RandomGloasBeaconBlock(),
		})
		require.NoError(t, err)
		require.Equal(t, eth2spec.DataVersionGloas, proposal.Version)
		// The pre-gloas blinded flag does not apply to gloas proposals.
		require.False(t, proposal.Blinded)
		require.False(t, proposal.EPBS.ExecutionPayloadIncluded)
	})

	t.Run("payload included", func(t *testing.T) {
		proposal, err := core.NewVersionedEPBSProposal(&eth2api.VersionedEPBSProposal{
			Version:                  eth2spec.DataVersionGloas,
			ExecutionPayloadIncluded: true,
			GloasContents:            testutil.RandomGloasBlockContents(),
		})
		require.NoError(t, err)
		require.False(t, proposal.Blinded)
		require.True(t, proposal.EPBS.ExecutionPayloadIncluded)
	})

	t.Run("no block", func(t *testing.T) {
		_, err := core.NewVersionedEPBSProposal(&eth2api.VersionedEPBSProposal{
			Version: eth2spec.DataVersionGloas,
		})
		require.ErrorContains(t, err, "no gloas block")
	})

	t.Run("no contents", func(t *testing.T) {
		_, err := core.NewVersionedEPBSProposal(&eth2api.VersionedEPBSProposal{
			Version:                  eth2spec.DataVersionGloas,
			ExecutionPayloadIncluded: true,
		})
		require.ErrorContains(t, err, "no gloas block contents")
	})

	t.Run("non gloas", func(t *testing.T) {
		_, err := core.NewVersionedEPBSProposal(&eth2api.VersionedEPBSProposal{
			Version: eth2spec.DataVersionFulu,
		})
		require.ErrorContains(t, err, "unknown version")
	})

	t.Run("accessors", func(t *testing.T) {
		for _, proposal := range []core.VersionedProposal{
			testutil.RandomGloasCoreVersionedEPBSProposal(),
			testutil.RandomGloasCoreVersionedEPBSProposalWithPayload(),
		} {
			slot, err := proposal.Slot()
			require.NoError(t, err)
			require.NotZero(t, slot)

			_, err = proposal.ProposerIndex()
			require.NoError(t, err)

			graffiti, err := proposal.Graffiti()
			require.NoError(t, err)
			require.NotZero(t, graffiti)
		}
	})

	t.Run("json roundtrip", func(t *testing.T) {
		for _, proposal := range []core.VersionedProposal{
			testutil.RandomGloasCoreVersionedEPBSProposal(),
			testutil.RandomGloasCoreVersionedEPBSProposalWithPayload(),
		} {
			b, err := proposal.MarshalJSON()
			require.NoError(t, err)

			var decoded core.VersionedProposal

			require.NoError(t, decoded.UnmarshalJSON(b))
			require.Equal(t, proposal, decoded)
		}
	})
}

func TestNewNoPayloadAttestationData(t *testing.T) {
	data, err := core.NewNoPayloadAttestationData(eth2spec.DataVersionGloas, 42)
	require.NoError(t, err)
	require.True(t, data.NoPayload)
	require.Equal(t, eth2spec.DataVersionGloas, data.Version)
	require.Equal(t, &gloas.PayloadAttestationData{Slot: 42}, data.Gloas)

	_, err = core.NewNoPayloadAttestationData(eth2spec.DataVersionFulu, 42)
	require.ErrorContains(t, err, "unknown version")
}

// TestPayloadAttestationDataNoPayloadEncoding asserts the no payload flag survives every
// encoding the wrapper goes through: clone, json and ssz.
func TestPayloadAttestationDataNoPayloadEncoding(t *testing.T) {
	noPayload, err := core.NewNoPayloadAttestationData(eth2spec.DataVersionGloas, 42)
	require.NoError(t, err)

	withPayload, err := core.NewVersionedPayloadAttestationData(testutil.RandomVersionedPayloadAttestationData())
	require.NoError(t, err)

	for _, data := range []core.VersionedPayloadAttestationData{noPayload, withPayload} {
		clone, err := data.Clone()
		require.NoError(t, err)
		require.Equal(t, data, clone)

		b, err := data.MarshalJSON()
		require.NoError(t, err)

		var fromJSON core.VersionedPayloadAttestationData
		require.NoError(t, fromJSON.UnmarshalJSON(b))
		require.Equal(t, data, fromJSON)

		b, err = data.MarshalSSZ()
		require.NoError(t, err)

		var fromSSZ core.VersionedPayloadAttestationData
		require.NoError(t, fromSSZ.UnmarshalSSZ(b))
		require.Equal(t, data, fromSSZ)
	}
}

func TestEPBSBid(t *testing.T) {
	excluded := testutil.RandomGloasCoreVersionedEPBSProposal()
	included := testutil.RandomGloasCoreVersionedEPBSProposalWithPayload()

	bid, err := core.EPBSBid(excluded.EPBS)
	require.NoError(t, err)
	require.Equal(t, excluded.EPBS.Gloas.Body.SignedExecutionPayloadBid.Message, bid)

	bid, err = core.EPBSBid(included.EPBS)
	require.NoError(t, err)
	require.Equal(t, included.EPBS.GloasContents.Block.Body.SignedExecutionPayloadBid.Message, bid)

	// A payload-included proposal is self-built.
	require.Equal(t, core.BuilderIndexSelfBuild, bid.BuilderIndex)

	_, err = core.EPBSBid(nil)
	require.ErrorContains(t, err, "no epbs proposal")

	_, err = core.EPBSBid(&eth2api.VersionedEPBSProposal{Version: eth2spec.DataVersionGloas})
	require.ErrorContains(t, err, "no gloas block execution payload bid")
}

func TestNewPayloadContentsRoots(t *testing.T) {
	contents := testutil.RandomGloasCoreVersionedEPBSProposalWithPayload()

	roots, err := core.NewPayloadContentsRoots(contents)
	require.NoError(t, err)
	require.NotEqual(t, [32]byte{}, roots.Envelope)
	require.NotEqual(t, [32]byte{}, roots.Blobs)

	// Deterministic over clones.
	clone, err := contents.Clone()
	require.NoError(t, err)

	cloned, ok := clone.(core.VersionedProposal)
	require.True(t, ok)

	cloneRoots, err := core.NewPayloadContentsRoots(cloned)
	require.NoError(t, err)
	require.Equal(t, roots, cloneRoots)

	// A change of the envelope changes its root only.
	cloned.EPBS.GloasContents.ExecutionPayloadEnvelope.Payload.GasLimit++

	altered, err := core.NewPayloadContentsRoots(cloned)
	require.NoError(t, err)
	require.NotEqual(t, roots.Envelope, altered.Envelope)
	require.Equal(t, roots.Blobs, altered.Blobs)

	// A change of the blobs or proofs changes their root only.
	cloned.EPBS.GloasContents.Blobs = append(cloned.EPBS.GloasContents.Blobs, deneb.Blob{1})

	withBlob, err := core.NewPayloadContentsRoots(cloned)
	require.NoError(t, err)
	require.Equal(t, altered.Envelope, withBlob.Envelope)
	require.NotEqual(t, altered.Blobs, withBlob.Blobs)

	cloned.EPBS.GloasContents.KZGProofs = append(cloned.EPBS.GloasContents.KZGProofs, deneb.KZGProof{1})

	withProof, err := core.NewPayloadContentsRoots(cloned)
	require.NoError(t, err)
	require.Equal(t, withBlob.Envelope, withProof.Envelope)
	require.NotEqual(t, withBlob.Blobs, withProof.Blobs)

	// Bare proposals have no contents.
	_, err = core.NewPayloadContentsRoots(testutil.RandomGloasCoreVersionedEPBSProposal())
	require.ErrorContains(t, err, "no execution payload contents")
}

func TestWithoutPayloadContents(t *testing.T) {
	contents := testutil.RandomGloasCoreVersionedEPBSProposalWithPayload()

	roots, err := core.NewPayloadContentsRoots(contents)
	require.NoError(t, err)

	bare, err := core.WithoutPayloadContents(contents)
	require.NoError(t, err)
	require.False(t, bare.EPBS.ExecutionPayloadIncluded)
	require.Equal(t, contents.EPBS.GloasContents.Block, bare.EPBS.Gloas)
	require.Equal(t, roots, bare.PayloadContentsRoots)

	// The block root is unaffected by the payload contents roots.
	blockRoot, err := contents.Root()
	require.NoError(t, err)

	bareRoot, err := bare.Root()
	require.NoError(t, err)
	require.Equal(t, blockRoot, bareRoot)

	// The payload contents roots are agreed with the block: they survive the SSZ and JSON
	// encodings of the proposal and its clone.
	b, err := bare.MarshalSSZ()
	require.NoError(t, err)

	var fromSSZ core.VersionedProposal

	require.NoError(t, fromSSZ.UnmarshalSSZ(b))
	require.Equal(t, bare, fromSSZ)

	j, err := bare.MarshalJSON()
	require.NoError(t, err)
	require.Contains(t, string(j), `"payload_contents_roots":{"envelope":"0x`)
	require.Contains(t, string(j), `"blobs":"0x`)

	var fromJSON core.VersionedProposal

	require.NoError(t, fromJSON.UnmarshalJSON(j))
	require.Equal(t, bare, fromJSON)

	clone, err := bare.Clone()
	require.NoError(t, err)
	require.Equal(t, bare, clone)

	// A proposal without the roots encodes without them.
	plain := testutil.RandomGloasCoreVersionedEPBSProposal()

	j, err = plain.MarshalJSON()
	require.NoError(t, err)
	require.NotContains(t, string(j), "payload_contents_roots")

	b, err = plain.MarshalSSZ()
	require.NoError(t, err)

	var plainFromSSZ core.VersionedProposal

	require.NoError(t, plainFromSSZ.UnmarshalSSZ(b))
	require.Equal(t, plain, plainFromSSZ)

	// Bare proposals have no contents to strip.
	_, err = core.WithoutPayloadContents(bare)
	require.ErrorContains(t, err, "no execution payload contents")
}

func TestVersionedProposalBuilderURL(t *testing.T) {
	const url = "https://builder-sepolia.nflaig.dev"

	t.Run("round trip", func(t *testing.T) {
		p := testutil.RandomGloasCoreVersionedEPBSProposal()
		p.BuilderURL = url

		b, err := p.MarshalSSZ()
		require.NoError(t, err)
		require.Len(t, b, p.SizeSSZ())

		var fromSSZ core.VersionedProposal

		require.NoError(t, fromSSZ.UnmarshalSSZ(b))
		require.Equal(t, p, fromSSZ)

		j, err := p.MarshalJSON()
		require.NoError(t, err)
		require.Contains(t, string(j), `"builder_url":"`+url+`"`)

		var fromJSON core.VersionedProposal

		require.NoError(t, fromJSON.UnmarshalJSON(j))
		require.Equal(t, p, fromJSON)

		clone, err := p.Clone()
		require.NoError(t, err)
		require.Equal(t, p, clone)
	})

	t.Run("empty url omitted", func(t *testing.T) {
		p := testutil.RandomGloasCoreVersionedEPBSProposal()

		j, err := p.MarshalJSON()
		require.NoError(t, err)
		require.NotContains(t, string(j), "builder_url")
	})

	t.Run("survives WithoutPayloadContents", func(t *testing.T) {
		full := testutil.RandomGloasCoreVersionedEPBSProposalWithPayload()
		full.BuilderURL = url

		bare, err := core.WithoutPayloadContents(full)
		require.NoError(t, err)
		require.Equal(t, url, bare.BuilderURL)
	})

	t.Run("pre-gloas ignores builder url", func(t *testing.T) {
		p := testutil.RandomBellatrixCoreVersionedProposal()

		b0, err := p.MarshalSSZ()
		require.NoError(t, err)
		j0, err := p.MarshalJSON()
		require.NoError(t, err)

		p.BuilderURL = url

		b1, err := p.MarshalSSZ()
		require.NoError(t, err)
		j1, err := p.MarshalJSON()
		require.NoError(t, err)
		require.Equal(t, b0, b1)
		require.Equal(t, j0, j1)

		// A round trip drops it.
		var fromSSZ, fromJSON core.VersionedProposal

		require.NoError(t, fromSSZ.UnmarshalSSZ(b1))
		require.Empty(t, fromSSZ.BuilderURL)
		require.NoError(t, fromJSON.UnmarshalJSON(j1))
		require.Empty(t, fromJSON.BuilderURL)
	})

	t.Run("invalid", func(t *testing.T) {
		p := testutil.RandomGloasCoreVersionedEPBSProposal()
		p.BuilderURL = strings.Repeat("a", core.MaxBuilderURLSize+1)

		_, err := p.MarshalSSZ()
		require.ErrorContains(t, err, "builder url too long")

		p.BuilderURL = url

		b, err := p.MarshalSSZ()
		require.NoError(t, err)

		// URL offset pointing before the block offset.
		bad := slices.Clone(b)
		binary.LittleEndian.PutUint32(bad[77:81], 144)
		require.ErrorContains(t, new(core.VersionedProposal).UnmarshalSSZ(bad), "incorrect offset")

		// URL offset pointing past the end.
		bad = slices.Clone(b)
		binary.LittleEndian.PutUint32(bad[77:81], uint32(len(bad)+1))
		require.ErrorContains(t, new(core.VersionedProposal).UnmarshalSSZ(bad), "incorrect offset")

		// URL longer than the maximum.
		bad = append(slices.Clone(b), strings.Repeat("a", core.MaxBuilderURLSize)...)
		require.ErrorContains(t, new(core.VersionedProposal).UnmarshalSSZ(bad), "builder url too long")

		// The JSON form has the same maximum, so a decoded proposal can always be encoded.
		j, err := p.MarshalJSON()
		require.NoError(t, err)

		long := strings.Replace(string(j), `"builder_url":"`+url+`"`, `"builder_url":"`+strings.Repeat("a", core.MaxBuilderURLSize+1)+`"`, 1)
		require.ErrorContains(t, new(core.VersionedProposal).UnmarshalJSON([]byte(long)), "builder url too long")
	})
}

func TestBuilderSource(t *testing.T) {
	require.Equal(t, core.BuilderSourceLocal, core.BuilderSource(core.BuilderIndexSelfBuild, "https://x"))
	require.Equal(t, core.BuilderSourceP2P, core.BuilderSource(7, ""))
	require.Equal(t, core.BuilderSourceDirect, core.BuilderSource(7, "https://x"))
}

// TestVersionedProposalValues tests that the execution and consensus values of a gloas proposal
// are carried by its encodings, for the nodes that didn't fetch it to serve them.
func TestVersionedProposalValues(t *testing.T) {
	executionValue, ok := new(big.Int).SetString("170090526000000000", 10)
	require.True(t, ok)

	maxValue := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))

	proposals := map[string]func() core.VersionedProposal{
		"bare":         testutil.RandomGloasCoreVersionedEPBSProposal,
		"with payload": testutil.RandomGloasCoreVersionedEPBSProposalWithPayload,
	}

	for name, random := range proposals {
		t.Run("round trip "+name, func(t *testing.T) {
			for _, consensusValue := range []*big.Int{big.NewInt(42), maxValue} {
				p := random()
				p.EPBS.ExecutionValue = executionValue
				p.EPBS.ConsensusValue = consensusValue

				b, err := p.MarshalSSZ()
				require.NoError(t, err)
				require.Len(t, b, p.SizeSSZ())

				var fromSSZ core.VersionedProposal

				require.NoError(t, fromSSZ.UnmarshalSSZ(b))
				require.Equal(t, p, fromSSZ)

				j, err := p.MarshalJSON()
				require.NoError(t, err)
				require.Contains(t, string(j), `"execution_value":"170090526000000000"`)

				var fromJSON core.VersionedProposal

				require.NoError(t, fromJSON.UnmarshalJSON(j))
				require.Equal(t, p, fromJSON)

				clone, err := p.Clone()
				require.NoError(t, err)
				require.Equal(t, p, clone)
			}
		})
	}

	t.Run("unknown and zero are the same", func(t *testing.T) {
		p := testutil.RandomGloasCoreVersionedEPBSProposal()

		unknownSSZ, err := p.MarshalSSZ()
		require.NoError(t, err)
		unknownJSON, err := p.MarshalJSON()
		require.NoError(t, err)
		require.NotContains(t, string(unknownJSON), "execution_value")
		require.NotContains(t, string(unknownJSON), "consensus_value")

		p.EPBS.ExecutionValue = big.NewInt(0)
		p.EPBS.ConsensusValue = big.NewInt(0)

		zeroSSZ, err := p.MarshalSSZ()
		require.NoError(t, err)
		zeroJSON, err := p.MarshalJSON()
		require.NoError(t, err)
		require.Equal(t, unknownSSZ, zeroSSZ)
		require.JSONEq(t, string(unknownJSON), string(zeroJSON))

		var fromSSZ, fromJSON core.VersionedProposal

		require.NoError(t, fromSSZ.UnmarshalSSZ(zeroSSZ))
		require.Nil(t, fromSSZ.EPBS.ExecutionValue)
		require.Nil(t, fromSSZ.EPBS.ConsensusValue)
		require.NoError(t, fromJSON.UnmarshalJSON(zeroJSON))
		require.Nil(t, fromJSON.EPBS.ExecutionValue)
		require.Nil(t, fromJSON.EPBS.ConsensusValue)
	})

	t.Run("survives WithoutPayloadContents", func(t *testing.T) {
		full := testutil.RandomGloasCoreVersionedEPBSProposalWithPayload()
		full.EPBS.ExecutionValue = executionValue
		full.EPBS.ConsensusValue = big.NewInt(42)

		bare, err := core.WithoutPayloadContents(full)
		require.NoError(t, err)
		require.Equal(t, executionValue, bare.EPBS.ExecutionValue)
		require.Equal(t, big.NewInt(42), bare.EPBS.ConsensusValue)
	})

	t.Run("invalid", func(t *testing.T) {
		for _, value := range []*big.Int{big.NewInt(-1), new(big.Int).Add(maxValue, big.NewInt(1))} {
			p := testutil.RandomGloasCoreVersionedEPBSProposal()
			p.EPBS.ExecutionValue = value

			_, err := p.MarshalSSZ()
			require.ErrorContains(t, err, "proposal value out of range")

			_, err = p.MarshalJSON()
			require.ErrorContains(t, err, "proposal value out of range")

			p.EPBS.ExecutionValue = nil
			p.EPBS.ConsensusValue = value

			_, err = p.MarshalSSZ()
			require.ErrorContains(t, err, "proposal value out of range")
		}

		p := testutil.RandomGloasCoreVersionedEPBSProposal()
		p.EPBS.ExecutionValue = executionValue

		b, err := p.MarshalSSZ()
		require.NoError(t, err)

		// Shorter than the fixed part with the values.
		require.ErrorContains(t, new(core.VersionedProposal).UnmarshalSSZ(b[:144]), "versioned object too short")

		// The encoding without the values, as of v2.0.0-rc4.
		const valuesSize = 64

		old := slices.Concat(b[:81], b[145:])
		binary.LittleEndian.PutUint32(old[73:77], 81)
		binary.LittleEndian.PutUint32(old[77:81], binary.LittleEndian.Uint32(b[77:81])-valuesSize)
		require.ErrorContains(t, new(core.VersionedProposal).UnmarshalSSZ(old), "incorrect offset")

		// A JSON value that is not a uint256.

		j, err := p.MarshalJSON()
		require.NoError(t, err)

		for _, bad := range []string{"-1", "abc", new(big.Int).Add(maxValue, big.NewInt(1)).String()} {
			var fromJSON core.VersionedProposal

			err = fromJSON.UnmarshalJSON([]byte(strings.Replace(string(j), `"execution_value":"170090526000000000"`, `"execution_value":"`+bad+`"`, 1)))
			require.ErrorContains(t, err, "proposal value")
		}
	})
}
