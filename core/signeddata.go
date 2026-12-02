// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core

import (
	"context"
	"encoding/json"

	"github.com/OffchainLabs/go-bitfield"
	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2bellatrix "github.com/attestantio/go-eth2-client/api/v1/bellatrix"
	eth2capella "github.com/attestantio/go-eth2-client/api/v1/capella"
	eth2deneb "github.com/attestantio/go-eth2-client/api/v1/deneb"
	eth2electra "github.com/attestantio/go-eth2-client/api/v1/electra"
	eth2fulu "github.com/attestantio/go-eth2-client/api/v1/fulu"
	eth2v1gloas "github.com/attestantio/go-eth2-client/api/v1/gloas"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/capella"
	eth2e "github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/signing"
)

type (
	sszMarshaler   interface{ MarshalSSZ() ([]byte, error) }
	sszUnmarshaler interface{ UnmarshalSSZ([]byte) error }
)

var (
	_ SignedData = VersionedSignedProposal{}
	_ SignedData = VersionedAttestation{}
	_ SignedData = Signature{}
	_ SignedData = SignedVoluntaryExit{}
	_ SignedData = VersionedSignedValidatorRegistration{}
	_ SignedData = SignedRandao{}
	_ SignedData = BeaconCommitteeSelection{}
	_ SignedData = SignedAggregateAndProof{}
	_ SignedData = VersionedSignedAggregateAndProof{}
	_ SignedData = SignedSyncMessage{}
	_ SignedData = SyncContributionAndProof{}
	_ SignedData = SignedSyncContributionAndProof{}
	_ SignedData = SyncCommitteeSelection{}
	_ SignedData = VersionedPayloadAttestationMessage{}
	_ SignedData = SignedProposerPreferences{}
	_ SignedData = SignedBuilderRequestAuth{}
	_ SignedData = SignedExecutionPayloadEnvelope{}

	// Some types support SSZ marshalling and unmarshalling.
	_ sszMarshaler   = VersionedSignedProposal{}
	_ sszMarshaler   = VersionedAttestation{}
	_ sszMarshaler   = SignedAggregateAndProof{}
	_ sszMarshaler   = VersionedSignedAggregateAndProof{}
	_ sszMarshaler   = SignedSyncMessage{}
	_ sszMarshaler   = SyncContributionAndProof{}
	_ sszMarshaler   = SignedSyncContributionAndProof{}
	_ sszMarshaler   = VersionedPayloadAttestationMessage{}
	_ sszMarshaler   = SignedProposerPreferences{}
	_ sszMarshaler   = SignedBuilderRequestAuth{}
	_ sszMarshaler   = SignedExecutionPayloadEnvelope{}
	_ sszUnmarshaler = new(VersionedSignedProposal)
	_ sszUnmarshaler = new(VersionedAttestation)
	_ sszUnmarshaler = new(SignedAggregateAndProof)
	_ sszUnmarshaler = new(VersionedSignedAggregateAndProof)
	_ sszUnmarshaler = new(SignedSyncMessage)
	_ sszUnmarshaler = new(SyncContributionAndProof)
	_ sszUnmarshaler = new(SignedSyncContributionAndProof)
	_ sszUnmarshaler = new(VersionedPayloadAttestationMessage)
	_ sszUnmarshaler = new(SignedProposerPreferences)
	_ sszUnmarshaler = new(SignedBuilderRequestAuth)
)

// SigFromETH2 returns a new signature from eth2 phase0 BLSSignature.
func SigFromETH2(sig eth2p0.BLSSignature) Signature {
	s := make(Signature, sigLen)
	copy(s, sig[:])

	return s
}

// NewPartialSignature is a convenience function that returns a new partially signature.
func NewPartialSignature(sig Signature, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: sig,
		ShareIdx:   shareIdx,
	}
}

// Signature is a BLS12-381 Signature. It implements SignedData.
type Signature []byte

func (Signature) MessageRoot() ([32]byte, error) {
	return [32]byte{}, errors.New("signed message root not supported by signature type")
}

func (s Signature) Clone() (SignedData, error) {
	return s.clone(), nil
}

// clone returns a copy of the Signature.
// It is similar to Clone that returns the SignedData interface.
func (s Signature) clone() Signature {
	resp := make([]byte, len(s))
	copy(resp, s)

	return resp
}

func (s Signature) Signature() Signature {
	return s
}

func (Signature) SetSignature(sig Signature) (SignedData, error) {
	return sig, nil
}

func (s Signature) MarshalJSON() ([]byte, error) {
	resp, err := json.Marshal([]byte(s))
	if err != nil {
		return nil, errors.Wrap(err, "marshal signature")
	}

	return resp, nil
}

func (s *Signature) UnmarshalJSON(b []byte) error {
	var resp []byte
	if err := json.Unmarshal(b, &resp); err != nil {
		return errors.Wrap(err, "unmarshal signature")
	}

	*s = resp

	return nil
}

// ToETH2 returns the signature as an eth2 phase0 BLSSignature.
func (s Signature) ToETH2() eth2p0.BLSSignature {
	var sig eth2p0.BLSSignature
	copy(sig[:], s)

	return sig
}

// NewVersionedSignedProposal validates and returns a new VersionedSignedProposal.
func NewVersionedSignedProposal(proposal *eth2api.VersionedSignedProposal) (VersionedSignedProposal, error) {
	switch proposal.Version {
	case eth2spec.DataVersionPhase0:
		if proposal.Phase0 == nil {
			return VersionedSignedProposal{}, errors.New("no phase0 proposal")
		}
	case eth2spec.DataVersionAltair:
		if proposal.Altair == nil {
			return VersionedSignedProposal{}, errors.New("no altair proposal")
		}
	case eth2spec.DataVersionBellatrix:
		if proposal.Bellatrix == nil && !proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no bellatrix proposal")
		}

		if proposal.BellatrixBlinded == nil && proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no bellatrix blinded proposal")
		}
	case eth2spec.DataVersionCapella:
		if proposal.Capella == nil && !proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no capella proposal")
		}

		if proposal.CapellaBlinded == nil && proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no capella blinded proposal")
		}
	case eth2spec.DataVersionDeneb:
		if proposal.Deneb == nil && !proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no deneb proposal")
		}

		if proposal.DenebBlinded == nil && proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no deneb blinded proposal")
		}
	case eth2spec.DataVersionElectra:
		if proposal.Electra == nil && !proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no electra proposal")
		}

		if proposal.ElectraBlinded == nil && proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no electra blinded proposal")
		}
	case eth2spec.DataVersionFulu:
		if proposal.Fulu == nil && !proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no fulu proposal")
		}

		if proposal.FuluBlinded == nil && proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("no fulu blinded proposal")
		}
	case eth2spec.DataVersionGloas:
		// Gloas blocks carry a builder bid instead of an execution payload, the
		// blinded/full split does not exist from the gloas fork onwards.
		if proposal.Blinded {
			return VersionedSignedProposal{}, errors.New("gloas proposals do not support blinding")
		}

		if proposal.Gloas == nil {
			return VersionedSignedProposal{}, errors.New("no gloas proposal")
		}
	default:
		return VersionedSignedProposal{}, errors.New("unknown version")
	}

	return VersionedSignedProposal{VersionedSignedProposal: *proposal}, nil
}

// NewPartialVersionedSignedProposal validates and returns a new partial VersionedSignedProposal.
func NewPartialVersionedSignedProposal(proposal *eth2api.VersionedSignedProposal, shareIdx int) (ParSignedData, error) {
	wrap, err := NewVersionedSignedProposal(proposal)
	if err != nil {
		return ParSignedData{}, err
	}

	return ParSignedData{
		SignedData: wrap,
		ShareIdx:   shareIdx,
	}, nil
}

func NewVersionedSignedProposalFromBlindedProposal(bp *eth2api.VersionedSignedBlindedProposal) (VersionedSignedProposal, error) {
	wrap, err := NewVersionedSignedProposal(&eth2api.VersionedSignedProposal{
		Version:          bp.Version,
		Blinded:          true,
		BellatrixBlinded: bp.Bellatrix,
		CapellaBlinded:   bp.Capella,
		DenebBlinded:     bp.Deneb,
		ElectraBlinded:   bp.Electra,
		FuluBlinded:      bp.Fulu,
	})
	if err != nil {
		return VersionedSignedProposal{}, err
	}

	return wrap, nil
}

func NewPartialVersionedSignedBlindedProposal(bp *eth2api.VersionedSignedBlindedProposal, shareIdx int) (ParSignedData, error) {
	wrap, err := NewVersionedSignedProposal(&eth2api.VersionedSignedProposal{
		Version:          bp.Version,
		Blinded:          true,
		BellatrixBlinded: bp.Bellatrix,
		CapellaBlinded:   bp.Capella,
		DenebBlinded:     bp.Deneb,
		ElectraBlinded:   bp.Electra,
		FuluBlinded:      bp.Fulu,
	})
	if err != nil {
		return ParSignedData{}, err
	}

	return ParSignedData{
		SignedData: wrap,
		ShareIdx:   shareIdx,
	}, nil
}

// VersionedSignedProposal is a signed versioned proposal and implements SignedData.
type VersionedSignedProposal struct {
	eth2api.VersionedSignedProposal
}

func (p VersionedSignedProposal) ToBlinded() (eth2api.VersionedSignedBlindedProposal, error) {
	if !p.Blinded {
		return eth2api.VersionedSignedBlindedProposal{}, errors.New("proposal is not blinded")
	}

	return eth2api.VersionedSignedBlindedProposal{
		Version:   p.Version,
		Bellatrix: p.BellatrixBlinded,
		Capella:   p.CapellaBlinded,
		Deneb:     p.DenebBlinded,
		Electra:   p.ElectraBlinded,
		Fulu:      p.FuluBlinded,
	}, nil
}

// EPBSBid returns the execution payload bid the signed gloas proposal's beacon block commits to.
func (p VersionedSignedProposal) EPBSBid() (*gloas.ExecutionPayloadBid, error) {
	if p.Version != eth2spec.DataVersionGloas {
		return nil, errors.New("not a gloas proposal", z.Str("version", p.Version.String()))
	}

	if p.Gloas == nil || p.Gloas.Message == nil || p.Gloas.Message.Body == nil ||
		p.Gloas.Message.Body.SignedExecutionPayloadBid == nil || p.Gloas.Message.Body.SignedExecutionPayloadBid.Message == nil {
		return nil, errors.New("no gloas block execution payload bid")
	}

	return p.Gloas.Message.Body.SignedExecutionPayloadBid.Message, nil
}

func (p VersionedSignedProposal) Signature() Signature {
	switch p.Version {
	// No block nil checks since `NewVersionedSignedBeaconBlock` assumed.
	case eth2spec.DataVersionPhase0:
		return SigFromETH2(p.Phase0.Signature)
	case eth2spec.DataVersionAltair:
		return SigFromETH2(p.Altair.Signature)
	case eth2spec.DataVersionBellatrix:
		if p.Blinded {
			return SigFromETH2(p.BellatrixBlinded.Signature)
		}

		return SigFromETH2(p.Bellatrix.Signature)
	case eth2spec.DataVersionCapella:
		if p.Blinded {
			return SigFromETH2(p.CapellaBlinded.Signature)
		}

		return SigFromETH2(p.Capella.Signature)
	case eth2spec.DataVersionDeneb:
		if p.Blinded {
			return SigFromETH2(p.DenebBlinded.Signature)
		}

		return SigFromETH2(p.Deneb.SignedBlock.Signature)
	case eth2spec.DataVersionElectra:
		if p.Blinded {
			return SigFromETH2(p.ElectraBlinded.Signature)
		}

		return SigFromETH2(p.Electra.SignedBlock.Signature)
	case eth2spec.DataVersionFulu:
		if p.Blinded {
			return SigFromETH2(p.FuluBlinded.Signature)
		}

		return SigFromETH2(p.Fulu.SignedBlock.Signature)
	case eth2spec.DataVersionGloas:
		return SigFromETH2(p.Gloas.Signature)
	default:
		panic("unknown version") // Note this is avoided by using `NewVersionedSignedProposal`.
	}
}

func (p VersionedSignedProposal) SetSignature(sig Signature) (SignedData, error) {
	resp, err := p.clone()
	if err != nil {
		return nil, err
	}

	switch resp.Version {
	// No block nil checks since `NewVersionedSignedProposal` assumed.
	case eth2spec.DataVersionPhase0:
		resp.Phase0.Signature = sig.ToETH2()
	case eth2spec.DataVersionAltair:
		resp.Altair.Signature = sig.ToETH2()
	case eth2spec.DataVersionBellatrix:
		if resp.Blinded {
			resp.BellatrixBlinded.Signature = sig.ToETH2()
		} else {
			resp.Bellatrix.Signature = sig.ToETH2()
		}
	case eth2spec.DataVersionCapella:
		if resp.Blinded {
			resp.CapellaBlinded.Signature = sig.ToETH2()
		} else {
			resp.Capella.Signature = sig.ToETH2()
		}
	case eth2spec.DataVersionDeneb:
		if resp.Blinded {
			resp.DenebBlinded.Signature = sig.ToETH2()
		} else {
			resp.Deneb.SignedBlock.Signature = sig.ToETH2()
		}
	case eth2spec.DataVersionElectra:
		if resp.Blinded {
			resp.ElectraBlinded.Signature = sig.ToETH2()
		} else {
			resp.Electra.SignedBlock.Signature = sig.ToETH2()
		}
	case eth2spec.DataVersionFulu:
		if resp.Blinded {
			resp.FuluBlinded.Signature = sig.ToETH2()
		} else {
			resp.Fulu.SignedBlock.Signature = sig.ToETH2()
		}
	case eth2spec.DataVersionGloas:
		resp.Gloas.Signature = sig.ToETH2()
	default:
		return nil, errors.New("unknown type")
	}

	return resp, nil
}

func (p VersionedSignedProposal) MessageRoot() ([32]byte, error) {
	switch p.Version {
	// No block nil checks since `NewVersionedSignedProposal` assumed.
	case eth2spec.DataVersionPhase0:
		return p.Phase0.Message.HashTreeRoot()
	case eth2spec.DataVersionAltair:
		return p.Altair.Message.HashTreeRoot()
	case eth2spec.DataVersionBellatrix:
		if p.Blinded {
			return p.BellatrixBlinded.Message.HashTreeRoot()
		}

		return p.Bellatrix.Message.HashTreeRoot()
	case eth2spec.DataVersionCapella:
		if p.Blinded {
			return p.CapellaBlinded.Message.HashTreeRoot()
		}

		return p.Capella.Message.HashTreeRoot()
	case eth2spec.DataVersionDeneb:
		if p.Blinded {
			return p.DenebBlinded.Message.HashTreeRoot()
		}
		// if featureset.Enabled(featureset.GnosisBlockHotfix) {
		// 	// translate p.Deneb.SignedBlock to its Gnosis associate and return its hash tree root
		// 	sbGnosis := deneb.BeaconBlockToGnosis(*p.Deneb.SignedBlock.Message)
		// 	return sbGnosis.HashTreeRoot()
		// }

		return p.Deneb.SignedBlock.Message.HashTreeRoot()
	case eth2spec.DataVersionElectra:
		if p.Blinded {
			return p.ElectraBlinded.Message.HashTreeRoot()
		}

		return p.Electra.SignedBlock.Message.HashTreeRoot()
	case eth2spec.DataVersionFulu:
		if p.Blinded {
			return p.FuluBlinded.Message.HashTreeRoot()
		}

		return p.Fulu.SignedBlock.Message.HashTreeRoot()
	case eth2spec.DataVersionGloas:
		return p.Gloas.Message.HashTreeRoot()
	default:
		panic("unknown version") // Note this is avoided by using `NewVersionedSignedProposal`.
	}
}

func (p VersionedSignedProposal) Clone() (SignedData, error) {
	return p.clone()
}

// clone returns a copy of the VersionedSignedProposal.
// It is similar to Clone that returns the SignedData interface.
func (p VersionedSignedProposal) clone() (VersionedSignedProposal, error) {
	var resp VersionedSignedProposal

	err := cloneSSZMarshaler(p, &resp)
	if err != nil {
		return VersionedSignedProposal{}, errors.Wrap(err, "clone proposal")
	}

	return resp, nil
}

func (p VersionedSignedProposal) MarshalJSON() ([]byte, error) {
	var marshaller json.Marshaler

	switch p.Version {
	// No proposal nil checks since `NewVersionedSignedProposal` assumed.
	case eth2spec.DataVersionPhase0:
		marshaller = p.Phase0
	case eth2spec.DataVersionAltair:
		marshaller = p.Altair
	case eth2spec.DataVersionBellatrix:
		if p.Blinded {
			marshaller = p.BellatrixBlinded
		} else {
			marshaller = p.Bellatrix
		}
	case eth2spec.DataVersionCapella:
		if p.Blinded {
			marshaller = p.CapellaBlinded
		} else {
			marshaller = p.Capella
		}
	case eth2spec.DataVersionDeneb:
		if p.Blinded {
			marshaller = p.DenebBlinded
		} else {
			marshaller = p.Deneb
		}
	case eth2spec.DataVersionElectra:
		if p.Blinded {
			marshaller = p.ElectraBlinded
		} else {
			marshaller = p.Electra
		}
	case eth2spec.DataVersionFulu:
		if p.Blinded {
			marshaller = p.FuluBlinded
		} else {
			marshaller = p.Fulu
		}
	case eth2spec.DataVersionGloas:
		marshaller = p.Gloas
	default:
		return nil, errors.New("unknown version")
	}

	proposal, err := marshaller.MarshalJSON()
	if err != nil {
		return nil, errors.Wrap(err, "marshal proposal")
	}

	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		return nil, errors.Wrap(err, "convert version")
	}

	resp, err := json.Marshal(versionedRawBlockJSON{
		Version: version,
		Block:   proposal,
		Blinded: p.Blinded,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal wrapper")
	}

	return resp, nil
}

func (p *VersionedSignedProposal) UnmarshalJSON(input []byte) error {
	var raw versionedRawBlockJSON
	if err := json.Unmarshal(input, &raw); err != nil {
		return errors.Wrap(err, "unmarshal block")
	}

	resp := eth2api.VersionedSignedProposal{Version: raw.Version.ToETH2()}
	switch resp.Version {
	case eth2spec.DataVersionPhase0:
		block := new(eth2p0.SignedBeaconBlock)
		if err := json.Unmarshal(raw.Block, &block); err != nil {
			return errors.Wrap(err, "unmarshal phase0")
		}

		resp.Phase0 = block
	case eth2spec.DataVersionAltair:
		block := new(altair.SignedBeaconBlock)
		if err := json.Unmarshal(raw.Block, &block); err != nil {
			return errors.Wrap(err, "unmarshal altair")
		}

		resp.Altair = block
	case eth2spec.DataVersionBellatrix:
		if raw.Blinded {
			block := new(eth2bellatrix.SignedBlindedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal bellatrix blinded")
			}

			resp.BellatrixBlinded = block
		} else {
			block := new(bellatrix.SignedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal bellatrix")
			}

			resp.Bellatrix = block
		}
	case eth2spec.DataVersionCapella:
		if raw.Blinded {
			block := new(eth2capella.SignedBlindedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal capella blinded")
			}

			resp.CapellaBlinded = block
		} else {
			block := new(capella.SignedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal capella")
			}

			resp.Capella = block
		}
	case eth2spec.DataVersionDeneb:
		if raw.Blinded {
			block := new(eth2deneb.SignedBlindedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal deneb blinded")
			}

			resp.DenebBlinded = block
		} else {
			block := new(eth2deneb.SignedBlockContents)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal deneb")
			}

			resp.Deneb = block
		}
	case eth2spec.DataVersionElectra:
		if raw.Blinded {
			block := new(eth2electra.SignedBlindedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal electra blinded")
			}

			resp.ElectraBlinded = block
		} else {
			block := new(eth2electra.SignedBlockContents)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal electra")
			}

			resp.Electra = block
		}
	case eth2spec.DataVersionFulu:
		if raw.Blinded {
			block := new(eth2electra.SignedBlindedBeaconBlock) // Fulu blinded blocks have the same structure as electra blinded blocks.
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal fulu blinded")
			}

			resp.FuluBlinded = block
		} else {
			block := new(eth2fulu.SignedBlockContents)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal fulu")
			}

			resp.Fulu = block
		}
	case eth2spec.DataVersionGloas:
		if raw.Blinded {
			return errors.New("gloas proposals do not support blinding")
		}

		block := new(gloas.SignedBeaconBlock)
		if err := json.Unmarshal(raw.Block, &block); err != nil {
			return errors.Wrap(err, "unmarshal gloas")
		}

		resp.Gloas = block
	default:
		return errors.New("unknown version")
	}

	resp.Blinded = raw.Blinded

	p.VersionedSignedProposal = resp

	return nil
}

// versionedRawBlockJSON is a custom VersionedSignedBeaconBlock or VersionedSignedBlindedBeaconBlock serialiser.
type versionedRawBlockJSON struct {
	Version eth2util.DataVersion `json:"version"`
	Block   json.RawMessage      `json:"block"`
	Blinded bool                 `json:"blinded,omitempty"`
	// ExecutionPayloadIncluded discriminates the two arms of a gloas EPBS proposal,
	// which the pre-gloas blinded flag does not apply to. Nil for other versions.
	ExecutionPayloadIncluded *bool `json:"execution_payload_included,omitempty"`
	// PayloadContentsRoots commit to the execution payload contents of a self-built gloas
	// proposal agreed without them, see VersionedProposal. Nil when zero.
	PayloadContentsRoots *payloadContentsRootsJSON `json:"payload_contents_roots,omitempty"`
	// BuilderURL is the direct builder of a gloas proposal, see VersionedProposal. Gloas only.
	BuilderURL string `json:"builder_url,omitempty"`
	// ExecutionValue and ConsensusValue are the values of a gloas proposal in Wei, empty when unknown. Gloas only.
	ExecutionValue string `json:"execution_value,omitempty"`
	ConsensusValue string `json:"consensus_value,omitempty"`
}

// payloadContentsRootsJSON is the JSON form of PayloadContentsRoots.
type payloadContentsRootsJSON struct {
	Envelope eth2p0.Root `json:"envelope"`
	Blobs    eth2p0.Root `json:"blobs"`
}

// NewVersionedAttestation is a convenience function that returns a new wrapped attestation.
func NewVersionedAttestation(att *eth2spec.VersionedAttestation) (VersionedAttestation, error) {
	switch att.Version {
	case eth2spec.DataVersionPhase0:
		if att.Phase0 == nil {
			return VersionedAttestation{}, errors.New("no phase0 attestation")
		}
	case eth2spec.DataVersionAltair:
		if att.Altair == nil {
			return VersionedAttestation{}, errors.New("no altair attestation")
		}
	case eth2spec.DataVersionBellatrix:
		if att.Bellatrix == nil {
			return VersionedAttestation{}, errors.New("no bellatrix attestation")
		}
	case eth2spec.DataVersionCapella:
		if att.Capella == nil {
			return VersionedAttestation{}, errors.New("no capella attestation")
		}
	case eth2spec.DataVersionDeneb:
		if att.Deneb == nil {
			return VersionedAttestation{}, errors.New("no deneb attestation")
		}
	case eth2spec.DataVersionElectra:
		if att.Electra == nil {
			return VersionedAttestation{}, errors.New("no electra attestation")
		}
	case eth2spec.DataVersionFulu:
		if att.Fulu == nil {
			return VersionedAttestation{}, errors.New("no fulu attestation")
		}
	case eth2spec.DataVersionGloas:
		if att.Gloas == nil {
			return VersionedAttestation{}, errors.New("no gloas attestation")
		}
	default:
		return VersionedAttestation{}, errors.New("unknown version")
	}

	return VersionedAttestation{VersionedAttestation: *att}, nil
}

// NewPartialVersionedAttestation is a convenience function that returns a new partially signed attestation.
func NewPartialVersionedAttestation(att *eth2spec.VersionedAttestation, shareIdx int) (ParSignedData, error) {
	wrap, err := NewVersionedAttestation(att)
	if err != nil {
		return ParSignedData{}, err
	}

	return ParSignedData{
		SignedData: wrap,
		ShareIdx:   shareIdx,
	}, nil
}

// VersionedAttestation is a signed attestation and implements SignedData.
type VersionedAttestation struct {
	eth2spec.VersionedAttestation
}

func (a VersionedAttestation) MessageRoot() ([32]byte, error) {
	data, err := a.Data()
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "get attestation data")
	}

	return data.HashTreeRoot()
}

func (a VersionedAttestation) Clone() (SignedData, error) {
	return a.clone()
}

// clone returns a copy of the Attestation.
// It is similar to Clone that returns the SignedData interface.

func (a VersionedAttestation) clone() (VersionedAttestation, error) {
	var resp VersionedAttestation

	err := cloneSSZMarshaler(a, &resp)
	if err != nil {
		return VersionedAttestation{}, errors.Wrap(err, "clone attestation")
	}

	return resp, nil
}

func (a VersionedAttestation) AggregationBits() (bitfield.Bitlist, error) {
	aggBits, err := a.VersionedAttestation.AggregationBits()
	if err != nil {
		return nil, errors.Wrap(err, "get attestation aggregation bits")
	}

	return aggBits, nil
}

func (a VersionedAttestation) Signature() Signature {
	sig, err := a.VersionedAttestation.Signature()
	// This should never happen as if data is signed it should have data and signature in the object
	if err != nil {
		log.Error(context.Background(), "Failed to get attestation signature", err)
		return []byte{}
	}

	return SigFromETH2(sig)
}

func (a VersionedAttestation) SetSignature(sig Signature) (SignedData, error) {
	resp, err := a.clone()
	if err != nil {
		return nil, err
	}

	if a.IsEmpty() {
		return nil, errors.New("empty versioned attestation object")
	}

	switch a.Version {
	case eth2spec.DataVersionPhase0:
		resp.Phase0.Signature = sig.ToETH2()
	case eth2spec.DataVersionAltair:
		resp.Altair.Signature = sig.ToETH2()
	case eth2spec.DataVersionBellatrix:
		resp.Bellatrix.Signature = sig.ToETH2()
	case eth2spec.DataVersionCapella:
		resp.Capella.Signature = sig.ToETH2()
	case eth2spec.DataVersionDeneb:
		resp.Deneb.Signature = sig.ToETH2()
	case eth2spec.DataVersionElectra:
		resp.Electra.Signature = sig.ToETH2()
	case eth2spec.DataVersionFulu:
		resp.Fulu.Signature = sig.ToETH2()
	case eth2spec.DataVersionGloas:
		resp.Gloas.Signature = sig.ToETH2()
	default:
		return nil, errors.New("unknown attestation version", z.Str("version", a.Version.String()))
	}

	return resp, nil
}

func (a VersionedAttestation) MarshalJSON() ([]byte, error) {
	if a.IsEmpty() {
		return nil, errors.New("empty versioned attestation object")
	}

	var marshaller json.Marshaler

	switch a.Version {
	case eth2spec.DataVersionPhase0:
		marshaller = a.Phase0
	case eth2spec.DataVersionAltair:
		marshaller = a.Altair
	case eth2spec.DataVersionBellatrix:
		marshaller = a.Bellatrix
	case eth2spec.DataVersionCapella:
		marshaller = a.Capella
	case eth2spec.DataVersionDeneb:
		marshaller = a.Deneb
	case eth2spec.DataVersionElectra:
		marshaller = a.Electra
	case eth2spec.DataVersionFulu:
		marshaller = a.Fulu
	case eth2spec.DataVersionGloas:
		marshaller = a.Gloas
	default:
		return nil, errors.New("unknown attestation version", z.Str("version", a.Version.String()))
	}

	attestation, err := marshaller.MarshalJSON()
	if err != nil {
		return nil, errors.Wrap(err, "marshal attestation")
	}

	version, err := eth2util.DataVersionFromETH2(a.Version)
	if err != nil {
		return nil, errors.Wrap(err, "convert version")
	}

	resp, err := json.Marshal(versionedRawAttestationJSON{
		Version:        version,
		ValidatorIndex: a.ValidatorIndex,
		Attestation:    attestation,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal wrapper")
	}

	return resp, nil
}

// unmarshalVersionedAttestationJSON unmarshals a versionedRawAttestationJSON envelope into a versioned attestation.
func unmarshalVersionedAttestationJSON(input []byte) (eth2spec.VersionedAttestation, error) {
	var raw versionedRawAttestationJSON
	if err := json.Unmarshal(input, &raw); err != nil {
		return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal attestation")
	}

	resp := eth2spec.VersionedAttestation{Version: raw.Version.ToETH2()}
	switch resp.Version {
	case eth2spec.DataVersionPhase0:
		att := new(eth2p0.Attestation)

		err := json.Unmarshal(raw.Attestation, &att)
		if err != nil {
			return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal phase0")
		}

		resp.Phase0 = att
	case eth2spec.DataVersionAltair:
		att := new(eth2p0.Attestation)

		err := json.Unmarshal(raw.Attestation, &att)
		if err != nil {
			return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal altair")
		}

		resp.Altair = att
	case eth2spec.DataVersionBellatrix:
		att := new(eth2p0.Attestation)

		err := json.Unmarshal(raw.Attestation, &att)
		if err != nil {
			return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal bellatrix")
		}

		resp.Bellatrix = att
	case eth2spec.DataVersionCapella:
		att := new(eth2p0.Attestation)

		err := json.Unmarshal(raw.Attestation, &att)
		if err != nil {
			return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal capella")
		}

		resp.Capella = att
	case eth2spec.DataVersionDeneb:
		att := new(eth2p0.Attestation)

		err := json.Unmarshal(raw.Attestation, &att)
		if err != nil {
			return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal deneb")
		}

		resp.Deneb = att
	case eth2spec.DataVersionElectra:
		att := new(eth2e.Attestation)

		err := json.Unmarshal(raw.Attestation, &att)
		if err != nil {
			return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal electra")
		}

		resp.Electra = att
	case eth2spec.DataVersionFulu:
		att := new(eth2e.Attestation)

		err := json.Unmarshal(raw.Attestation, &att)
		if err != nil {
			return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal fulu")
		}

		resp.Fulu = att
	case eth2spec.DataVersionGloas:
		att := new(gloas.Attestation)

		err := json.Unmarshal(raw.Attestation, &att)
		if err != nil {
			return eth2spec.VersionedAttestation{}, errors.Wrap(err, "unmarshal gloas")
		}

		resp.Gloas = att
	default:
		return eth2spec.VersionedAttestation{}, errors.New("unknown attestation version", z.Str("version", resp.Version.String()))
	}

	resp.ValidatorIndex = raw.ValidatorIndex

	return resp, nil
}

func (a *VersionedAttestation) UnmarshalJSON(b []byte) error {
	resp, err := unmarshalVersionedAttestationJSON(b)
	if err != nil {
		return err
	}

	a.VersionedAttestation = resp

	return nil
}

// versionedRawAttestationJSON is a custom VersionedAttestation serialiser.
type versionedRawAttestationJSON struct {
	Version        eth2util.DataVersion   `json:"version"`
	ValidatorIndex *eth2p0.ValidatorIndex `json:"validator_index"`
	Attestation    json.RawMessage        `json:"attestation"`
}

// NewSignedVoluntaryExit is a convenience function that returns a new signed voluntary exit.
func NewSignedVoluntaryExit(exit *eth2p0.SignedVoluntaryExit) SignedVoluntaryExit {
	return SignedVoluntaryExit{SignedVoluntaryExit: *exit}
}

// NewPartialSignedVoluntaryExit is a convenience function that returns a new partially signed voluntary exit.
func NewPartialSignedVoluntaryExit(exit *eth2p0.SignedVoluntaryExit, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSignedVoluntaryExit(exit),
		ShareIdx:   shareIdx,
	}
}

type SignedVoluntaryExit struct {
	eth2p0.SignedVoluntaryExit
}

func (e SignedVoluntaryExit) MessageRoot() ([32]byte, error) {
	return e.Message.HashTreeRoot()
}

func (e SignedVoluntaryExit) Clone() (SignedData, error) {
	return e.clone()
}

// clone returns a copy of the SignedVoluntaryExit.
// It is similar to Clone that returns the SignedData interface.
func (e SignedVoluntaryExit) clone() (SignedVoluntaryExit, error) {
	var resp SignedVoluntaryExit

	err := cloneJSONMarshaler(e, &resp)
	if err != nil {
		return SignedVoluntaryExit{}, errors.Wrap(err, "clone exit")
	}

	return resp, nil
}

func (e SignedVoluntaryExit) Signature() Signature {
	return SigFromETH2(e.SignedVoluntaryExit.Signature)
}

func (e SignedVoluntaryExit) SetSignature(sig Signature) (SignedData, error) {
	resp, err := e.clone()
	if err != nil {
		return nil, err
	}

	resp.SignedVoluntaryExit.Signature = sig.ToETH2()

	return resp, nil
}

func (e SignedVoluntaryExit) MarshalJSON() ([]byte, error) {
	return e.SignedVoluntaryExit.MarshalJSON()
}

func (e *SignedVoluntaryExit) UnmarshalJSON(b []byte) error {
	return e.SignedVoluntaryExit.UnmarshalJSON(b)
}

// versionedRawValidatorRegistrationJSON is a custom VersionedSignedValidator serialiser.
type versionedRawValidatorRegistrationJSON struct {
	Version      eth2util.BuilderVersion `json:"version"`
	Registration json.RawMessage         `json:"registration"`
}

// NewVersionedSignedValidatorRegistration is a convenience function that returns a new signed validator (builder) registration.
func NewVersionedSignedValidatorRegistration(registration *eth2api.VersionedSignedValidatorRegistration) (VersionedSignedValidatorRegistration, error) {
	switch registration.Version {
	case eth2spec.BuilderVersionV1:
		if registration.V1 == nil {
			return VersionedSignedValidatorRegistration{}, errors.New("no V1 registration")
		}
	default:
		return VersionedSignedValidatorRegistration{}, errors.New("unknown version")
	}

	return VersionedSignedValidatorRegistration{VersionedSignedValidatorRegistration: *registration}, nil
}

// NewPartialVersionedSignedValidatorRegistration is a convenience function that returns a new partially signed validator (builder) registration.
func NewPartialVersionedSignedValidatorRegistration(registration *eth2api.VersionedSignedValidatorRegistration, shareIdx int) (ParSignedData, error) {
	wrap, err := NewVersionedSignedValidatorRegistration(registration)
	if err != nil {
		return ParSignedData{}, err
	}

	return ParSignedData{
		SignedData: wrap,
		ShareIdx:   shareIdx,
	}, nil
}

// VersionedSignedValidatorRegistration is a signed versioned validator (builder) registration and implements SignedData.
type VersionedSignedValidatorRegistration struct {
	eth2api.VersionedSignedValidatorRegistration
}

func (r VersionedSignedValidatorRegistration) MessageRoot() ([32]byte, error) {
	switch r.Version {
	case eth2spec.BuilderVersionV1:
		return r.V1.Message.HashTreeRoot()
	default:
		panic("unknown version")
	}
}

func (r VersionedSignedValidatorRegistration) Clone() (SignedData, error) {
	return r.clone()
}

// clone returns a copy of the VersionedSignedValidatorRegistration.
// It is similar to Clone that returns the SignedData interface.

func (r VersionedSignedValidatorRegistration) clone() (VersionedSignedValidatorRegistration, error) {
	var resp VersionedSignedValidatorRegistration

	err := cloneJSONMarshaler(r, &resp)
	if err != nil {
		return VersionedSignedValidatorRegistration{}, errors.Wrap(err, "clone registration")
	}

	return resp, nil
}

func (r VersionedSignedValidatorRegistration) Signature() Signature {
	switch r.Version {
	case eth2spec.BuilderVersionV1:
		return SigFromETH2(r.V1.Signature)
	default:
		panic("unknown version")
	}
}

func (r VersionedSignedValidatorRegistration) SetSignature(sig Signature) (SignedData, error) {
	resp, err := r.clone()
	if err != nil {
		return nil, err
	}

	switch resp.Version {
	case eth2spec.BuilderVersionV1:
		resp.V1.Signature = sig.ToETH2()
	default:
		return nil, errors.New("unknown type")
	}

	return resp, nil
}

func (r VersionedSignedValidatorRegistration) MarshalJSON() ([]byte, error) {
	var marshaller json.Marshaler

	switch r.Version {
	case eth2spec.BuilderVersionV1:
		marshaller = r.V1
	default:
		return nil, errors.New("unknown version")
	}

	registration, err := marshaller.MarshalJSON()
	if err != nil {
		return nil, errors.Wrap(err, "marshal registration")
	}

	version, err := eth2util.BuilderVersionFromETH2(r.Version)
	if err != nil {
		return nil, errors.Wrap(err, "convert version")
	}

	resp, err := json.Marshal(versionedRawValidatorRegistrationJSON{
		Version:      version,
		Registration: registration,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal wrapper")
	}

	return resp, nil
}

func (r *VersionedSignedValidatorRegistration) UnmarshalJSON(input []byte) error {
	var raw versionedRawValidatorRegistrationJSON
	if err := json.Unmarshal(input, &raw); err != nil {
		return errors.Wrap(err, "unmarshal validator (builder) registration")
	}

	resp := eth2api.VersionedSignedValidatorRegistration{Version: raw.Version.ToETH2()}
	switch resp.Version {
	case eth2spec.BuilderVersionV1:
		registration := new(eth2v1.SignedValidatorRegistration)
		if err := json.Unmarshal(raw.Registration, &registration); err != nil {
			return errors.Wrap(err, "unmarshal V1 registration")
		}

		resp.V1 = registration
	default:
		return errors.New("unknown version")
	}

	r.VersionedSignedValidatorRegistration = resp

	return nil
}

// NewSignedRandao is a convenience function that returns a new signed Randao Reveal.
func NewSignedRandao(epoch eth2p0.Epoch, randao eth2p0.BLSSignature) SignedRandao {
	return SignedRandao{
		SignedEpoch: eth2util.SignedEpoch{
			Epoch:     epoch,
			Signature: randao,
		},
	}
}

// NewPartialSignedRandao is a convenience function that returns a new partially signed Randao Reveal.
func NewPartialSignedRandao(epoch eth2p0.Epoch, randao eth2p0.BLSSignature, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: SignedRandao{SignedEpoch: eth2util.SignedEpoch{
			Epoch:     epoch,
			Signature: randao,
		}},
		ShareIdx: shareIdx,
	}
}

// SignedRandao is a signed Randao Reveal which implements SignedData.
type SignedRandao struct {
	eth2util.SignedEpoch
}

func (s SignedRandao) MessageRoot() ([32]byte, error) {
	return s.HashTreeRoot()
}

func (s SignedRandao) Signature() Signature {
	return SigFromETH2(s.SignedEpoch.Signature)
}

func (s SignedRandao) SetSignature(sig Signature) (SignedData, error) {
	resp, err := s.clone()
	if err != nil {
		return nil, err
	}

	resp.SignedEpoch.Signature = sig.ToETH2()

	return resp, nil
}

func (s SignedRandao) Clone() (SignedData, error) {
	return s.clone()
}

func (s SignedRandao) MarshalJSON() ([]byte, error) {
	return s.SignedEpoch.MarshalJSON()
}

func (s *SignedRandao) UnmarshalJSON(input []byte) error {
	return s.SignedEpoch.UnmarshalJSON(input)
}

func (s SignedRandao) clone() (SignedRandao, error) {
	var resp SignedRandao

	err := cloneJSONMarshaler(s, &resp)
	if err != nil {
		return SignedRandao{}, errors.Wrap(err, "clone randao")
	}

	return resp, nil
}

// NewBeaconCommitteeSelection is a convenience function which returns new signed BeaconCommitteeSelection.
func NewBeaconCommitteeSelection(selection *eth2v1.BeaconCommitteeSelection) BeaconCommitteeSelection {
	return BeaconCommitteeSelection{
		BeaconCommitteeSelection: *selection,
	}
}

// NewPartialSignedBeaconCommitteeSelection is a convenience function which returns new partially signed BeaconCommitteeSelection.
func NewPartialSignedBeaconCommitteeSelection(selection *eth2v1.BeaconCommitteeSelection, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewBeaconCommitteeSelection(selection),
		ShareIdx:   shareIdx,
	}
}

// BeaconCommitteeSelection wraps a BeaconCommitteeSelection which implements SignedData.
type BeaconCommitteeSelection struct {
	eth2v1.BeaconCommitteeSelection
}

func (s BeaconCommitteeSelection) MessageRoot() ([32]byte, error) {
	return eth2util.SlotHashRoot(s.Slot)
}

func (s BeaconCommitteeSelection) Signature() Signature {
	return SigFromETH2(s.SelectionProof)
}

func (s BeaconCommitteeSelection) SetSignature(sig Signature) (SignedData, error) {
	resp, err := s.clone()
	if err != nil {
		return nil, err
	}

	resp.SelectionProof = sig.ToETH2()

	return resp, nil
}

func (s BeaconCommitteeSelection) Clone() (SignedData, error) {
	return s.clone()
}

func (s BeaconCommitteeSelection) clone() (BeaconCommitteeSelection, error) {
	var resp BeaconCommitteeSelection

	err := cloneJSONMarshaler(s, &resp)
	if err != nil {
		return BeaconCommitteeSelection{}, errors.Wrap(err, "clone BeaconCommitteeSubscription")
	}

	return resp, nil
}

func (s BeaconCommitteeSelection) MarshalJSON() ([]byte, error) {
	return s.BeaconCommitteeSelection.MarshalJSON()
}

func (s *BeaconCommitteeSelection) UnmarshalJSON(input []byte) error {
	return s.BeaconCommitteeSelection.UnmarshalJSON(input)
}

// NewSyncCommitteeSelection is a convenience function which returns new signed SyncCommitteeSelection.
func NewSyncCommitteeSelection(selection *eth2v1.SyncCommitteeSelection) SyncCommitteeSelection {
	return SyncCommitteeSelection{
		SyncCommitteeSelection: *selection,
	}
}

// NewPartialSignedSyncCommitteeSelection is a convenience function which returns new partially signed SyncCommitteeSelection.
func NewPartialSignedSyncCommitteeSelection(selection *eth2v1.SyncCommitteeSelection, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSyncCommitteeSelection(selection),
		ShareIdx:   shareIdx,
	}
}

// SyncSubcommitteeIndex returns the sync subcommittee index that keys partial
// signatures for sync-committee aggregator duties (DutyPrepareSyncContribution
// and DutySyncContribution), read from the signed payload. It returns 0 for all
// other duty types, which are keyed by pubkey alone.
func SyncSubcommitteeIndex(typ DutyType, data SignedData) (SubcommitteeIndex, error) {
	if !IsSyncSubcommitteeDuty(typ) {
		return 0, nil
	}

	switch d := data.(type) {
	case SyncCommitteeSelection:
		return SubcommitteeIndex(d.SubcommitteeIndex), nil
	case SignedSyncContributionAndProof:
		return SubcommitteeIndex(d.Message.Contribution.SubcommitteeIndex), nil
	default:
		return 0, errors.New("signed data is not a sync-committee aggregator duty")
	}
}

// SyncCommitteeSelection wraps an eth2exp.SyncCommitteeSelection and implements SignedData.
type SyncCommitteeSelection struct {
	eth2v1.SyncCommitteeSelection
}

// MessageRoot returns the signing roots for the provided SyncCommitteeSelection.
// Refer https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#syncaggregatorselectiondata
func (s SyncCommitteeSelection) MessageRoot() ([32]byte, error) {
	data := altair.SyncAggregatorSelectionData{
		Slot:              s.Slot,
		SubcommitteeIndex: s.SubcommitteeIndex,
	}

	return data.HashTreeRoot()
}

func (s SyncCommitteeSelection) Signature() Signature {
	return SigFromETH2(s.SelectionProof)
}

func (s SyncCommitteeSelection) SetSignature(sig Signature) (SignedData, error) {
	resp, err := s.clone()
	if err != nil {
		return nil, err
	}

	resp.SelectionProof = sig.ToETH2()

	return resp, nil
}

func (s SyncCommitteeSelection) Clone() (SignedData, error) {
	return s.clone()
}

func (s SyncCommitteeSelection) clone() (SyncCommitteeSelection, error) {
	var resp SyncCommitteeSelection

	err := cloneJSONMarshaler(s, &resp)
	if err != nil {
		return SyncCommitteeSelection{}, errors.Wrap(err, "clone SyncCommitteeSubscription")
	}

	return resp, nil
}

func (s SyncCommitteeSelection) MarshalJSON() ([]byte, error) {
	return s.SyncCommitteeSelection.MarshalJSON()
}

func (s *SyncCommitteeSelection) UnmarshalJSON(input []byte) error {
	return s.SyncCommitteeSelection.UnmarshalJSON(input)
}

// NewSignedAggregateAndProof is a convenience function which returns a new signed SignedAggregateAndProof.
func NewSignedAggregateAndProof(data *eth2p0.SignedAggregateAndProof) SignedAggregateAndProof {
	return SignedAggregateAndProof{SignedAggregateAndProof: *data}
}

// NewPartialSignedAggregateAndProof is a convenience function which returns a new partially signed SignedAggregateAndProof.
func NewPartialSignedAggregateAndProof(data *eth2p0.SignedAggregateAndProof, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSignedAggregateAndProof(data),
		ShareIdx:   shareIdx,
	}
}

// SignedAggregateAndProof wraps eth2p0.SignedAggregateAndProof and implements SignedData.
type SignedAggregateAndProof struct {
	eth2p0.SignedAggregateAndProof
}

func (s SignedAggregateAndProof) MessageRoot() ([32]byte, error) {
	return s.Message.HashTreeRoot()
}

func (s SignedAggregateAndProof) Signature() Signature {
	return SigFromETH2(s.SignedAggregateAndProof.Signature)
}

func (s SignedAggregateAndProof) SetSignature(sig Signature) (SignedData, error) {
	resp, err := s.clone()
	if err != nil {
		return nil, err
	}

	resp.SignedAggregateAndProof.Signature = sig.ToETH2()

	return resp, nil
}

func (s SignedAggregateAndProof) Clone() (SignedData, error) {
	return s.clone()
}

func (s SignedAggregateAndProof) clone() (SignedAggregateAndProof, error) {
	var resp SignedAggregateAndProof

	err := cloneSSZMarshaler(s, &resp)
	if err != nil {
		return SignedAggregateAndProof{}, errors.Wrap(err, "clone signed aggregate and proof")
	}

	return resp, nil
}

func (s SignedAggregateAndProof) MarshalJSON() ([]byte, error) {
	return s.SignedAggregateAndProof.MarshalJSON()
}

func (s *SignedAggregateAndProof) UnmarshalJSON(input []byte) error {
	return s.SignedAggregateAndProof.UnmarshalJSON(input)
}

func (s SignedAggregateAndProof) MarshalSSZ() ([]byte, error) {
	return s.SignedAggregateAndProof.MarshalSSZ()
}

func (s SignedAggregateAndProof) MarshalSSZTo(dst []byte) ([]byte, error) {
	return s.SignedAggregateAndProof.MarshalSSZTo(dst)
}

func (s SignedAggregateAndProof) SizeSSZ() int {
	return s.SignedAggregateAndProof.SizeSSZ()
}

func (s *SignedAggregateAndProof) UnmarshalSSZ(b []byte) error {
	return s.SignedAggregateAndProof.UnmarshalSSZ(b)
}

// NewVersionedSignedAggregateAndProof is a convenience function which returns a new signed VersionedSignedAggregateAndProof.
func NewVersionedSignedAggregateAndProof(data *eth2spec.VersionedSignedAggregateAndProof) VersionedSignedAggregateAndProof {
	return VersionedSignedAggregateAndProof{VersionedSignedAggregateAndProof: *data}
}

// NewPartialVersionedSignedAggregateAndProof is a convenience function which returns a new partially signed VersionedSignedAggregateAndProof.
func NewPartialVersionedSignedAggregateAndProof(data *eth2spec.VersionedSignedAggregateAndProof, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewVersionedSignedAggregateAndProof(data),
		ShareIdx:   shareIdx,
	}
}

// VersionedSignedAggregateAndProof wraps eth2spec.VersionedSignedAggregateAndProof and implements SignedData.
type VersionedSignedAggregateAndProof struct {
	eth2spec.VersionedSignedAggregateAndProof
}

func (ap VersionedSignedAggregateAndProof) MessageRoot() ([32]byte, error) {
	switch ap.Version {
	case eth2spec.DataVersionPhase0:
		if ap.Phase0 == nil {
			return [32]byte{}, errors.New("unmarshal phase0")
		}

		return ap.Phase0.Message.HashTreeRoot()
	case eth2spec.DataVersionAltair:
		if ap.Altair == nil {
			return [32]byte{}, errors.New("unmarshal altair")
		}

		return ap.Altair.Message.HashTreeRoot()
	case eth2spec.DataVersionBellatrix:
		if ap.Bellatrix == nil {
			return [32]byte{}, errors.New("unmarshal bellatrix")
		}

		return ap.Bellatrix.Message.HashTreeRoot()
	case eth2spec.DataVersionCapella:
		if ap.Capella == nil {
			return [32]byte{}, errors.New("unmarshal capella")
		}

		return ap.Capella.Message.HashTreeRoot()
	case eth2spec.DataVersionDeneb:
		if ap.Deneb == nil {
			return [32]byte{}, errors.New("unmarshal deneb")
		}

		return ap.Deneb.Message.HashTreeRoot()
	case eth2spec.DataVersionElectra:
		if ap.Electra == nil {
			return [32]byte{}, errors.New("unmarshal electra")
		}

		return ap.Electra.Message.HashTreeRoot()
	case eth2spec.DataVersionFulu:
		if ap.Fulu == nil {
			return [32]byte{}, errors.New("unmarshal fulu")
		}

		return ap.Fulu.Message.HashTreeRoot()
	case eth2spec.DataVersionGloas:
		if ap.Gloas == nil {
			return [32]byte{}, errors.New("unmarshal gloas")
		}

		return ap.Gloas.Message.HashTreeRoot()
	default:
		return [32]byte{}, errors.New("unknown version")
	}
}

func (ap VersionedSignedAggregateAndProof) Signature() Signature {
	switch ap.Version {
	case eth2spec.DataVersionPhase0:
		if ap.Phase0 == nil {
			return Signature{}
		}

		return SigFromETH2(ap.Phase0.Signature)
	case eth2spec.DataVersionAltair:
		if ap.Altair == nil {
			return Signature{}
		}

		return SigFromETH2(ap.Altair.Signature)
	case eth2spec.DataVersionBellatrix:
		if ap.Bellatrix == nil {
			return Signature{}
		}

		return SigFromETH2(ap.Bellatrix.Signature)
	case eth2spec.DataVersionCapella:
		if ap.Capella == nil {
			return Signature{}
		}

		return SigFromETH2(ap.Capella.Signature)
	case eth2spec.DataVersionDeneb:
		if ap.Deneb == nil {
			return Signature{}
		}

		return SigFromETH2(ap.Deneb.Signature)
	case eth2spec.DataVersionElectra:
		if ap.Electra == nil {
			return Signature{}
		}

		return SigFromETH2(ap.Electra.Signature)
	case eth2spec.DataVersionFulu:
		if ap.Fulu == nil {
			return Signature{}
		}

		return SigFromETH2(ap.Fulu.Signature)
	case eth2spec.DataVersionGloas:
		if ap.Gloas == nil {
			return Signature{}
		}

		return SigFromETH2(ap.Gloas.Signature)
	default:
		return Signature{}
	}
}

func (ap VersionedSignedAggregateAndProof) SetSignature(sig Signature) (SignedData, error) {
	resp, err := ap.clone()
	if err != nil {
		return nil, err
	}

	switch ap.Version {
	case eth2spec.DataVersionPhase0:
		if ap.Phase0 == nil {
			return nil, errors.New("unmarshal phase0")
		}

		resp.Phase0.Signature = sig.ToETH2()
	case eth2spec.DataVersionAltair:
		if ap.Altair == nil {
			return nil, errors.New("unmarshal altair")
		}

		resp.Altair.Signature = sig.ToETH2()
	case eth2spec.DataVersionBellatrix:
		if ap.Bellatrix == nil {
			return nil, errors.New("unmarshal bellatrix")
		}

		resp.Bellatrix.Signature = sig.ToETH2()
	case eth2spec.DataVersionCapella:
		if ap.Capella == nil {
			return nil, errors.New("unmarshal capella")
		}

		resp.Capella.Signature = sig.ToETH2()
	case eth2spec.DataVersionDeneb:
		if ap.Deneb == nil {
			return nil, errors.New("unmarshal deneb")
		}

		resp.Deneb.Signature = sig.ToETH2()
	case eth2spec.DataVersionElectra:
		if ap.Electra == nil {
			return nil, errors.New("unmarshal electra")
		}

		resp.Electra.Signature = sig.ToETH2()
	case eth2spec.DataVersionFulu:
		if ap.Fulu == nil {
			return nil, errors.New("unmarshal fulu")
		}

		resp.Fulu.Signature = sig.ToETH2()
	case eth2spec.DataVersionGloas:
		if ap.Gloas == nil {
			return nil, errors.New("unmarshal gloas")
		}

		resp.Gloas.Signature = sig.ToETH2()
	default:
		return nil, errors.New("unknown version")
	}

	return resp, nil
}

func (ap VersionedSignedAggregateAndProof) Clone() (SignedData, error) {
	return ap.clone()
}

func (ap VersionedSignedAggregateAndProof) clone() (VersionedSignedAggregateAndProof, error) {
	var resp VersionedSignedAggregateAndProof

	err := cloneSSZMarshaler(ap, &resp)
	if err != nil {
		return VersionedSignedAggregateAndProof{}, errors.Wrap(err, "clone signed aggregate and proof")
	}

	return resp, nil
}

func (ap VersionedSignedAggregateAndProof) MarshalJSON() ([]byte, error) {
	if ap.IsEmpty() {
		return nil, errors.New("empty versioned signedAggregateAndProof object")
	}

	var marshaller json.Marshaler

	switch ap.Version {
	case eth2spec.DataVersionPhase0:
		marshaller = ap.Phase0
	case eth2spec.DataVersionAltair:
		marshaller = ap.Altair
	case eth2spec.DataVersionBellatrix:
		marshaller = ap.Bellatrix
	case eth2spec.DataVersionCapella:
		marshaller = ap.Capella
	case eth2spec.DataVersionDeneb:
		marshaller = ap.Deneb
	case eth2spec.DataVersionElectra:
		marshaller = ap.Electra
	case eth2spec.DataVersionFulu:
		marshaller = ap.Fulu
	case eth2spec.DataVersionGloas:
		marshaller = ap.Gloas
	default:
		return nil, errors.New("unknown signedAggregateAndProof version", z.Str("version", ap.Version.String()))
	}

	signedAggregateAndProof, err := marshaller.MarshalJSON()
	if err != nil {
		return nil, errors.Wrap(err, "marshal signedAggregateAndProof")
	}

	version, err := eth2util.DataVersionFromETH2(ap.Version)
	if err != nil {
		return nil, errors.Wrap(err, "convert version")
	}

	resp, err := json.Marshal(versionedRawAggregateAndProofJSON{
		Version:           version,
		AggregateAndProof: signedAggregateAndProof,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal wrapper")
	}

	return resp, nil
}

func (ap *VersionedSignedAggregateAndProof) UnmarshalJSON(input []byte) error {
	var raw versionedRawAggregateAndProofJSON
	if err := json.Unmarshal(input, &raw); err != nil {
		return errors.Wrap(err, "unmarshal aggregateAndProof")
	}

	resp := eth2spec.VersionedSignedAggregateAndProof{Version: raw.Version.ToETH2()}
	switch resp.Version {
	case eth2spec.DataVersionPhase0:
		aggregateAndProof := new(eth2p0.SignedAggregateAndProof)
		if err := json.Unmarshal(raw.AggregateAndProof, &aggregateAndProof); err != nil {
			return errors.Wrap(err, "unmarshal phase0")
		}

		resp.Phase0 = aggregateAndProof
	case eth2spec.DataVersionAltair:
		aggregateAndProof := new(eth2p0.SignedAggregateAndProof)
		if err := json.Unmarshal(raw.AggregateAndProof, &aggregateAndProof); err != nil {
			return errors.Wrap(err, "unmarshal altair")
		}

		resp.Altair = aggregateAndProof
	case eth2spec.DataVersionBellatrix:
		aggregateAndProof := new(eth2p0.SignedAggregateAndProof)
		if err := json.Unmarshal(raw.AggregateAndProof, &aggregateAndProof); err != nil {
			return errors.Wrap(err, "unmarshal bellatrix")
		}

		resp.Bellatrix = aggregateAndProof
	case eth2spec.DataVersionCapella:
		aggregateAndProof := new(eth2p0.SignedAggregateAndProof)
		if err := json.Unmarshal(raw.AggregateAndProof, &aggregateAndProof); err != nil {
			return errors.Wrap(err, "unmarshal capella")
		}

		resp.Capella = aggregateAndProof
	case eth2spec.DataVersionDeneb:
		aggregateAndProof := new(eth2p0.SignedAggregateAndProof)
		if err := json.Unmarshal(raw.AggregateAndProof, &aggregateAndProof); err != nil {
			return errors.Wrap(err, "unmarshal deneb")
		}

		resp.Deneb = aggregateAndProof
	case eth2spec.DataVersionElectra:
		aggregateAndProof := new(eth2e.SignedAggregateAndProof)
		if err := json.Unmarshal(raw.AggregateAndProof, &aggregateAndProof); err != nil {
			return errors.Wrap(err, "unmarshal electra")
		}

		resp.Electra = aggregateAndProof
	case eth2spec.DataVersionFulu:
		aggregateAndProof := new(eth2e.SignedAggregateAndProof)
		if err := json.Unmarshal(raw.AggregateAndProof, &aggregateAndProof); err != nil {
			return errors.Wrap(err, "unmarshal fulu")
		}

		resp.Fulu = aggregateAndProof
	case eth2spec.DataVersionGloas:
		aggregateAndProof := new(gloas.SignedAggregateAndProof)
		if err := json.Unmarshal(raw.AggregateAndProof, &aggregateAndProof); err != nil {
			return errors.Wrap(err, "unmarshal gloas")
		}

		resp.Gloas = aggregateAndProof
	default:
		return errors.New("unknown version")
	}

	ap.VersionedSignedAggregateAndProof = resp

	return nil
}

func (ap VersionedSignedAggregateAndProof) Data() *eth2p0.AttestationData {
	switch ap.Version {
	case eth2spec.DataVersionPhase0:
		if ap.Phase0 == nil {
			return nil
		}

		return ap.Phase0.Message.Aggregate.Data
	case eth2spec.DataVersionAltair:
		if ap.Altair == nil {
			return nil
		}

		return ap.Altair.Message.Aggregate.Data
	case eth2spec.DataVersionBellatrix:
		if ap.Bellatrix == nil {
			return nil
		}

		return ap.Bellatrix.Message.Aggregate.Data
	case eth2spec.DataVersionCapella:
		if ap.Capella == nil {
			return nil
		}

		return ap.Capella.Message.Aggregate.Data
	case eth2spec.DataVersionDeneb:
		if ap.Deneb == nil {
			return nil
		}

		return ap.Deneb.Message.Aggregate.Data
	case eth2spec.DataVersionElectra:
		if ap.Electra == nil {
			return nil
		}

		return ap.Electra.Message.Aggregate.Data
	case eth2spec.DataVersionFulu:
		if ap.Fulu == nil {
			return nil
		}

		return ap.Fulu.Message.Aggregate.Data
	case eth2spec.DataVersionGloas:
		if ap.Gloas == nil {
			return nil
		}

		return ap.Gloas.Message.Aggregate.Data
	default:
		return nil
	}
}

func (ap VersionedSignedAggregateAndProof) AggregationBits() bitfield.Bitlist {
	switch ap.Version {
	case eth2spec.DataVersionPhase0:
		if ap.Phase0 == nil {
			return nil
		}

		return ap.Phase0.Message.Aggregate.AggregationBits
	case eth2spec.DataVersionAltair:
		if ap.Altair == nil {
			return nil
		}

		return ap.Altair.Message.Aggregate.AggregationBits
	case eth2spec.DataVersionBellatrix:
		if ap.Bellatrix == nil {
			return nil
		}

		return ap.Bellatrix.Message.Aggregate.AggregationBits
	case eth2spec.DataVersionCapella:
		if ap.Capella == nil {
			return nil
		}

		return ap.Capella.Message.Aggregate.AggregationBits
	case eth2spec.DataVersionDeneb:
		if ap.Deneb == nil {
			return nil
		}

		return ap.Deneb.Message.Aggregate.AggregationBits
	case eth2spec.DataVersionElectra:
		if ap.Electra == nil {
			return nil
		}

		return ap.Electra.Message.Aggregate.AggregationBits
	case eth2spec.DataVersionFulu:
		if ap.Fulu == nil {
			return nil
		}

		return ap.Fulu.Message.Aggregate.AggregationBits
	case eth2spec.DataVersionGloas:
		if ap.Gloas == nil {
			return nil
		}

		return ap.Gloas.Message.Aggregate.AggregationBits
	default:
		return nil
	}
}

// versionedRawAggregateAndProofJSON is a custom VersionedAttestation serialiser.
type versionedRawAggregateAndProofJSON struct {
	Version           eth2util.DataVersion `json:"version"`
	AggregateAndProof json.RawMessage      `json:"aggregate_and_proof"`
}

// SyncCommitteeMessage: https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#synccommitteemessage.

// NewSignedSyncMessage is a convenience function which returns new signed SignedSyncMessage.
func NewSignedSyncMessage(data *altair.SyncCommitteeMessage) SignedSyncMessage {
	return SignedSyncMessage{SyncCommitteeMessage: *data}
}

// NewPartialSignedSyncMessage is a convenience function which returns a new partially signed SignedSyncMessage.
func NewPartialSignedSyncMessage(data *altair.SyncCommitteeMessage, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSignedSyncMessage(data),
		ShareIdx:   shareIdx,
	}
}

// SignedSyncMessage wraps altair.SyncCommitteeMessage and implements SignedData.
type SignedSyncMessage struct {
	altair.SyncCommitteeMessage
}

func (s SignedSyncMessage) MessageRoot() ([32]byte, error) {
	return s.BeaconBlockRoot, nil
}

func (s SignedSyncMessage) Signature() Signature {
	return SigFromETH2(s.SyncCommitteeMessage.Signature)
}

func (s SignedSyncMessage) SetSignature(sig Signature) (SignedData, error) {
	resp, err := s.clone()
	if err != nil {
		return nil, err
	}

	resp.SyncCommitteeMessage.Signature = sig.ToETH2()

	return resp, nil
}

func (s SignedSyncMessage) Clone() (SignedData, error) {
	return s.clone()
}

func (s SignedSyncMessage) clone() (SignedSyncMessage, error) {
	var resp SignedSyncMessage

	err := cloneSSZMarshaler(s, &resp)
	if err != nil {
		return SignedSyncMessage{}, errors.Wrap(err, "clone signed sync message")
	}

	return resp, nil
}

func (s SignedSyncMessage) MarshalJSON() ([]byte, error) {
	return s.SyncCommitteeMessage.MarshalJSON()
}

func (s *SignedSyncMessage) UnmarshalJSON(input []byte) error {
	return s.SyncCommitteeMessage.UnmarshalJSON(input)
}

func (s SignedSyncMessage) MarshalSSZ() ([]byte, error) {
	return s.SyncCommitteeMessage.MarshalSSZ()
}

func (s SignedSyncMessage) MarshalSSZTo(dst []byte) ([]byte, error) {
	return s.SyncCommitteeMessage.MarshalSSZTo(dst)
}

func (s SignedSyncMessage) SizeSSZ() int {
	return s.SyncCommitteeMessage.SizeSSZ()
}

func (s *SignedSyncMessage) UnmarshalSSZ(b []byte) error {
	return s.SyncCommitteeMessage.UnmarshalSSZ(b)
}

// ContributionAndProof: https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#contributionandproof.

// NewSyncContributionAndProof is a convenience function that returns a new signed altair.ContributionAndProof.
func NewSyncContributionAndProof(proof *altair.ContributionAndProof) SyncContributionAndProof {
	return SyncContributionAndProof{ContributionAndProof: *proof}
}

// NewPartialSyncContributionAndProof is a convenience function that returns a new partially signed altair.ContributionAndProof.
func NewPartialSyncContributionAndProof(proof *altair.ContributionAndProof, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSyncContributionAndProof(proof),
		ShareIdx:   shareIdx,
	}
}

// SyncContributionAndProof wraps altair.ContributionAndProof and implements SignedData.
type SyncContributionAndProof struct {
	altair.ContributionAndProof
}

// MessageRoot returns the signing roots for the provided SyncContributionAndProof.
// Refer: https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#aggregation-selection.
func (s SyncContributionAndProof) MessageRoot() ([32]byte, error) {
	data := altair.SyncAggregatorSelectionData{
		Slot:              s.Contribution.Slot,
		SubcommitteeIndex: s.Contribution.SubcommitteeIndex,
	}

	return data.HashTreeRoot()
}

func (s SyncContributionAndProof) Signature() Signature {
	return SigFromETH2(s.SelectionProof)
}

func (s SyncContributionAndProof) SetSignature(sig Signature) (SignedData, error) {
	resp, err := s.clone()
	if err != nil {
		return nil, err
	}

	resp.SelectionProof = sig.ToETH2()

	return resp, nil
}

func (s SyncContributionAndProof) Clone() (SignedData, error) {
	return s.clone()
}

func (s SyncContributionAndProof) clone() (SyncContributionAndProof, error) {
	var resp SyncContributionAndProof

	err := cloneSSZMarshaler(s, &resp)
	if err != nil {
		return SyncContributionAndProof{}, errors.Wrap(err, "clone sync contribution and proof")
	}

	return resp, nil
}

func (s SyncContributionAndProof) MarshalJSON() ([]byte, error) {
	return s.ContributionAndProof.MarshalJSON()
}

func (s *SyncContributionAndProof) UnmarshalJSON(input []byte) error {
	return s.ContributionAndProof.UnmarshalJSON(input)
}

func (SyncContributionAndProof) DomainName() signing.DomainName {
	return signing.DomainSyncCommitteeSelectionProof
}

func (s SyncContributionAndProof) Epoch(ctx context.Context, eth2Cl eth2wrap.Client) (eth2p0.Epoch, error) {
	return eth2util.EpochFromSlot(ctx, eth2Cl, s.Contribution.Slot)
}

func (s SyncContributionAndProof) MarshalSSZ() ([]byte, error) {
	return s.ContributionAndProof.MarshalSSZ()
}

func (s SyncContributionAndProof) MarshalSSZTo(dst []byte) ([]byte, error) {
	return s.ContributionAndProof.MarshalSSZTo(dst)
}

func (s SyncContributionAndProof) SizeSSZ() int {
	return s.ContributionAndProof.SizeSSZ()
}

func (s *SyncContributionAndProof) UnmarshalSSZ(b []byte) error {
	return s.ContributionAndProof.UnmarshalSSZ(b)
}

// SignedContributionAndProof: https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#signedcontributionandproof.

// NewSignedSyncContributionAndProof is a convenience function that returns a new signed altair.SignedContributionAndProof.
func NewSignedSyncContributionAndProof(proof *altair.SignedContributionAndProof) SignedSyncContributionAndProof {
	return SignedSyncContributionAndProof{SignedContributionAndProof: *proof}
}

// NewPartialSignedSyncContributionAndProof is a convenience function that returns a new partially signed altair.SignedContributionAndProof.
func NewPartialSignedSyncContributionAndProof(proof *altair.SignedContributionAndProof, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSignedSyncContributionAndProof(proof),
		ShareIdx:   shareIdx,
	}
}

// SignedSyncContributionAndProof wraps altair.SignedContributionAndProof and implements SignedData.
type SignedSyncContributionAndProof struct {
	altair.SignedContributionAndProof
}

// MessageRoot returns the signing roots for the provided SignedSyncContributionAndProof.
// Refer get_contribution_and_proof_signature from https://github.com/ethereum/consensus-specs/blob/dev/specs/altair/validator.md#broadcast-sync-committee-contribution.
func (s SignedSyncContributionAndProof) MessageRoot() ([32]byte, error) {
	return s.Message.HashTreeRoot()
}

func (s SignedSyncContributionAndProof) Signature() Signature {
	return SigFromETH2(s.SignedContributionAndProof.Signature)
}

func (s SignedSyncContributionAndProof) SetSignature(sig Signature) (SignedData, error) {
	resp, err := s.clone()
	if err != nil {
		return nil, err
	}

	resp.SignedContributionAndProof.Signature = sig.ToETH2()

	return resp, nil
}

func (s SignedSyncContributionAndProof) Clone() (SignedData, error) {
	return s.clone()
}

func (s SignedSyncContributionAndProof) clone() (SignedSyncContributionAndProof, error) {
	var resp SignedSyncContributionAndProof

	err := cloneSSZMarshaler(s, &resp)
	if err != nil {
		return SignedSyncContributionAndProof{}, errors.Wrap(err, "clone signed sync contribution")
	}

	return resp, nil
}

func (s SignedSyncContributionAndProof) MarshalJSON() ([]byte, error) {
	return s.SignedContributionAndProof.MarshalJSON()
}

func (s *SignedSyncContributionAndProof) UnmarshalJSON(input []byte) error {
	return s.SignedContributionAndProof.UnmarshalJSON(input)
}

func (s SignedSyncContributionAndProof) MarshalSSZ() ([]byte, error) {
	return s.SignedContributionAndProof.MarshalSSZ()
}

func (s SignedSyncContributionAndProof) MarshalSSZTo(dst []byte) ([]byte, error) {
	return s.SignedContributionAndProof.MarshalSSZTo(dst)
}

func (s SignedSyncContributionAndProof) SizeSSZ() int {
	return s.SignedContributionAndProof.SizeSSZ()
}

func (s *SignedSyncContributionAndProof) UnmarshalSSZ(b []byte) error {
	return s.SignedContributionAndProof.UnmarshalSSZ(b)
}

// cloneJSONMarshaler clones the marshaler by serialising to-from json
// since eth2 types contain pointers. The result is stored in the value pointed to by v.
func cloneJSONMarshaler(data json.Marshaler, v any) error {
	bytes, err := data.MarshalJSON()
	if err != nil {
		return errors.Wrap(err, "marshal data")
	}

	if err := json.Unmarshal(bytes, v); err != nil {
		return errors.Wrap(err, "unmarshal data")
	}

	return nil
}

// cloneSSZMarshaler clones the marshaler by serialising to-from ssz
// since eth2 types contain pointers. The result is stored in the value pointed to by v.
func cloneSSZMarshaler(data sszMarshaler, v sszUnmarshaler) error {
	bytes, err := data.MarshalSSZ()
	if err != nil {
		return errors.Wrap(err, "marshal data")
	}

	if err := v.UnmarshalSSZ(bytes); err != nil {
		return errors.Wrap(err, "unmarshal data")
	}

	return nil
}

// PayloadAttestationMessage: https://github.com/ethereum/consensus-specs/blob/dev/specs/gloas/beacon-chain.md#payloadattestationmessage.

// NewVersionedPayloadAttestationMessage validates and returns a new wrapped VersionedPayloadAttestationMessage.
func NewVersionedPayloadAttestationMessage(msg *eth2spec.VersionedPayloadAttestationMessage) (VersionedPayloadAttestationMessage, error) {
	switch msg.Version {
	case eth2spec.DataVersionGloas:
		if msg.Gloas == nil {
			return VersionedPayloadAttestationMessage{}, errors.New("no gloas payload attestation message")
		}

		if msg.Gloas.Data == nil {
			return VersionedPayloadAttestationMessage{}, errors.New("no payload attestation data")
		}
	default:
		return VersionedPayloadAttestationMessage{}, errors.New("unknown version")
	}

	return VersionedPayloadAttestationMessage{VersionedPayloadAttestationMessage: *msg}, nil
}

// NewPartialVersionedPayloadAttestationMessage is a convenience function which returns a new partially signed VersionedPayloadAttestationMessage.
func NewPartialVersionedPayloadAttestationMessage(msg *eth2spec.VersionedPayloadAttestationMessage, shareIdx int) (ParSignedData, error) {
	wrap, err := NewVersionedPayloadAttestationMessage(msg)
	if err != nil {
		return ParSignedData{}, err
	}

	return ParSignedData{
		SignedData: wrap,
		ShareIdx:   shareIdx,
	}, nil
}

// VersionedPayloadAttestationMessage wraps a versioned payload attestation message and implements SignedData.
type VersionedPayloadAttestationMessage struct {
	eth2spec.VersionedPayloadAttestationMessage
}

// MessageRoot returns the hash tree root of the payload attestation data.
// PTC members sign only the data; the validator index is not part of the signed message.
func (m VersionedPayloadAttestationMessage) MessageRoot() ([32]byte, error) {
	data, err := m.Data()
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "get payload attestation data")
	}

	root, err := data.HashTreeRoot()
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "hash payload attestation data")
	}

	return root, nil
}

func (m VersionedPayloadAttestationMessage) Signature() Signature {
	switch m.Version {
	// No nil checks since `NewVersionedPayloadAttestationMessage` assumed.
	case eth2spec.DataVersionGloas:
		return SigFromETH2(m.Gloas.Signature)
	default:
		return Signature{}
	}
}

func (m VersionedPayloadAttestationMessage) SetSignature(sig Signature) (SignedData, error) {
	resp, err := m.clone()
	if err != nil {
		return nil, err
	}

	switch m.Version {
	// No nil checks since `NewVersionedPayloadAttestationMessage` assumed.
	case eth2spec.DataVersionGloas:
		resp.Gloas.Signature = sig.ToETH2()
	default:
		return nil, errors.New("unknown version")
	}

	return resp, nil
}

func (m VersionedPayloadAttestationMessage) Clone() (SignedData, error) {
	return m.clone()
}

func (m VersionedPayloadAttestationMessage) clone() (VersionedPayloadAttestationMessage, error) {
	var resp VersionedPayloadAttestationMessage

	err := cloneSSZMarshaler(m, &resp)
	if err != nil {
		return VersionedPayloadAttestationMessage{}, errors.Wrap(err, "clone payload attestation message")
	}

	return resp, nil
}

func (m VersionedPayloadAttestationMessage) MarshalJSON() ([]byte, error) {
	var marshaller json.Marshaler

	switch m.Version {
	// No nil checks since `NewVersionedPayloadAttestationMessage` assumed.
	case eth2spec.DataVersionGloas:
		marshaller = m.Gloas
	default:
		return nil, errors.New("unknown version")
	}

	message, err := marshaller.MarshalJSON()
	if err != nil {
		return nil, errors.Wrap(err, "marshal payload attestation message")
	}

	version, err := eth2util.DataVersionFromETH2(m.Version)
	if err != nil {
		return nil, errors.Wrap(err, "convert version")
	}

	resp, err := json.Marshal(versionedRawPayloadAttMsgJSON{
		Version: version,
		Message: message,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal wrapper")
	}

	return resp, nil
}

func (m *VersionedPayloadAttestationMessage) UnmarshalJSON(input []byte) error {
	var raw versionedRawPayloadAttMsgJSON
	if err := json.Unmarshal(input, &raw); err != nil {
		return errors.Wrap(err, "unmarshal payload attestation message")
	}

	resp := eth2spec.VersionedPayloadAttestationMessage{Version: raw.Version.ToETH2()}

	switch resp.Version {
	case eth2spec.DataVersionGloas:
		message := new(gloas.PayloadAttestationMessage)

		err := json.Unmarshal(raw.Message, message)
		if err != nil {
			return errors.Wrap(err, "unmarshal gloas")
		}

		resp.Gloas = message
	default:
		return errors.New("unknown version")
	}

	m.VersionedPayloadAttestationMessage = resp

	return nil
}

// versionedRawPayloadAttMsgJSON is a custom VersionedPayloadAttestationMessage serialiser.
type versionedRawPayloadAttMsgJSON struct {
	Version eth2util.DataVersion `json:"version"`
	Message json.RawMessage      `json:"message"`
}

// ProposerPreferences: https://github.com/ethereum/consensus-specs/blob/master/specs/gloas/validator.md#proposer-preferences.
// From the gloas fork, signed proposer preferences supersede prepare_beacon_proposer and
// register_validator as the source of a proposer's fee recipient and gas limit preferences.

// NewSignedProposerPreferences is a convenience function which returns a new signed SignedProposerPreferences.
func NewSignedProposerPreferences(data *gloas.SignedProposerPreferences) SignedProposerPreferences {
	return SignedProposerPreferences{SignedProposerPreferences: *data}
}

// NewPartialSignedProposerPreferences is a convenience function which returns a new partially signed SignedProposerPreferences.
func NewPartialSignedProposerPreferences(data *gloas.SignedProposerPreferences, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSignedProposerPreferences(data),
		ShareIdx:   shareIdx,
	}
}

// SignedProposerPreferences wraps gloas.SignedProposerPreferences and implements SignedData.
type SignedProposerPreferences struct {
	gloas.SignedProposerPreferences
}

// MessageRoot returns the hash tree root of the proposer preferences message, which is the object
// signed over with DOMAIN_PROPOSER_PREFERENCES at the proposal epoch.
func (p SignedProposerPreferences) MessageRoot() ([32]byte, error) {
	if p.Message == nil {
		return [32]byte{}, errors.New("nil proposer preferences message")
	}

	return p.Message.HashTreeRoot()
}

func (p SignedProposerPreferences) Signature() Signature {
	return SigFromETH2(p.SignedProposerPreferences.Signature)
}

func (p SignedProposerPreferences) SetSignature(sig Signature) (SignedData, error) {
	resp, err := p.clone()
	if err != nil {
		return nil, err
	}

	resp.SignedProposerPreferences.Signature = sig.ToETH2()

	return resp, nil
}

func (p SignedProposerPreferences) Clone() (SignedData, error) {
	return p.clone()
}

func (p SignedProposerPreferences) clone() (SignedProposerPreferences, error) {
	var resp SignedProposerPreferences

	err := cloneSSZMarshaler(p, &resp)
	if err != nil {
		return SignedProposerPreferences{}, errors.Wrap(err, "clone signed proposer preferences")
	}

	return resp, nil
}

func (p SignedProposerPreferences) MarshalJSON() ([]byte, error) {
	return p.SignedProposerPreferences.MarshalJSON()
}

func (p *SignedProposerPreferences) UnmarshalJSON(input []byte) error {
	return p.SignedProposerPreferences.UnmarshalJSON(input)
}

func (p SignedProposerPreferences) MarshalSSZ() ([]byte, error) {
	return p.SignedProposerPreferences.MarshalSSZ()
}

func (p SignedProposerPreferences) MarshalSSZTo(dst []byte) ([]byte, error) {
	return p.SignedProposerPreferences.MarshalSSZTo(dst)
}

func (p SignedProposerPreferences) SizeSSZ() int {
	return p.SignedProposerPreferences.SizeSSZ()
}

func (p *SignedProposerPreferences) UnmarshalSSZ(b []byte) error {
	return p.SignedProposerPreferences.UnmarshalSSZ(b)
}

// BuilderRequestAuth: https://github.com/ethereum/builder-specs/blob/main/specs/gloas/validator.md#builderrequestauth.
// From the gloas fork, a proposer authorizes each builder it requests bids from by signing the
// builder's auth data and the proposal slot.

// NewSignedBuilderRequestAuth is a convenience function which returns a new signed SignedBuilderRequestAuth.
func NewSignedBuilderRequestAuth(data *gloas.SignedBuilderRequestAuth) SignedBuilderRequestAuth {
	return SignedBuilderRequestAuth{SignedBuilderRequestAuth: *data}
}

// NewPartialSignedBuilderRequestAuth is a convenience function which returns a new partially signed SignedBuilderRequestAuth.
func NewPartialSignedBuilderRequestAuth(data *gloas.SignedBuilderRequestAuth, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSignedBuilderRequestAuth(data),
		ShareIdx:   shareIdx,
	}
}

// SignedBuilderRequestAuth wraps gloas.SignedBuilderRequestAuth and implements SignedData.
type SignedBuilderRequestAuth struct {
	gloas.SignedBuilderRequestAuth
}

// MessageRoot returns the hash tree root of the builder request auth message, which is the object
// signed over with DOMAIN_BUILDER_REQUEST_AUTH.
func (a SignedBuilderRequestAuth) MessageRoot() ([32]byte, error) {
	if a.Message == nil {
		return [32]byte{}, errors.New("nil builder request auth message")
	}

	return a.Message.HashTreeRoot()
}

func (a SignedBuilderRequestAuth) Signature() Signature {
	return SigFromETH2(a.SignedBuilderRequestAuth.Signature)
}

func (a SignedBuilderRequestAuth) SetSignature(sig Signature) (SignedData, error) {
	resp, err := a.clone()
	if err != nil {
		return nil, err
	}

	resp.SignedBuilderRequestAuth.Signature = sig.ToETH2()

	return resp, nil
}

func (a SignedBuilderRequestAuth) Clone() (SignedData, error) {
	return a.clone()
}

func (a SignedBuilderRequestAuth) clone() (SignedBuilderRequestAuth, error) {
	var resp SignedBuilderRequestAuth

	err := cloneSSZMarshaler(a, &resp)
	if err != nil {
		return SignedBuilderRequestAuth{}, errors.Wrap(err, "clone signed builder request auth")
	}

	return resp, nil
}

func (a SignedBuilderRequestAuth) MarshalJSON() ([]byte, error) {
	return a.SignedBuilderRequestAuth.MarshalJSON()
}

func (a *SignedBuilderRequestAuth) UnmarshalJSON(input []byte) error {
	return a.SignedBuilderRequestAuth.UnmarshalJSON(input)
}

func (a SignedBuilderRequestAuth) MarshalSSZ() ([]byte, error) {
	return a.SignedBuilderRequestAuth.MarshalSSZ()
}

func (a SignedBuilderRequestAuth) MarshalSSZTo(dst []byte) ([]byte, error) {
	return a.SignedBuilderRequestAuth.MarshalSSZTo(dst)
}

func (a SignedBuilderRequestAuth) SizeSSZ() int {
	return a.SignedBuilderRequestAuth.SizeSSZ()
}

func (a *SignedBuilderRequestAuth) UnmarshalSSZ(b []byte) error {
	return a.SignedBuilderRequestAuth.UnmarshalSSZ(b)
}

// From the gloas fork, a self-building proposer reveals its execution payload via a
// SignedExecutionPayloadEnvelope. The wrapped type is the stateless submission contents (envelope
// plus blobs and proofs) so blobs ride through aggregation; aggregation only touches the message.

// NewSignedExecutionPayloadEnvelope is a convenience function which returns a new signed SignedExecutionPayloadEnvelope.
func NewSignedExecutionPayloadEnvelope(data *eth2v1gloas.SignedExecutionPayloadEnvelopeContents) SignedExecutionPayloadEnvelope {
	return SignedExecutionPayloadEnvelope{SignedExecutionPayloadEnvelopeContents: *data}
}

// NewPartialSignedExecutionPayloadEnvelope is a convenience function which returns a new partially signed SignedExecutionPayloadEnvelope.
func NewPartialSignedExecutionPayloadEnvelope(data *eth2v1gloas.SignedExecutionPayloadEnvelopeContents, shareIdx int) ParSignedData {
	return ParSignedData{
		SignedData: NewSignedExecutionPayloadEnvelope(data),
		ShareIdx:   shareIdx,
	}
}

// SignedExecutionPayloadEnvelope wraps the stateless execution payload envelope submission contents
// (signed envelope plus blobs and KZG proofs) and implements SignedData.
type SignedExecutionPayloadEnvelope struct {
	eth2v1gloas.SignedExecutionPayloadEnvelopeContents
}

// MessageRoot returns the hash tree root of the execution payload envelope message, which is the
// object signed over with DOMAIN_BEACON_BUILDER at the proposal epoch.
func (p SignedExecutionPayloadEnvelope) MessageRoot() ([32]byte, error) {
	if p.SignedExecutionPayloadEnvelope == nil || p.SignedExecutionPayloadEnvelope.Message == nil {
		return [32]byte{}, errors.New("nil execution payload envelope message")
	}

	return p.SignedExecutionPayloadEnvelope.Message.HashTreeRoot()
}

func (p SignedExecutionPayloadEnvelope) Signature() Signature {
	if p.SignedExecutionPayloadEnvelope == nil {
		return Signature{}
	}

	return SigFromETH2(p.SignedExecutionPayloadEnvelope.Signature)
}

func (p SignedExecutionPayloadEnvelope) SetSignature(sig Signature) (SignedData, error) {
	resp, err := p.clone()
	if err != nil {
		return nil, err
	}

	if resp.SignedExecutionPayloadEnvelope == nil {
		return nil, errors.New("nil execution payload envelope")
	}

	resp.SignedExecutionPayloadEnvelope.Signature = sig.ToETH2()

	return resp, nil
}

func (p SignedExecutionPayloadEnvelope) Clone() (SignedData, error) {
	return p.clone()
}

func (p SignedExecutionPayloadEnvelope) clone() (SignedExecutionPayloadEnvelope, error) {
	var resp SignedExecutionPayloadEnvelope

	err := cloneSSZMarshaler(p, &resp)
	if err != nil {
		return SignedExecutionPayloadEnvelope{}, errors.Wrap(err, "clone signed execution payload envelope")
	}

	return resp, nil
}

func (p SignedExecutionPayloadEnvelope) MarshalJSON() ([]byte, error) {
	return p.SignedExecutionPayloadEnvelopeContents.MarshalJSON()
}

func (p *SignedExecutionPayloadEnvelope) UnmarshalJSON(input []byte) error {
	return p.SignedExecutionPayloadEnvelopeContents.UnmarshalJSON(input)
}

func (p SignedExecutionPayloadEnvelope) MarshalSSZ() ([]byte, error) {
	return p.SignedExecutionPayloadEnvelopeContents.MarshalSSZ()
}

func (p SignedExecutionPayloadEnvelope) MarshalSSZTo(dst []byte) ([]byte, error) {
	return p.SignedExecutionPayloadEnvelopeContents.MarshalSSZTo(dst)
}

func (p SignedExecutionPayloadEnvelope) SizeSSZ() int {
	return p.SignedExecutionPayloadEnvelopeContents.SizeSSZ()
}

func (p *SignedExecutionPayloadEnvelope) UnmarshalSSZ(b []byte) error {
	return p.SignedExecutionPayloadEnvelopeContents.UnmarshalSSZ(b)
}
