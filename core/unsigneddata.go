// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/big"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2bellatrix "github.com/attestantio/go-eth2-client/api/v1/bellatrix"
	eth2capella "github.com/attestantio/go-eth2-client/api/v1/capella"
	eth2deneb "github.com/attestantio/go-eth2-client/api/v1/deneb"
	eth2electra "github.com/attestantio/go-eth2-client/api/v1/electra"
	eth2fulu "github.com/attestantio/go-eth2-client/api/v1/fulu"
	eth2gloas "github.com/attestantio/go-eth2-client/api/v1/gloas"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/capella"
	"github.com/attestantio/go-eth2-client/spec/deneb"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/eth2util"
)

var (
	_ UnsignedData = AttestationData{}
	_ UnsignedData = AggregatedAttestation{}
	_ UnsignedData = VersionedAggregatedAttestation{}
	_ UnsignedData = VersionedProposal{}
	_ UnsignedData = SyncContribution{}
	_ UnsignedData = SyncContributions{}
	_ UnsignedData = VersionedPayloadAttestationData{}

	// Some types also support SSZ marshalling and unmarshalling.
	_ sszMarshaler   = AttestationData{}
	_ sszMarshaler   = AggregatedAttestation{}
	_ sszMarshaler   = VersionedAggregatedAttestation{}
	_ sszMarshaler   = VersionedProposal{}
	_ sszMarshaler   = SyncContribution{}
	_ sszMarshaler   = VersionedPayloadAttestationData{}
	_ sszUnmarshaler = new(AttestationData)
	_ sszUnmarshaler = new(AggregatedAttestation)
	_ sszUnmarshaler = new(VersionedAggregatedAttestation)
	_ sszUnmarshaler = new(VersionedProposal)
	_ sszUnmarshaler = new(SyncContribution)
	_ sszUnmarshaler = new(VersionedPayloadAttestationData)
)

// AttestationData wraps the eth2 attestation data and adds the original duty.
// The original duty allows mapping the partial signed response from the VC
// back to the validator pubkey via the aggregation bits field.
type AttestationData struct {
	Data eth2p0.AttestationData
	Duty eth2v1.AttesterDuty
}

func (a AttestationData) Clone() (UnsignedData, error) {
	var resp AttestationData

	err := cloneSSZMarshaler(a, &resp)
	if err != nil {
		return nil, errors.Wrap(err, "clone attestation")
	}

	return resp, nil
}

func (a AttestationData) MarshalJSON() ([]byte, error) {
	resp, err := json.Marshal(attestationDataJSON{
		Data: &a.Data,
		Duty: &a.Duty,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal attestation")
	}

	return resp, nil
}

func (a *AttestationData) UnmarshalJSON(data []byte) error {
	var att attestationDataJSON
	if err := json.Unmarshal(data, &att); err != nil {
		return errors.Wrap(err, "unmarshal attestation")
	}

	a.Data = *att.Data
	a.Duty = *att.Duty

	return nil
}

type attestationDataJSON struct {
	Data *eth2p0.AttestationData `json:"attestation_data"`
	Duty *eth2v1.AttesterDuty    `json:"attestation_duty"`
}

// NewAggregatedAttestation returns a new aggregated attestation.
func NewAggregatedAttestation(att *eth2p0.Attestation) AggregatedAttestation {
	return AggregatedAttestation{Attestation: *att}
}

// AggregatedAttestation wraps un unsigned aggregated attestation and implements the UnsignedData interface.
type AggregatedAttestation struct {
	eth2p0.Attestation
}

func (a AggregatedAttestation) Clone() (UnsignedData, error) {
	var resp AggregatedAttestation

	err := cloneSSZMarshaler(a, &resp)
	if err != nil {
		return nil, errors.Wrap(err, "clone aggregated attestation")
	}

	return resp, nil
}

func (a AggregatedAttestation) MarshalJSON() ([]byte, error) {
	return a.Attestation.MarshalJSON()
}

func (a *AggregatedAttestation) UnmarshalJSON(input []byte) error {
	var att eth2p0.Attestation
	if err := json.Unmarshal(input, &att); err != nil {
		return errors.Wrap(err, "unmarshal aggregated attestation")
	}

	*a = AggregatedAttestation{Attestation: att}

	return nil
}

func (a AggregatedAttestation) MarshalSSZ() ([]byte, error) {
	return a.Attestation.MarshalSSZ()
}

func (a AggregatedAttestation) MarshalSSZTo(dst []byte) ([]byte, error) {
	return a.Attestation.MarshalSSZTo(dst)
}

func (a AggregatedAttestation) SizeSSZ() int {
	return a.Attestation.SizeSSZ()
}

func (a *AggregatedAttestation) UnmarshalSSZ(b []byte) error {
	return a.Attestation.UnmarshalSSZ(b)
}

// NewVersionedAggregatedAttestation returns a new aggregated attestation.
func NewVersionedAggregatedAttestation(att *eth2spec.VersionedAttestation) (VersionedAggregatedAttestation, error) {
	switch att.Version {
	case eth2spec.DataVersionPhase0:
		if att.Phase0 == nil {
			return VersionedAggregatedAttestation{}, errors.New("no phase0 attestation")
		}
	case eth2spec.DataVersionAltair:
		if att.Altair == nil {
			return VersionedAggregatedAttestation{}, errors.New("no altair attestation")
		}
	case eth2spec.DataVersionBellatrix:
		if att.Bellatrix == nil {
			return VersionedAggregatedAttestation{}, errors.New("no bellatrix attestation")
		}
	case eth2spec.DataVersionCapella:
		if att.Capella == nil {
			return VersionedAggregatedAttestation{}, errors.New("no capella attestation")
		}
	case eth2spec.DataVersionDeneb:
		if att.Deneb == nil {
			return VersionedAggregatedAttestation{}, errors.New("no deneb attestation")
		}
	case eth2spec.DataVersionElectra:
		if att.Electra == nil {
			return VersionedAggregatedAttestation{}, errors.New("no electra attestation")
		}
	case eth2spec.DataVersionFulu:
		if att.Fulu == nil {
			return VersionedAggregatedAttestation{}, errors.New("no fulu attestation")
		}
	case eth2spec.DataVersionGloas:
		if att.Gloas == nil {
			return VersionedAggregatedAttestation{}, errors.New("no gloas attestation")
		}
	default:
		return VersionedAggregatedAttestation{}, errors.New("unknown version")
	}

	return VersionedAggregatedAttestation{VersionedAttestation: *att}, nil
}

// VersionedAggregatedAttestation wraps un unsigned aggregated attestation and implements the UnsignedData interface.
type VersionedAggregatedAttestation struct {
	eth2spec.VersionedAttestation
}

func (a VersionedAggregatedAttestation) Clone() (UnsignedData, error) {
	var resp VersionedAggregatedAttestation

	err := cloneSSZMarshaler(a, &resp)
	if err != nil {
		return nil, errors.Wrap(err, "clone aggregated attestation")
	}

	return resp, nil
}

func (a VersionedAggregatedAttestation) MarshalJSON() ([]byte, error) {
	var marshaller json.Marshaler

	switch a.Version {
	// No aggregatedAttestation nil checks since `NewVersionedProposal` assumed.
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
		return nil, errors.New("unknown version")
	}

	aggregatedAttestation, err := marshaller.MarshalJSON()
	if err != nil {
		return nil, errors.Wrap(err, "marshal aggregatedAttestation")
	}

	version, err := eth2util.DataVersionFromETH2(a.Version)
	if err != nil {
		return nil, errors.Wrap(err, "convert version")
	}

	resp, err := json.Marshal(versionedRawAttestationJSON{
		Version:        version,
		ValidatorIndex: a.ValidatorIndex,
		Attestation:    aggregatedAttestation,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal wrapper")
	}

	return resp, nil
}

func (a VersionedAggregatedAttestation) HashTreeRoot() ([32]byte, error) {
	switch a.Version {
	// No aggregatedAttestation nil checks since `NewVersionedProposal` assumed.
	case eth2spec.DataVersionPhase0:
		return a.Phase0.HashTreeRoot()
	case eth2spec.DataVersionAltair:
		return a.Altair.HashTreeRoot()
	case eth2spec.DataVersionBellatrix:
		return a.Bellatrix.HashTreeRoot()
	case eth2spec.DataVersionCapella:
		return a.Capella.HashTreeRoot()
	case eth2spec.DataVersionDeneb:
		return a.Deneb.HashTreeRoot()
	case eth2spec.DataVersionElectra:
		return a.Electra.HashTreeRoot()
	case eth2spec.DataVersionFulu:
		return a.Fulu.HashTreeRoot()
	case eth2spec.DataVersionGloas:
		return a.Gloas.HashTreeRoot()
	default:
		return [32]byte{}, errors.New("unknown version")
	}
}

func (a *VersionedAggregatedAttestation) UnmarshalJSON(input []byte) error {
	resp, err := unmarshalVersionedAttestationJSON(input)
	if err != nil {
		return err
	}

	a.VersionedAttestation = resp

	return nil
}

// NewVersionedProposal validates and returns a new wrapped VersionedProposal.
func NewVersionedProposal(proposal *eth2api.VersionedProposal) (VersionedProposal, error) {
	switch proposal.Version {
	case eth2spec.DataVersionPhase0:
		if proposal.Blinded {
			return VersionedProposal{}, errors.New("phase0 blocks do not support blinding")
		}

		if proposal.Phase0 == nil {
			return VersionedProposal{}, errors.New("no phase0 block")
		}
	case eth2spec.DataVersionAltair:
		if proposal.Blinded {
			return VersionedProposal{}, errors.New("altair blocks do not support blinding")
		}

		if proposal.Altair == nil {
			return VersionedProposal{}, errors.New("no altair block")
		}
	case eth2spec.DataVersionBellatrix:
		if proposal.Bellatrix == nil && !proposal.Blinded {
			return VersionedProposal{}, errors.New("no bellatrix block")
		}

		if proposal.BellatrixBlinded == nil && proposal.Blinded {
			return VersionedProposal{}, errors.New("no bellatrix blinded block")
		}
	case eth2spec.DataVersionCapella:
		if proposal.Capella == nil && !proposal.Blinded {
			return VersionedProposal{}, errors.New("no capella block")
		}

		if proposal.CapellaBlinded == nil && proposal.Blinded {
			return VersionedProposal{}, errors.New("no capella blinded block")
		}
	case eth2spec.DataVersionDeneb:
		if proposal.Deneb == nil && !proposal.Blinded {
			return VersionedProposal{}, errors.New("no deneb block")
		}

		if proposal.DenebBlinded == nil && proposal.Blinded {
			return VersionedProposal{}, errors.New("no deneb blinded block")
		}
	case eth2spec.DataVersionElectra:
		if proposal.Electra == nil && !proposal.Blinded {
			return VersionedProposal{}, errors.New("no electra block")
		}

		if proposal.ElectraBlinded == nil && proposal.Blinded {
			return VersionedProposal{}, errors.New("no electra blinded block")
		}
	case eth2spec.DataVersionFulu:
		if proposal.Fulu == nil && !proposal.Blinded {
			return VersionedProposal{}, errors.New("no fulu block")
		}

		if proposal.FuluBlinded == nil && proposal.Blinded {
			return VersionedProposal{}, errors.New("no fulu blinded block")
		}
	case eth2spec.DataVersionGloas:
		// Gloas proposals are produced by the v4 EPBS endpoint and carried in a
		// separate type, see NewVersionedEPBSProposal.
		return VersionedProposal{}, errors.New("gloas proposals must be constructed from an EPBS proposal")
	default:
		return VersionedProposal{}, errors.New("unknown version")
	}

	return VersionedProposal{VersionedProposal: *proposal}, nil
}

// NewVersionedEPBSProposal validates and returns a new wrapped VersionedProposal
// carrying an EPBS proposal, which supersedes the embedded client union from the gloas
// fork onwards. The pre-gloas Blinded flag is never set for it.
func NewVersionedEPBSProposal(proposal *eth2api.VersionedEPBSProposal) (VersionedProposal, error) {
	switch proposal.Version {
	case eth2spec.DataVersionGloas:
		if proposal.ExecutionPayloadIncluded {
			if proposal.GloasContents == nil || proposal.GloasContents.Block == nil {
				return VersionedProposal{}, errors.New("no gloas block contents")
			}
		} else if proposal.Gloas == nil {
			return VersionedProposal{}, errors.New("no gloas block")
		}
	default:
		return VersionedProposal{}, errors.New("unknown version")
	}

	return VersionedProposal{
		Version: proposal.Version,
		EPBS:    proposal,
	}, nil
}

// BuilderIndexSelfBuild is the gloas BUILDER_INDEX_SELF_BUILD constant, the builder index of the
// execution payload bid of a self-built block, whose proposer reveals the execution payload.
const BuilderIndexSelfBuild = gloas.BuilderIndex(math.MaxUint64)

// MaxBuilderURLSize is the builder-specs MAX_BUILDER_URL_SIZE, the maximum length of a builder URL.
const MaxBuilderURLSize = 2048

// Builder sources of a gloas proposal's execution payload bid, see BuilderSource.
const (
	BuilderSourceLocal  = "local"
	BuilderSourceP2P    = "p2p"
	BuilderSourceDirect = "direct"
)

// BuilderSource returns where a gloas proposal's execution payload bid came from: built locally,
// a builder's p2p bid, or a direct builder's bid, the one the beacon node returns a URL for.
func BuilderSource(builderIndex gloas.BuilderIndex, builderURL string) string {
	switch {
	case builderIndex == BuilderIndexSelfBuild:
		return BuilderSourceLocal
	case builderURL != "":
		return BuilderSourceDirect
	default:
		return BuilderSourceP2P
	}
}

// EPBSBid returns the execution payload bid the EPBS proposal's beacon block commits to, from
// either arm of the proposal.
func EPBSBid(proposal *eth2api.VersionedEPBSProposal) (*gloas.ExecutionPayloadBid, error) {
	if proposal == nil {
		return nil, errors.New("no epbs proposal")
	}

	// Each fork resolves its block (payload-included or -excluded); new forks add a case here.
	switch proposal.Version {
	case eth2spec.DataVersionGloas:
		block := proposal.Gloas
		if proposal.ExecutionPayloadIncluded && proposal.GloasContents != nil {
			block = proposal.GloasContents.Block
		}

		if block == nil || block.Body == nil || block.Body.SignedExecutionPayloadBid == nil ||
			block.Body.SignedExecutionPayloadBid.Message == nil {
			return nil, errors.New("no gloas block execution payload bid")
		}

		return block.Body.SignedExecutionPayloadBid.Message, nil
	default:
		return nil, errors.New("unknown epbs proposal version")
	}
}

// VersionedProposal wraps the eth2 versioned proposal and implements UnsignedData.
type VersionedProposal struct {
	eth2api.VersionedProposal

	// EPBS carries the gloas proposal, which the embedded eth2api.VersionedProposal
	// has no arm for. It is set iff Version is gloas. The embedded Blinded flag does
	// not apply to gloas, EPBS.ExecutionPayloadIncluded discriminates the two arms.
	EPBS *eth2api.VersionedEPBSProposal

	// PayloadContentsRoots commit to the execution payload envelope, blobs and KZG proofs of a
	// self-built gloas proposal agreed without them, see NewPayloadContentsRoots, so that peers
	// can verify the contents the proposer shares after the decision. Zero for builder bids, for
	// proposals carrying their payload and before the gloas fork.
	PayloadContentsRoots PayloadContentsRoots

	// BuilderURL is the URL of the direct builder whose bid the gloas proposal commits to, the
	// Eth-Builder-Url the beacon node returned with it. Empty for self-built blocks, p2p bids and
	// before the gloas fork. Agreed with the block so every node forwards it when publishing.
	BuilderURL string
}

// PayloadContentsRoots are the commitments to the execution payload contents of a self-built
// gloas proposal, to its envelope and to its blobs separately, so that each is verified on its
// own as it arrives.
type PayloadContentsRoots struct {
	// Envelope is the sha256 of the SSZ encoding of the execution payload envelope.
	Envelope [32]byte
	// Blobs is the sha256 of the KZG proofs and blobs, each list prefixed by its length.
	Blobs [32]byte
}

// NewPayloadContentsRoots returns the commitments to the execution payload contents of a
// self-built gloas proposal, sha256 digests of SSZ encodings, which are preset independent
// unlike the generated hash tree roots.
func NewPayloadContentsRoots(proposal VersionedProposal) (PayloadContentsRoots, error) {
	if proposal.Version < eth2spec.DataVersionGloas || proposal.EPBS == nil ||
		!proposal.EPBS.ExecutionPayloadIncluded || proposal.EPBS.GloasContents == nil {
		return PayloadContentsRoots{}, errors.New("no execution payload contents")
	}

	contents := proposal.EPBS.GloasContents
	if contents.ExecutionPayloadEnvelope == nil {
		return PayloadContentsRoots{}, errors.New("no execution payload envelope")
	}

	b, err := contents.ExecutionPayloadEnvelope.MarshalSSZ()
	if err != nil {
		return PayloadContentsRoots{}, errors.Wrap(err, "marshal execution payload envelope")
	}

	return PayloadContentsRoots{
		Envelope: sha256.Sum256(b),
		Blobs:    hashBlobs(contents.KZGProofs, contents.Blobs),
	}, nil
}

// hashBlobs returns the sha256 of the KZG proofs and blobs, each list prefixed by its length as
// a little-endian uint64, i.e. the SSZ encoding of the fixed-size elements, length prefixed.
func hashBlobs(proofs []deneb.KZGProof, blobs []deneb.Blob) [32]byte {
	h := sha256.New()

	_, _ = h.Write(binary.LittleEndian.AppendUint64(nil, uint64(len(proofs))))
	for _, proof := range proofs {
		_, _ = h.Write(proof[:])
	}

	_, _ = h.Write(binary.LittleEndian.AppendUint64(nil, uint64(len(blobs))))
	for _, blob := range blobs {
		_, _ = h.Write(blob[:])
	}

	var root [32]byte

	copy(root[:], h.Sum(nil))

	return root
}

// WithoutPayloadContents returns the self-built gloas proposal without its execution payload
// envelope, blobs and KZG proofs: its beacon block, which commits to them, with the roots of the
// contents to agree on.
func WithoutPayloadContents(proposal VersionedProposal) (VersionedProposal, error) {
	roots, err := NewPayloadContentsRoots(proposal)
	if err != nil {
		return VersionedProposal{}, err
	}

	full := proposal.EPBS

	bare, err := NewVersionedEPBSProposal(&eth2api.VersionedEPBSProposal{
		Version:                  full.Version,
		ExecutionPayloadIncluded: false,
		BuilderIndex:             full.BuilderIndex,
		ConsensusValue:           full.ConsensusValue,
		ExecutionValue:           full.ExecutionValue,
		Gloas:                    full.GloasContents.Block,
		BeaconBlockBodyRoot:      full.BeaconBlockBodyRoot,
	})
	if err != nil {
		return VersionedProposal{}, err
	}

	bare.PayloadContentsRoots = roots
	bare.BuilderURL = proposal.BuilderURL

	return bare, nil
}

// Root returns the proposal block root, handling the EPBS arm carrying proposals from
// the gloas fork onwards, which the embedded client union has no knowledge of. Note the
// EPBS root uses the generated (mainnet preset) hasher, consistent with every other
// root computed in charon.
func (p VersionedProposal) Root() ([32]byte, error) {
	// Pre-gloas proposals live in the embedded union, which computes their root.
	if p.Version < eth2spec.DataVersionGloas {
		return p.VersionedProposal.Root()
	}

	if p.EPBS == nil {
		return [32]byte{}, errors.New("no epbs proposal")
	}

	// From gloas the proposal is an EPBS proposal in the EPBS field. Each fork resolves its
	// block (payload-included or -excluded) and hashes it; new forks add a case here.
	switch p.Version {
	case eth2spec.DataVersionGloas:
		block := p.EPBS.Gloas
		if p.EPBS.ExecutionPayloadIncluded {
			if p.EPBS.GloasContents == nil || p.EPBS.GloasContents.Block == nil {
				return [32]byte{}, errors.New("no gloas block contents")
			}

			block = p.EPBS.GloasContents.Block
		}

		if block == nil {
			return [32]byte{}, errors.New("no gloas block")
		}

		return block.HashTreeRoot()
	default:
		return [32]byte{}, errors.New("unknown epbs proposal version")
	}
}

// Slot returns the proposal slot, handling the EPBS arm carrying proposals from the
// gloas fork onwards, which the embedded client union has no knowledge of.
func (p VersionedProposal) Slot() (eth2p0.Slot, error) {
	if p.Version >= eth2spec.DataVersionGloas {
		if p.EPBS == nil {
			return 0, errors.New("no epbs proposal")
		}

		return p.EPBS.Slot()
	}

	return p.VersionedProposal.Slot()
}

// ProposerIndex returns the proposal proposer index, handling the EPBS arm carrying
// proposals from the gloas fork onwards, which the embedded client union has no
// knowledge of.
func (p VersionedProposal) ProposerIndex() (eth2p0.ValidatorIndex, error) {
	if p.Version >= eth2spec.DataVersionGloas {
		if p.EPBS == nil {
			return 0, errors.New("no epbs proposal")
		}

		return p.EPBS.ProposerIndex()
	}

	return p.VersionedProposal.ProposerIndex()
}

// Graffiti returns the proposal graffiti, handling the gloas EPBS arm which the embedded
// client union has no knowledge of.
func (p VersionedProposal) Graffiti() ([32]byte, error) {
	// Pre-gloas proposals live in the embedded union, which reads their graffiti.
	if p.Version < eth2spec.DataVersionGloas {
		return p.VersionedProposal.Graffiti()
	}

	if p.EPBS == nil {
		return [32]byte{}, errors.New("no epbs proposal")
	}

	// From gloas the proposal is an EPBS proposal in the EPBS field. Each fork resolves its
	// block (payload-included or -excluded) and reads its graffiti; new forks add a case here.
	switch p.Version {
	case eth2spec.DataVersionGloas:
		block := p.EPBS.Gloas
		if p.EPBS.ExecutionPayloadIncluded {
			if p.EPBS.GloasContents == nil || p.EPBS.GloasContents.Block == nil {
				return [32]byte{}, errors.New("no gloas block contents")
			}

			block = p.EPBS.GloasContents.Block
		}

		if block == nil || block.Body == nil {
			return [32]byte{}, errors.New("no gloas block")
		}

		return block.Body.Graffiti, nil
	default:
		return [32]byte{}, errors.New("unknown epbs proposal version")
	}
}

func (p VersionedProposal) Clone() (UnsignedData, error) {
	var resp VersionedProposal

	err := cloneSSZMarshaler(p, &resp)
	if err != nil {
		return nil, errors.Wrap(err, "clone block")
	}

	return resp, nil
}

func (p VersionedProposal) MarshalJSON() ([]byte, error) {
	var marshaller json.Marshaler

	switch p.Version {
	// No block nil checks since `NewVersionedProposal` assumed.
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
		if p.EPBS == nil {
			return nil, errors.New("no epbs proposal")
		}

		if p.EPBS.ExecutionPayloadIncluded {
			marshaller = p.EPBS.GloasContents
		} else {
			marshaller = p.EPBS.Gloas
		}
	default:
		return nil, errors.New("unknown version")
	}

	block, err := marshaller.MarshalJSON()
	if err != nil {
		return nil, errors.Wrap(err, "marshal block")
	}

	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		return nil, errors.Wrap(err, "convert version")
	}

	// From the gloas fork onwards proposals are discriminated by execution payload
	// inclusion, the pre-gloas blinded flag does not apply to them.
	var (
		included       *bool
		contentsRoots  *payloadContentsRootsJSON
		builderURL     string
		executionValue string
		consensusValue string
	)

	if p.Version >= eth2spec.DataVersionGloas {
		included = &p.EPBS.ExecutionPayloadIncluded
		builderURL = p.BuilderURL

		executionValue, err = proposalValueToString(p.EPBS.ExecutionValue)
		if err != nil {
			return nil, err
		}

		consensusValue, err = proposalValueToString(p.EPBS.ConsensusValue)
		if err != nil {
			return nil, err
		}

		if p.PayloadContentsRoots != (PayloadContentsRoots{}) {
			contentsRoots = &payloadContentsRootsJSON{
				Envelope: p.PayloadContentsRoots.Envelope,
				Blobs:    p.PayloadContentsRoots.Blobs,
			}
		}
	}

	resp, err := json.Marshal(versionedRawBlockJSON{
		Version:                  version,
		Block:                    block,
		Blinded:                  p.Blinded,
		ExecutionPayloadIncluded: included,
		PayloadContentsRoots:     contentsRoots,
		BuilderURL:               builderURL,
		ExecutionValue:           executionValue,
		ConsensusValue:           consensusValue,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal wrapper")
	}

	return resp, nil
}

func (p *VersionedProposal) UnmarshalJSON(input []byte) error {
	var raw versionedRawBlockJSON
	if err := json.Unmarshal(input, &raw); err != nil {
		return errors.Wrap(err, "unmarshal block")
	}

	resp := eth2api.VersionedProposal{
		Version: raw.Version.ToETH2(),
		Blinded: raw.Blinded,
	}

	// EPBS carries proposals from the gloas fork onwards, nil for earlier versions.
	var epbs *eth2api.VersionedEPBSProposal

	switch resp.Version {
	case eth2spec.DataVersionPhase0:
		if raw.Blinded {
			return errors.New("phase0 blocks do not support blinding")
		}

		block := new(eth2p0.BeaconBlock)
		if err := json.Unmarshal(raw.Block, &block); err != nil {
			return errors.Wrap(err, "unmarshal phase0")
		}

		resp.Phase0 = block
	case eth2spec.DataVersionAltair:
		if raw.Blinded {
			return errors.New("altair blocks do not support blinding")
		}

		block := new(altair.BeaconBlock)
		if err := json.Unmarshal(raw.Block, &block); err != nil {
			return errors.Wrap(err, "unmarshal altair")
		}

		resp.Altair = block
	case eth2spec.DataVersionBellatrix:
		if raw.Blinded {
			block := new(eth2bellatrix.BlindedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal bellatrix blinded")
			}

			resp.BellatrixBlinded = block
		} else {
			block := new(bellatrix.BeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal bellatrix")
			}

			resp.Bellatrix = block
		}
	case eth2spec.DataVersionCapella:
		if raw.Blinded {
			block := new(eth2capella.BlindedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal capella blinded")
			}

			resp.CapellaBlinded = block
		} else {
			block := new(capella.BeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal capella")
			}

			resp.Capella = block
		}
	case eth2spec.DataVersionDeneb:
		if raw.Blinded {
			block := new(eth2deneb.BlindedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal deneb blinded")
			}

			resp.DenebBlinded = block
		} else {
			block := new(eth2deneb.BlockContents)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal deneb")
			}

			resp.Deneb = block
		}
	case eth2spec.DataVersionElectra:
		if raw.Blinded {
			block := new(eth2electra.BlindedBeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal electra blinded")
			}

			resp.ElectraBlinded = block
		} else {
			block := new(eth2electra.BlockContents)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal electra")
			}

			resp.Electra = block
		}
	case eth2spec.DataVersionFulu:
		if raw.Blinded {
			block := new(eth2electra.BlindedBeaconBlock) // Fulu blinded blocks have the same structure as electra blinded blocks.
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal fulu blinded")
			}

			resp.FuluBlinded = block
		} else {
			block := new(eth2fulu.BlockContents)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal fulu")
			}

			resp.Fulu = block
		}
	case eth2spec.DataVersionGloas:
		if raw.ExecutionPayloadIncluded == nil {
			return errors.New("no execution_payload_included in gloas proposal")
		}

		executionValue, err := proposalValueFromString(raw.ExecutionValue)
		if err != nil {
			return err
		}

		consensusValue, err := proposalValueFromString(raw.ConsensusValue)
		if err != nil {
			return err
		}

		epbs = &eth2api.VersionedEPBSProposal{
			Version:                  eth2spec.DataVersionGloas,
			ExecutionPayloadIncluded: *raw.ExecutionPayloadIncluded,
			ExecutionValue:           executionValue,
			ConsensusValue:           consensusValue,
		}

		if epbs.ExecutionPayloadIncluded {
			contents := new(eth2gloas.BlockContents)
			if err := json.Unmarshal(raw.Block, &contents); err != nil {
				return errors.Wrap(err, "unmarshal gloas contents")
			}

			epbs.GloasContents = contents
		} else {
			block := new(gloas.BeaconBlock)
			if err := json.Unmarshal(raw.Block, &block); err != nil {
				return errors.Wrap(err, "unmarshal gloas")
			}

			epbs.Gloas = block
		}
	default:
		return errors.New("unknown version")
	}

	var contentsRoots PayloadContentsRoots
	if raw.PayloadContentsRoots != nil {
		contentsRoots = PayloadContentsRoots{
			Envelope: raw.PayloadContentsRoots.Envelope,
			Blobs:    raw.PayloadContentsRoots.Blobs,
		}
	}

	var builderURL string
	if resp.Version >= eth2spec.DataVersionGloas {
		builderURL = raw.BuilderURL
	}

	if len(builderURL) > MaxBuilderURLSize {
		return errors.New("builder url too long")
	}

	*p = VersionedProposal{VersionedProposal: resp, EPBS: epbs, PayloadContentsRoots: contentsRoots, BuilderURL: builderURL}

	return nil
}

// proposalValueSize is the size in bytes of a proposal value, a uint256 in Wei.
const proposalValueSize = 32

// validateProposalValue returns an error if the proposal value is not a uint256.
func validateProposalValue(value *big.Int) error {
	if value.Sign() < 0 || value.BitLen() > proposalValueSize*8 {
		return errors.New("proposal value out of range")
	}

	return nil
}

// proposalValueToString returns the proposal value as a decimal string, empty if unknown or zero.
func proposalValueToString(value *big.Int) (string, error) {
	if value == nil || value.Sign() == 0 {
		return "", nil
	}

	if err := validateProposalValue(value); err != nil {
		return "", err
	}

	return value.String(), nil
}

// proposalValueFromString returns the proposal value of a decimal string, nil if empty or zero.
func proposalValueFromString(s string) (*big.Int, error) {
	if s == "" {
		return nil, nil //nolint:nilnil // An unknown value is nil.
	}

	value, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, errors.New("invalid proposal value")
	}

	if err := validateProposalValue(value); err != nil {
		return nil, err
	}

	if value.Sign() == 0 {
		return nil, nil //nolint:nilnil // An unknown value is nil.
	}

	return value, nil
}

// NewSyncContribution returns a new SyncContribution.
func NewSyncContribution(c *altair.SyncCommitteeContribution) SyncContribution {
	return SyncContribution{SyncCommitteeContribution: *c}
}

type SyncContribution struct {
	altair.SyncCommitteeContribution
}

func (s SyncContribution) Clone() (UnsignedData, error) {
	var resp SyncContribution

	err := cloneSSZMarshaler(s, &resp)
	if err != nil {
		return nil, errors.Wrap(err, "clone sync contribution")
	}

	return resp, nil
}

func (s SyncContribution) MarshalJSON() ([]byte, error) {
	return s.SyncCommitteeContribution.MarshalJSON()
}

func (s *SyncContribution) UnmarshalJSON(input []byte) error {
	return s.SyncCommitteeContribution.UnmarshalJSON(input)
}

func (s SyncContribution) MarshalSSZ() ([]byte, error) {
	return s.SyncCommitteeContribution.MarshalSSZ()
}

func (s SyncContribution) MarshalSSZTo(dst []byte) ([]byte, error) {
	return s.SyncCommitteeContribution.MarshalSSZTo(dst)
}

func (s SyncContribution) SizeSSZ() int {
	return s.SyncCommitteeContribution.SizeSSZ()
}

func (s *SyncContribution) UnmarshalSSZ(b []byte) error {
	return s.SyncCommitteeContribution.UnmarshalSSZ(b)
}

// SyncContributions is a validator's set of sync committee contributions for a
// slot: one per subcommittee it aggregates. A validator can occupy multiple sync
// subcommittees in the same slot, each producing a distinct contribution
// (different members, aggregation bits and signature), so the unsigned data for
// DutySyncContribution is a collection while staying keyed by pubkey in the set.
// It is JSON-encoded (no SSZ) since it is a variable-length collection.
type SyncContributions []SyncContribution

func (s SyncContributions) Clone() (UnsignedData, error) {
	resp := make(SyncContributions, 0, len(s))

	for _, contrib := range s {
		cloned, err := contrib.Clone()
		if err != nil {
			return nil, err
		}

		clonedContrib, ok := cloned.(SyncContribution)
		if !ok {
			return nil, errors.New("invalid cloned sync contribution")
		}

		resp = append(resp, clonedContrib)
	}

	return resp, nil
}

func (s SyncContributions) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal([]SyncContribution(s))
	if err != nil {
		return nil, errors.Wrap(err, "marshal sync contributions")
	}

	return b, nil
}

func (s *SyncContributions) UnmarshalJSON(input []byte) error {
	if err := json.Unmarshal(input, (*[]SyncContribution)(s)); err != nil {
		return errors.Wrap(err, "unmarshal sync contributions")
	}

	return nil
}

// unmarshalUnsignedData returns an instantiated unsigned data based on the duty type.
func unmarshalUnsignedData(typ DutyType, data []byte) (UnsignedData, error) {
	switch typ {
	case DutyAttester:
		var resp AttestationData
		if err := unmarshal(data, &resp); err != nil {
			return nil, errors.Wrap(err, "unmarshal attestation data")
		}

		return resp, nil
	case DutyProposer:
		var resp VersionedProposal
		if err := unmarshal(data, &resp); err != nil {
			return nil, errors.Wrap(err, "unmarshal proposal")
		}

		return resp, nil
	case DutyAggregator:
		var respVersioned VersionedAggregatedAttestation
		if err := unmarshal(data, &respVersioned); err != nil {
			var resp AggregatedAttestation
			if err := unmarshal(data, &resp); err != nil {
				return nil, errors.Wrap(err, "unmarshal aggregated attestation")
			}

			return resp, nil
		}

		return respVersioned, nil
	case DutySyncContribution:
		// A validator can aggregate for multiple sync subcommittees in a slot.
		// v1.11+ nodes encode the set as plural SyncContributions (a JSON array);
		// for backwards compatibility with older nodes (and while the cluster is
		// mixed-version) the single-subcommittee case stays a single SyncContribution
		// in the original wire format. Decode either: try the plural JSON array
		// first (SyncContributions is JSON-only, so it fails cleanly on single
		// SSZ/JSON bytes) and fall back to the single form.
		var plural SyncContributions
		if err := unmarshal(data, &plural); err == nil {
			return plural, nil
		}

		var single SyncContribution
		if err := unmarshal(data, &single); err != nil {
			return nil, errors.Wrap(err, "unmarshal sync contribution")
		}

		return single, nil
	case DutyPayloadAttestation:
		var resp VersionedPayloadAttestationData
		if err := unmarshal(data, &resp); err != nil {
			return nil, errors.Wrap(err, "unmarshal payload attestation data")
		}

		return resp, nil
	default:
		return nil, errors.New("unsupported unsigned data duty type")
	}
}

// VersionedPayloadAttestationData: https://github.com/ethereum/consensus-specs/blob/dev/specs/gloas/beacon-chain.md#payloadattestationdata.

// NewVersionedPayloadAttestationData validates and returns a new VersionedPayloadAttestationData.
func NewVersionedPayloadAttestationData(data *eth2spec.VersionedPayloadAttestationData) (VersionedPayloadAttestationData, error) {
	data = gloasPayloadAttestationData(data)

	switch data.Version {
	case eth2spec.DataVersionGloas:
		if data.Gloas == nil {
			return VersionedPayloadAttestationData{}, errors.New("no gloas payload attestation data")
		}
	default:
		return VersionedPayloadAttestationData{}, errors.New("unknown version")
	}

	return VersionedPayloadAttestationData{VersionedPayloadAttestationData: *data}, nil
}

// gloasPayloadAttestationData returns Izar payload attestation data as Gloas data: Izar keeps the Gloas
// PayloadAttestationData container unchanged, so charon carries it under the Gloas version in its consensus and duty
// DB. The signing domain comes from the slot's fork, never from this version.
func gloasPayloadAttestationData(data *eth2spec.VersionedPayloadAttestationData) *eth2spec.VersionedPayloadAttestationData {
	if data == nil || data.Version != eth2spec.DataVersionIzar {
		return data
	}

	return &eth2spec.VersionedPayloadAttestationData{Version: eth2spec.DataVersionGloas, Gloas: data.Gloas}
}

// NewNoPayloadAttestationData returns the payload attestation data of a slot the beacon node has
// no block for, so there is no payload to attest. Only the version and slot are set.
func NewNoPayloadAttestationData(version eth2spec.DataVersion, slot eth2p0.Slot) (VersionedPayloadAttestationData, error) {
	if version == eth2spec.DataVersionIzar {
		version = eth2spec.DataVersionGloas // Izar keeps the Gloas container (gloasPayloadAttestationData).
	}

	data := eth2spec.VersionedPayloadAttestationData{Version: version}

	switch version {
	case eth2spec.DataVersionGloas:
		data.Gloas = &gloas.PayloadAttestationData{Slot: slot}
	default:
		return VersionedPayloadAttestationData{}, errors.New("unknown version")
	}

	resp, err := NewVersionedPayloadAttestationData(&data)
	if err != nil {
		return VersionedPayloadAttestationData{}, err
	}

	resp.NoPayload = true

	return resp, nil
}

// VersionedPayloadAttestationData wraps a versioned payload attestation data and implements UnsignedData.
type VersionedPayloadAttestationData struct {
	eth2spec.VersionedPayloadAttestationData

	// NoPayload is set when the beacon node has no block for the slot, so there is no payload to
	// attest. Only the version and slot of the data are then meaningful. It is charon specific
	// and excluded from the hash tree root, so a no payload value has the same root as zero data
	// for the slot: anything deduplicating or indexing by root must compare the flag too.
	NoPayload bool
}

func (p VersionedPayloadAttestationData) Clone() (UnsignedData, error) {
	var resp VersionedPayloadAttestationData

	err := cloneSSZMarshaler(p, &resp)
	if err != nil {
		return nil, errors.Wrap(err, "clone payload attestation data")
	}

	return resp, nil
}

func (p VersionedPayloadAttestationData) MarshalJSON() ([]byte, error) {
	var marshaller json.Marshaler

	switch p.Version {
	// No nil checks since `NewVersionedPayloadAttestationData` assumed.
	case eth2spec.DataVersionGloas:
		marshaller = p.Gloas
	default:
		return nil, errors.New("unknown version")
	}

	data, err := marshaller.MarshalJSON()
	if err != nil {
		return nil, errors.Wrap(err, "marshal payload attestation data")
	}

	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		return nil, errors.Wrap(err, "convert version")
	}

	resp, err := json.Marshal(versionedRawPayloadAttDataJSON{
		Version:   version,
		Data:      data,
		NoPayload: p.NoPayload,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal wrapper")
	}

	return resp, nil
}

func (p *VersionedPayloadAttestationData) UnmarshalJSON(input []byte) error {
	var raw versionedRawPayloadAttDataJSON
	if err := json.Unmarshal(input, &raw); err != nil {
		return errors.Wrap(err, "unmarshal payload attestation data")
	}

	resp := eth2spec.VersionedPayloadAttestationData{Version: raw.Version.ToETH2()}

	switch resp.Version {
	case eth2spec.DataVersionGloas:
		data := new(gloas.PayloadAttestationData)

		err := json.Unmarshal(raw.Data, data)
		if err != nil {
			return errors.Wrap(err, "unmarshal gloas")
		}

		resp.Gloas = data
	default:
		return errors.New("unknown version")
	}

	p.VersionedPayloadAttestationData = resp
	p.NoPayload = raw.NoPayload

	return nil
}

func (p VersionedPayloadAttestationData) HashTreeRoot() ([32]byte, error) {
	switch p.Version {
	// No nil checks since `NewVersionedPayloadAttestationData` assumed.
	case eth2spec.DataVersionGloas:
		return p.Gloas.HashTreeRoot()
	default:
		return [32]byte{}, errors.New("unknown version")
	}
}

// versionedRawPayloadAttDataJSON is a custom VersionedPayloadAttestationData serialiser.
type versionedRawPayloadAttDataJSON struct {
	Version   eth2util.DataVersion `json:"version"`
	Data      json.RawMessage      `json:"data"`
	NoPayload bool                 `json:"no_payload,omitempty"`
}
