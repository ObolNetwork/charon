// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core

import (
	"encoding/binary"
	"math/big"
	"slices"
	"testing"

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
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/eth2util"
)

// sszType indicates a type that can be marshalled and unmarshalled by ssz.
type sszType interface {
	MarshalSSZ() ([]byte, error)
	MarshalSSZTo([]byte) ([]byte, error)
	SizeSSZ() int
	UnmarshalSSZ([]byte) error
}

var (
	// errSSZOffset is returned when an SSZ offset is invalid.
	errSSZOffset = errors.New("incorrect offset")
	// errSSZSize is returned when an SSZ size is invalid.
	errSSZSize = errors.New("incorrect size")
)

// sszMarshalUint64 appends v as a little-endian uint64 to dst.
func sszMarshalUint64(dst []byte, v uint64) []byte {
	b := [8]byte{}
	binary.LittleEndian.PutUint64(b[:], v)

	return append(dst, b[:]...)
}

// sszMarshalBool appends b as a single byte to dst.
func sszMarshalBool(dst []byte, b bool) []byte {
	if b {
		return append(dst, 0x01)
	}

	return append(dst, 0x00)
}

// sszWriteOffset appends offset as a little-endian uint32 to dst.
func sszWriteOffset(dst []byte, offset int) []byte {
	b := [4]byte{}
	binary.LittleEndian.PutUint32(b[:], uint32(offset))

	return append(dst, b[:]...)
}

// sszUnmarshalUint64 reads a little-endian uint64 from buf.
func sszUnmarshalUint64(buf []byte) uint64 {
	return binary.LittleEndian.Uint64(buf)
}

// sszUnmarshalBool reads a bool from a single byte in buf.
func sszUnmarshalBool(buf []byte) bool {
	return buf[0] == 0x01
}

// sszReadOffset reads a little-endian uint32 from buf and returns it as uint64.
func sszReadOffset(buf []byte) uint64 {
	return uint64(binary.LittleEndian.Uint32(buf))
}

// ======================= VersionedSignedProposal =======================

// MarshalSSZ ssz marshals the VersionedSignedProposal object.
func (p VersionedSignedProposal) MarshalSSZ() ([]byte, error) {
	resp, err := p.MarshalSSZTo(make([]byte, 0, p.SizeSSZ()))
	if err != nil {
		return nil, errors.Wrap(err, "marshal VersionedSignedProposal")
	}

	return resp, nil
}

// MarshalSSZTo ssz marshals the VersionedSignedProposal object to a target array.
func (p VersionedSignedProposal) MarshalSSZTo(buf []byte) ([]byte, error) {
	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		return nil, errors.Wrap(err, "invalid version")
	}

	return marshalSSZVersionedWithFlagTo(buf, version, p.Blinded, p.sszValFromVersion)
}

// UnmarshalSSZ ssz unmarshals the VersionedSignedProposal object.
func (p *VersionedSignedProposal) UnmarshalSSZ(buf []byte) error {
	version, blinded, err := unmarshalSSZVersionedWithFlag(buf, p.sszValFromVersion)
	if err != nil {
		return errors.Wrap(err, "unmarshal VersionedSignedProposal")
	}

	p.Version = version.ToETH2()
	p.Blinded = blinded

	return nil
}

// SizeSSZ returns the ssz encoded size in bytes for the VersionedSignedProposal object.
func (p VersionedSignedProposal) SizeSSZ() int {
	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	val, err := p.sszValFromVersion(version, p.Blinded)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	return sizeSSZVersionedWithFlag(val)
}

// sszValFromVersion returns the internal value of the VersionedSignedProposal object for a given version.
func (p *VersionedSignedProposal) sszValFromVersion(version eth2util.DataVersion, blinded bool) (sszType, error) {
	switch version {
	case eth2util.DataVersionPhase0:
		if p.Phase0 == nil {
			p.Phase0 = new(eth2p0.SignedBeaconBlock)
		}

		return p.Phase0, nil
	case eth2util.DataVersionAltair:
		if p.Altair == nil {
			p.Altair = new(altair.SignedBeaconBlock)
		}

		return p.Altair, nil
	case eth2util.DataVersionBellatrix:
		if p.Bellatrix == nil && !blinded {
			p.Bellatrix = new(bellatrix.SignedBeaconBlock)
		}

		if p.BellatrixBlinded == nil && blinded {
			p.BellatrixBlinded = new(eth2bellatrix.SignedBlindedBeaconBlock)
		}

		if blinded {
			return p.BellatrixBlinded, nil
		}

		return p.Bellatrix, nil
	case eth2util.DataVersionCapella:
		if p.Capella == nil && !blinded {
			p.Capella = new(capella.SignedBeaconBlock)
		}

		if p.CapellaBlinded == nil && blinded {
			p.CapellaBlinded = new(eth2capella.SignedBlindedBeaconBlock)
		}

		if blinded {
			return p.CapellaBlinded, nil
		}

		return p.Capella, nil
	case eth2util.DataVersionDeneb:
		if p.Deneb == nil && !blinded {
			p.Deneb = new(eth2deneb.SignedBlockContents)
		}

		if p.DenebBlinded == nil && blinded {
			p.DenebBlinded = new(eth2deneb.SignedBlindedBeaconBlock)
		}

		if blinded {
			return p.DenebBlinded, nil
		}

		return p.Deneb, nil
	case eth2util.DataVersionElectra:
		if p.Electra == nil && !blinded {
			p.Electra = new(eth2electra.SignedBlockContents)
		}

		if p.ElectraBlinded == nil && blinded {
			p.ElectraBlinded = new(eth2electra.SignedBlindedBeaconBlock)
		}

		if blinded {
			return p.ElectraBlinded, nil
		}

		return p.Electra, nil
	case eth2util.DataVersionFulu:
		if p.Fulu == nil && !blinded {
			p.Fulu = new(eth2fulu.SignedBlockContents)
		}

		if p.FuluBlinded == nil && blinded {
			p.FuluBlinded = new(eth2electra.SignedBlindedBeaconBlock) // Fulu blinded blocks have the same structure as electra blinded blocks.
		}

		if blinded {
			return p.FuluBlinded, nil
		}

		return p.Fulu, nil
	case eth2util.DataVersionGloas:
		if blinded {
			return nil, errors.New("gloas proposals do not support blinding")
		}

		if p.Gloas == nil {
			p.Gloas = new(gloas.SignedBeaconBlock)
		}

		return p.Gloas, nil
	default:
		return nil, errors.New("invalid version")
	}
}

// ================== VersionedProposal ===================

// MarshalSSZ ssz marshals the VersionedProposal object.
func (p VersionedProposal) MarshalSSZ() ([]byte, error) {
	resp, err := p.MarshalSSZTo(make([]byte, 0, p.SizeSSZ()))
	if err != nil {
		return nil, errors.Wrap(err, "marshal VersionedBeaconBlock")
	}

	return resp, nil
}

// MarshalSSZTo ssz marshals the VersionedProposal object to a target array.
func (p VersionedProposal) MarshalSSZTo(buf []byte) ([]byte, error) {
	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		return nil, errors.Wrap(err, "invalid version")
	}

	payloadless, err := p.payloadless()
	if err != nil {
		return nil, err
	}

	if p.Version < eth2spec.DataVersionGloas {
		return marshalSSZVersionedWithFlagTo(buf, version, payloadless, p.sszValFromVersion)
	}

	return p.marshalSSZGloasTo(buf, version, payloadless)
}

// payloadless returns the container discriminator bit: the pre-gloas blinded flag, or
// !ExecutionPayloadIncluded for EPBS proposals from the gloas fork onwards, both meaning
// the block travels without its execution payload.
func (p VersionedProposal) payloadless() (bool, error) {
	if p.Version < eth2spec.DataVersionGloas {
		return p.Blinded, nil
	}

	if p.EPBS == nil {
		return false, errors.New("no epbs proposal")
	}

	return !p.EPBS.ExecutionPayloadIncluded, nil
}

// UnmarshalSSZ ssz unmarshalls the VersionedProposal object.
func (p *VersionedProposal) UnmarshalSSZ(buf []byte) error {
	if len(buf) < 8 {
		return errors.Wrap(errSSZSize, "unmarshal VersionedProposal version")
	}

	version, err := eth2util.DataVersionFromUint64(sszUnmarshalUint64(buf[0:8]))
	if err != nil {
		return errors.Wrap(err, "unmarshal VersionedProposal version")
	}

	// Before the gloas fork the container bit carries the blinded flag.
	if version.ToETH2() < eth2spec.DataVersionGloas {
		version, blinded, err := unmarshalSSZVersionedWithFlag(buf, p.sszValFromVersion)
		if err != nil {
			return errors.Wrap(err, "unmarshal VersionedProposal")
		}

		p.Version = version.ToETH2()
		p.Blinded = blinded

		return nil
	}

	err = p.unmarshalSSZGloas(buf)
	if err != nil {
		return errors.Wrap(err, "unmarshal VersionedProposal")
	}

	return nil
}

// SizeSSZ returns the ssz encoded size in bytes for the VersionedProposal object.
func (p VersionedProposal) SizeSSZ() int {
	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	payloadless, err := p.payloadless()
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	val, err := p.sszValFromVersion(version, payloadless)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	if p.Version < eth2spec.DataVersionGloas {
		return sizeSSZVersionedWithFlag(val)
	}

	return versionedGloasProposalOffset + val.SizeSSZ() + len(p.BuilderURL)
}

// sszValFromVersion returns the internal value of the VersionedBeaconBlock object for a given version.
func (p *VersionedProposal) sszValFromVersion(version eth2util.DataVersion, blinded bool) (sszType, error) {
	switch version {
	case eth2util.DataVersionPhase0:
		if p.Phase0 == nil {
			p.Phase0 = new(eth2p0.BeaconBlock)
		}

		return p.Phase0, nil
	case eth2util.DataVersionAltair:
		if p.Altair == nil {
			p.Altair = new(altair.BeaconBlock)
		}

		return p.Altair, nil
	case eth2util.DataVersionBellatrix:
		if p.Bellatrix == nil && !blinded {
			p.Bellatrix = new(bellatrix.BeaconBlock)
		}

		if p.BellatrixBlinded == nil && blinded {
			p.BellatrixBlinded = new(eth2bellatrix.BlindedBeaconBlock)
		}

		if blinded {
			return p.BellatrixBlinded, nil
		}

		return p.Bellatrix, nil
	case eth2util.DataVersionCapella:
		if p.Capella == nil && !blinded {
			p.Capella = new(capella.BeaconBlock)
		}

		if p.CapellaBlinded == nil && blinded {
			p.CapellaBlinded = new(eth2capella.BlindedBeaconBlock)
		}

		if blinded {
			return p.CapellaBlinded, nil
		}

		return p.Capella, nil
	case eth2util.DataVersionDeneb:
		if p.Deneb == nil && !blinded {
			p.Deneb = new(eth2deneb.BlockContents)
		}

		if p.DenebBlinded == nil && blinded {
			p.DenebBlinded = new(eth2deneb.BlindedBeaconBlock)
		}

		if blinded {
			return p.DenebBlinded, nil
		}

		return p.Deneb, nil
	case eth2util.DataVersionElectra:
		if p.Electra == nil && !blinded {
			p.Electra = new(eth2electra.BlockContents)
		}

		if p.ElectraBlinded == nil && blinded {
			p.ElectraBlinded = new(eth2electra.BlindedBeaconBlock)
		}

		if blinded {
			return p.ElectraBlinded, nil
		}

		return p.Electra, nil
	case eth2util.DataVersionFulu:
		if p.Fulu == nil && !blinded {
			p.Fulu = new(eth2fulu.BlockContents)
		}

		if p.FuluBlinded == nil && blinded {
			p.FuluBlinded = new(eth2electra.BlindedBeaconBlock) // Fulu blinded blocks have the same structure as electra blinded blocks.
		}

		if blinded {
			return p.FuluBlinded, nil
		}

		return p.Fulu, nil
	case eth2util.DataVersionGloas:
		// For gloas the container bit carries !ExecutionPayloadIncluded, see payloadless().
		payloadExcluded := blinded

		if p.EPBS == nil {
			p.EPBS = &eth2api.VersionedEPBSProposal{
				Version:                  eth2spec.DataVersionGloas,
				ExecutionPayloadIncluded: !payloadExcluded,
			}
		}

		if payloadExcluded {
			if p.EPBS.Gloas == nil {
				p.EPBS.Gloas = new(gloas.BeaconBlock)
			}

			return p.EPBS.Gloas, nil
		}

		if p.EPBS.GloasContents == nil {
			p.EPBS.GloasContents = new(eth2gloas.BlockContents)
		}

		return p.EPBS.GloasContents, nil
	default:
		return nil, errors.New("invalid version")
	}
}

// marshalSSZGloasTo marshals a proposal from the gloas fork onwards: a versioned object with a
// bool flag, see marshalSSZVersionedWithFlagTo, that also carries the payload contents roots,
// the builder URL and the beacon node's execution and consensus values of the proposal.
func (p VersionedProposal) marshalSSZGloasTo(dst []byte, version eth2util.DataVersion, flag bool) ([]byte, error) {
	if len(p.BuilderURL) > MaxBuilderURLSize {
		return nil, errors.New("builder url too long", z.Int("size", len(p.BuilderURL)))
	}

	val, err := p.sszValFromVersion(version, flag)
	if err != nil {
		return nil, errors.Wrap(err, "sszValFromVersion from version")
	}

	// Field (0) 'Version'
	dst = sszMarshalUint64(dst, version.ToUint64())

	// Field (1) 'Flag'
	dst = sszMarshalBool(dst, flag)

	// Field (2) 'EnvelopeRoot'
	dst = append(dst, p.PayloadContentsRoots.Envelope[:]...)

	// Field (3) 'BlobsRoot'
	dst = append(dst, p.PayloadContentsRoots.Blobs[:]...)

	// Offset (4) 'Value'
	dst = sszWriteOffset(dst, versionedGloasProposalOffset)

	// Offset (5) 'BuilderURL'
	dst = sszWriteOffset(dst, versionedGloasProposalOffset+val.SizeSSZ())

	// Field (6) 'ExecutionValue'
	if dst, err = sszMarshalProposalValue(dst, p.EPBS.ExecutionValue); err != nil {
		return nil, err
	}

	// Field (7) 'ConsensusValue'
	if dst, err = sszMarshalProposalValue(dst, p.EPBS.ConsensusValue); err != nil {
		return nil, err
	}

	// Field (4) 'Value'
	if dst, err = val.MarshalSSZTo(dst); err != nil {
		return nil, errors.Wrap(err, "marshal sszValFromVersion")
	}

	// Field (5) 'BuilderURL'
	dst = append(dst, p.BuilderURL...)

	return dst, nil
}

// unmarshalSSZGloas unmarshals a proposal from the gloas fork onwards, see marshalSSZGloasTo.
func (p *VersionedProposal) unmarshalSSZGloas(buf []byte) error {
	if len(buf) < versionedGloasProposalOffset {
		return errors.Wrap(errSSZSize, "versioned object too short")
	}

	// Field (0) 'Version'
	version, err := eth2util.DataVersionFromUint64(sszUnmarshalUint64(buf[0:8]))
	if err != nil {
		return errors.Wrap(err, "unmarshal sszValFromVersion version")
	}

	// Field (1) 'Flag'
	flag := sszUnmarshalBool(buf[8:9])

	// Offset (4) 'Value' and Offset (5) 'BuilderURL'
	o4 := sszReadOffset(buf[73:77])
	o5 := sszReadOffset(buf[77:81])

	if o4 != versionedGloasProposalOffset || o4 > o5 || o5 > uint64(len(buf)) {
		return errors.Wrap(errSSZOffset, "sszValFromVersion offset", z.Any("version", version), z.Bool("flag", flag))
	}

	if uint64(len(buf))-o5 > MaxBuilderURLSize {
		return errors.Wrap(errSSZSize, "builder url too long", z.Any("version", version))
	}

	// Field (4) 'Value', the flag is captured in its EPBS field.
	val, err := p.sszValFromVersion(version, flag)
	if err != nil {
		return errors.Wrap(err, "sszValFromVersion from version", z.Any("version", version), z.Bool("flag", flag))
	}

	if err = val.UnmarshalSSZ(buf[o4:o5]); err != nil {
		return errors.Wrap(err, "unmarshal sszValFromVersion", z.Any("version", version), z.Bool("flag", flag))
	}

	p.Version = version.ToETH2()

	// Field (2) 'EnvelopeRoot' and Field (3) 'BlobsRoot'
	copy(p.PayloadContentsRoots.Envelope[:], buf[9:41])
	copy(p.PayloadContentsRoots.Blobs[:], buf[41:73])

	// Field (5) 'BuilderURL'
	p.BuilderURL = string(buf[o5:])

	// Field (6) 'ExecutionValue' and Field (7) 'ConsensusValue'
	p.EPBS.ExecutionValue = sszUnmarshalProposalValue(buf[81:113])
	p.EPBS.ConsensusValue = sszUnmarshalProposalValue(buf[113:145])

	return nil
}

// ================== VersionedAttestation ===================

// MarshalSSZ ssz marshals the VersionedAttestation object.
func (a VersionedAttestation) MarshalSSZ() ([]byte, error) {
	resp, err := a.MarshalSSZTo(make([]byte, 0, a.SizeSSZ()))
	if err != nil {
		return nil, errors.Wrap(err, "marshal VersionedAttestation")
	}

	return resp, nil
}

// MarshalSSZTo ssz marshals the VersionedAttestation object to a target array.
func (a VersionedAttestation) MarshalSSZTo(dst []byte) ([]byte, error) {
	version, err := eth2util.DataVersionFromETH2(a.Version)
	if err != nil {
		return nil, errors.Wrap(err, "invalid version")
	}

	if a.ValidatorIndex == nil {
		return marshalSSZVersionedTo(dst, version, a.sszValFromVersion)
	}

	valIdx := *a.ValidatorIndex

	return marshalSSZVersionedValidatorIdxTo(dst, version, valIdx, a.sszValFromVersion)
}

// UnmarshalSSZ ssz unmarshalls the VersionedAttestation object.
func (a *VersionedAttestation) UnmarshalSSZ(b []byte) error {
	version, valIdx, err := unmarshalSSZVersionedValidatorIdx(b, a.sszValFromVersion)
	if err != nil {
		// Previously a bug was introduced where validator index was not marshaled.
		// Ensure backwards compatibility with nodes that have not yet updated to the new fixed version.
		if !errors.Is(err, errSSZOffset) {
			return errors.Wrap(err, "unmarshal VersionedAttestation")
		}

		version, err = unmarshalSSZVersioned(b, a.sszValFromVersion)
		if err != nil {
			return errors.Wrap(err, "unmarshal VersionedAttestation without validator index")
		}
	}

	a.Version = version.ToETH2()
	a.ValidatorIndex = valIdx

	return nil
}

// SizeSSZ returns the ssz encoded size in bytes for the VersionedAttestation object.
func (a VersionedAttestation) SizeSSZ() int {
	version, err := eth2util.DataVersionFromETH2(a.Version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	val, err := a.sszValFromVersion(version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	return sizeSSZValIdxVersioned(val)
}

// sszValFromVersion returns the internal value of the VersionedAttestation object for a given version.
func (a *VersionedAttestation) sszValFromVersion(version eth2util.DataVersion) (sszType, error) {
	switch version {
	case eth2util.DataVersionPhase0:
		if a.Phase0 == nil {
			a.Phase0 = new(eth2p0.Attestation)
		}

		return a.Phase0, nil
	case eth2util.DataVersionAltair:
		if a.Altair == nil {
			a.Altair = new(eth2p0.Attestation)
		}

		return a.Altair, nil
	case eth2util.DataVersionBellatrix:
		if a.Bellatrix == nil {
			a.Bellatrix = new(eth2p0.Attestation)
		}

		return a.Bellatrix, nil
	case eth2util.DataVersionCapella:
		if a.Capella == nil {
			a.Capella = new(eth2p0.Attestation)
		}

		return a.Capella, nil
	case eth2util.DataVersionDeneb:
		if a.Deneb == nil {
			a.Deneb = new(eth2p0.Attestation)
		}

		return a.Deneb, nil
	case eth2util.DataVersionElectra:
		if a.Electra == nil {
			a.Electra = new(electra.Attestation)
		}

		return a.Electra, nil
	case eth2util.DataVersionFulu:
		if a.Fulu == nil {
			a.Fulu = new(electra.Attestation)
		}

		return a.Fulu, nil
	case eth2util.DataVersionGloas:
		if a.Gloas == nil {
			a.Gloas = new(gloas.Attestation)
		}

		return a.Gloas, nil
	default:
		return nil, errors.New("invalid version")
	}
}

// ================== VersionedSignedAggregateAndProof ===================

// MarshalSSZ ssz marshals the VersionedSignedAggregateAndProof object.
func (ap VersionedSignedAggregateAndProof) MarshalSSZ() ([]byte, error) {
	resp, err := ap.MarshalSSZTo(make([]byte, 0, ap.SizeSSZ()))
	if err != nil {
		return nil, errors.Wrap(err, "marshal VersionedSignedAggregateAndProof")
	}

	return resp, nil
}

// MarshalSSZTo ssz marshals the VersionedSignedAggregateAndProof object to a target array.
func (ap VersionedSignedAggregateAndProof) MarshalSSZTo(dst []byte) ([]byte, error) {
	version, err := eth2util.DataVersionFromETH2(ap.Version)
	if err != nil {
		return nil, errors.Wrap(err, "invalid version")
	}

	return marshalSSZVersionedTo(dst, version, ap.sszValFromVersion)
}

// UnmarshalSSZ ssz unmarshalls the VersionedSignedAggregateAndProof object.
func (ap *VersionedSignedAggregateAndProof) UnmarshalSSZ(b []byte) error {
	version, err := unmarshalSSZVersioned(b, ap.sszValFromVersion)
	if err != nil {
		return errors.Wrap(err, "unmarshal VersionedSignedAggregateAndProof")
	}

	ap.Version = version.ToETH2()

	return nil
}

// SizeSSZ returns the ssz encoded size in bytes for the VersionedSignedAggregateAndProof object.
func (ap VersionedSignedAggregateAndProof) SizeSSZ() int {
	version, err := eth2util.DataVersionFromETH2(ap.Version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	val, err := ap.sszValFromVersion(version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	return sizeSSZVersioned(val)
}

// sszValFromVersion returns the internal value of the VersionedSignedAggregateAndProof object for a given version.
func (ap *VersionedSignedAggregateAndProof) sszValFromVersion(version eth2util.DataVersion) (sszType, error) {
	switch version {
	case eth2util.DataVersionPhase0:
		if ap.Phase0 == nil {
			ap.Phase0 = new(eth2p0.SignedAggregateAndProof)
		}

		return ap.Phase0, nil
	case eth2util.DataVersionAltair:
		if ap.Altair == nil {
			ap.Altair = new(eth2p0.SignedAggregateAndProof)
		}

		return ap.Altair, nil
	case eth2util.DataVersionBellatrix:
		if ap.Bellatrix == nil {
			ap.Bellatrix = new(eth2p0.SignedAggregateAndProof)
		}

		return ap.Bellatrix, nil
	case eth2util.DataVersionCapella:
		if ap.Capella == nil {
			ap.Capella = new(eth2p0.SignedAggregateAndProof)
		}

		return ap.Capella, nil
	case eth2util.DataVersionDeneb:
		if ap.Deneb == nil {
			ap.Deneb = new(eth2p0.SignedAggregateAndProof)
		}

		return ap.Deneb, nil
	case eth2util.DataVersionElectra:
		if ap.Electra == nil {
			ap.Electra = new(electra.SignedAggregateAndProof)
		}

		return ap.Electra, nil
	case eth2util.DataVersionFulu:
		if ap.Fulu == nil {
			ap.Fulu = new(electra.SignedAggregateAndProof)
		}

		return ap.Fulu, nil
	case eth2util.DataVersionGloas:
		if ap.Gloas == nil {
			ap.Gloas = new(gloas.SignedAggregateAndProof)
		}

		return ap.Gloas, nil
	default:
		return nil, errors.New("invalid version")
	}
}

// ================== VersionedAggregatedAttestation ===================

// MarshalSSZ ssz marshals the VersionedAggregatedAttestation object.
func (a VersionedAggregatedAttestation) MarshalSSZ() ([]byte, error) {
	resp, err := a.MarshalSSZTo(make([]byte, 0, a.SizeSSZ()))
	if err != nil {
		return nil, errors.Wrap(err, "marshal VersionedAggregatedAttestation")
	}

	return resp, nil
}

// MarshalSSZTo ssz marshals the VersionedAggregatedAttestation object to a target array.
func (a VersionedAggregatedAttestation) MarshalSSZTo(dst []byte) ([]byte, error) {
	version, err := eth2util.DataVersionFromETH2(a.Version)
	if err != nil {
		return nil, errors.Wrap(err, "invalid version")
	}

	return marshalSSZVersionedTo(dst, version, a.sszValFromVersion)
}

// UnmarshalSSZ ssz unmarshalls the VersionedAggregatedAttestation object.
func (a *VersionedAggregatedAttestation) UnmarshalSSZ(b []byte) error {
	version, err := unmarshalSSZVersioned(b, a.sszValFromVersion)
	if err != nil {
		return errors.Wrap(err, "unmarshal VersionedAggregatedAttestation")
	}

	a.Version = version.ToETH2()

	return nil
}

// SizeSSZ returns the ssz encoded size in bytes for the VersionedAggregatedAttestation object.
func (a VersionedAggregatedAttestation) SizeSSZ() int {
	version, err := eth2util.DataVersionFromETH2(a.Version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	val, err := a.sszValFromVersion(version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	return sizeSSZVersioned(val)
}

// sszValFromVersion returns the internal value of the VersionedAggregatedAttestation object for a given version.
func (a *VersionedAggregatedAttestation) sszValFromVersion(version eth2util.DataVersion) (sszType, error) {
	switch version {
	case eth2util.DataVersionPhase0:
		if a.Phase0 == nil {
			a.Phase0 = new(eth2p0.Attestation)
		}

		return a.Phase0, nil
	case eth2util.DataVersionAltair:
		if a.Altair == nil {
			a.Altair = new(eth2p0.Attestation)
		}

		return a.Altair, nil
	case eth2util.DataVersionBellatrix:
		if a.Bellatrix == nil {
			a.Bellatrix = new(eth2p0.Attestation)
		}

		return a.Bellatrix, nil
	case eth2util.DataVersionCapella:
		if a.Capella == nil {
			a.Capella = new(eth2p0.Attestation)
		}

		return a.Capella, nil
	case eth2util.DataVersionDeneb:
		if a.Deneb == nil {
			a.Deneb = new(eth2p0.Attestation)
		}

		return a.Deneb, nil
	case eth2util.DataVersionElectra:
		if a.Electra == nil {
			a.Electra = new(electra.Attestation)
		}

		return a.Electra, nil
	case eth2util.DataVersionFulu:
		if a.Fulu == nil {
			a.Fulu = new(electra.Attestation)
		}

		return a.Fulu, nil
	case eth2util.DataVersionGloas:
		if a.Gloas == nil {
			a.Gloas = new(gloas.Attestation)
		}

		return a.Gloas, nil
	default:
		return nil, errors.New("invalid version")
	}
}

// ================== VersionedPayloadAttestationData ===================

// MarshalSSZ ssz marshals the VersionedPayloadAttestationData object.
func (p VersionedPayloadAttestationData) MarshalSSZ() ([]byte, error) {
	resp, err := p.MarshalSSZTo(make([]byte, 0, p.SizeSSZ()))
	if err != nil {
		return nil, errors.Wrap(err, "marshal VersionedPayloadAttestationData")
	}

	return resp, nil
}

// MarshalSSZTo ssz marshals the VersionedPayloadAttestationData object to a target array.
// The container's bool carries the NoPayload flag.
func (p VersionedPayloadAttestationData) MarshalSSZTo(dst []byte) ([]byte, error) {
	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		return nil, errors.Wrap(err, "invalid version")
	}

	return marshalSSZVersionedWithFlagTo(dst, version, p.NoPayload, p.sszValFromVersionWithFlag)
}

// UnmarshalSSZ ssz unmarshalls the VersionedPayloadAttestationData object.
func (p *VersionedPayloadAttestationData) UnmarshalSSZ(b []byte) error {
	version, noPayload, err := unmarshalSSZVersionedWithFlag(b, p.sszValFromVersionWithFlag)
	if err != nil {
		return errors.Wrap(err, "unmarshal VersionedPayloadAttestationData")
	}

	p.Version = version.ToETH2()
	p.NoPayload = noPayload

	return nil
}

// SizeSSZ returns the ssz encoded size in bytes for the VersionedPayloadAttestationData object.
func (p VersionedPayloadAttestationData) SizeSSZ() int {
	version, err := eth2util.DataVersionFromETH2(p.Version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	val, err := p.sszValFromVersion(version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	return sizeSSZVersionedWithFlag(val)
}

// sszValFromVersionWithFlag is sszValFromVersion for the versioned container with a flag, the
// value doesn't depend on the NoPayload flag.
func (p *VersionedPayloadAttestationData) sszValFromVersionWithFlag(version eth2util.DataVersion, _ bool) (sszType, error) {
	return p.sszValFromVersion(version)
}

// sszValFromVersion returns the internal value of the VersionedPayloadAttestationData object for a given version.
func (p *VersionedPayloadAttestationData) sszValFromVersion(version eth2util.DataVersion) (sszType, error) {
	switch version {
	case eth2util.DataVersionGloas:
		if p.Gloas == nil {
			p.Gloas = new(gloas.PayloadAttestationData)
		}

		return p.Gloas, nil
	default:
		return nil, errors.New("invalid version")
	}
}

// ================== VersionedPayloadAttestationMessage ===================

// MarshalSSZ ssz marshals the VersionedPayloadAttestationMessage object.
func (m VersionedPayloadAttestationMessage) MarshalSSZ() ([]byte, error) {
	resp, err := m.MarshalSSZTo(make([]byte, 0, m.SizeSSZ()))
	if err != nil {
		return nil, errors.Wrap(err, "marshal VersionedPayloadAttestationMessage")
	}

	return resp, nil
}

// MarshalSSZTo ssz marshals the VersionedPayloadAttestationMessage object to a target array.
func (m VersionedPayloadAttestationMessage) MarshalSSZTo(dst []byte) ([]byte, error) {
	version, err := eth2util.DataVersionFromETH2(m.Version)
	if err != nil {
		return nil, errors.Wrap(err, "invalid version")
	}

	return marshalSSZVersionedTo(dst, version, m.sszValFromVersion)
}

// UnmarshalSSZ ssz unmarshalls the VersionedPayloadAttestationMessage object.
func (m *VersionedPayloadAttestationMessage) UnmarshalSSZ(b []byte) error {
	version, err := unmarshalSSZVersioned(b, m.sszValFromVersion)
	if err != nil {
		return errors.Wrap(err, "unmarshal VersionedPayloadAttestationMessage")
	}

	m.Version = version.ToETH2()

	return nil
}

// SizeSSZ returns the ssz encoded size in bytes for the VersionedPayloadAttestationMessage object.
func (m VersionedPayloadAttestationMessage) SizeSSZ() int {
	version, err := eth2util.DataVersionFromETH2(m.Version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	val, err := m.sszValFromVersion(version)
	if err != nil {
		// SSZMarshaller interface doesn't return an error, so we can't either.
		return 0
	}

	return sizeSSZVersioned(val)
}

// sszValFromVersion returns the internal value of the VersionedPayloadAttestationMessage object for a given version.
func (m *VersionedPayloadAttestationMessage) sszValFromVersion(version eth2util.DataVersion) (sszType, error) {
	switch version {
	case eth2util.DataVersionGloas:
		if m.Gloas == nil {
			m.Gloas = new(gloas.PayloadAttestationMessage)
		}

		return m.Gloas, nil
	default:
		return nil, errors.New("invalid version")
	}
}

const (
	// versionedWithFlagOffset is the offset of a versioned ssz encoded object with a bool flag.
	versionedWithFlagOffset = 8 + 1 + 4 // version (uint64) + flag (uint8) + offset (uint32)
	// versionedGloasProposalOffset is the offset of the first variable field of a proposal from the
	// gloas fork onwards: a versioned object with a bool flag, two roots, a builder URL and two values.
	versionedGloasProposalOffset = 8 + 1 + 32 + 32 + 4 + 4 + 32 + 32 // version (uint64) + flag (uint8) + 2 roots (bytes32) + 2 offsets (uint32) + 2 values (uint256)
	// versionedOffset is the offset of a versioned ssz encoded object.
	versionedOffset = 8 + 4 // version (uint64) + offset (uint32)
	// versionedValIdxOffset is the offset of a versioned attestation ssz encoded object.
	versionedValIdxOffset = 8 + 8 + 4 // version (uint64) + validatorIndex (uint64) + offset (uint32)
)

// marshalSSZVersionedWithFlagTo marshals a versioned object with a bool flag to a target array.
func marshalSSZVersionedWithFlagTo(dst []byte, version eth2util.DataVersion, flag bool, valFunc func(eth2util.DataVersion, bool) (sszType, error)) ([]byte, error) {
	// Field (0) 'Version'
	dst = sszMarshalUint64(dst, version.ToUint64())

	// Field (1) 'Flag'
	dst = sszMarshalBool(dst, flag)

	// Offset (2) 'Value'
	dst = sszWriteOffset(dst, versionedWithFlagOffset)

	// TODO(corver): Add a constant length data version string field, ensure this is backwards compatible.

	val, err := valFunc(version, flag)
	if err != nil {
		return nil, errors.Wrap(err, "sszValFromVersion from version")
	}

	// Field (1) 'Value'
	if dst, err = val.MarshalSSZTo(dst); err != nil {
		return nil, errors.Wrap(err, "marshal sszValFromVersion")
	}

	return dst, nil
}

// marshalSSZVersionedValidatorIdxTo marshals a versioned validator index object to a target array.
func marshalSSZVersionedValidatorIdxTo(dst []byte, version eth2util.DataVersion, valIdx eth2p0.ValidatorIndex, valFunc func(eth2util.DataVersion) (sszType, error)) ([]byte, error) {
	// Field (0) 'Version'
	dst = sszMarshalUint64(dst, version.ToUint64())

	// Field (1) 'ValidatorIndex'
	dst = sszMarshalUint64(dst, uint64(valIdx))

	// Offset (2) 'Value'
	dst = sszWriteOffset(dst, versionedValIdxOffset)

	// TODO(corver): Add a constant length data version string field, ensure this is backwards compatible.

	val, err := valFunc(version)
	if err != nil {
		return nil, errors.Wrap(err, "sszValFromVersion from version")
	}

	// Field (2) 'Value'
	if dst, err = val.MarshalSSZTo(dst); err != nil {
		return nil, errors.Wrap(err, "marshal sszValFromVersion")
	}

	return dst, nil
}

// marshalSSZVersionedTo marshals a versioned object to a target array.
func marshalSSZVersionedTo(dst []byte, version eth2util.DataVersion, valFunc func(eth2util.DataVersion) (sszType, error)) ([]byte, error) {
	// Field (0) 'Version'
	dst = sszMarshalUint64(dst, version.ToUint64())

	// Offset (1) 'Value'
	dst = sszWriteOffset(dst, versionedOffset)

	// TODO(corver): Add a constant length data version string field, ensure this is backwards compatible.

	val, err := valFunc(version)
	if err != nil {
		return nil, errors.Wrap(err, "sszValFromVersion from version")
	}

	// Field (1) 'Value'
	if dst, err = val.MarshalSSZTo(dst); err != nil {
		return nil, errors.Wrap(err, "marshal sszValFromVersion")
	}

	return dst, nil
}

// unmarshalSSZVersionedWithFlag unmarshals a versioned object with a bool flag.
func unmarshalSSZVersionedWithFlag(buf []byte, valFunc func(eth2util.DataVersion, bool) (sszType, error)) (eth2util.DataVersion, bool, error) {
	if len(buf) < versionedWithFlagOffset {
		return "", false, errors.Wrap(errSSZSize, "versioned object too short")
	}

	// Field (0) 'Version'
	version, err := eth2util.DataVersionFromUint64(sszUnmarshalUint64(buf[0:8]))
	if err != nil {
		return "", false, errors.Wrap(err, "unmarshal sszValFromVersion version")
	}

	// Field (1) 'Flag'
	flag := sszUnmarshalBool(buf[8:9])

	// Offset (2) 'Value'
	o1 := sszReadOffset(buf[9:13])
	if versionedWithFlagOffset > o1 || o1 > uint64(len(buf)) {
		return "", false, errors.Wrap(errSSZOffset, "sszValFromVersion offset", z.Any("version", version), z.Bool("flag", flag))
	}

	// TODO(corver): Add a constant length data version string field, ensure this is backwards compatible.

	val, err := valFunc(version, flag)
	if err != nil {
		return "", false, errors.Wrap(err, "sszValFromVersion from version", z.Any("version", version), z.Bool("flag", flag))
	}

	if err = val.UnmarshalSSZ(buf[o1:]); err != nil {
		return "", false, errors.Wrap(err, "unmarshal sszValFromVersion", z.Any("version", version), z.Bool("flag", flag))
	}

	return version, flag, nil
}

// unmarshalSSZVersionedValidatorIdx unmarshals a versioned attestation object.
func unmarshalSSZVersionedValidatorIdx(buf []byte, valFunc func(eth2util.DataVersion) (sszType, error)) (eth2util.DataVersion, *eth2p0.ValidatorIndex, error) {
	if len(buf) < versionedValIdxOffset {
		return "", nil, errors.Wrap(errSSZSize, "versioned object too short")
	}

	// Field (0) 'Version'
	version, err := eth2util.DataVersionFromUint64(sszUnmarshalUint64(buf[0:8]))
	if err != nil {
		return "", nil, errors.Wrap(err, "unmarshal sszValFromVersion version")
	}

	// Field (1) 'ValidatorIndex'
	valIdx := eth2p0.ValidatorIndex(sszUnmarshalUint64(buf[8:16]))

	// Offset (2) 'Value'
	o1 := sszReadOffset(buf[16:20])
	if o1 != versionedValIdxOffset {
		return "", nil, errors.Wrap(errSSZOffset, "sszValFromVersion offset", z.Any("version", version))
	}

	// TODO(corver): Add a constant length data version string field, ensure this is backwards compatible.

	val, err := valFunc(version)
	if err != nil {
		return "", nil, errors.Wrap(err, "sszValFromVersion from version", z.Any("version", version))
	}

	if err = val.UnmarshalSSZ(buf[o1:]); err != nil {
		return "", nil, errors.Wrap(err, "unmarshal sszValFromVersion", z.Any("version", version))
	}

	return version, &valIdx, nil
}

// unmarshalSSZVersioned unmarshals a versioned object.
func unmarshalSSZVersioned(buf []byte, valFunc func(eth2util.DataVersion) (sszType, error)) (eth2util.DataVersion, error) {
	if len(buf) < versionedOffset {
		return "", errors.Wrap(errSSZSize, "versioned object too short")
	}

	// Field (0) 'Version'
	version, err := eth2util.DataVersionFromUint64(sszUnmarshalUint64(buf[0:8]))
	if err != nil {
		return "", errors.Wrap(err, "unmarshal sszValFromVersion version")
	}

	// Offset (1) 'Value'
	o1 := sszReadOffset(buf[8:12])
	if versionedOffset > o1 || o1 > uint64(len(buf)) {
		return "", errors.Wrap(errSSZOffset, "sszValFromVersion offset", z.Any("version", version))
	}

	// TODO(corver): Add a constant length data version string field, ensure this is backwards compatible.

	val, err := valFunc(version)
	if err != nil {
		return "", errors.Wrap(err, "sszValFromVersion from version", z.Any("version", version))
	}

	if err = val.UnmarshalSSZ(buf[o1:]); err != nil {
		return "", errors.Wrap(err, "unmarshal sszValFromVersion", z.Any("version", version))
	}

	return version, nil
}

// sszMarshalProposalValue marshals a proposal value as an ssz uint256, an unknown one as zero.
func sszMarshalProposalValue(dst []byte, value *big.Int) ([]byte, error) {
	if value == nil {
		return append(dst, make([]byte, proposalValueSize)...), nil
	}

	if err := validateProposalValue(value); err != nil {
		return nil, err
	}

	b := value.FillBytes(make([]byte, proposalValueSize))
	slices.Reverse(b) // ssz integers are little-endian.

	return append(dst, b...), nil
}

// sszUnmarshalProposalValue unmarshals a proposal value from an ssz uint256, zero as an unknown one.
func sszUnmarshalProposalValue(buf []byte) *big.Int {
	b := slices.Clone(buf)
	slices.Reverse(b)

	value := new(big.Int).SetBytes(b)
	if value.Sign() == 0 {
		return nil
	}

	return value
}

// sizeSSZVersionedWithFlag returns the ssz encoded size in bytes for a given versioned object with a bool flag.
func sizeSSZVersionedWithFlag(value sszType) int {
	return versionedWithFlagOffset + value.SizeSSZ()
}

// sizeSSZVersioned returns the ssz encoded size in bytes for a given versioned object.
func sizeSSZVersioned(value sszType) int {
	return versionedOffset + value.SizeSSZ()
}

// sizeSSZValIdxVersioned returns the ssz encoded size in bytes for a given versioned object.
func sizeSSZValIdxVersioned(value sszType) int {
	return versionedValIdxOffset + value.SizeSSZ()
}

// VersionedBlindedSSZValueForT exposes the value method of a type for testing purposes.
func VersionedBlindedSSZValueForT(t *testing.T, value any, version eth2util.DataVersion, blinded bool) any {
	t.Helper()

	resp, err := value.(interface {
		sszValFromVersion(version eth2util.DataVersion, blinded bool) (sszType, error)
	}).sszValFromVersion(version, blinded)
	require.NoError(t, err)

	return resp
}

// VersionedSSZValueForT exposes the value method of a type for testing purposes.
func VersionedSSZValueForT(t *testing.T, value any, version eth2util.DataVersion) any {
	t.Helper()

	resp, err := value.(interface {
		sszValFromVersion(version eth2util.DataVersion) (sszType, error)
	}).sszValFromVersion(version)
	require.NoError(t, err)

	return resp
}

func (a AttestationData) MarshalSSZ() ([]byte, error) {
	resp, err := a.MarshalSSZTo(make([]byte, 0, a.SizeSSZ()))
	if err != nil {
		return nil, errors.Wrap(err, "marshal AttestationData")
	}

	return resp, nil
}

func (a AttestationData) MarshalSSZTo(dst []byte) ([]byte, error) {
	offset := 4 + 4 // 2*offset (uint32)

	// Offset (0) 'AttestationData'
	dst = sszWriteOffset(dst, offset)
	offset += a.Data.SizeSSZ()

	// Offset (1) 'AttesterDuty'
	dst = sszWriteOffset(dst, offset)

	// Field (0) 'AttestationData'
	dst, err := a.Data.MarshalSSZTo(dst)
	if err != nil {
		return nil, errors.Wrap(err, "marshal attestation data")
	}

	// Field (1) 'AttesterDuty'
	dst, err = attesterDutySSZ(a.Duty).MarshalSSZTo(dst)
	if err != nil {
		return nil, errors.Wrap(err, "marshal attester duty")
	}

	return dst, nil
}

func (a AttestationData) SizeSSZ() int {
	return 4 + 4 + a.Data.SizeSSZ() + attesterDutySSZ(a.Duty).SizeSSZ()
}

func (a *AttestationData) UnmarshalSSZ(buf []byte) error {
	minSize := uint64(4 + 4)

	size := uint64(len(buf))
	if size < minSize {
		return errors.Wrap(errSSZSize, "attestation data too short")
	}

	// Offset (0) 'AttestationData'
	o0 := sszReadOffset(buf[0:4])
	if size < o0 || minSize > o0 {
		return errors.Wrap(errSSZOffset, "attestation data offset")
	}

	// Offset (1) 'AttesterDuty'
	o1 := sszReadOffset(buf[4:8])
	if size < o1 || o0 > o1 {
		return errors.Wrap(errSSZOffset, "attester duty offset")
	}

	// Field (0) 'AttestationData'
	if err := a.Data.UnmarshalSSZ(buf[o0:o1]); err != nil {
		return errors.Wrap(err, "unmarshal attestation data")
	}

	// Field (1) 'AttesterDuty'
	if err := (*attesterDutySSZ)(&a.Duty).UnmarshalSSZ(buf[o1:]); err != nil {
		return errors.Wrap(err, "unmarshal attester duty")
	}

	return nil
}

// attesterDutySSZ is a wrapper around eth2v1.AttesterDuty to implement the sszType interface.
type attesterDutySSZ eth2v1.AttesterDuty

func (a attesterDutySSZ) MarshalSSZTo(dst []byte) ([]byte, error) {
	// Field (0) 'PubKey'
	dst = append(dst, a.PubKey[:]...)

	// Field (1) 'Slot'
	dst = sszMarshalUint64(dst, uint64(a.Slot))

	// Field (2) 'ValidatorIndex'
	dst = sszMarshalUint64(dst, uint64(a.ValidatorIndex))

	// Field (3) 'CommitteeIndex'
	dst = sszMarshalUint64(dst, uint64(a.CommitteeIndex))

	// Field (4) 'CommitteeLength'
	dst = sszMarshalUint64(dst, a.CommitteeLength)

	// Field (5) 'CommitteesAtSlot'
	dst = sszMarshalUint64(dst, a.CommitteesAtSlot)

	// Field (6) 'ValidatorCommitteeIndex'
	dst = sszMarshalUint64(dst, a.ValidatorCommitteeIndex)

	return dst, nil
}

func (attesterDutySSZ) SizeSSZ() int {
	return 48 + 6*8 // Pubkey (48) + 6*uint64s
}

func (a *attesterDutySSZ) UnmarshalSSZ(buf []byte) error {
	if len(buf) < a.SizeSSZ() {
		return errors.Wrap(errSSZSize, "attesterDuty unmarshal")
	}

	offset := 0
	next := 48

	// Field (0) 'PubKey'
	copy(a.PubKey[:], buf[offset:next])

	offset, next = next, next+8

	// Field (1) 'Slot'
	a.Slot = eth2p0.Slot(sszUnmarshalUint64(buf[offset:next]))

	offset, next = next, next+8

	// Field (2) 'ValidatorIndex'
	a.ValidatorIndex = eth2p0.ValidatorIndex(sszUnmarshalUint64(buf[offset:next]))

	offset, next = next, next+8

	// Field (3) 'CommitteeIndex'
	a.CommitteeIndex = eth2p0.CommitteeIndex(sszUnmarshalUint64(buf[offset:next]))

	offset, next = next, next+8

	// Field (4) 'CommitteeLength'
	a.CommitteeLength = sszUnmarshalUint64(buf[offset:next])

	offset, next = next, next+8

	// Field (5) 'CommitteesAtSlot'
	a.CommitteesAtSlot = sszUnmarshalUint64(buf[offset:next])

	offset, next = next, next+8

	// Field (6) 'ValidatorCommitteeIndex'
	a.ValidatorCommitteeIndex = sszUnmarshalUint64(buf[offset:next])

	return nil
}
