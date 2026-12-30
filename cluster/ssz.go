// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cluster

import (
	"github.com/pk910/dynamic-ssz/hasher"
	"github.com/pk910/dynamic-ssz/sszutils"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
)

const (
	sszMaxENR            = 1024
	sszMaxName           = 256
	sszMaxUUID           = 64
	sszMaxVersion        = 16
	sszMaxTimestamp      = 32
	sszMaxDKGAlgorithm   = 32
	sszMaxOperators      = 256
	sszMaxValidators     = 65536
	sszMaxDepositAmounts = 256
	sszMaxK1Sigs         = 32
	sszMaxBuilders       = 32
	sszLenForkVersion    = 4
	sszLenK1Sig          = 65
	sszLenBLSSig         = 96
	sszLenHash           = 32
	sszLenWithdrawCreds  = 32
	sszLenPubKey         = 48
	sszLenXMSSPubKey     = 40
	sszMaxScheme         = 32
	sszMaxLayout         = 32
)

// getDefinitionHashFunc returns the function to hash a definition based on the provided version.
func getDefinitionHashFunc(version string) (func(Definition, sszutils.HashWalker, bool) error, error) {
	switch {
	case isAnyVersion(version, v1_0, v1_1, v1_2):
		return hashDefinitionLegacy, nil
	case isAnyVersion(version, v1_3, v1_4):
		return hashDefinitionV1x3or4, nil
	case isAnyVersion(version, v1_5, v1_6, v1_7):
		return hashDefinitionV1x5to7, nil
	case isAnyVersion(version, v1_8):
		return hashDefinitionV1x8, nil
	case isAnyVersion(version, v1_9):
		return hashDefinitionV1x9, nil
	case isAnyVersion(version, v1_10):
		return hashDefinitionV1x10, nil
	case isAnyVersion(version, v1_11, v1_12):
		return hashDefinitionV1x11to12, nil
	case IsV2(version):
		return hashDefinitionV2, nil
	default:
		return nil, errors.New("unknown version", z.Str("version", version))
	}
}

// hashDefinition returns a config or definition hash. The config hash excludes operator ENRs and signatures
// while the definition hash includes all fields.
func hashDefinition(d Definition, configOnly bool) ([32]byte, error) {
	hashFunc, err := getDefinitionHashFunc(d.Version)
	if err != nil {
		return [32]byte{}, err
	}

	hh := hasher.DefaultHasherPool.Get()
	defer hasher.DefaultHasherPool.Put(hh)

	if err := hashFunc(d, hh, configOnly); err != nil {
		return [32]byte{}, err
	}

	resp, err := hh.HashRoot()
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "hash root")
	}

	return resp, nil
}

// hashDefinitionLegacy hashes a legacy definition.
func hashDefinitionLegacy(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	vaddrs, err := d.LegacyValidatorAddresses()
	if err != nil {
		return err
	}

	indx := hh.Index()

	// Field (0) 'uuid'
	hh.PutBytes([]byte(d.UUID))

	// Field (1) 'name'
	hh.PutBytes([]byte(d.Name))

	// Field (2) 'version'
	hh.PutBytes([]byte(d.Version))

	// Field (3) 'numValidators'
	hh.PutUint64(uint64(d.NumValidators))

	// Field (4) 'threshold'
	hh.PutUint64(uint64(d.Threshold))

	// Field (5) 'feeRecipientAddress'
	hh.PutBytes([]byte(vaddrs.FeeRecipientAddress))

	// Field (6) 'withdrawalAddress'
	hh.PutBytes([]byte(vaddrs.WithdrawalAddress))

	// Field (7) 'dkgAlgorithm'
	hh.PutBytes([]byte(d.DKGAlgorithm))

	// Field (8) 'forkVersion'
	if err := checkBytesN(d.ForkVersion, sszLenForkVersion, "fork_version"); err != nil {
		return err
	}

	hh.PutBytes([]byte(to0xHex(d.ForkVersion)))

	// Field (9) 'addresses'
	{
		subIndx := hh.Index()

		num := uint64(len(d.Operators))
		for _, o := range d.Operators {
			if configOnly {
				hh.PutBytes([]byte(o.Address))

				continue
			}

			subIdx := hh.Index()

			// Field (0) 'Address'
			hh.PutBytes([]byte(o.Address))

			// Field (1) 'ENR'
			hh.PutBytes([]byte(o.ENR))

			if isAnyVersion(d.Version, v1_0, v1_1) {
				// Field (2) 'Nonce'
				hh.PutUint64(zeroNonce) // Older versions had a zero nonce
			}

			// Field (2 or 3) 'ConfigSignature'
			if err := putBytesRaw(hh, o.ConfigSignature, sszLenK1Sig, "config_signature"); err != nil {
				return err
			}

			// Field (3 or 4) 'ENRSignature'
			if err := putBytesRaw(hh, o.ENRSignature, sszLenK1Sig, "enr_signature"); err != nil {
				return err
			}

			hh.Merkleize(subIdx)
		}

		hh.MerkleizeWithMixin(subIndx, num, num)
	}

	// Field (10) 'timestamp' (optional for backwards compatibility)
	if configOnly {
		if d.Timestamp != "" {
			hh.PutBytes([]byte(d.Timestamp))
		}
	} else {
		if d.Version != v1_0 {
			hh.PutBytes([]byte(d.Timestamp))
		}
	}

	hh.Merkleize(indx)

	return nil
}

// hashDefinitionV1x3or4 hashes the latest definition.
func hashDefinitionV1x3or4(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	vaddrs, err := d.LegacyValidatorAddresses()
	if err != nil {
		return err
	}

	feeRecipientAddress, err := from0xHex(vaddrs.FeeRecipientAddress, addressLen)
	if err != nil {
		return err
	}

	withdrawalAddress, err := from0xHex(vaddrs.WithdrawalAddress, addressLen)
	if err != nil {
		return err
	}

	indx := hh.Index()

	// Field (0) 'UUID' ByteList[64]
	if err := putByteList(hh, []byte(d.UUID), sszMaxUUID, "uuid"); err != nil {
		return err
	}

	// Field (1) 'Name' ByteList[256]
	if err := putByteList(hh, []byte(d.Name), sszMaxName, "name"); err != nil {
		return err
	}

	// Field (2) 'version' ByteList[16]
	if err := putByteList(hh, []byte(d.Version), sszMaxVersion, "version"); err != nil {
		return err
	}

	// Field (3) 'Timestamp' ByteList[32]
	if err := putByteList(hh, []byte(d.Timestamp), sszMaxTimestamp, "timestamp"); err != nil {
		return err
	}

	// Field (4) 'NumValidators' uint64
	hh.PutUint64(uint64(d.NumValidators))

	// Field (5) 'Threshold' uint64
	hh.PutUint64(uint64(d.Threshold))

	// Field (6) 'FeeRecipientAddress' Bytes20
	hh.PutBytes(feeRecipientAddress)

	// Field (7) 'WithdrawalAddrs' Bytes20
	hh.PutBytes(withdrawalAddress)

	// Field (8) 'DKGAlgorithm' ByteList[32]
	if err := putByteList(hh, []byte(d.DKGAlgorithm), sszMaxDKGAlgorithm, "dkg_algorithm"); err != nil {
		return err
	}

	// Field (9) 'ForkVersion' Bytes4
	if err := putBytesRaw(hh, d.ForkVersion, sszLenForkVersion, "fork_version"); err != nil {
		return err
	}

	// Field (10) 'Operators' CompositeList[256]
	{
		operatorsIdx := hh.Index()

		num := uint64(len(d.Operators))
		for _, o := range d.Operators {
			operatorIdx := hh.Index()

			// Field (0) 'Address' Bytes20
			addrBytes, err := from0xHex(o.Address, addressLen)
			if err != nil {
				return err
			}

			hh.PutBytes(addrBytes)

			if !configOnly {
				// Field (1) 'ENR' ByteList[1024]
				if err := putByteList(hh, []byte(o.ENR), sszMaxENR, "enr"); err != nil {
					return err
				}

				// Field (2) 'ConfigSignature' Bytes65
				if err := putBytesRaw(hh, o.ConfigSignature, sszLenK1Sig, "config_signature"); err != nil {
					return err
				}

				// Field (3) 'ENRSignature' Bytes65
				if err := putBytesRaw(hh, o.ENRSignature, sszLenK1Sig, "enr_signature"); err != nil {
					return err
				}
			}

			hh.Merkleize(operatorIdx)
		}

		hh.MerkleizeWithMixin(operatorsIdx, num, sszMaxOperators)
	}

	if !isV1x3(d.Version) {
		// Field (11) 'Creator' Composite for v1.4 and later
		creatorIdx := hh.Index()

		// Field (0) 'Address' Bytes20
		addrBytes, err := from0xHex(d.Creator.Address, addressLen)
		if err != nil {
			return err
		}

		hh.PutBytes(addrBytes)

		if !configOnly {
			// Field (1) 'ConfigSignature' Bytes65
			if err := putBytesRaw(hh, d.Creator.ConfigSignature, sszLenK1Sig, "creator_config_signature"); err != nil {
				return err
			}
		}

		hh.Merkleize(creatorIdx)
	}

	if !configOnly {
		// Field (12) 'ConfigHash' Bytes32
		if err := putBytesRaw(hh, d.ConfigHash, sszLenHash, "config_hash"); err != nil {
			return err
		}
	}

	hh.Merkleize(indx)

	return nil
}

// hashExtraFields is a function that hashes extra fields from index 11 onwards.
type hashExtraFields func(d Definition, hh sszutils.HashWalker) error

// hashDefinitionV1x5to9 hashes the new definition.
func hashDefinitionV1x5to9(d Definition, hh sszutils.HashWalker, configOnly bool, extra []hashExtraFields) error {
	indx := hh.Index()

	// Field (0) 'UUID' ByteList[64]
	if err := putByteList(hh, []byte(d.UUID), sszMaxUUID, "uuid"); err != nil {
		return err
	}

	// Field (1) 'Name' ByteList[256]
	if err := putByteList(hh, []byte(d.Name), sszMaxName, "name"); err != nil {
		return err
	}

	// Field (2) 'version' ByteList[16]
	if err := putByteList(hh, []byte(d.Version), sszMaxVersion, "version"); err != nil {
		return err
	}

	// Field (3) 'Timestamp' ByteList[32]
	if err := putByteList(hh, []byte(d.Timestamp), sszMaxTimestamp, "timestamp"); err != nil {
		return err
	}

	// Field (4) 'NumValidators' uint64
	hh.PutUint64(uint64(d.NumValidators))

	// Field (5) 'Threshold' uint64
	hh.PutUint64(uint64(d.Threshold))

	// Field (6) 'DKGAlgorithm' ByteList[32]
	if err := putByteList(hh, []byte(d.DKGAlgorithm), sszMaxDKGAlgorithm, "dkg_algorithm"); err != nil {
		return err
	}

	// Field (7) 'ForkVersion' Bytes4
	if err := putBytesN(hh, d.ForkVersion, sszLenForkVersion, "fork_version"); err != nil {
		return err
	}

	// Field (8) 'Operators' CompositeList[256]
	{
		operatorsIdx := hh.Index()

		num := uint64(len(d.Operators))
		for _, o := range d.Operators {
			operatorIdx := hh.Index()

			// Field (0) 'Address' Bytes20
			if err := putHexBytes20(hh, o.Address); err != nil {
				return err
			}

			if !configOnly {
				// Field (1) 'ENR' ByteList[1024]
				if err := putByteList(hh, []byte(o.ENR), sszMaxENR, "enr"); err != nil {
					return err
				}

				// Field (2) 'ConfigSignature' Bytes65
				if err := putBytesN(hh, o.ConfigSignature, sszLenK1Sig, "config_signature"); err != nil {
					return err
				}

				// Field (3) 'ENRSignature' Bytes65
				if err := putBytesN(hh, o.ENRSignature, sszLenK1Sig, "enr_signature"); err != nil {
					return err
				}
			}

			hh.Merkleize(operatorIdx)
		}

		hh.MerkleizeWithMixin(operatorsIdx, num, sszMaxOperators)
	}

	// Field (9) 'Creator' Composite for v1.4 and later
	{
		creatorIdx := hh.Index()

		// Field (0) 'Address' Bytes20
		if err := putHexBytes20(hh, d.Creator.Address); err != nil {
			return err
		}

		if !configOnly {
			// Field (1) 'ConfigSignature' Bytes65
			if err := putBytesN(hh, d.Creator.ConfigSignature, sszLenK1Sig, "creator_config_signature"); err != nil {
				return err
			}
		}

		hh.Merkleize(creatorIdx)
	}

	// Field (10) 'ValidatorAddresses' CompositeList[65536]
	{
		validatorsIdx := hh.Index()

		num := uint64(len(d.ValidatorAddresses))
		for _, v := range d.ValidatorAddresses {
			validatorIdx := hh.Index()

			// Field (0) 'FeeRecipientAddress' Bytes20
			if err := putHexBytes20(hh, v.FeeRecipientAddress); err != nil {
				return err
			}

			// Field (1) 'WithdrawalAddrs' Bytes20
			if err := putHexBytes20(hh, v.WithdrawalAddress); err != nil {
				return err
			}

			hh.Merkleize(validatorIdx)
		}

		hh.MerkleizeWithMixin(validatorsIdx, num, sszMaxValidators)
	}

	// Fields from index 11 onwards
	for _, f := range extra {
		if err := f(d, hh); err != nil {
			return err
		}
	}

	if !configOnly {
		// Field (last) 'ConfigHash' Bytes32
		if err := putBytesN(hh, d.ConfigHash, sszLenHash, "config_hash"); err != nil {
			return err
		}
	}

	hh.Merkleize(indx)

	return nil
}

// hashDefinitionV1x5to7 hashes the new definition.
func hashDefinitionV1x5to7(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	return hashDefinitionV1x5to9(d, hh, configOnly, nil)
}

// hashDefinitionV1x8to10 hashes the new definition with extra fields.
func hashDefinitionV1x8to10(d Definition, hh sszutils.HashWalker, configOnly bool, extra []hashExtraFields) error {
	return hashDefinitionV1x5to9(d, hh, configOnly, []hashExtraFields{
		func(d Definition, hh sszutils.HashWalker) error {
			// Field (11) 'DepositAmounts' uint64[256]
			var amounts64 []uint64
			for _, amount := range d.DepositAmounts {
				amounts64 = append(amounts64, uint64(amount))
			}

			hh.PutUint64Array(amounts64, sszMaxDepositAmounts)

			for _, f := range extra {
				if err := f(d, hh); err != nil {
					return err
				}
			}

			return nil
		},
	})
}

// hashDefinitionV1x8 hashes the new definition.
func hashDefinitionV1x8(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	return hashDefinitionV1x8to10(d, hh, configOnly, nil)
}

// hashDefinitionV1x9 hashes the new definition.
func hashDefinitionV1x9(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	return hashDefinitionV1x8to10(d, hh, configOnly, []hashExtraFields{
		func(d Definition, hh sszutils.HashWalker) error {
			// Field (12) 'ConsensusProtocol' ByteList[256]
			return putByteList(hh, []byte(d.ConsensusProtocol), sszMaxName, "consensus_protocol")
		},
	})
}

// hashDefinitionV1x10 hashes the new definition.
func hashDefinitionV1x10(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	return hashDefinitionV1x8to10(d, hh, configOnly, []hashExtraFields{
		func(d Definition, hh sszutils.HashWalker) error {
			// Field (12) 'ConsensusProtocol' ByteList[256]
			return putByteList(hh, []byte(d.ConsensusProtocol), sszMaxName, "consensus_protocol")
		},
		func(d Definition, hh sszutils.HashWalker) error {
			// Field (13) 'TargetGasLimit' uint64
			hh.PutUint64(uint64(d.TargetGasLimit))

			// Field (14) 'Compounding' bool
			hh.PutBool(d.Compounding)

			return nil
		},
	})
}

// hashDefinitionV1x11to12 hashes the new definition, v1.12 adding the builders.
func hashDefinitionV1x11to12(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	indx := hh.Index()

	if err := hashDefinitionFields0to10(d, hh, configOnly); err != nil {
		return err
	}

	// Field (11) 'DepositAmounts' uint64[256]
	var amounts64 []uint64
	for _, amount := range d.DepositAmounts {
		amounts64 = append(amounts64, uint64(amount))
	}

	hh.PutUint64Array(amounts64, sszMaxDepositAmounts)

	// Field (12) 'ConsensusProtocol' ByteList[256]
	if err := putByteList(hh, []byte(d.ConsensusProtocol), sszMaxName, "consensus_protocol"); err != nil {
		return err
	}

	// Field (13) 'TargetGasLimit' uint64
	hh.PutUint64(uint64(d.TargetGasLimit))

	// Field (14) 'Compounding' bool
	hh.PutBool(d.Compounding)

	// Field (15) 'Builders' List[ByteList[2048], 32] of the builder URLs (v1.12 only)
	if SupportBuilders(d.Version) {
		if err := hashBuilders(d, hh); err != nil {
			return err
		}
	}

	// Field (last) 'ConfigHash' Bytes32 (only for full definition hash)
	if !configOnly {
		if err := putBytesRaw(hh, d.ConfigHash, sszLenHash, "config_hash"); err != nil {
			return err
		}
	}

	hh.Merkleize(indx)

	return nil
}

// hashDefinitionFields0to10 hashes the definition fields that v1.11, v1.12 and v2 share, in order: UUID to the
// validator addresses (fee recipient and withdrawal address, the execution address in v2).
func hashDefinitionFields0to10(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	// Field (0) 'UUID' ByteList[64]
	if err := putByteList(hh, []byte(d.UUID), sszMaxUUID, "uuid"); err != nil {
		return err
	}

	// Field (1) 'Name' ByteList[256]
	if err := putByteList(hh, []byte(d.Name), sszMaxName, "name"); err != nil {
		return err
	}

	// Field (2) 'version' ByteList[16]
	if err := putByteList(hh, []byte(d.Version), sszMaxVersion, "version"); err != nil {
		return err
	}

	// Field (3) 'Timestamp' ByteList[32]
	if err := putByteList(hh, []byte(d.Timestamp), sszMaxTimestamp, "timestamp"); err != nil {
		return err
	}

	// Field (4) 'NumValidators' uint64
	hh.PutUint64(uint64(d.NumValidators))

	// Field (5) 'Threshold' uint64
	hh.PutUint64(uint64(d.Threshold))

	// Field (6) 'DKGAlgorithm' ByteList[32]
	if err := putByteList(hh, []byte(d.DKGAlgorithm), sszMaxDKGAlgorithm, "dkg_algorithm"); err != nil {
		return err
	}

	// Field (7) 'ForkVersion' Bytes4
	if err := putBytesN(hh, d.ForkVersion, sszLenForkVersion, "fork_version"); err != nil {
		return err
	}

	// Field (8) 'Operators' CompositeList[256]
	{
		operatorsIdx := hh.Index()

		num := uint64(len(d.Operators))
		for _, o := range d.Operators {
			operatorIdx := hh.Index()

			// Field (0) 'Address' Bytes20
			if err := putHexBytes20(hh, o.Address); err != nil {
				return err
			}

			if !configOnly {
				// Field (1) 'ENR' ByteList[1024]
				if err := putByteList(hh, []byte(o.ENR), sszMaxENR, "enr"); err != nil {
					return err
				}

				// Field (2) 'ConfigSignature' List[Bytes65, 32]
				if err := putK1SigList(hh, o.ConfigSignature, sszMaxK1Sigs, "config_signature"); err != nil {
					return err
				}

				// Field (3) 'ENRSignature' List[Bytes65, 32]
				if err := putK1SigList(hh, o.ENRSignature, sszMaxK1Sigs, "enr_signature"); err != nil {
					return err
				}
			}

			hh.Merkleize(operatorIdx)
		}

		hh.MerkleizeWithMixin(operatorsIdx, num, sszMaxOperators)
	}

	// Field (9) 'Creator' Composite
	{
		creatorIdx := hh.Index()

		// Field (0) 'Address' Bytes20
		if err := putHexBytes20(hh, d.Creator.Address); err != nil {
			return err
		}

		if !configOnly {
			// Field (1) 'ConfigSignature' List[Bytes65, 32]
			if err := putK1SigList(hh, d.Creator.ConfigSignature, sszMaxK1Sigs, "creator_config_signature"); err != nil {
				return err
			}
		}

		hh.Merkleize(creatorIdx)
	}

	// Field (10) 'ValidatorAddresses' CompositeList[65536]
	{
		subIndx := hh.Index()

		num := uint64(len(d.ValidatorAddresses))
		for _, vAddr := range d.ValidatorAddresses {
			vAddrIdx := hh.Index()

			// Field (0) 'FeeRecipientAddress' Bytes20
			if err := putHexBytes20(hh, vAddr.FeeRecipientAddress); err != nil {
				return err
			}

			// Field (1) 'WithdrawalAddress' Bytes20
			if err := putHexBytes20(hh, vAddr.WithdrawalAddress); err != nil {
				return err
			}

			hh.Merkleize(vAddrIdx)
		}

		hh.MerkleizeWithMixin(subIndx, num, sszMaxValidators)
	}

	return nil
}

// hashBuilders hashes the builder URLs as List[ByteList[2048], 32].
func hashBuilders(d Definition, hh sszutils.HashWalker) error {
	subIndx := hh.Index()

	num := uint64(len(d.BuilderURLs))
	if num > sszMaxBuilders {
		return errors.New("incorrect list size", z.Str("field", "builders"))
	}

	for _, u := range d.BuilderURLs {
		if err := putByteList(hh, []byte(u), core.MaxBuilderURLSize, "builder_url"); err != nil {
			return err
		}
	}

	hh.MerkleizeWithMixin(subIndx, num, sszMaxBuilders)

	return nil
}

// hashDefinitionV2 hashes a v2 (leanXMSS) definition: v1.12's fields 0 to 10, then the consensus protocol, the
// target gas limit, the builders, the scheme, the layout and the keys' lifetime. v2 has no deposit amounts and no
// compounding flag.
func hashDefinitionV2(d Definition, hh sszutils.HashWalker, configOnly bool) error {
	indx := hh.Index()

	if err := hashDefinitionFields0to10(d, hh, configOnly); err != nil {
		return err
	}

	// Field (11) 'ConsensusProtocol' ByteList[256]
	if err := putByteList(hh, []byte(d.ConsensusProtocol), sszMaxName, "consensus_protocol"); err != nil {
		return err
	}

	// Field (12) 'TargetGasLimit' uint64
	hh.PutUint64(uint64(d.TargetGasLimit))

	// Field (13) 'Builders' List[ByteList[2048], 32]
	if err := hashBuilders(d, hh); err != nil {
		return err
	}

	// Field (14) 'Scheme' ByteList[32]
	if err := putByteList(hh, []byte(d.Scheme), sszMaxScheme, "scheme"); err != nil {
		return err
	}

	// Field (15) 'Layout' ByteList[32]
	if err := putByteList(hh, []byte(d.Layout), sszMaxLayout, "layout"); err != nil {
		return err
	}

	// Field (16) 'LifetimeEpochs' uint64
	hh.PutUint64(d.LifetimeEpochs)

	// Field (last) 'ConfigHash' Bytes32 (only for full definition hash)
	if !configOnly {
		if err := putBytesRaw(hh, d.ConfigHash, sszLenHash, "config_hash"); err != nil {
			return err
		}
	}

	hh.Merkleize(indx)

	return nil
}

// hashValidatorV2 hashes a v2 validator: its 40-byte leanXMSS group key, its 40-byte VRF root and its public
// cache's root, SHA-256 and size.
func hashValidatorV2(v DistValidator, hh sszutils.HashWalker, _ string) error {
	indx := hh.Index()

	// Field (0) 'PubKey' Bytes40
	if err := putBytesN(hh, v.PubKey, sszLenXMSSPubKey, "public_key"); err != nil {
		return err
	}

	// Field (1) 'VRFRoot' Bytes40
	if err := putBytesN(hh, v.VRFRoot, sszLenXMSSPubKey, "vrf_root"); err != nil {
		return err
	}

	// Field (2) 'CacheRoot' Bytes32
	if err := putBytesN(hh, v.CacheRoot, sszLenHash, "cache_root"); err != nil {
		return err
	}

	// Field (3) 'CacheSHA256' Bytes32
	if err := putBytesN(hh, v.CacheSHA256, sszLenHash, "cache_sha256"); err != nil {
		return err
	}

	// Field (4) 'CacheSize' uint64
	hh.PutUint64(v.CacheSize)

	hh.Merkleize(indx)

	return nil
}

// hashLock returns a lock hash.
func hashLock(l Lock) ([32]byte, error) {
	var hashFunc func(Lock, sszutils.HashWalker) error
	if isAnyVersion(l.Version, v1_0, v1_1, v1_2) {
		hashFunc = hashLockLegacy
	} else if isAnyVersion(l.Version, v1_3, v1_4, v1_5, v1_6, v1_7, v1_8, v1_9, v1_10, v1_11, v1_12) || IsV2(l.Version) {
		hashFunc = hashLockV1x3orLater
	} else {
		return [32]byte{}, errors.New("unknown version")
	}

	hh := hasher.DefaultHasherPool.Get()
	defer hasher.DefaultHasherPool.Put(hh)

	if err := hashFunc(l, hh); err != nil {
		return [32]byte{}, err
	}

	resp, err := hh.HashRoot()
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "hash root")
	}

	return resp, nil
}

// hashLockV1x3orLater hashes the version v1.3 or later.
func hashLockV1x3orLater(l Lock, hh sszutils.HashWalker) error {
	indx := hh.Index()

	defHashFunc, err := getDefinitionHashFunc(l.Version)
	if err != nil {
		return err
	}

	valHashFunc, err := getValidatorHashFunc(l.Version)
	if err != nil {
		return err
	}

	// Field (0) 'Definition' Composite
	if err := defHashFunc(l.Definition, hh, false); err != nil {
		return err
	}

	// Field (1) 'Validators' CompositeList[65536]
	{
		subIndx := hh.Index()

		num := uint64(len(l.Validators))
		for _, validator := range l.Validators {
			if err := valHashFunc(validator, hh, l.Version); err != nil {
				return err
			}
		}

		hh.MerkleizeWithMixin(subIndx, num, sszMaxValidators)
	}

	hh.Merkleize(indx)

	return nil
}

// getValidatorHashFunc returns the function to hash a validator based on the provided version.
func getValidatorHashFunc(version string) (func(DistValidator, sszutils.HashWalker, string) error, error) {
	if isAnyVersion(version, v1_3, v1_4) {
		return hashValidatorV1x3Or4, nil
	} else if isAnyVersion(version, v1_5, v1_6, v1_7) {
		return hashValidatorV1x5to7, nil
	} else if isAnyVersion(version, v1_8, v1_9, v1_10, v1_11, v1_12) {
		return hashValidatorV1x8OrLater, nil
	} else if IsV2(version) {
		return hashValidatorV2, nil
	}

	return nil, errors.New("unknown version", z.Str("version", version))
}

func hashValidatorPubsharesField(v DistValidator, hh sszutils.HashWalker) error {
	subIndx := hh.Index()
	num := uint64(len(v.PubShares))

	for _, pubshare := range v.PubShares {
		if err := putBytesN(hh, pubshare, sszLenPubKey, "public_shares"); err != nil {
			return err
		}
	}

	hh.MerkleizeWithMixin(subIndx, num, sszMaxOperators)

	return nil
}

// hashValidatorV1x3Or4 hashes the distributed validator v1.3 or v1.4.
func hashValidatorV1x3Or4(v DistValidator, hh sszutils.HashWalker, _ string) error {
	indx := hh.Index()

	// Field (0) 'PubKey' Bytes48
	if err := putBytesRaw(hh, v.PubKey, sszLenPubKey, "distributed_public_key"); err != nil {
		return err
	}

	// Field (1) 'Pubshares' CompositeList[256]
	if err := hashValidatorPubsharesField(v, hh); err != nil {
		return err
	}

	// Field (2) 'FeeRecipientAddress' Bytes20
	hh.PutBytes(nil)

	hh.Merkleize(indx)

	return nil
}

// hashValidatorV1x5to7 hashes the distributed validator v1.5 - v1.7.
func hashValidatorV1x5to7(v DistValidator, hh sszutils.HashWalker, version string) error {
	indx := hh.Index()

	// Field (0) 'PubKey' Bytes48
	if err := putBytesN(hh, v.PubKey, sszLenPubKey, "distributed_public_key"); err != nil {
		return err
	}

	// Field (1) 'Pubshares' CompositeList[256]
	if err := hashValidatorPubsharesField(v, hh); err != nil {
		return err
	}

	depositHashFunc, err := getDepositDataHashFunc(version)
	if err != nil {
		return err
	}

	// Field (2) 'DepositData' Composite
	var dd DepositData
	if len(v.PartialDepositData) > 0 {
		dd = v.PartialDepositData[0]
	}

	if err := depositHashFunc(dd, hh); err != nil {
		return err
	}

	regHashFunc, err := getRegistrationHashFunc(version)
	if err != nil {
		return err
	}

	// Field (3) 'BuilderRegistration' Composite
	if err := regHashFunc(v.BuilderRegistration, hh); err != nil {
		return err
	}

	hh.Merkleize(indx)

	return nil
}

// hashValidatorV1x8OrLater hashes the distributed validator v1.8 or later.
func hashValidatorV1x8OrLater(v DistValidator, hh sszutils.HashWalker, version string) error {
	indx := hh.Index()

	// Field (0) 'PubKey' Bytes48
	if err := putBytesN(hh, v.PubKey, sszLenPubKey, "distributed_public_key"); err != nil {
		return err
	}

	// Field (1) 'Pubshares' CompositeList[256]
	if err := hashValidatorPubsharesField(v, hh); err != nil {
		return err
	}

	depositHashFunc, err := getDepositDataHashFunc(version)
	if err != nil {
		return err
	}

	regHashFunc, err := getRegistrationHashFunc(version)
	if err != nil {
		return err
	}

	// Field (2) 'PartialDepositData' Composite[256]
	{
		pddIndx := hh.Index()

		num := uint64(len(v.PartialDepositData))
		for _, dd := range v.PartialDepositData {
			ddIndx := hh.Index()
			if err := depositHashFunc(dd, hh); err != nil {
				return err
			}

			hh.Merkleize(ddIndx)
		}

		hh.MerkleizeWithMixin(pddIndx, num, sszMaxDepositAmounts)
	}

	// Field (3) 'BuilderRegistration' Composite
	if err := regHashFunc(v.BuilderRegistration, hh); err != nil {
		return err
	}

	hh.Merkleize(indx)

	return nil
}

// hashLockLegacy hashes the legacy lock.
func hashLockLegacy(l Lock, hh sszutils.HashWalker) error {
	indx := hh.Index()

	// Field (0) 'Definition'
	if err := hashDefinitionLegacy(l.Definition, hh, false); err != nil {
		return err
	}

	// Field (1) 'ValidatorAddresses'
	{
		subIndx := hh.Index()

		num := uint64(len(l.Validators))
		for _, validator := range l.Validators {
			if err := hashValidatorLegacy(validator, hh); err != nil {
				return err
			}
		}

		hh.MerkleizeWithMixin(subIndx, num, num)
	}

	hh.Merkleize(indx)

	return nil
}

// hashValidatorLegacy hashes the legacy distributed validator.
func hashValidatorLegacy(v DistValidator, hh sszutils.HashWalker) error {
	indx := hh.Index()

	// Field (0) 'PubKey'
	if err := checkBytesN(v.PubKey, sszLenPubKey, "distributed_public_key"); err != nil {
		return err
	}

	hh.PutBytes([]byte(to0xHex(v.PubKey)))

	// Field (1) 'Pubshares'
	{
		subIndx := hh.Index()

		num := uint64(len(v.PubShares))
		for _, pubshare := range v.PubShares {
			if err := putBytesRaw(hh, pubshare, sszLenPubKey, "public_shares"); err != nil {
				return err
			}
		}

		hh.MerkleizeWithMixin(subIndx, num, num)
	}

	// Field (2) 'FeeRecipientAddress'
	hh.PutBytes(nil)

	hh.Merkleize(indx)

	return nil
}

// getDepositDataHashFunc returns the function to hash a deposit data based on the provided version.
func getDepositDataHashFunc(version string) (func(DepositData, sszutils.HashWalker) error, error) {
	if isAnyVersion(version, v1_0, v1_1, v1_2, v1_3, v1_4, v1_5) {
		// Noop hash function for v1.0 to v1.5 that do not support deposit data.
		return func(DepositData, sszutils.HashWalker) error { return nil }, nil
	} else if isAnyVersion(version, v1_6) {
		return hashDepositDataV1x6, nil
	} else if isAnyVersion(version, v1_7, v1_8, v1_9, v1_10, v1_11, v1_12) {
		return hashDepositDataV1x7OrLater, nil
	}

	return nil, errors.New("unknown version", z.Str("version", version))
}

// getRegistrationHashFunc returns the function to hash a BuilderRegistration based on the provided version.
func getRegistrationHashFunc(version string) (func(BuilderRegistration, sszutils.HashWalker) error, error) {
	if isAnyVersion(version, v1_0, v1_1, v1_2, v1_3, v1_4, v1_5, v1_6) {
		// Noop hash function for v1.0 to v1.6 that do not support builder registration.
		return func(BuilderRegistration, sszutils.HashWalker) error { return nil }, nil
	} else if isAnyVersion(version, v1_7, v1_8, v1_9, v1_10, v1_11, v1_12) {
		return hashBuilderRegistration, nil
	}

	return nil, errors.New("unknown version", z.Str("version", version))
}

// hashDepositDataV1x6 hashes the deposit data for version v1.6.0.
// Note: There is a bug in this function where we missed merkleize step of DepositData.
func hashDepositDataV1x6(d DepositData, hh sszutils.HashWalker) error {
	// Field (0) 'PubKey' Bytes48
	if err := putBytesN(hh, d.PubKey, sszLenPubKey, "deposit_pubkey"); err != nil {
		return err
	}

	// Field (1) 'WithdrawalCredentials' Bytes32
	if err := putBytesN(hh, d.WithdrawalCredentials, sszLenWithdrawCreds, "withdrawal_credentials"); err != nil {
		return err
	}

	// Field (2) 'Amount' uint64
	hh.PutUint64(uint64(d.Amount))

	// Field (3) 'Signature' Bytes96
	return putBytesN(hh, d.Signature, sszLenBLSSig, "deposit_signature")
}

// hashDepositDataV1x7OrLater hashes the latest deposit data.
func hashDepositDataV1x7OrLater(d DepositData, hh sszutils.HashWalker) error {
	indx := hh.Index()

	// Field (0) 'PubKey' Bytes48
	if err := putBytesN(hh, d.PubKey, sszLenPubKey, "deposit_pubkey"); err != nil {
		return err
	}

	// Field (1) 'WithdrawalCredentials' Bytes32
	if err := putBytesN(hh, d.WithdrawalCredentials, sszLenWithdrawCreds, "withdrawal_credentials"); err != nil {
		return err
	}

	// Field (2) 'Amount' uint64
	hh.PutUint64(uint64(d.Amount))

	// Field (3) 'Signature' Bytes96
	if err := putBytesN(hh, d.Signature, sszLenBLSSig, "deposit_signature"); err != nil {
		return err
	}

	hh.Merkleize(indx)

	return nil
}

// hashBuilderRegistration hashes the latest builder registration.
func hashBuilderRegistration(b BuilderRegistration, hh sszutils.HashWalker) error {
	indx := hh.Index()

	// Field (0) 'Message' Composite
	if err := hashRegistration(b.Message, hh); err != nil {
		return err
	}

	// Field (1) 'Signature' Bytes96
	if err := putBytesN(hh, b.Signature, sszLenBLSSig, "registration_signature"); err != nil {
		return err
	}

	hh.Merkleize(indx)

	return nil
}

// hashRegistration hashes the latest deposit data.
func hashRegistration(r Registration, hh sszutils.HashWalker) error {
	indx := hh.Index()

	// Field (0) 'FeeRecipient' Bytes20
	if err := putBytesRaw(hh, r.FeeRecipient, addressLen, "fee_recipient"); err != nil {
		return err
	}

	// Field (1) 'GasLimit' uint64
	hh.PutUint64(uint64(r.GasLimit))

	// Field (2) 'Timestamp' uint64
	hh.PutUint64(uint64(r.Timestamp.Unix()))

	// Field (3) 'PubKey' Bytes48
	if err := putBytesN(hh, r.PubKey, sszLenPubKey, "registration_pubkey"); err != nil {
		return err
	}

	hh.Merkleize(indx)

	return nil
}
