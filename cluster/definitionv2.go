// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cluster

import (
	"encoding/json"
	"slices"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// A v2 definition and lock describe a single-scheme leanXMSS cluster. The definition keeps v1.12's fields except the
// deposit amounts and the compounding flag (an Izar deposit names its amount and execution address itself), and adds the
// scheme, the leaf layout and the keys' lifetime. Each lock validator carries its 40-byte group key, its VRF root and
// its public cache's root, SHA-256 and size; there are no public shares, deposit data, builder registrations or signature
// aggregate (a leanXMSS signature of the lock would burn a leaf of every key). The anchor epoch is the network's Izar
// fork epoch and the keys' start epoch is derived, so neither is a field.

const (
	// SchemeLeanXMSS is the scheme of a v2 cluster's validators.
	SchemeLeanXMSS = "leanxmss"

	// DKGAlgoLeanXMSS is the dkg_algorithm of a v2 cluster whose keys a leanXMSS key ceremony made, as
	// protocol/version: operators must run the exact same ceremony protocol version.
	DKGAlgoLeanXMSS = "leanxmss-dkg/1"

	// DKGAlgoDealer is the dkg_algorithm of a v2 cluster whose keys a trusted dealer made. A dealer saw every secret,
	// so a dealer cluster is only created and run with explicit consent.
	DKGAlgoDealer = "dealer/1"

	// LayoutOrbitV0 is the full leaf layout: attestations, proposer, proposer preferences and the PTC window.
	LayoutOrbitV0 = "orbit-v0"

	// LayoutOrbitV0Minimal is orbit-v0 without the PTC window (charon create --minimal): smaller, faster key
	// generation, and keys that never vote in the payload timeliness committee, which earns no rewards. The layout is
	// hashed in the definition and named in each keystore's layout record, so every operator and signer sees it.
	LayoutOrbitV0Minimal = "orbit-v0-minimal"
)

// WithLeanXMSS returns an option that makes a new definition a v2 leanXMSS definition with the given key origin
// (DKGAlgoLeanXMSS or DKGAlgoDealer), leaf layout and key lifetime.
func WithLeanXMSS(dkgAlgorithm, layout string, lifetimeEpochs uint64) func(*Definition) {
	return func(d *Definition) {
		d.Version = v2_0
		d.Scheme = SchemeLeanXMSS
		d.DKGAlgorithm = dkgAlgorithm
		d.Layout = layout
		d.LifetimeEpochs = lifetimeEpochs
	}
}

// verifyDefinitionV2 returns an error if a v2 definition's v2 fields are invalid.
func verifyDefinitionV2(d Definition) error {
	if d.Scheme != SchemeLeanXMSS {
		return errors.New("unsupported v2 scheme", z.Str("scheme", d.Scheme))
	}

	if d.Layout != LayoutOrbitV0 && d.Layout != LayoutOrbitV0Minimal {
		return errors.New("unsupported v2 leaf layout", z.Str("layout", d.Layout))
	}

	if d.LifetimeEpochs == 0 {
		return errors.New("v2 key lifetime not set")
	}

	if !slices.Contains([]string{DKGAlgoLeanXMSS, DKGAlgoDealer}, d.DKGAlgorithm) {
		return errors.New("unsupported v2 dkg algorithm", z.Str("dkg_algorithm", d.DKGAlgorithm))
	}

	if len(d.DepositAmounts) > 0 || d.Compounding {
		return errors.New("v2 definitions have no deposit amounts or compounding flag")
	}

	return nil
}

// IsDealer returns whether a v2 definition's keys were made by a trusted dealer.
func (d Definition) IsDealer() bool {
	return d.DKGAlgorithm == DKGAlgoDealer
}

type validatorAddressesJSONv2 struct {
	FeeRecipientAddress string `json:"fee_recipient_address"`
	ExecutionAddress    string `json:"execution_address"`
}

type definitionJSONv2 struct {
	Name               string                     `json:"name,omitempty"`
	UUID               string                     `json:"uuid"`
	Version            string                     `json:"version"`
	Timestamp          string                     `json:"timestamp"`
	NumValidators      int                        `json:"num_validators"`
	Threshold          int                        `json:"threshold"`
	DKGAlgorithm       string                     `json:"dkg_algorithm"`
	ForkVersion        ethHex                     `json:"fork_version"`
	Creator            creatorJSON                `json:"creator"`
	Operators          []operatorJSONv1x2orLater  `json:"operators"`
	ValidatorAddresses []validatorAddressesJSONv2 `json:"validators"`
	ConsensusProtocol  string                     `json:"consensus_protocol"`
	TargetGasLimit     uint                       `json:"target_gas_limit"`
	Builders           *[]builderJSON             `json:"builders"`
	Scheme             string                     `json:"scheme"`
	Layout             string                     `json:"layout"`
	LifetimeEpochs     uint64                     `json:"lifetime_epochs"`
	ConfigHash         ethHex                     `json:"config_hash"`
	DefinitionHash     ethHex                     `json:"definition_hash"`
}

func marshalDefinitionV2(def Definition) ([]byte, error) {
	vaddrs := make([]validatorAddressesJSONv2, 0, len(def.ValidatorAddresses))
	for _, v := range def.ValidatorAddresses {
		vaddrs = append(vaddrs, validatorAddressesJSONv2{FeeRecipientAddress: v.FeeRecipientAddress, ExecutionAddress: v.WithdrawalAddress})
	}

	resp, err := json.Marshal(definitionJSONv2{
		Name:               def.Name,
		UUID:               def.UUID,
		Version:            def.Version,
		Timestamp:          def.Timestamp,
		NumValidators:      def.NumValidators,
		Threshold:          def.Threshold,
		DKGAlgorithm:       def.DKGAlgorithm,
		ForkVersion:        def.ForkVersion,
		Creator:            creatorJSON{Address: def.Creator.Address, ConfigSignature: def.Creator.ConfigSignature},
		Operators:          operatorsToV1x2orLater(def.Operators),
		ValidatorAddresses: vaddrs,
		ConsensusProtocol:  def.ConsensusProtocol,
		TargetGasLimit:     def.TargetGasLimit,
		Builders:           buildersToJSON(def),
		Scheme:             def.Scheme,
		Layout:             def.Layout,
		LifetimeEpochs:     def.LifetimeEpochs,
		ConfigHash:         def.ConfigHash,
		DefinitionHash:     def.DefinitionHash,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal definition", z.Str("version", def.Version))
	}

	return resp, nil
}

func unmarshalDefinitionV2(data []byte) (Definition, error) {
	// The spike's experimental lock also said v2.0.0, and kept its definition's own version in definition_version.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return Definition{}, errors.Wrap(err, "unmarshal definition v2")
	}

	if _, ok := fields["definition_version"]; ok {
		return Definition{}, errors.New("experimental PQ lock from a development build; regenerate the cluster")
	}

	var defJSON definitionJSONv2
	if err := json.Unmarshal(data, &defJSON); err != nil {
		return Definition{}, errors.Wrap(err, "unmarshal definition v2")
	}

	if len(defJSON.ValidatorAddresses) != defJSON.NumValidators {
		return Definition{}, errors.New("num_validators does not match validators length")
	}

	vaddrs := make([]ValidatorAddresses, 0, len(defJSON.ValidatorAddresses))
	for _, v := range defJSON.ValidatorAddresses {
		vaddrs = append(vaddrs, ValidatorAddresses{FeeRecipientAddress: v.FeeRecipientAddress, WithdrawalAddress: v.ExecutionAddress})
	}

	def := Definition{
		Name:               defJSON.Name,
		UUID:               defJSON.UUID,
		Version:            defJSON.Version,
		Timestamp:          defJSON.Timestamp,
		NumValidators:      defJSON.NumValidators,
		Threshold:          defJSON.Threshold,
		DKGAlgorithm:       defJSON.DKGAlgorithm,
		ForkVersion:        defJSON.ForkVersion,
		ConfigHash:         defJSON.ConfigHash,
		DefinitionHash:     defJSON.DefinitionHash,
		Operators:          operatorsFromV1x2orLater(defJSON.Operators),
		ValidatorAddresses: vaddrs,
		Creator:            Creator{Address: defJSON.Creator.Address, ConfigSignature: defJSON.Creator.ConfigSignature},
		ConsensusProtocol:  defJSON.ConsensusProtocol,
		TargetGasLimit:     defJSON.TargetGasLimit,
		BuilderURLs:        builderURLsFromJSON(defJSON.Version, defJSON.Builders),
		Scheme:             defJSON.Scheme,
		Layout:             defJSON.Layout,
		LifetimeEpochs:     defJSON.LifetimeEpochs,
	}

	if err := verifyDefinitionV2(def); err != nil {
		return Definition{}, err
	}

	return def, nil
}

type distValidatorJSONv2 struct {
	PubKey      ethHex `json:"public_key"`
	VRFRoot     ethHex `json:"vrf_root"`
	CacheRoot   ethHex `json:"cache_root"`
	CacheSHA256 ethHex `json:"cache_sha256"`
	CacheSize   uint64 `json:"cache_size"`
}

type lockJSONv2 struct {
	Definition     Definition            `json:"cluster_definition"`
	Validators     []distValidatorJSONv2 `json:"distributed_validators"`
	LockHash       ethHex                `json:"lock_hash"`
	NodeSignatures []ethHex              `json:"node_signatures"`
}

func marshalLockV2(lock Lock, lockHash [32]byte) ([]byte, error) {
	vals := make([]distValidatorJSONv2, 0, len(lock.Validators))
	for _, v := range lock.Validators {
		vals = append(vals, distValidatorJSONv2{PubKey: v.PubKey, VRFRoot: v.VRFRoot, CacheRoot: v.CacheRoot, CacheSHA256: v.CacheSHA256, CacheSize: v.CacheSize})
	}

	sigs := make([]ethHex, 0, len(lock.NodeSignatures))
	for _, s := range lock.NodeSignatures {
		sigs = append(sigs, s)
	}

	resp, err := json.Marshal(lockJSONv2{
		Definition:     lock.Definition,
		Validators:     vals,
		LockHash:       lockHash[:],
		NodeSignatures: sigs,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal lock v2")
	}

	return resp, nil
}

func unmarshalLockV2(data []byte) (Lock, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return Lock{}, errors.Wrap(err, "unmarshal lock v2")
	}

	if _, ok := fields["pq_note"]; ok {
		return Lock{}, errors.New("experimental PQ lock from a development build; regenerate the cluster")
	}

	var lockJSON lockJSONv2
	if err := json.Unmarshal(data, &lockJSON); err != nil {
		return Lock{}, errors.Wrap(err, "unmarshal lock v2")
	}

	vals := make([]DistValidator, 0, len(lockJSON.Validators))
	for _, v := range lockJSON.Validators {
		vals = append(vals, DistValidator{PubKey: v.PubKey, VRFRoot: v.VRFRoot, CacheRoot: v.CacheRoot, CacheSHA256: v.CacheSHA256, CacheSize: v.CacheSize})
	}

	sigs := make([][]byte, 0, len(lockJSON.NodeSignatures))
	for _, s := range lockJSON.NodeSignatures {
		sigs = append(sigs, s)
	}

	return Lock{
		Definition:     lockJSON.Definition,
		Validators:     vals,
		LockHash:       lockJSON.LockHash,
		NodeSignatures: sigs,
	}, nil
}

// verifyDistValidatorFieldLengthsV2 returns an error if a v2 validator's fixed size fields have invalid lengths.
func verifyDistValidatorFieldLengthsV2(val DistValidator) error {
	if err := checkBytesN(val.PubKey, sszLenXMSSPubKey, "public_key"); err != nil {
		return err
	}

	if err := checkBytesN(val.VRFRoot, sszLenXMSSPubKey, "vrf_root"); err != nil {
		return err
	}

	if err := checkBytesN(val.CacheRoot, sszLenHash, "cache_root"); err != nil {
		return err
	}

	return checkBytesN(val.CacheSHA256, sszLenHash, "cache_sha256")
}

// verifySignaturesV2 verifies a v2 lock's validators and node signatures; the definition's signatures are
// verified by the caller. A v2 lock has no signature aggregate: every operator's node signature over the lock
// hash, with its ENR key, is required, also for a dealer's lock.
func (l Lock) verifySignaturesV2() error {
	if len(l.SignatureAggregate) != 0 {
		return errors.New("unexpected signature aggregate in v2 lock")
	}

	seen := make(map[string]struct{}, len(l.Validators))
	for i, val := range l.Validators {
		if len(val.PubKey) != sszLenXMSSPubKey {
			return errors.New("invalid leanXMSS public key length", z.Int("dv_index", i), z.Int("length", len(val.PubKey)))
		}

		if len(val.VRFRoot) != sszLenXMSSPubKey {
			return errors.New("invalid VRF root length", z.Int("dv_index", i), z.Int("length", len(val.VRFRoot)))
		}

		if len(val.CacheRoot) != sszLenHash || len(val.CacheSHA256) != sszLenHash || val.CacheSize == 0 {
			return errors.New("incomplete public cache identifiers", z.Int("dv_index", i))
		}

		if len(val.PubShares) != 0 || len(val.PartialDepositData) != 0 {
			return errors.New("unexpected BLS fields in v2 validator", z.Int("dv_index", i))
		}

		if _, ok := seen[string(val.PubKey)]; ok {
			return errors.New("duplicate distributed validator public key", z.Int("dv_index", i))
		}

		seen[string(val.PubKey)] = struct{}{}
	}

	return l.verifyNodeSignatures()
}
