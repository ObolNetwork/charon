// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package proposerconfig defines the revisioned, operator-signed proposer configuration document
// consumed by validator clients, and its canonical revision hash.
//
// A Document's proposer_config is keyed by DV pubkeys everywhere in charon: in memory, in the revision hash,
// in Marshal's JSON exchanged between operators and in diffs. Only the file on disk is keyed by this node's
// pubshares, which its validator client knows its validators by; Load and Write translate between the two.
package proposerconfig

import (
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/eth2util"
)

const (
	// Version is the proposer config file schema version.
	Version = "v1.0.0"
	// DefaultGasLimit is the default proposer gas limit.
	DefaultGasLimit uint64 = 200_000_000
	// DefaultBuilderBoostFactor is the default builder bid boost factor percentage.
	DefaultBuilderBoostFactor uint64 = 100
	// DefaultBuilderMaxExecutionPayment is the default maximum execution layer payment in gwei counted when
	// valuing a builder bid: uncapped, so the bid with the highest total payment wins.
	DefaultBuilderMaxExecutionPayment uint64 = math.MaxUint64
)

// Settings holds one validator's proposer settings. All fields are set on default_config;
// a proposer_config entry only carries the fields diverging from it.
type Settings struct {
	FeeRecipient string   `json:"fee_recipient,omitempty"`
	GasLimit     string   `json:"gas_limit,omitempty"`
	Builder      *Builder `json:"builder,omitempty"`
}

// Builder holds the builder configuration defaults; each entry in Builders may override them.
type Builder struct {
	// MinBid is the minimum bid value in gwei.
	MinBid string `json:"min_bid"`
	// BuilderBoostFactor is the percentage multiplier applied to builder bid values.
	BuilderBoostFactor string `json:"builder_boost_factor"`
	// MaxExecutionPayment is the maximum execution layer payment in gwei counted when valuing a bid.
	MaxExecutionPayment string `json:"max_execution_payment"`
	// Builders lists the builders to request execution payload bids from directly.
	Builders []BuilderEntry `json:"builders"`
}

// BuilderEntry is one builder; the optional fields override the enclosing Builder values.
type BuilderEntry struct {
	URL                 string `json:"url"`
	MinBid              string `json:"min_bid,omitempty"`
	BuilderBoostFactor  string `json:"builder_boost_factor,omitempty"`
	MaxExecutionPayment string `json:"max_execution_payment,omitempty"`
}

// Config is the signed part of the document. ProposerConfig is keyed by lowercase 0x DV pubkey, never by
// pubshare, and only holds validators diverging from DefaultConfig.
type Config struct {
	DefaultConfig  Settings            `json:"default_config"`
	ProposerConfig map[string]Settings `json:"proposer_config"`
}

// Signature is an operator's signature of the revision hash.
type Signature struct {
	Operator  int
	Signature []byte
}

// Document is a revisioned proposer config. Signatures and StoredHash are not part of the revision hash.
type Document struct {
	Version    string
	LockHash   []byte
	Revision   uint64
	Config     Config
	Signatures []Signature
	StoredHash []byte
}

// canonicalSettings returns a copy with a nil builders list as an empty one, written as [] rather than null.
func canonicalSettings(s Settings) Settings {
	if s.Builder != nil && s.Builder.Builders == nil {
		b := *s.Builder
		b.Builders = []BuilderEntry{}
		s.Builder = &b
	}

	return s
}

// Hash returns the revision hash: the SSZ hash tree root of the hashed fields, see hashDocument.
func (d Document) Hash() ([32]byte, error) {
	return hashDocument(d)
}

// RevisionName returns the revision as shown to operators, N:hash with the hash shortened: the number orders
// revisions, the hash tells two with the same number apart. The unsigned revision 0 is named by its number alone.
func RevisionName(revision uint64, hash [32]byte) string {
	if revision == 0 {
		return "0"
	}

	return strconv.FormatUint(revision, 10) + ":0x" + hex.EncodeToString(hash[:2]) + "…" + hex.EncodeToString(hash[30:])
}

// NewConfig returns the config for the lock with one fee recipient per lock validator. The default
// config holds the majority fee recipient (ties go to the first validator holding it) and the gas limit
// and builder; entries only exist for validators diverging from the majority. An empty fee recipient,
// as in v1.0 and v1.1 locks, means none: it emits no entry.
func NewConfig(lock cluster.Lock, feeRecipients []string, gasLimit uint64, builder *Builder) (Config, error) {
	fees, err := normaliseFeeRecipients(lock, feeRecipients)
	if err != nil {
		return Config{}, err
	}

	counts := make(map[string]int)
	for _, fee := range fees {
		counts[fee]++
	}

	var defaultFee string

	for _, fee := range fees {
		if counts[fee] > counts[defaultFee] {
			defaultFee = fee
		}
	}

	return newConfig(lock, defaultFee, fees, gasLimit, builder), nil
}

// NewConfigWithDefault returns the config as NewConfig does, with the given default fee recipient in place of
// the majority one: an edit moves the default only when asked to.
func NewConfigWithDefault(lock cluster.Lock, defaultFeeRecipient string, feeRecipients []string, gasLimit uint64, builder *Builder) (Config, error) {
	fees, err := normaliseFeeRecipients(lock, feeRecipients)
	if err != nil {
		return Config{}, err
	}

	defaultFee := defaultFeeRecipient
	if defaultFee != "" {
		defaultFee, err = normaliseAddress(defaultFee)
		if err != nil {
			return Config{}, errors.Wrap(err, "default fee recipient")
		}
	}

	return newConfig(lock, defaultFee, fees, gasLimit, builder), nil
}

// normaliseFeeRecipients returns the lock validators' fee recipients normalised, empty ones kept.
func normaliseFeeRecipients(lock cluster.Lock, feeRecipients []string) ([]string, error) {
	if len(feeRecipients) != len(lock.Validators) {
		return nil, errors.New("fee recipient count mismatch", z.Int("fee_recipients", len(feeRecipients)), z.Int("validators", len(lock.Validators)))
	}

	fees := make([]string, len(feeRecipients))

	for i, addr := range feeRecipients {
		if addr == "" {
			continue
		}

		fee, err := normaliseAddress(addr)
		if err != nil {
			return nil, errors.Wrap(err, "fee recipient", z.Int("validator", i))
		}

		fees[i] = fee
	}

	return fees, nil
}

// newConfig returns the config with entries for the validators whose fee recipient is set and not the default.
func newConfig(lock cluster.Lock, defaultFee string, fees []string, gasLimit uint64, builder *Builder) Config {
	cfg := Config{
		DefaultConfig: Settings{
			FeeRecipient: defaultFee,
			GasLimit:     strconv.FormatUint(gasLimit, 10),
			Builder:      builder,
		},
		ProposerConfig: make(map[string]Settings),
	}

	for i, val := range lock.Validators {
		if fees[i] != "" && fees[i] != defaultFee {
			cfg.ProposerConfig[pubkeyHex(val.PubKey)] = Settings{FeeRecipient: fees[i]}
		}
	}

	return cfg
}

// FeeRecipient returns the fee recipient of the validator with the given DV pubkey, falling back to the
// default config.
func (c Config) FeeRecipient(pubkey string) string {
	if s, ok := c.ProposerConfig[strings.ToLower(pubkey)]; ok && s.FeeRecipient != "" {
		return s.FeeRecipient
	}

	return c.DefaultConfig.FeeRecipient
}

// FeeRecipients returns the fee recipient of each lock validator, in lock order.
func (c Config) FeeRecipients(lock cluster.Lock) []string {
	res := make([]string, 0, len(lock.Validators))
	for _, val := range lock.Validators {
		res = append(res, c.FeeRecipient(pubkeyHex(val.PubKey)))
	}

	return res
}

// GasLimit returns the default config's gas limit.
func (c Config) GasLimit() (uint64, error) {
	gas, err := strconv.ParseUint(c.DefaultConfig.GasLimit, 10, 64)
	if err != nil {
		return 0, errors.Wrap(err, "parse gas limit", z.Str("gas_limit", c.DefaultConfig.GasLimit))
	}

	return gas, nil
}

func pubkeyHex(pubkey []byte) string {
	return "0x" + hex.EncodeToString(pubkey)
}

// normaliseAddress validates an Ethereum address (EIP-55 checksum when mixed case) and returns it lowercased.
func normaliseAddress(addr string) (string, error) {
	checksummed, err := eth2util.ValidateChecksumAddress(addr)
	if err != nil {
		return "", errors.Wrap(err, "validate address", z.Str("address", addr))
	}

	return strings.ToLower(checksummed), nil
}

// Normalise returns a copy of c with fee recipients lowercased after EIP-55 validation,
// proposer_config keys lowercased and builders sorted by URL. Empty fee recipients are kept.
func Normalise(c Config) (Config, error) {
	norm := func(s Settings) (Settings, error) {
		if s.Builder != nil {
			b := *s.Builder
			b.Builders = slices.Clone(b.Builders)
			sortBuilderEntries(b.Builders)
			s.Builder = &b
		}

		if s.FeeRecipient == "" {
			return s, nil
		}

		fee, err := normaliseAddress(s.FeeRecipient)
		if err != nil {
			return Settings{}, err
		}

		s.FeeRecipient = fee

		return s, nil
	}

	def, err := norm(c.DefaultConfig)
	if err != nil {
		return Config{}, errors.Wrap(err, "default config")
	}

	res := Config{DefaultConfig: def, ProposerConfig: make(map[string]Settings, len(c.ProposerConfig))}

	for k, v := range c.ProposerConfig {
		s, err := norm(v)
		if err != nil {
			return Config{}, errors.Wrap(err, "proposer config entry", z.Str("pubkey", k))
		}

		res.ProposerConfig[strings.ToLower(k)] = s
	}

	return res, nil
}

// builderEntries returns the builder entries of the URLs, sorted: the order operators list the same builders in
// must not change the config or its hash.
func builderEntries(urls []string) []BuilderEntry {
	entries := make([]BuilderEntry, 0, len(urls))
	for _, u := range urls {
		entries = append(entries, BuilderEntry{URL: u})
	}

	sortBuilderEntries(entries)

	return entries
}

// sortBuilderEntries sorts the builder entries by URL.
func sortBuilderEntries(entries []BuilderEntry) {
	slices.SortFunc(entries, func(a, b BuilderEntry) int { return strings.Compare(a.URL, b.URL) })
}
