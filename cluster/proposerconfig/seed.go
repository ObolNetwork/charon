// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package proposerconfig

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
)

// Seed holds the flags seeding the initial (revision 0) proposer config.
type Seed struct {
	GasLimit                   uint64
	BuilderURLs                []string
	BuilderMinBid              uint64
	BuilderBoostFactor         uint64
	BuilderMaxExecutionPayment uint64
	// NoBuilders chooses no builders explicitly, required instead of BuilderURLs when charon run writes the file.
	NoBuilders bool
	// NonDefault names the seed flags set explicitly rather than left at their defaults.
	NonDefault []string
}

// configFile is the file form shared by the seed file and the proposal file: the proposer config file without
// revision hash and signatures. A seed file only sets the version and a default_config without a fee recipient:
// it holds no fee recipient and no proposer_config, since fee recipients are per validator and come from the
// cluster definition through the lock, joined with the seed's gas limit and builders when the initial config is
// built. A proposal file is complete on its own and names the lock and the revision it proposes.
type configFile struct {
	Version        string              `json:"version"`
	LockHash       string              `json:"lock_hash,omitempty"`
	Revision       uint64              `json:"revision,omitempty"`
	DefaultConfig  Settings            `json:"default_config"`
	ProposerConfig map[string]Settings `json:"proposer_config,omitempty"`
}

// decodeConfigFile strictly decodes a seed or proposal file: unknown fields, trailing data and other major
// versions are rejected.
func decodeConfigFile(b []byte) (configFile, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()

	var file configFile

	err := dec.Decode(&file)
	if err != nil {
		return configFile{}, errors.Wrap(err, "decode file")
	}

	err = dec.Decode(&struct{}{})
	if !errors.Is(err, io.EOF) {
		return configFile{}, errors.New("file has trailing data")
	}

	if !SupportedVersion(file.Version) {
		return configFile{}, errors.New("unsupported file version", z.Str("version", file.Version), z.Str("supported", Version))
	}

	return file, nil
}

// ParseSeed returns the seed held by a seed file. Fields a seed cannot set, such as fee recipients, proposer_config
// or per-builder overrides, are rejected.
func ParseSeed(b []byte) (Seed, error) {
	file, err := decodeConfigFile(b)
	if err != nil {
		return Seed{}, err
	}

	switch {
	case file.LockHash != "":
		return Seed{}, errors.New("lock_hash must not be set in a seed file")
	case file.Revision != 0:
		return Seed{}, errors.New("revision must not be set in a seed file")
	case file.ProposerConfig != nil:
		return Seed{}, errors.New("proposer_config must not be set in a seed file")
	case file.DefaultConfig.FeeRecipient != "":
		return Seed{}, errors.New("default_config.fee_recipient must not be set in a seed file, fee recipients come from the cluster definition")
	}

	return seedFromSettings(file.DefaultConfig)
}

// seedFromSettings returns the gas limit and builder of a default_config as a seed.
func seedFromSettings(settings Settings) (Seed, error) {
	seed := Seed{BuilderBoostFactor: DefaultBuilderBoostFactor}

	var err error

	seed.GasLimit, err = parseSettingsUint("gas_limit", settings.GasLimit)
	if err != nil {
		return Seed{}, err
	}

	if seed.GasLimit == 0 {
		return Seed{}, errors.New("default_config.gas_limit must be greater than 0")
	}

	builder := settings.Builder
	if builder == nil {
		return seed, nil
	}

	if len(builder.Builders) == 0 {
		return Seed{}, errors.New("default_config.builder.builders must not be empty")
	}

	for _, entry := range builder.Builders {
		if entry != (BuilderEntry{URL: entry.URL}) {
			return Seed{}, errors.New("default_config.builder.builders entry must only set url")
		}

		seed.BuilderURLs = append(seed.BuilderURLs, entry.URL)
	}

	seed.BuilderMinBid, err = parseSettingsUint("builder.min_bid", builder.MinBid)
	if err != nil {
		return Seed{}, err
	}

	seed.BuilderBoostFactor, err = parseSettingsUint("builder.builder_boost_factor", builder.BuilderBoostFactor)
	if err != nil {
		return Seed{}, err
	}

	if seed.BuilderBoostFactor == 0 {
		return Seed{}, errors.New("default_config.builder.builder_boost_factor must be greater than 0")
	}

	seed.BuilderMaxExecutionPayment, err = parseSettingsUint("builder.max_execution_payment", builder.MaxExecutionPayment)
	if err != nil {
		return Seed{}, err
	}

	return seed, nil
}

// parseSettingsUint parses a default_config decimal string value; field names it in errors.
func parseSettingsUint(field, value string) (uint64, error) {
	v, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, errors.Wrap(err, "parse default_config."+field)
	}

	return v, nil
}

// MarshalSeed returns the seed file holding the seed.
func MarshalSeed(seed Seed) ([]byte, error) {
	return marshalConfigFile(configFile{
		Version:       Version,
		DefaultConfig: Settings{GasLimit: strconv.FormatUint(seed.GasLimit, 10), Builder: seed.Builder()},
	})
}

func marshalConfigFile(file configFile) ([]byte, error) {
	b, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return nil, errors.Wrap(err, "marshal file")
	}

	return append(b, '\n'), nil
}

// WriteNewFile writes a seed or proposal file read-only for everybody, creating its directory; an existing file
// is not overwritten.
func WriteNewFile(path string, data []byte) error {
	// Best effort creation of the directory, but error when writing the file.
	_ = os.MkdirAll(filepath.Dir(path), 0o755)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return errors.Wrap(err, "create file")
	}

	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}

	if err != nil {
		// A partial file would block the retry.
		_ = os.Remove(path)

		return errors.Wrap(err, "write file")
	}

	return nil
}

// Validate checks the seed flags.
func (s Seed) Validate() error {
	err := validateBuilderURLs("proposer-config-builder-urls", s.BuilderURLs)
	if err != nil {
		return err
	}

	if s.GasLimit == 0 {
		return errors.New("proposer-config-gas-limit must be greater than 0")
	}

	if s.BuilderBoostFactor == 0 {
		return errors.New("proposer-config-builder-boost-factor must be greater than 0")
	}

	settingsSet := s.builderSettingsSet()
	if s.NoBuilders && (len(s.BuilderURLs) > 0 || slices.Contains(s.NonDefault, "proposer-config-builder-urls") || settingsSet) {
		return errors.New("proposer-config-no-builders excludes the proposer-config-builder-* flags")
	}

	if len(s.BuilderURLs) == 0 && settingsSet {
		return errors.New("proposer-config-builder-min-bid, proposer-config-builder-boost-factor and " +
			"proposer-config-builder-max-execution-payment require proposer-config-builder-urls")
	}

	return nil
}

// builderSettingsSet returns whether a builder flag other than the URLs is set explicitly or to a non-default value.
func (s Seed) builderSettingsSet() bool {
	if s.BuilderMinBid != 0 || s.BuilderBoostFactor != DefaultBuilderBoostFactor || s.BuilderMaxExecutionPayment != 0 {
		return true
	}

	return slices.ContainsFunc(s.NonDefault, func(flag string) bool {
		return flag == "proposer-config-builder-min-bid" || flag == "proposer-config-builder-boost-factor" ||
			flag == "proposer-config-builder-max-execution-payment"
	})
}

// validateBuilderURLs checks there are at most 32 builder URLs, each a unique http(s) URL with a host that fits a
// proposal; flag names the URLs' flag in errors.
func validateBuilderURLs(flag string, urls []string) error {
	if len(urls) > sszMaxBuilders {
		return errors.New(flag+" has too many entries", z.Int("max", sszMaxBuilders))
	}

	seen := make(map[string]bool)

	for i, u := range urls {
		parsed, err := url.Parse(u)
		if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" {
			// The URL is left out: one that doesn't parse cannot be redacted.
			return errors.New(flag+" entry is not a valid http(s) URL", z.Int("index", i))
		}

		if seen[u] {
			return errors.New(flag+" entry is duplicated", z.Str("url", RedactURL(u)))
		}

		seen[u] = true

		// A builder's URL is agreed with the proposals of its bids, which can't carry a longer one.
		if len(u) > core.MaxBuilderURLSize {
			return errors.New(flag+" entry is longer than the maximum", z.Int("max", core.MaxBuilderURLSize))
		}
	}

	return nil
}

// FlagValues returns the settings' gas limit and builder values keyed by the seeding flag setting them: the
// builder URLs as a list, the other values as one element, the builder flags absent without a builder.
func FlagValues(s Settings) map[string][]string {
	vals := map[string][]string{"proposer-config-gas-limit": {s.GasLimit}}
	if s.Builder == nil {
		return vals
	}

	b := flattenBuilder(s.Builder)
	vals["proposer-config-builder-urls"] = b.urls
	vals["proposer-config-builder-min-bid"] = []string{b.minBid}
	vals["proposer-config-builder-boost-factor"] = []string{b.boostFactor}
	vals["proposer-config-builder-max-execution-payment"] = []string{b.maxExecutionPayment}

	return vals
}

// Builder returns the builder settings, or nil if no builder URLs are configured.
func (s Seed) Builder() *Builder {
	if len(s.BuilderURLs) == 0 {
		return nil
	}

	entries := make([]BuilderEntry, 0, len(s.BuilderURLs))
	for _, u := range s.BuilderURLs {
		entries = append(entries, BuilderEntry{URL: u})
	}

	return &Builder{
		MinBid:              strconv.FormatUint(s.BuilderMinBid, 10),
		BuilderBoostFactor:  strconv.FormatUint(s.BuilderBoostFactor, 10),
		MaxExecutionPayment: strconv.FormatUint(s.BuilderMaxExecutionPayment, 10),
		Builders:            entries,
	}
}
