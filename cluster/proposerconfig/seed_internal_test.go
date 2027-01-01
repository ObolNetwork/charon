// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package proposerconfig

import (
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core"
)

func TestSeedValidate(t *testing.T) {
	valid := Seed{GasLimit: DefaultGasLimit, BuilderBoostFactor: DefaultBuilderBoostFactor, BuilderMaxExecutionPayment: DefaultBuilderMaxExecutionPayment}
	withURL := func(s Seed) Seed {
		s.BuilderURLs = []string{"https://builder.example"}
		return s
	}

	boostSet := func(s Seed) Seed {
		s.NonDefault = []string{"proposer-config-builder-boost-factor"}
		return s
	}

	maxPaymentSet := func(s Seed) Seed {
		s.NonDefault = []string{"proposer-config-builder-max-execution-payment"}
		return s
	}

	require.NoError(t, valid.Validate())
	require.NoError(t, boostSet(withURL(valid)).Validate())
	require.NoError(t, maxPaymentSet(withURL(valid)).Validate())

	const withoutURLs = "proposer-config-builder-min-bid, proposer-config-builder-boost-factor and " +
		"proposer-config-builder-max-execution-payment require proposer-config-builder-urls"

	tests := []struct {
		name   string
		seed   Seed
		errMsg string
	}{
		{"zero gas limit", Seed{BuilderBoostFactor: 100}, "proposer-config-gas-limit must be greater than 0"},
		{"zero boost factor", Seed{GasLimit: 1}, "proposer-config-builder-boost-factor must be greater than 0"},
		{"min bid without urls", Seed{GasLimit: 1, BuilderBoostFactor: 100, BuilderMinBid: 1}, withoutURLs},
		{"max payment without urls", Seed{GasLimit: 1, BuilderBoostFactor: 100, BuilderMaxExecutionPayment: 1}, withoutURLs},
		{"boost set without urls", boostSet(valid), withoutURLs},
		{"max payment set without urls", maxPaymentSet(valid), withoutURLs},
		{"non-http url", Seed{GasLimit: 1, BuilderBoostFactor: 100, BuilderURLs: []string{"ftp://x"}}, "proposer-config-builder-urls entry is not a valid http(s) URL"},
		{"duplicate url", Seed{GasLimit: 1, BuilderBoostFactor: 100, BuilderURLs: []string{"https://a.example", "https://b.example", "https://a.example"}}, "proposer-config-builder-urls entry is duplicated"},
		{"too many urls", Seed{GasLimit: 1, BuilderBoostFactor: 100, BuilderURLs: manyURLs(sszMaxBuilders + 1)}, "proposer-config-builder-urls has too many entries"},
		{"long url", Seed{GasLimit: 1, BuilderBoostFactor: 100, BuilderURLs: []string{"https://" + strings.Repeat("a", core.MaxBuilderURLSize)}}, "proposer-config-builder-urls entry is longer than the maximum"},
		{"url without host", Seed{GasLimit: 1, BuilderBoostFactor: 100, BuilderURLs: []string{"https://:8080"}}, "proposer-config-builder-urls entry has no usable host"},
		{"non-ASCII host", Seed{GasLimit: 1, BuilderBoostFactor: 100, BuilderURLs: []string{"https://bücher.example"}}, "proposer-config-builder-urls entry has no usable host"},
		{"boost factor value without urls", Seed{GasLimit: 1, BuilderBoostFactor: 50}, withoutURLs},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorContains(t, tt.seed.Validate(), tt.errMsg)
		})
	}
}

func TestSeedBuilder(t *testing.T) {
	require.Nil(t, Seed{GasLimit: 1}.Builder())

	b := Seed{BuilderURLs: []string{"https://a.example"}, BuilderMinBid: 2, BuilderBoostFactor: 110, BuilderMaxExecutionPayment: 3}.Builder()
	require.Equal(t, &Builder{
		MinBid: "2", BuilderBoostFactor: "110", MaxExecutionPayment: "3",
		Builders: []BuilderEntry{{URL: "https://a.example"}},
	}, b)
}

// TestBuilderURLOrder checks the order builder URLs are listed in changes neither the config nor its hash.
func TestBuilderURLOrder(t *testing.T) {
	lock := testLock(t, 1)
	seed := Seed{GasLimit: DefaultGasLimit, BuilderBoostFactor: DefaultBuilderBoostFactor}

	newConfig := func(urls ...string) Config {
		s := seed
		s.BuilderURLs = urls

		cfg, err := NewConfig(lock, []string{addrA}, s.GasLimit, s.Builder())
		require.NoError(t, err)

		return cfg
	}

	a := newConfig("https://b.example", "https://a.example", "http://c.example")
	b := newConfig("http://c.example", "https://a.example", "https://b.example")
	require.Equal(t, a, b)
	require.Equal(t, []BuilderEntry{{URL: "http://c.example"}, {URL: "https://a.example"}, {URL: "https://b.example"}}, a.DefaultConfig.Builder.Builders)

	same, err := SameConfig(a, b)
	require.NoError(t, err)
	require.True(t, same)

	// A config read from a file listing them in another order has a different hash, until normalised.
	unsorted := a
	builder := *a.DefaultConfig.Builder
	builder.Builders = []BuilderEntry{{URL: "https://b.example"}, {URL: "https://a.example"}, {URL: "http://c.example"}}
	unsorted.DefaultConfig.Builder = &builder

	same, err = SameConfig(a, unsorted)
	require.NoError(t, err)
	require.False(t, same)

	norm, err := Normalise(unsorted)
	require.NoError(t, err)
	require.Equal(t, a.DefaultConfig.Builder, norm.DefaultConfig.Builder)
	require.Equal(t, "https://b.example", builder.Builders[0].URL) // The input is not mutated.

	same, err = SameConfig(a, norm)
	require.NoError(t, err)
	require.True(t, same)
}

// TestBuilderURLOrderUnsortedBase checks edits of a config listing its builders unsorted, as an earlier version
// wrote it: every edit sorts them, by flags and by candidate alike.
func TestBuilderURLOrderUnsortedBase(t *testing.T) {
	lock := testLock(t, 1)
	unsortedURLs := []string{"https://b.example", "https://a.example"}
	sorted := []BuilderEntry{{URL: "https://a.example"}, {URL: "https://b.example"}}

	builder := testBuilder()
	builder.Builders = []BuilderEntry{{URL: unsortedURLs[0]}, {URL: unsortedURLs[1]}}
	base, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, builder)
	require.NoError(t, err)

	gasLimit := uint64(60_000_000)

	// An edit not touching the URLs sorts them.
	byFlags, err := Apply(lock, base, Delta{GasLimit: gasLimit})
	require.NoError(t, err)
	require.Equal(t, sorted, byFlags.DefaultConfig.Builder.Builders)
	require.Equal(t, unsortedURLs[0], base.DefaultConfig.Builder.Builders[0].URL) // The base is not mutated.

	// The same edit as a candidate, listing the builders in the base's order, gives the same config.
	candidate := base
	candidate.DefaultConfig.GasLimit = "60000000"

	byCandidate, err := ApplyCandidate(lock, base, candidate)
	require.NoError(t, err)

	same, err := SameConfig(byFlags, byCandidate)
	require.NoError(t, err)
	require.True(t, same)

	// Giving the same builders again only sorts them: a change, reported as a reorder.
	reordered, err := Apply(lock, base, Delta{BuilderURLs: unsortedURLs})
	require.NoError(t, err)
	require.Equal(t, sorted, reordered.DefaultConfig.Builder.Builders)
	require.Equal(t, []string{"default.builder.urls: reordered"}, Diff(lock, base, reordered))

	// On the sorted config, the same builders in any order are no change, by flags or by candidate.
	_, err = Apply(lock, reordered, Delta{BuilderURLs: unsortedURLs})
	require.ErrorIs(t, err, ErrNoChange)

	_, err = ApplyCandidate(lock, reordered, base)
	require.ErrorIs(t, err, ErrNoChange)
}

func manyURLs(n int) []string {
	urls := make([]string, 0, n)
	for i := range n {
		urls = append(urls, "https://b"+strconv.Itoa(i)+".example")
	}

	return urls
}

func TestDefinitionSeed(t *testing.T) {
	urls := []string{"https://builder-a.example", "https://builder-b.example"}

	t.Run("builders", func(t *testing.T) {
		seed := DefinitionSeed(cluster.Definition{TargetGasLimit: 60_000_000, BuilderURLs: urls})
		require.Equal(t, Seed{GasLimit: 60_000_000, BuilderURLs: urls, BuilderBoostFactor: 100, BuilderMaxExecutionPayment: math.MaxUint64}, seed)
		require.NoError(t, seed.Validate())
		require.Equal(t, &Builder{
			MinBid:              "0",
			BuilderBoostFactor:  "100",
			MaxExecutionPayment: "18446744073709551615",
			Builders:            []BuilderEntry{{URL: urls[0]}, {URL: urls[1]}},
		}, seed.Builder())
	})

	t.Run("no builders", func(t *testing.T) {
		seed := DefinitionSeed(cluster.Definition{TargetGasLimit: 60_000_000})
		require.Equal(t, uint64(60_000_000), seed.GasLimit)
		require.NoError(t, seed.Validate())
		require.Nil(t, seed.Builder())
	})

	t.Run("no target gas limit", func(t *testing.T) {
		seed := DefinitionSeed(cluster.Definition{})
		require.Equal(t, uint64(200_000_000), seed.GasLimit)
		require.Nil(t, seed.Builder())
	})
}
