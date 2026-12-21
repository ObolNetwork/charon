// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package proposerconfig

import (
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
)

func TestDiff(t *testing.T) {
	lock := testLock(t, 2)
	a, err := NewConfig(lock, []string{addrA, addrA}, DefaultGasLimit, nil)
	require.NoError(t, err)
	b, err := NewConfig(lock, []string{addrA, addrB}, 5, nil)
	require.NoError(t, err)

	require.Equal(t, []string{
		"default.gas_limit: 200000000 -> 5",
		"validator " + pubkeyHex(lock.Validators[1].PubKey) + ".fee_recipient: " + addrA + " -> " + addrB,
	}, Diff(lock, a, b))

	require.Empty(t, Diff(lock, a, a))
}

func TestDiffBuilder(t *testing.T) {
	lock := testLock(t, 1)
	a, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, nil)
	require.NoError(t, err)
	b, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, testBuilder())
	require.NoError(t, err)

	require.Equal(t, []string{
		"default.builder.urls: none -> https://b1.example",
		"default.builder.min_bid: none -> 5",
		"default.builder.boost_factor: none -> 110",
		"default.builder.max_execution_payment: none -> 7",
	}, Diff(lock, a, b))
}

func TestDiffRedactsBuilderURLs(t *testing.T) {
	lock := testLock(t, 1)
	a, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, testBuilder())
	require.NoError(t, err)

	builder := testBuilder()
	builder.Builders = []BuilderEntry{{URL: "https://user:secret@b2.example"}, {URL: "https://b3.example/key?token=secret"}, {URL: "https://user:pa,ss@b4.example"}}
	b, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, builder)
	require.NoError(t, err)

	// A comma in a URL does not split it before redaction.
	require.Equal(t, []string{
		"default.builder.urls: https://b1.example -> https://b2.example (redacted),https://b3.example (redacted),https://b4.example (redacted)",
	}, Diff(lock, a, b))

	// The same builders in another order are reported as such, without the URLs.
	other := testBuilder()
	other.Builders = slices.Clone(builder.Builders)
	slices.Reverse(other.Builders)
	reordered, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, other)
	require.NoError(t, err)
	require.Equal(t, []string{"default.builder.urls: reordered"}, Diff(lock, b, reordered))

	// URLs differing only in redacted parts still differ.
	builder = testBuilder()
	builder.Builders = []BuilderEntry{{URL: "https://user:other@b2.example"}, {URL: "https://b3.example/key?token=other"}, {URL: "https://token@b4.example"}}
	c, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, builder)
	require.NoError(t, err)
	require.Equal(t, []string{"default.builder.urls: changed (redacted)"}, Diff(lock, b, c))
}

func TestRedactURL(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"https://b.example", "https://b.example"},
		{"https://b.example/", "https://b.example"},
		{"http://b.example:18550", "http://b.example:18550"},
		{"https://user:secret@b.example", "https://b.example (redacted)"},
		{"https://token@b.example", "https://b.example (redacted)"},
		{"https://b.example/key", "https://b.example (redacted)"},
		{"https://b.example?token=secret", "https://b.example (redacted)"},
		{"https://b.example#secret", "https://b.example (redacted)"},
		{"b.example/secret", "(redacted)"},
		{"://secret", "(redacted)"},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, RedactURL(tt.raw), tt.raw)
	}
}

func TestDiffLargeLock(t *testing.T) {
	const n = 5000

	var lock cluster.Lock

	feesA := make([]string, n)
	feesB := make([]string, n)

	for i := range n {
		pubkey := make([]byte, 48)
		binary.BigEndian.PutUint32(pubkey, uint32(i))
		lock.Validators = append(lock.Validators, cluster.DistValidator{PubKey: pubkey})

		// Alternating fee recipients give half the validators an entry in both configs.
		feesA[i], feesB[i] = addrA, addrB
		if i%2 == 0 {
			feesA[i], feesB[i] = addrB, addrC
		}
	}

	a, err := NewConfig(lock, feesA, DefaultGasLimit, nil)
	require.NoError(t, err)
	b, err := NewConfig(lock, feesB, DefaultGasLimit, nil)
	require.NoError(t, err)

	start := time.Now()
	diffs := Diff(lock, a, b)

	require.Less(t, time.Since(start), time.Second)
	// The default fee recipient and one line per distinct change.
	require.Len(t, diffs, 3)
}
