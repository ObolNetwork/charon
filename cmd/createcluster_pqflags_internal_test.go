// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCreateClusterPQDealerFlags refuses PQ dealer flags that do not go together, before any key is made.
func TestCreateClusterPQDealerFlags(t *testing.T) {
	base := []string{"create", "cluster", "--nodes", "4", "--num-validators", "1", "--network", "hoodi", "--cluster-dir", t.TempDir()}

	for _, tc := range []struct {
		args []string
		err  string
	}{
		{[]string{"--pq"}, "--pq and --dealer go together"},
		{[]string{"--dealer"}, "--pq and --dealer go together"},
		{[]string{"--pq-layout", "orbit-v0"}, "--pq and --dealer go together"},
		{[]string{"--pq", "--dealer", "--pq-layout", "orbit-v0", "--pq-no-deposit", "--pq-deposit-contract", "0x01"}, "exclude each other"},
		{[]string{"--pq", "--dealer", "--pq-layout", "orbit-v0", "--pq-deposit-contract", "0x" + strings.Repeat("11", 20)}, "give --pq-enable-dormant-one-offs"},
		{[]string{"--pq", "--dealer", "--pq-no-deposit"}, "needs --pq-layout"},
		{[]string{"--pq", "--dealer", "--pq-no-deposit", "--pq-layout", "orbit-v0", "--zipped"}, "does not support"},
		{[]string{"--pq", "--dealer", "--pq-enable-dormant-one-offs", "--pq-deposit-contract", "0x" + strings.Repeat("11", 20), "--pq-layout", "orbit-v0"}, "give --withdrawal-addresses"},
		{[]string{"--pq", "--dealer", "--pq-enable-dormant-one-offs", "--pq-deposit-contract", "0x11", "--pq-layout", "orbit-v0", "--withdrawal-addresses", "0x" + strings.Repeat("22", 20)}, "not a 20-byte hex address"},
	} {
		_, _, err := runCLI(t, append(base, tc.args...)...)
		require.ErrorContains(t, err, tc.err, tc.args)
	}
}
