// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCreateClusterDealerFlags: charon create cluster makes leanXMSS keys as a trusted dealer, only with --dealer, and
// refuses the BLS-only features.
func TestCreateClusterDealerFlags(t *testing.T) {
	base := []string{"create", "cluster", "--nodes", "4", "--num-validators", "1", "--network", "hoodi", "--cluster-dir", t.TempDir()}

	for _, tc := range []struct {
		args []string
		err  string
	}{
		{nil, "give --dealer to confirm"},
		{[]string{"--dealer", "--zipped"}, "do not support"},
		{[]string{"--dealer", "--compounding"}, "deposits are unsigned"},
	} {
		_, _, err := runCLI(t, append(base, tc.args...)...)
		require.ErrorContains(t, err, tc.err, tc.args)
	}
}
