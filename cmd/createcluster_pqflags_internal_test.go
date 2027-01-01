// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCreateClusterPQFlags: charon create cluster, a trusted dealer as in v1, refuses the BLS-only features, and
// has no --dealer confirmation flag.
func TestCreateClusterPQFlags(t *testing.T) {
	base := []string{"create", "cluster", "--nodes", "4", "--num-validators", "1", "--network", "hoodi", "--cluster-dir", t.TempDir()}

	for _, tc := range []struct {
		args []string
		err  string
	}{
		{[]string{"--dealer"}, "unknown flag: --dealer"},
		{[]string{"--zipped"}, "do not support"},
		{[]string{"--compounding"}, "do not apply to a leanXMSS cluster"},
	} {
		_, _, err := runCLI(t, append(base, tc.args...)...)
		require.ErrorContains(t, err, tc.err, tc.args)
	}
}
