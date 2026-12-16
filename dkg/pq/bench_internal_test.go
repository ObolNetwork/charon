// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRunLocalBench runs the bench over the fake engine: every frame reaches its peer in order, and the staging dir
// is removed.
func TestRunLocalBench(t *testing.T) {
	base := t.TempDir()

	res, err := RunLocalBench(t.Context(), LocalBenchConfig{
		Operators:  4,
		Threshold:  3,
		Leaves:     16,
		StagingDir: base,
		engine:     fakeEngine{frames: 64},
	})
	require.NoError(t, err)
	require.Equal(t, 4, res.Operators)
	require.Len(t, res.BytesSent, 4)
	require.Positive(t, res.Elapsed)

	left, err := filepath.Glob(filepath.Join(base, "charon-pq-bench-*"))
	require.NoError(t, err)
	require.Empty(t, left)

	_, err = RunLocalBench(t.Context(), LocalBenchConfig{Operators: 4, Threshold: 4, Leaves: 16, StagingDir: base, engine: fakeEngine{}})
	require.Error(t, err, "unsupported shape")

	_, err = os.Stat(base)
	require.NoError(t, err)
}
