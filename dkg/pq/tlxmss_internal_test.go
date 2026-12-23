// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package pq

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestRunTestTlxmss runs a small ceremony of tlxmss between the operators.
func TestRunTestTlxmss(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()

	confs := testConfigs(t, ctx, 3, 2)
	for i := range confs {
		confs[i].testEngine = nil
	}

	results, errs := runTests(ctx, confs)
	requireNoErrors(t, errs)

	for _, res := range results {
		require.Equal(t, testLeaves, res.Leaves)
		require.Positive(t, res.LeavesPerSecond())
		require.Positive(t, res.BytesSent)
	}
}

func TestCheckShape(t *testing.T) {
	require.NoError(t, defaultEngine().CheckShape(4, 3))
	require.Error(t, defaultEngine().CheckShape(4, 4))
}
