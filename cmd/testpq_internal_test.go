// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
)

func writePQLock(t *testing.T, threshold, operators int) string {
	t.Helper()

	lock, _, _ := cluster.NewForT(t, 1, threshold, operators, 0, rand.New(rand.NewSource(0)))
	b, err := json.Marshal(lock)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "cluster-lock.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))

	return path
}

func TestPQTestCmd(t *testing.T) {
	if !pqSupported {
		t.Skip("needs the pq build tag and the tlxmss library")
	}

	outputJSON := filepath.Join(t.TempDir(), "output.json")
	cfg := testPQConfig{
		LockFile: writePQLock(t, 3, 4),
		Duration: time.Millisecond,

		Timeout:    time.Minute,
		OutputJSON: outputJSON,
		Quiet:      true,
	}

	res, err := runTestPQ(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Equal(t, pqTestCategory, res.CategoryName)
	require.Empty(t, res.Score)
	require.Len(t, res.Targets["local"], 2)

	speed, upload := res.Targets["local"][0], res.Targets["local"][1]
	require.Equal(t, "CeremonySpeed", speed.Name)
	require.Equal(t, testVerdictOk, speed.Verdict)
	require.Regexp(t, `^\d+\.\d leaves/s with 4 operators$`, speed.Measurement)
	require.Equal(t, "CeremonyUpload", upload.Name)
	require.Regexp(t, `^\d+ Mb/s needed$`, upload.Measurement)

	b, err := os.ReadFile(outputJSON)
	require.NoError(t, err)

	var file allCategoriesResult
	require.NoError(t, json.Unmarshal(b, &file))
	require.Equal(t, res.Targets, file.PQ.Targets)

	cfg = testPQConfig{
		Operators: 7, Duration: time.Millisecond, TestCases: []string{"CeremonySpeed"},
		Timeout: time.Minute,
	}

	res, err = runTestPQ(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Len(t, res.Targets["local"], 1)
	require.Contains(t, res.Targets["local"][0].Measurement, "leaves/s with 7 operators")

	// A leaf has 241 hashes of 36,992 AND gates, and an operator sends one to two bits for each gate.
	sim, err := measurePQCeremony(4, time.Millisecond)
	require.NoError(t, err)
	require.Positive(t, sim.LeavesPerSecond)
	require.InDelta(t, 1.5e6, sim.BytesPerLeaf, 0.5e6)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = runPQCeremony(ctx, 4, time.Second)
	require.ErrorContains(t, err, "key ceremony test interrupted")
}

func TestPQTestCmdErrors(t *testing.T) {
	cfg := testPQConfig{
		LockFile: writePQLock(t, 3, 4), Duration: 2 * time.Minute,
		Timeout: time.Minute,
	}

	_, err := runTestPQ(t.Context(), io.Discard, cfg)
	require.ErrorContains(t, err, "the duration is longer than the timeout")

	cfg.Publish = true
	_, err = runTestPQ(t.Context(), io.Discard, cfg)
	require.ErrorContains(t, err, "not supported yet")

	cfg = testPQConfig{
		LockFile: filepath.Join(t.TempDir(), "missing.json"), Duration: time.Millisecond,
		Timeout: time.Minute,
	}
	_, err = runTestPQ(t.Context(), io.Discard, cfg)
	require.ErrorContains(t, err, "read lock file")

	for _, operators := range []int{-1, 1, 11} {
		cfg = testPQConfig{
			Operators: operators, Duration: time.Millisecond,
			Timeout: time.Minute,
		}

		_, err = runTestPQ(t.Context(), io.Discard, cfg)
		require.ErrorContains(t, err, "unsupported number of operators")
	}

	if !pqSupported {
		cfg.Operators = 4
		_, err = runTestPQ(t.Context(), io.Discard, cfg)
		require.ErrorContains(t, err, "built without post-quantum support")
	}
}

func TestPQTestCmdExclusiveFlags(t *testing.T) {
	cmd := newTestPQCmd(func(context.Context, io.Writer, testPQConfig) (testCategoryResult, error) {
		return testCategoryResult{}, nil
	})
	cmd.SetArgs([]string{"--operators=4", "--lock-file=cluster-lock.json"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	require.ErrorContains(t, cmd.Execute(), "none of the others can be")
}

// TestPQOtherSuitesJSON checks that the pq category does not change the result file of the other suites.
func TestPQOtherSuitesJSON(t *testing.T) {
	b, err := json.Marshal(allCategoriesResult{})
	require.NoError(t, err)
	require.NotContains(t, string(b), `"pq"`)
}
