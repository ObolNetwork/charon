// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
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
}

func TestPQTestCmdOperators(t *testing.T) {
	cfg := testPQConfig{
		Operators: 7, Duration: time.Millisecond,
		Timeout:   time.Minute,
		TestCases: []string{"CeremonySpeed"},
	}

	res, err := runTestPQ(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Len(t, res.Targets["local"], 1)
	require.Contains(t, res.Targets["local"][0].Measurement, "leaves/s with 7 operators")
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

// TestPQTraffic checks the modelled traffic against the figures tlxmss measured or modelled.
func TestPQTraffic(t *testing.T) {
	tests := []struct {
		operators    int
		bytesPerLeaf float64
	}{
		{operators: 3, bytesPerLeaf: 1_128_437},
		{operators: 4, bytesPerLeaf: 1_423_845},
		{operators: 5, bytesPerLeaf: 1_365_913},
	}

	for _, test := range tests {
		require.InEpsilon(t, test.bytesPerLeaf, pqBytesPerLeaf(test.operators), 0.02)
	}
}

func TestPQSim(t *testing.T) {
	// The time of a run does not depend on the size of the cluster.
	for _, n := range []int{2, 4, 7, 10, 31} {
		start := time.Now()

		res, err := runPQSim(t.Context(), n, 10*time.Millisecond)
		require.NoError(t, err)
		require.Less(t, time.Since(start), 10*time.Second)
		require.Positive(t, res.LeavesPerSecond)
		require.False(t, math.IsInf(res.LeavesPerSecond, 0))
		require.Equal(t, n == 3 || n == 4 || n == 5 || n == 7, res.Measured)
	}

	for _, n := range []int{-1, 0, 1, 32} {
		_, err := runPQSim(t.Context(), n, time.Second)
		require.ErrorContains(t, err, "unsupported number of operators")
	}

	_, err := runPQSim(t.Context(), 4, 0)
	require.ErrorContains(t, err, "simulation needs a duration")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = runPQSim(ctx, 4, time.Minute)
	require.ErrorContains(t, err, "simulation interrupted")
}

// TestPQSimSpeed runs the simulation for PQSIM_SECONDS and logs the speed and the rates of the stages, to compare
// with tlxmss and to take the reference rates.
func TestPQSimSpeed(t *testing.T) {
	seconds, err := strconv.Atoi(os.Getenv("PQSIM_SECONDS"))
	if err != nil {
		t.Skip("set PQSIM_SECONDS")
	}

	var rates [pqNumStages]float64

	for _, n := range []int{3, 4, 5, 7} {
		res, err := runPQSim(t.Context(), n, time.Duration(seconds)*time.Second)
		require.NoError(t, err)

		rates = res.Rates

		t.Logf("%d operators leaves/s=%.1f", n, res.LeavesPerSecond)
	}

	t.Logf("rates: %.0f", rates)
}
