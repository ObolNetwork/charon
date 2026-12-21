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
	require.Regexp(t, `^\d+\.\d leaves/s at 3-of-4$`, speed.Measurement)
	require.Equal(t, "CeremonyUpload", upload.Name)
	require.Regexp(t, `^\d+ Mb/s needed$`, upload.Measurement)

	b, err := os.ReadFile(outputJSON)
	require.NoError(t, err)

	var file allCategoriesResult
	require.NoError(t, json.Unmarshal(b, &file))
	require.Equal(t, res.Targets, file.PQ.Targets)
}

func TestPQTestCmdUnsupportedThreshold(t *testing.T) {
	cfg := testPQConfig{
		LockFile: writePQLock(t, 5, 7), Duration: time.Millisecond,
		Timeout:   time.Minute,
		TestCases: []string{"CeremonySpeed"},
	}

	res, err := runTestPQ(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Len(t, res.Targets["local"], 1)
	require.Contains(t, res.Targets["local"][0].Measurement, "leaves/s at 4-of-7")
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

// TestPQOtherSuitesJSON checks that the pq category does not change the result file of the other suites.
func TestPQOtherSuitesJSON(t *testing.T) {
	b, err := json.Marshal(allCategoriesResult{})
	require.NoError(t, err)
	require.NotContains(t, string(b), `"pq"`)
}

func TestNearestPQShape(t *testing.T) {
	tests := []struct {
		n, threshold, want int
	}{
		{n: 2, threshold: 2, want: 2},
		{n: 3, threshold: 2, want: 2},
		{n: 4, threshold: 3, want: 3},
		{n: 4, threshold: 1, want: 2},
		{n: 5, threshold: 4, want: 3},
		{n: 7, threshold: 5, want: 4},
		{n: 10, threshold: 7, want: 6},
		{n: 10, threshold: 5, want: 5},
	}

	for _, test := range tests {
		s, ok := nearestPQShape(test.n, test.threshold)
		require.True(t, ok)
		require.Equal(t, pqShape{n: test.n, t: test.want}, s)
	}

	_, ok := nearestPQShape(1, 1)
	require.False(t, ok)
}

// TestPQTraffic checks the modelled traffic against the figures tlxmss measured or modelled.
func TestPQTraffic(t *testing.T) {
	tests := []struct {
		shape        pqShape
		bytesPerLeaf float64
	}{
		{shape: pqShape{n: 3, t: 2}, bytesPerLeaf: 1_128_437},
		{shape: pqShape{n: 4, t: 3}, bytesPerLeaf: 1_423_845},
		{shape: pqShape{n: 5, t: 3}, bytesPerLeaf: 1_365_913},
	}

	for _, test := range tests {
		require.InEpsilon(t, test.bytesPerLeaf, test.shape.bytesPerLeaf(), 0.02)
	}
}

func TestPQSim(t *testing.T) {
	// The time of a run does not depend on the size of the cluster.
	for _, s := range []pqShape{{n: 4, t: 3}, {n: 7, t: 4}, {n: 10, t: 6}, {n: 31, t: 16}, {n: 255, t: 128}} {
		start := time.Now()

		res, err := runPQSim(t.Context(), s, 10*time.Millisecond)
		require.NoError(t, err)
		require.Less(t, time.Since(start), 10*time.Second)
		require.Positive(t, res.LeavesPerSecond)
		require.False(t, math.IsInf(res.LeavesPerSecond, 0))
		require.Equal(t, s.n <= 5 || s.n == 7, res.Measured)
	}

	for _, s := range []pqShape{{n: 1, t: 1}, {n: 7, t: 5}, {n: 6, t: 5}, {n: 4, t: 5}} {
		_, err := runPQSim(t.Context(), s, time.Second)
		require.ErrorContains(t, err, "unsupported cluster shape")
	}

	_, err := runPQSim(t.Context(), pqShape{n: 4, t: 3}, 0)
	require.ErrorContains(t, err, "simulation needs a duration")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = runPQSim(ctx, pqShape{n: 4, t: 3}, time.Minute)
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

	for _, s := range []pqShape{{n: 3, t: 2}, {n: 4, t: 3}, {n: 5, t: 3}, {n: 7, t: 4}} {
		res, err := runPQSim(t.Context(), s, time.Duration(seconds)*time.Second)
		require.NoError(t, err)

		rates = res.Rates

		t.Logf("%d-of-%d leaves/s=%.1f", s.t, s.n, res.LeavesPerSecond)
	}

	t.Logf("rates: %.0f", rates)
}
