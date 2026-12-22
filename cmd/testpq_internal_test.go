// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
)

// writePQCluster writes the lock and the definition of a cluster of the operators and 3 validators, and returns their
// paths.
func writePQCluster(t *testing.T, operators int) (string, string) {
	t.Helper()

	lock, _, _ := cluster.NewForT(t, 3, operators, operators, 0, rand.New(rand.NewSource(0)))
	dir := t.TempDir()

	write := func(name string, v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)

		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, b, 0o600))

		return path
	}

	return write("cluster-lock.json", lock), write("cluster-definition.json", lock.Definition)
}

// TestPQTestCmd runs the test against the tlxmss library.
func TestPQTestCmd(t *testing.T) {
	if !pqSupported {
		t.Skip("needs the pq build tag and the tlxmss library")
	}

	lockFile, _ := writePQCluster(t, 4)
	outputJSON := filepath.Join(t.TempDir(), "output.json")
	cfg := testPQConfig{
		LockFile: lockFile,
		Duration: time.Millisecond,
		// The internet tests need the network.
		TestCases: []string{"CeremonySpeed"},

		Timeout:    time.Minute,
		OutputJSON: outputJSON,
		Quiet:      true,
	}

	res, err := runTestPQ(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Equal(t, pqTestCategory, res.CategoryName)
	require.Empty(t, res.Score)
	require.Len(t, res.Targets["4 operator ceremony"], 1)

	speed := res.Targets["4 operator ceremony"][0]
	require.Equal(t, "CeremonySpeed", speed.Name)
	require.Equal(t, testVerdictOk, speed.Verdict)
	require.Regexp(t, `^\d+\.\d leaves/s$`, speed.Measurement)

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
	require.Len(t, res.Targets["7 operator ceremony"], 1)
	require.Contains(t, res.Targets["7 operator ceremony"][0].Measurement, "leaves/s")

	measured, err := measurePQCeremony(4, time.Millisecond)
	require.NoError(t, err)
	require.Positive(t, measured.LeavesPerSecond)
	require.Positive(t, measured.BytesPerLeaf)
	require.Positive(t, measured.LeavesPerBatch)
	require.Positive(t, measured.RoundsPerBatch)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = runPQCeremony(ctx, 4, time.Millisecond)
	require.ErrorContains(t, err, "key ceremony test interrupted")
}

func TestPQTestCmdErrors(t *testing.T) {
	valid := testPQConfig{
		Operators: 4, Duration: time.Millisecond,
		Timeout: time.Minute,
	}

	if !pqSupported {
		_, err := runTestPQ(t.Context(), io.Discard, valid)
		require.ErrorContains(t, err, "built without post-quantum support")

		return
	}

	tests := []struct {
		name   string
		change func(*testPQConfig)
		err    string
	}{
		{"publish", func(c *testPQConfig) { c.Publish = true }, "not supported yet"},
		{"zero duration", func(c *testPQConfig) { c.Duration = 0 }, "the duration must be positive"},
		{"negative duration", func(c *testPQConfig) { c.Duration = -time.Second }, "the duration must be positive"},
		{"duration of the timeout", func(c *testPQConfig) { c.Duration = c.Timeout }, "shorter than the timeout"},
		{"negative batches", func(c *testPQConfig) { c.BatchesInFlight = -1 }, "batches in flight must not be negative"},
		{"one operator", func(c *testPQConfig) { c.Operators = 1 }, "unsupported number of operators"},
		{"negative operators", func(c *testPQConfig) { c.Operators = -1 }, "unsupported number of operators"},
		{"many operators", func(c *testPQConfig) { c.Operators = 11 }, "unsupported number of operators"},
		{"unknown test case", func(c *testPQConfig) { c.TestCases = []string{"Unknown"} }, "test case not supported"},
		{"missing lock", func(c *testPQConfig) { c.Operators, c.LockFile = 0, "missing.json" }, "read lock file"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := valid
			test.change(&cfg)

			_, err := runTestPQ(t.Context(), io.Discard, cfg)
			require.ErrorContains(t, err, test.err)
		})
	}
}

func TestLoadPQCluster(t *testing.T) {
	lockFile, definitionFile := writePQCluster(t, 5)

	operators, validators, err := loadPQCluster(t.Context(), testPQConfig{LockFile: lockFile})
	require.NoError(t, err)
	require.Equal(t, 5, operators)
	require.Equal(t, 3, validators)

	operators, validators, err = loadPQCluster(t.Context(), testPQConfig{DefinitionFile: definitionFile})
	require.NoError(t, err)
	require.Equal(t, 5, operators)
	require.Equal(t, 3, validators)

	operators, validators, err = loadPQCluster(t.Context(), testPQConfig{Operators: 7})
	require.NoError(t, err)
	require.Equal(t, 7, operators)
	require.Equal(t, 1, validators)

	_, _, err = loadPQCluster(t.Context(), testPQConfig{DefinitionFile: filepath.Join(t.TempDir(), "missing.json")})
	require.ErrorContains(t, err, "read definition file")

	_, _, err = loadPQCluster(t.Context(), testPQConfig{LockFile: definitionFile + ".missing"})
	require.ErrorContains(t, err, "read lock file")
}

func TestPQTestCmdFlags(t *testing.T) {
	run := func(args ...string) error {
		cmd := newTestPQCmd(func(context.Context, io.Writer, testPQConfig) (testCategoryResult, error) {
			return testCategoryResult{}, nil
		})
		cmd.SetArgs(args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)

		return cmd.Execute()
	}

	require.NoError(t, run("--operators=4"))
	require.NoError(t, run())
	require.ErrorContains(t, run("--operators=4", "--lock-file=cluster-lock.json"), "none of the others can be")
	require.ErrorContains(t, run("--operators=4", "--definition-file=def.json"), "none of the others can be")
	require.ErrorContains(t, run("--operators=0"), "unsupported number of operators")
}

func TestPQResults(t *testing.T) {
	speed := pqSpeed{LeavesPerSecond: 231.04, BytesPerLeaf: 1_408_986, LeavesPerBatch: 384.0 / 241, RoundsPerBatch: 198}

	res, leaves := pqCeremonySpeedTest(t.Context(), nil, speed)
	require.Equal(t, testResult{Name: "CeremonySpeed", Verdict: testVerdictOk, Measurement: "231.0 leaves/s"}, res)
	require.InDelta(t, 231.04, leaves, 0.001)
	require.Equal(t, "4 operator ceremony", pqTarget(4))

	// 100 Mb/s are 12.5 MB/s, of 1.41 MB for each leaf.
	res, leaves = pqBandwidthResult(testResult{Name: "InternetUploadSpeed"}, 100, speed)
	require.Equal(t, testResult{Name: "InternetUploadSpeed", Verdict: testVerdictOk, Measurement: "100.00 Mb/s, 8.9 leaves/s"}, res)
	require.InDelta(t, 8.87, leaves, 0.01)

	// A batch of 198 rounds takes 1.98s at 10ms for each message, and 16 batches in flight have 25.5 leaves.
	require.InDelta(t, 12.88, pqLatencySpeed(20*time.Millisecond, 16, speed), 0.01)
	require.Equal(t, "12.9 leaves/s", pqLeavesPerSecond(12.88))
	require.Equal(t, 32, pqBatchesInFlight(32))
	require.Equal(t, 2*runtime.NumCPU(), pqBatchesInFlight(0))

	// 312,336 leaves at 34.9 leaves/s take 8,949 seconds.
	require.Equal(t, 312_336, pqKeyLeaves)
	require.Equal(t, "The bottleneck is the internet latency, at 34.9 leaves/s.\n"+
		"A validator key for 3 years of signing has about 312336 leaves. 1 validator key takes about 2h 29m at this speed.\n\n",
		pqSummary("internet latency", 34.9, 1))
	require.Contains(t, pqSummary("CPU", 34.9, 100), "leaves. 100 validator keys take about 10d 8h at this speed.")
	require.Equal(t, "45m", pqTimeString(45*time.Minute+10*time.Second))
	require.Equal(t, "3d 14h", pqTimeString(86*time.Hour+20*time.Minute))
}

// TestPQResultFile checks the result file of the pq category, and that the category does not change the file of the
// other suites.
func TestPQResultFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output.json")
	speed, _ := pqCeremonySpeedTest(t.Context(), nil, pqSpeed{LeavesPerSecond: 1})
	res := testCategoryResult{
		CategoryName: pqTestCategory,
		Targets:      map[string][]testResult{pqTarget(4): {speed}},
	}
	require.NoError(t, writeResultToFile(res, path))

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	var file allCategoriesResult
	require.NoError(t, json.Unmarshal(b, &file))
	require.Equal(t, res.Targets, file.PQ.Targets)

	b, err = json.Marshal(allCategoriesResult{})
	require.NoError(t, err)
	require.NotContains(t, string(b), `"pq"`)
}
