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

// writePQCluster writes the lock and the definition of a cluster of the operators, and returns their paths.
func writePQCluster(t *testing.T, operators int) (string, string) {
	t.Helper()

	lock, _, _ := cluster.NewForT(t, 1, operators, operators, 0, rand.New(rand.NewSource(0)))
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

	measured, err := measurePQCeremony(4, time.Millisecond)
	require.NoError(t, err)
	require.Positive(t, measured.LeavesPerSecond)
	require.Positive(t, measured.BytesPerLeaf)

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

func TestLoadPQOperators(t *testing.T) {
	lockFile, definitionFile := writePQCluster(t, 5)

	operators, err := loadPQOperators(t.Context(), testPQConfig{LockFile: lockFile})
	require.NoError(t, err)
	require.Equal(t, 5, operators)

	operators, err = loadPQOperators(t.Context(), testPQConfig{DefinitionFile: definitionFile})
	require.NoError(t, err)
	require.Equal(t, 5, operators)

	operators, err = loadPQOperators(t.Context(), testPQConfig{Operators: 7})
	require.NoError(t, err)
	require.Equal(t, 7, operators)

	_, err = loadPQOperators(t.Context(), testPQConfig{DefinitionFile: filepath.Join(t.TempDir(), "missing.json")})
	require.ErrorContains(t, err, "read definition file")

	_, err = loadPQOperators(t.Context(), testPQConfig{LockFile: definitionFile + ".missing"})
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
	speed := pqSpeed{LeavesPerSecond: 231.04, BytesPerLeaf: 1_408_986}

	res := pqCeremonySpeedTest(4, speed)
	require.Equal(t, testResult{Name: "CeremonySpeed", Verdict: testVerdictOk, Measurement: "231.0 leaves/s with 4 operators"}, res)

	res = pqCeremonyUploadTest(4, speed)
	require.Equal(t, testResult{Name: "CeremonyUpload", Verdict: testVerdictOk, Measurement: "2604 Mb/s needed"}, res)
}

// TestPQResultFile checks the result file of the pq category, and that the category does not change the file of the
// other suites.
func TestPQResultFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output.json")
	res := testCategoryResult{
		CategoryName: pqTestCategory,
		Targets:      map[string][]testResult{"local": {pqCeremonySpeedTest(4, pqSpeed{LeavesPerSecond: 1})}},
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
