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

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pq"
)

// writeRegistrationCluster writes the lock and the definition of a cluster of the operators and 3 validators, and returns their
// paths.
func writeRegistrationCluster(t *testing.T, operators int) (string, string) {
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

// TestRegistrationTestCmd runs the test against the tlxmss library.
func TestRegistrationTestCmd(t *testing.T) {
	if !pq.Supported {
		t.Skip("needs the pq build tag and the tlxmss library")
	}

	lockFile, _ := writeRegistrationCluster(t, 4)
	outputJSON := filepath.Join(t.TempDir(), "output.json")
	cfg := testRegistrationConfig{
		Groups:   []string{registrationGroupKeygen},
		LockFile: lockFile,
		Duration: time.Millisecond,
		// The key that the key time is for.
		BenchLayout: "orbit-v0", BenchRole: "core", LifetimeEpochs: 246544,
		// The internet tests need the network.
		TestCases: []string{"CeremonySpeed"},

		Timeout:    time.Minute,
		OutputJSON: outputJSON,
		Quiet:      true,
	}

	res, err := runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Equal(t, registrationCategory, res.CategoryName)
	require.Empty(t, res.Score)
	require.Len(t, res.Targets["4 operator ceremony"], 2)

	speed := res.Targets["4 operator ceremony"][0]
	require.Equal(t, "CeremonySpeed", speed.Name)
	require.Equal(t, testVerdictOk, speed.Verdict)
	require.Regexp(t, `^\d+\.\d leaves/s$`, speed.Measurement)

	keyTime := res.Targets["4 operator ceremony"][1]
	require.Equal(t, registrationKeyTime, keyTime.Name)
	require.Contains(t, keyTime.Measurement, "a key (orbit-v0 core, 3 years of signing, 312096 leaves), the CPU is the bottleneck")

	b, err := os.ReadFile(outputJSON)
	require.NoError(t, err)

	var file allCategoriesResult
	require.NoError(t, json.Unmarshal(b, &file))
	require.Equal(t, res.Targets, file.Registration.Targets)

	cfg = testRegistrationConfig{
		Groups:    []string{registrationGroupKeygen},
		Operators: 7, Duration: time.Millisecond, TestCases: []string{"CeremonySpeed"},
		Timeout:     time.Minute,
		BenchLayout: "gasper-v0", LifetimeEpochs: 12600,
	}

	res, err = runTestRegistration(t.Context(), io.Discard, cfg)
	require.NoError(t, err)
	require.Len(t, res.Targets["7 operator ceremony"], 2)
	require.Contains(t, res.Targets["7 operator ceremony"][0].Measurement, "leaves/s")

	measured, err := pq.DryRun(4, 0, time.Millisecond)
	require.NoError(t, err)
	require.Positive(t, measured.LeavesPerSecond)
	require.Positive(t, measured.BytesPerLeaf)
	require.Positive(t, measured.LeavesPerBatch)
	require.Positive(t, measured.RoundsPerBatch)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = runRegistrationCeremony(ctx, 4, time.Millisecond)
	require.ErrorContains(t, err, "key ceremony test interrupted")
}

func TestRegistrationTestCmdErrors(t *testing.T) {
	valid := testRegistrationConfig{
		Groups:    []string{registrationGroupKeygen},
		Operators: 4, Duration: time.Millisecond,
		Timeout:     time.Minute,
		BenchLayout: "orbit-v0", BenchRole: "core", LifetimeEpochs: 246544,
	}

	if !pq.Supported {
		_, err := runTestRegistration(t.Context(), io.Discard, valid)
		require.ErrorContains(t, err, "built without post-quantum support")

		return
	}

	tests := []struct {
		name   string
		change func(*testRegistrationConfig)
		err    string
	}{
		{"zero duration", func(c *testRegistrationConfig) { c.Duration = 0 }, "the duration must be positive"},
		{"negative duration", func(c *testRegistrationConfig) { c.Duration = -time.Second }, "the duration must be positive"},
		{"duration of the timeout", func(c *testRegistrationConfig) { c.Duration = c.Timeout }, "shorter than the timeout"},
		{"negative batches", func(c *testRegistrationConfig) { c.BatchesInFlight = -1 }, "batches in flight must not be negative"},
		{"one operator", func(c *testRegistrationConfig) { c.Operators = 1 }, "unsupported number of operators"},
		{"negative operators", func(c *testRegistrationConfig) { c.Operators = -1 }, "unsupported number of operators"},
		{"many operators", func(c *testRegistrationConfig) { c.Operators = 11 }, "unsupported number of operators"},
		{"unknown test case", func(c *testRegistrationConfig) { c.TestCases = []string{"Unknown"} }, "test case not supported"},
		{"missing lock", func(c *testRegistrationConfig) { c.Operators, c.LockFile = 0, "missing.json" }, "read lock file"},
		{"unknown layout", func(c *testRegistrationConfig) { c.BenchLayout = "dv-v1" }, "unknown leaf layout"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := valid
			test.change(&cfg)

			_, err := runTestRegistration(t.Context(), io.Discard, cfg)
			require.ErrorContains(t, err, test.err)
		})
	}
}

func TestLoadRegistrationCluster(t *testing.T) {
	lockFile, definitionFile := writeRegistrationCluster(t, 5)

	operators, validators, err := loadRegistrationCluster(t.Context(), testRegistrationConfig{LockFile: lockFile})
	require.NoError(t, err)
	require.Equal(t, 5, operators)
	require.Equal(t, 3, validators)

	operators, validators, err = loadRegistrationCluster(t.Context(), testRegistrationConfig{DefinitionFile: definitionFile})
	require.NoError(t, err)
	require.Equal(t, 5, operators)
	require.Equal(t, 3, validators)

	operators, validators, err = loadRegistrationCluster(t.Context(), testRegistrationConfig{Operators: 7})
	require.NoError(t, err)
	require.Equal(t, 7, operators)
	require.Equal(t, 1, validators)

	_, _, err = loadRegistrationCluster(t.Context(), testRegistrationConfig{DefinitionFile: filepath.Join(t.TempDir(), "missing.json")})
	require.ErrorContains(t, err, "read definition file")

	_, _, err = loadRegistrationCluster(t.Context(), testRegistrationConfig{LockFile: definitionFile + ".missing"})
	require.ErrorContains(t, err, "read lock file")
}

func TestRegistrationTestCmdFlags(t *testing.T) {
	run := func(args ...string) error {
		cmd := newTestRegistrationCmd(func(context.Context, io.Writer, testRegistrationConfig) (testCategoryResult, error) {
			return testCategoryResult{}, nil
		})
		cmd.SetArgs(args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)

		return cmd.Execute()
	}

	require.NoError(t, run("--groups=keygen", "--operators=4"))
	require.NoError(t, run())
	// The lock also names the validators of the registration group, so it goes with --operators.
	require.NoError(t, run("--groups=keygen,registration", "--operators=4", "--lock-file=cluster-lock.json"))
	require.ErrorContains(t, run("--operators=4", "--definition-file=def.json"), "none of the others can be")
	require.ErrorContains(t, run("--operators=0"), "unsupported number of operators")
}

func TestRegistrationResults(t *testing.T) {
	speed := registrationSpeed{LeavesPerSecond: 231.04, BytesPerLeaf: 1_408_986, LeavesPerBatch: 384.0 / 241, RoundsPerBatch: 198}

	res, leaves := registrationCeremonySpeedTest(t.Context(), nil, speed)
	require.Equal(t, testResult{Name: "CeremonySpeed", Verdict: testVerdictOk, Measurement: "231.0 leaves/s"}, res)
	require.InDelta(t, 231.04, leaves, 0.001)
	require.Equal(t, "4 operator ceremony", registrationTarget(4))

	// 100 Mb/s are 12.5 MB/s, of 1.41 MB for each leaf.
	res, leaves = registrationBandwidthResult(testResult{Name: "InternetUploadSpeed"}, 100, speed)
	require.Equal(t, testResult{Name: "InternetUploadSpeed", Verdict: testVerdictOk, Measurement: "100.00 Mb/s, 8.9 leaves/s"}, res)
	require.InDelta(t, 8.87, leaves, 0.01)

	// A batch of 198 rounds takes 1.98s at 10ms for each message, and 16 batches in flight have 25.5 leaves.
	require.InDelta(t, 12.88, registrationLatencySpeed(20*time.Millisecond, 16, speed), 0.01)
	require.Equal(t, "12.9 leaves/s", registrationLeavesPerSecond(12.88))
	require.Equal(t, 32, registrationBatchesInFlight(32))
	require.Equal(t, 2*runtime.NumCPU(), registrationBatchesInFlight(0))

	// 312,336 leaves (gasper-v0, 3 years) at 34.9 leaves/s take 8,949 seconds.
	require.Equal(t, "The bottleneck is the internet latency, at 34.9 leaves/s.\n"+
		"A validator key (gasper-v0, 3 years of signing) has 312336 leaves. 1 validator key takes about 2h 29m at this speed.\n\n",
		registrationSummary("internet latency", 34.9, 1, 312_336, "gasper-v0, 3 years of signing"))
	require.Contains(t, registrationSummary("CPU", 34.9, 100, 312_336, "gasper-v0, 3 years of signing"), "leaves. 100 validator keys take about 10d 8h at this speed.")
	require.Equal(t, "orbit-v0 core, 3 years of signing", registrationKeyName(&testRegistrationConfig{BenchLayout: "orbit-v0", BenchRole: "core", LifetimeEpochs: 246544}))
	require.Equal(t, "gasper-v0, 12600 epochs", registrationKeyName(&testRegistrationConfig{BenchLayout: "gasper-v0", BenchRole: "core", LifetimeEpochs: 12600}))
	require.Equal(t, "45m", registrationTimeString(45*time.Minute+10*time.Second))
	require.Equal(t, "3d 14h", registrationTimeString(86*time.Hour+20*time.Minute))
}

// TestRegistrationResultFile checks the result file of the registration category, and that the category does not change the file of the
// other suites.
func TestRegistrationResultFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output.json")
	speed, _ := registrationCeremonySpeedTest(t.Context(), nil, registrationSpeed{LeavesPerSecond: 1})
	res := testCategoryResult{
		CategoryName: registrationCategory,
		Targets:      map[string][]testResult{registrationTarget(4): {speed}},
	}
	require.NoError(t, writeResultToFile(res, path))

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	var file allCategoriesResult
	require.NoError(t, json.Unmarshal(b, &file))
	require.Equal(t, res.Targets, file.Registration.Targets)

	b, err = json.Marshal(allCategoriesResult{})
	require.NoError(t, err)
	require.NotContains(t, string(b), `"pq_registration"`)
}

// TestRegistrationKeygenCLI runs the keygen group through the command: one JSON object and the exit codes of a build
// without PQ support, --publish refused, and the exit code of a failed keygen test.
func TestRegistrationKeygenCLI(t *testing.T) {
	stdout, code, err := runCLI(t, "alpha", "test", "registration", "--groups", "keygen", "--operators", "4", "--publish", "--json")
	require.ErrorContains(t, err, "publishing the keygen results is not supported yet")
	require.Equal(t, exitUsage, code)
	require.Equal(t, exitUsage, decodeCLIResult(t, stdout).ExitCode)

	_, code, err = runCLI(t, "alpha", "test", "registration", "--groups", "bench", "--json")
	require.ErrorContains(t, err, "unknown --groups")
	require.Equal(t, exitUsage, code)

	if !pq.Supported {
		stdout, code, err = runCLI(t, "alpha", "test", "registration", "--groups", "keygen", "--operators", "4", "--json")
		require.ErrorContains(t, err, "built without post-quantum support")
		require.Equal(t, exitUsage, code)

		res := decodeCLIResult(t, stdout)
		require.Equal(t, exitUsage, res.ExitCode)
		require.NotNil(t, res.Error)
	}

	// A failed keygen test fails the keygen entry, which exits 3 as a failed request check does.
	res := newCLIResult("charon alpha test registration")
	target := registrationTarget(4)
	addRegistrationEntries(res, nil, map[string][]testResult{
		target: {failedTestResult(testResult{Name: "InternetLatency"}, errors.New("no server"))},
	}, target)
	require.Len(t, res.Entries, 1)
	require.Equal(t, registrationGroupKeygen, res.Entries[0].MessageType)
	require.Equal(t, 1, res.failedEntries())
	require.Equal(t, exitPartial, ExitCode(partialErr(res.failedEntries(), len(res.Entries))))
}
