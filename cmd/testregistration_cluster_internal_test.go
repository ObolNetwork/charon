// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pq"
)

// writeRegistrationClusterKey writes the lock of a cluster of 4 operators and 3 validators and the private key of its
// first operator, and returns a configuration of the test with them.
func writeRegistrationClusterKey(t *testing.T) testRegistrationClusterConfig {
	t.Helper()

	lock, keys, _ := cluster.NewForT(t, 3, 3, 4, 0, rand.New(rand.NewSource(0)))
	dir := t.TempDir()

	b, err := json.Marshal(lock)
	require.NoError(t, err)

	lockFile := filepath.Join(dir, "cluster-lock.json")
	require.NoError(t, os.WriteFile(lockFile, b, 0o600))

	keyFile := filepath.Join(dir, "charon-enr-private-key")
	require.NoError(t, k1util.Save(keys[0], keyFile))

	return testRegistrationClusterConfig{
		Timeout:                 time.Minute,
		LockFile:                lockFile,
		PrivateKeyFile:          keyFile,
		Leaves:                  registrationClusterLeaves,
		DirectConnectionTimeout: time.Minute,
	}
}

func TestRegistrationClusterTest(t *testing.T) {
	cfg := writeRegistrationClusterKey(t)
	cfg.OutputJSON = filepath.Join(t.TempDir(), "output.json")
	cfg.BatchesInFlight = 8

	var got pq.TestConfig

	run := func(_ context.Context, conf pq.TestConfig) (pq.TestResult, error) {
		got = conf

		return pq.TestResult{
			Operators: len(conf.Definition.Operators),
			Threshold: conf.Definition.Threshold,
			Leaves:    conf.Leaves,
			Duration:  4 * time.Minute,
			Peers: []pq.PeerLink{
				{Name: "odd-land", Latency: 85123456 * time.Nanosecond, HeldBack: 41400 * time.Millisecond},
				{Name: "frantic-pen"},
			},
		}, nil
	}

	var buf bytes.Buffer

	res, err := runTestRegistrationClusterWith(t.Context(), &buf, cfg, run)
	require.NoError(t, err)

	require.Len(t, got.Definition.Operators, 4)
	require.NotNil(t, got.Key)
	require.Equal(t, registrationClusterLeaves, got.Leaves)
	require.Equal(t, 8, got.BatchesInFlight)
	require.Equal(t, time.Minute, got.DirectTimeout)

	require.Equal(t, registrationTestCategory, res.CategoryName)

	results := res.Targets["4 operator ceremony"]
	require.Len(t, results, 1)
	require.Equal(t, "CeremonySpeed", results[0].Name)
	require.Equal(t, testVerdictOk, results[0].Verdict)
	require.Equal(t, "34.1 leaves/s", results[0].Measurement)

	// Each peer has its latency and the time that the frames to it were held back.
	slow := res.Targets["odd-land"]
	require.Len(t, slow, 2)
	require.Equal(t, "Latency", slow[0].Name)
	require.Equal(t, "85.123ms", slow[0].Measurement)
	require.Equal(t, "HeldBack", slow[1].Name)
	require.Equal(t, "41s", slow[1].Measurement)

	// A peer that answered no ping has no latency.
	silent := res.Targets["frantic-pen"]
	require.Equal(t, testVerdictFail, silent[0].Verdict)
	require.Equal(t, "0s", silent[1].Measurement)

	// 8192 leaves in 4 minutes are 34.1 leaves/s, so the 3 keys of 312,336 leaves take 7h 38m.
	require.Contains(t, buf.String(), "The cluster created 8192 leaves in 4m0s, at 34.1 leaves/s.\n")
	require.Contains(t, buf.String(), "3 validator keys take about 7h 38m at this speed.\n")

	b, err := os.ReadFile(cfg.OutputJSON)
	require.NoError(t, err)

	var file allCategoriesResult
	require.NoError(t, json.Unmarshal(b, &file))
	require.Len(t, file.Registration.Targets["4 operator ceremony"], 1)
}

func TestRegistrationClusterTestFailed(t *testing.T) {
	cfg := writeRegistrationClusterKey(t)

	run := func(context.Context, pq.TestConfig) (pq.TestResult, error) {
		return pq.TestResult{}, errors.New("peer disconnected from the key ceremony")
	}

	var buf bytes.Buffer

	res, err := runTestRegistrationClusterWith(t.Context(), &buf, cfg, run)
	require.NoError(t, err)

	results := res.Targets["4 operator ceremony"]
	require.Len(t, results, 1)
	require.Equal(t, testVerdictFail, results[0].Verdict)
	require.ErrorContains(t, results[0].Error, "peer disconnected")

	require.NotContains(t, buf.String(), "The cluster created")
}

func TestRegistrationClusterTestErrors(t *testing.T) {
	run := func(context.Context, pq.TestConfig) (pq.TestResult, error) {
		return pq.TestResult{}, errors.New("must not run")
	}

	tests := []struct {
		name   string
		modify func(*testRegistrationClusterConfig)
		err    string
	}{
		{"publish", func(c *testRegistrationClusterConfig) { c.Publish = true }, "not supported yet"},
		{"batches", func(c *testRegistrationClusterConfig) { c.BatchesInFlight = -1 }, "must not be negative"},
		{"leaves", func(c *testRegistrationClusterConfig) { c.Leaves = 0 }, "the leaves must be positive"},
		{"lock", func(c *testRegistrationClusterConfig) { c.LockFile += ".missing" }, "read lock file"},
		{"key", func(c *testRegistrationClusterConfig) { c.PrivateKeyFile += ".missing" }, "load private key"},
		{"test case", func(c *testRegistrationClusterConfig) { c.TestCases = []string{"Unknown"} }, "test case not supported"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := writeRegistrationClusterKey(t)
			test.modify(&cfg)

			_, err := runTestRegistrationClusterWith(t.Context(), io.Discard, cfg, run)
			require.ErrorContains(t, err, test.err)
		})
	}
}

func TestRegistrationClusterTestCmdFlags(t *testing.T) {
	var got testRegistrationClusterConfig

	run := func(args ...string) error {
		cmd := newTestRegistrationClusterCmd(func(_ context.Context, _ io.Writer, cfg testRegistrationClusterConfig) (testCategoryResult, error) {
			got = cfg

			return testCategoryResult{}, nil
		})
		cmd.SetArgs(args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)

		return cmd.Execute()
	}

	require.NoError(t, run())
	require.Equal(t, registrationClusterLeaves, got.Leaves)
	require.Equal(t, 3*time.Minute, got.DirectConnectionTimeout)
	require.Equal(t, 24*time.Hour, got.Timeout)
	require.Equal(t, defaultDKGRelays, got.P2P.Relays)
	require.Equal(t, ".charon/cluster-lock.json", got.LockFile)

	require.NoError(t, run("--leaves=1024", "--definition-file=def.json", "--timeout=2h"))
	require.Equal(t, 1024, got.Leaves)
	require.Equal(t, 2*time.Hour, got.Timeout)
	require.ErrorContains(t, run("--definition-file=def.json", "--lock-file=cluster-lock.json"), "none of the others can be")
	require.ErrorContains(t, run("--quiet"), "on --quiet, an --output-json is required")
}
