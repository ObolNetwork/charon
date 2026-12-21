// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
)

const pqTestCategory = "pq"

type testPQConfig struct {
	testConfig

	LockFile       string
	DefinitionFile string
	Duration       time.Duration
}

func newTestPQCmd(runFunc func(context.Context, io.Writer, testPQConfig) (testCategoryResult, error)) *cobra.Command {
	var config testPQConfig

	cmd := &cobra.Command{
		Use:   pqTestCategory,
		Short: "Run post-quantum key ceremony tests",
		Long:  `Run post-quantum key ceremony tests. Estimate how fast this machine creates the leaves of a threshold leanXMSS key as one operator of the cluster. Experimental: the ceremony is simulated, no key is created and the results cannot be published yet.`,
		Args:  cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			return mustOutputToFileOnQuiet(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := runFunc(cmd.Context(), cmd.OutOrStdout(), config)
			return err
		},
	}

	bindTestFlags(cmd, &config.testConfig)
	cmd.Flags().StringVar(&config.LockFile, "lock-file", ".charon/cluster-lock.json", "The path to the cluster lock file defining the distributed validator cluster.")
	cmd.Flags().StringVar(&config.DefinitionFile, "definition-file", "", "The path to the cluster definition file or an HTTP URL. Takes precedence over the lock file.")
	cmd.Flags().DurationVar(&config.Duration, "duration", 2*time.Minute, "Time to run the simulated key ceremony for.")

	return cmd
}

func supportedPQTestCases() map[testCaseName]func(pqShape, pqSimResult) testResult {
	return map[testCaseName]func(pqShape, pqSimResult) testResult{
		{name: "CeremonySpeed", order: 1}:  pqCeremonySpeedTest,
		{name: "CeremonyUpload", order: 2}: pqCeremonyUploadTest,
	}
}

func runTestPQ(ctx context.Context, w io.Writer, cfg testPQConfig) (res testCategoryResult, err error) {
	log.Info(ctx, "Starting post-quantum key ceremony test")

	if cfg.Publish {
		return res, errors.New("publishing the post-quantum test results is not supported yet")
	}

	if cfg.Duration > cfg.Timeout {
		return res, errors.New("the duration is longer than the timeout",
			z.Any("duration", cfg.Duration), z.Any("timeout", cfg.Timeout))
	}

	shape, err := loadPQShape(ctx, cfg)
	if err != nil {
		return res, err
	}

	testCases := supportedPQTestCases()

	queuedTests := filterTests(slices.Collect(maps.Keys(testCases)), cfg.testConfig)
	if len(queuedTests) == 0 {
		return res, errors.New("test case not supported")
	}

	sortTests(queuedTests)

	timeoutCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	startTime := time.Now()

	log.Info(ctx, "Simulating the key ceremony...",
		z.Int("operators", shape.n), z.Int("threshold", shape.t), z.Any("duration", cfg.Duration))

	sim, err := runPQSim(timeoutCtx, shape, cfg.Duration)

	var results []testResult

	for _, t := range queuedTests {
		if err != nil {
			results = append(results, failedTestResult(testResult{Name: t.name}, err))
			continue
		}

		results = append(results, testCases[t](shape, sim))
	}

	// No score: the speeds of a good, an average and a poor verdict are not decided yet.
	res = testCategoryResult{
		CategoryName:  pqTestCategory,
		Targets:       map[string][]testResult{"local": results},
		ExecutionTime: Duration{time.Since(startTime)},
	}

	if !cfg.Quiet {
		err = writeResultToWriter(res, w)
		if err != nil {
			return res, err
		}
	}

	if cfg.OutputJSON != "" {
		err = writeResultToFile(res, cfg.OutputJSON)
		if err != nil {
			return res, err
		}
	}

	return res, nil
}

// loadPQShape returns the shape of the cluster of the definition or lock file, with the nearest threshold the
// key ceremony supports.
func loadPQShape(ctx context.Context, cfg testPQConfig) (pqShape, error) {
	var def cluster.Definition

	if cfg.DefinitionFile != "" {
		var err error

		def, err = loadDefinition(ctx, cfg.DefinitionFile, "")
		if err != nil {
			return pqShape{}, errors.Wrap(err, "read definition file", z.Str("path", cfg.DefinitionFile))
		}
	} else {
		f, err := os.ReadFile(cfg.LockFile)
		if err != nil {
			return pqShape{}, errors.Wrap(err, "read lock file", z.Str("path", cfg.LockFile))
		}

		var lock cluster.Lock

		err = json.Unmarshal(f, &lock)
		if err != nil {
			return pqShape{}, errors.Wrap(err, "unmarshal lock json", z.Str("path", cfg.LockFile))
		}

		def = lock.Definition
	}

	shape, ok := nearestPQShape(len(def.Operators), def.Threshold)
	if !ok {
		return pqShape{}, errors.New("the key ceremony supports no threshold for the cluster", z.Int("operators", len(def.Operators)))
	}

	if shape.t != def.Threshold {
		log.Warn(ctx, "The key ceremony does not support the cluster threshold, testing the nearest supported one", nil,
			z.Int("cluster_threshold", def.Threshold), z.Int("tested_threshold", shape.t), z.Int("operators", shape.n))
	}

	return shape, nil
}

// nearestPQShape returns the supported shape of n operators whose threshold is nearest to the threshold, and false if
// there is none.
func nearestPQShape(n, threshold int) (pqShape, bool) {
	var (
		best  pqShape
		found bool
	)

	for t := 1; t <= n; t++ {
		s := pqShape{n: n, t: t}
		if s.validate() != nil {
			continue
		}

		// The supported thresholds are consecutive, so the nearest is the last one not above the threshold, or the
		// first one at all.
		if !found || t <= threshold {
			best, found = s, true
		}
	}

	return best, found
}

// pqCeremonySpeedTest reports the leaves this machine creates per second as one operator of the cluster.
func pqCeremonySpeedTest(shape pqShape, sim pqSimResult) testResult {
	measurement := strconv.FormatFloat(sim.LeavesPerSecond, 'f', 1, 64) + " leaves/s at " +
		strconv.Itoa(shape.t) + "-of-" + strconv.Itoa(shape.n)
	if !sim.Measured {
		measurement += " (extrapolated)"
	}

	return testResult{Name: "CeremonySpeed", Verdict: testVerdictOk, Measurement: measurement}
}

// pqCeremonyUploadTest reports the upload speed the operator needs to sustain the speed of pqCeremonySpeedTest.
func pqCeremonyUploadTest(_ pqShape, sim pqSimResult) testResult {
	mbps := sim.LeavesPerSecond * sim.BytesPerLeaf * 8 / 1e6

	return testResult{
		Name:        "CeremonyUpload",
		Verdict:     testVerdictOk,
		Measurement: strconv.FormatFloat(mbps, 'f', 0, 64) + " Mb/s needed",
	}
}
