// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"io"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/p2p"
)

const (
	// registrationClusterCmd is the subcommand of the test that all operators of a cluster run together.
	registrationClusterCmd = "cluster"
	// registrationClusterLeaves is the default number of leaves of the key of the test ceremony.
	registrationClusterLeaves = 8192
	// registrationClusterTimeout is the default timeout of the test: the wait for the other operators and the ceremony,
	// which takes hours in a large cluster.
	registrationClusterTimeout = 24 * time.Hour
)

type testRegistrationClusterConfig struct {
	testConfig

	P2P            p2p.Config
	PrivateKeyFile string
	LockFile       string
	DefinitionFile string
	// Leaves is the number of leaves of the key of the test ceremony. All operators must pass the same.
	Leaves int
	// BatchesPerThread is the number of batches that the operator runs at the same time for each CPU thread.
	BatchesPerThread int
	// DirectConnectionTimeout is the longest wait for direct connections to all peers.
	DirectConnectionTimeout time.Duration
}

// registrationClusterRunFunc runs the test ceremony of the cluster.
type registrationClusterRunFunc func(context.Context, pq.TestConfig) (pq.TestResult, error)

func newTestRegistrationClusterCmd(runFunc func(context.Context, io.Writer, testRegistrationClusterConfig) (testCategoryResult, error)) *cobra.Command {
	var config testRegistrationClusterConfig

	cmd := &cobra.Command{
		Use:   registrationClusterCmd,
		Short: "Run a post-quantum test key ceremony with the other operators of the cluster",
		Long:  `Run a post-quantum test key ceremony with the other operators of the cluster. All operators run the command at about the same time, as for a DKG: together they create a small leanXMSS key over the network, which shows how many leaves per second the cluster creates. Experimental: the key is thrown away, nothing is written to the cluster lock. It needs a charon built with the pq build tag.`,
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

	// The test waits for the other operators, so it gets a longer default timeout than the other tests.
	timeout := cmd.Flags().Lookup("timeout")
	timeout.DefValue = registrationClusterTimeout.String()
	timeout.Usage = "Execution timeout of the test: the wait for the other operators and the key ceremony."
	config.Timeout = registrationClusterTimeout

	bindP2PFlags(cmd, &config.P2P, defaultDKGRelays...)
	cmd.Flags().StringVar(&config.PrivateKeyFile, "private-key-file", ".charon/charon-enr-private-key", "The path to the charon enr private key file.")
	cmd.Flags().StringVar(&config.LockFile, "lock-file", ".charon/cluster-lock.json", "The path to the cluster lock file defining the distributed validator cluster.")
	cmd.Flags().StringVar(&config.DefinitionFile, "definition-file", "", "The path to the cluster definition file or an HTTP URL, instead of a lock file.")
	cmd.Flags().IntVar(&config.Leaves, "leaves", registrationClusterLeaves, "The number of leaves of the key that the test ceremony creates. All operators must pass the same number.")
	cmd.Flags().IntVar(&config.BatchesPerThread, "batches-per-thread", registrationBatchesPerThread, "The number of batches that the operator runs at the same time in the key ceremony, for each CPU thread. More batches hide the latency between the operators, and take more memory.")
	cmd.Flags().DurationVar(&config.DirectConnectionTimeout, "direct-connection-timeout", 3*time.Minute, "Time to keep trying to establish direct connections to all peers. The test fails without them: a key ceremony cannot run through a relay.")

	cmd.MarkFlagsMutuallyExclusive("definition-file", "lock-file")

	return cmd
}

func supportedRegistrationClusterTestCases() map[testCaseName]struct{} {
	return map[testCaseName]struct{}{
		{name: "CeremonySpeed", order: 1}: {},
		{name: "LocalWorkTime", order: 2}: {},
		{name: "ResponseTime", order: 3}:  {},
	}
}

func runTestRegistrationCluster(ctx context.Context, w io.Writer, cfg testRegistrationClusterConfig) (testCategoryResult, error) {
	if !registrationSupported {
		return testCategoryResult{}, errors.New(registrationUnsupportedMsg)
	}

	return runTestRegistrationClusterWith(ctx, w, cfg, pq.RunTest)
}

// runTestRegistrationClusterWith runs the tests with the function that runs the test ceremony.
func runTestRegistrationClusterWith(ctx context.Context, w io.Writer, cfg testRegistrationClusterConfig, run registrationClusterRunFunc,
) (res testCategoryResult, err error) {
	log.Info(ctx, "Starting post-quantum key ceremony test of the cluster")

	if cfg.Publish {
		return res, errors.New("publishing the post-quantum test results is not supported yet")
	}

	if cfg.BatchesPerThread <= 0 {
		return res, errors.New("non-positive batches per thread", z.Int("batches_per_thread", cfg.BatchesPerThread))
	}

	if cfg.Leaves <= 0 {
		return res, errors.New("the leaves must be positive", z.Int("leaves", cfg.Leaves))
	}

	if cfg.Leaves > pq.MaxLeaves {
		return res, errors.New("too many leaves", z.Int("leaves", cfg.Leaves), z.Int("max", pq.MaxLeaves))
	}

	def, err := loadRegistrationDefinition(ctx, cfg.DefinitionFile, cfg.LockFile)
	if err != nil {
		return res, err
	}

	key, err := k1util.Load(cfg.PrivateKeyFile)
	if err != nil {
		return res, errors.Wrap(err, "load private key", z.Str("path", cfg.PrivateKeyFile))
	}

	queuedTests := filterTests(slices.Collect(maps.Keys(supportedRegistrationClusterTestCases())), cfg.testConfig)
	if len(queuedTests) == 0 {
		return res, errors.New("test case not supported")
	}

	sortTests(queuedTests)

	timeoutCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	startTime := time.Now()

	ceremony, err := run(timeoutCtx, pq.TestConfig{
		Definition:      def,
		Key:             key,
		P2P:             cfg.P2P,
		Leaves:          cfg.Leaves,
		BatchesInFlight: registrationBatchesInFlight(cfg.BatchesPerThread),
		DirectTimeout:   cfg.DirectConnectionTimeout,
		Timeout:         cfg.Timeout,
	})

	// The speed and the local work time are results of the cluster, the response time is a result of each peer.
	cluster := registrationTarget(len(def.Operators))
	targets := make(map[string][]testResult)

	for _, t := range queuedTests {
		switch {
		case err != nil:
			// A failed ceremony has no peers: all tests fail at the cluster.
			targets[cluster] = append(targets[cluster], failedTestResult(testResult{Name: t.name}, err))
		case t.name == "ResponseTime":
			for _, link := range ceremony.Peers {
				targets[link.Name] = append(targets[link.Name], registrationTimesResult(t.name, link.Response))
			}
		case t.name == "LocalWorkTime":
			targets[cluster] = append(targets[cluster], registrationTimesResult(t.name, ceremony.LocalWork))
		default:
			targets[cluster] = append(targets[cluster], testResult{
				Name:        t.name,
				Verdict:     testVerdictOk,
				Measurement: registrationLeavesPerSecond(ceremony.LeavesPerSecond()),
			})
		}
	}

	// No score: the speeds of a good, an average and a poor verdict are not decided yet.
	res = testCategoryResult{
		CategoryName:  registrationTestCategory,
		Targets:       targets,
		ExecutionTime: Duration{time.Since(startTime)},
	}

	if !cfg.Quiet {
		err2 := writeResultToWriter(res, w)
		if err2 != nil {
			return res, err2
		}

		if err == nil {
			_, err2 = io.WriteString(w, registrationClusterSummary(ceremony, def.NumValidators))
			if err2 != nil {
				return res, errors.Wrap(err2, "write summary")
			}
		}
	}

	if cfg.OutputJSON != "" {
		err2 := writeResultToFile(res, cfg.OutputJSON)
		if err2 != nil {
			return res, err2
		}
	}

	return res, nil
}

// registrationTimesResult returns the result of times of the rounds of the ceremony. The response time of a peer is how
// long this operator waited for its answers, the network both ways and the work of the peer: the slowest peer has the
// longest. The local work time is how long this operator worked between the answers of a round and its next frames.
func registrationTimesResult(name string, times pq.Times) testResult {
	testRes := testResult{Name: name}
	if times.Count == 0 {
		return failedTestResult(testRes, errors.New("no round was timed"))
	}

	testRes.Verdict = testVerdictOk
	testRes.Measurement = registrationTimeMeasurement(times.Average) + " avg, " +
		registrationTimeMeasurement(times.Median) + " median, " + registrationTimeMeasurement(times.Longest) + " max"

	return testRes
}

// registrationTimeMeasurement returns a time with three digits.
func registrationTimeMeasurement(d time.Duration) string {
	switch {
	case d >= time.Second:
		return d.Round(10 * time.Millisecond).String()
	case d >= time.Millisecond:
		return d.Round(10 * time.Microsecond).String()
	default:
		return d.Round(10 * time.Nanosecond).String()
	}
}

// registrationClusterSummary returns the lines after the results: what the cluster did, and the time that the keys of the
// validators take at this speed.
func registrationClusterSummary(ceremony pq.TestResult, validators int) string {
	return "The cluster created " + strconv.Itoa(ceremony.Leaves) + " leaves in " +
		ceremony.Duration.Round(time.Second).String() + ", at " + registrationLeavesPerSecond(ceremony.LeavesPerSecond()) + ".\n" +
		registrationKeyTime(ceremony.LeavesPerSecond(), validators) + "\n\n"
}
