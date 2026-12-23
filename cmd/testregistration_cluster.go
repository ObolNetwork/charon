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
	// BatchesInFlight is the number of batches that the operator runs at the same time, 0 for two for each thread.
	BatchesInFlight int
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
	cmd.Flags().IntVar(&config.BatchesInFlight, "batches-in-flight", 0, "The number of batches that the operator runs at the same time in the key ceremony. 0 takes two for each CPU thread, the default of the key ceremony.")
	cmd.Flags().DurationVar(&config.DirectConnectionTimeout, "direct-connection-timeout", 3*time.Minute, "Time to keep trying to establish direct connections to all peers. The test fails without them: a key ceremony cannot run through a relay.")

	cmd.MarkFlagsMutuallyExclusive("definition-file", "lock-file")

	return cmd
}

func supportedRegistrationClusterTestCases() map[testCaseName]struct{} {
	return map[testCaseName]struct{}{
		{name: "CeremonySpeed", order: 1}: {},
		{name: "Latency", order: 2}:       {},
		{name: "HeldBack", order: 3}:      {},
	}
}

func runTestRegistrationCluster(ctx context.Context, w io.Writer, cfg testRegistrationClusterConfig) (testCategoryResult, error) {
	if !pq.Supported {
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

	if cfg.BatchesInFlight < 0 {
		return res, errors.New("the batches in flight must not be negative", z.Int("batches_in_flight", cfg.BatchesInFlight))
	}

	if cfg.Leaves <= 0 {
		return res, errors.New("the leaves must be positive", z.Int("leaves", cfg.Leaves))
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
		BatchesInFlight: cfg.BatchesInFlight,
		DirectTimeout:   cfg.DirectConnectionTimeout,
		Timeout:         cfg.Timeout,
	})

	// The speed is a result of the cluster, the latency and the held back time are results of each peer.
	cluster := registrationTarget(len(def.Operators))
	targets := make(map[string][]testResult)

	for _, t := range queuedTests {
		switch {
		case t.name != "CeremonySpeed":
			for _, link := range ceremony.Peers {
				targets[link.Name] = append(targets[link.Name], registrationPeerLinkResult(t.name, link))
			}
		case err != nil:
			targets[cluster] = append(targets[cluster], failedTestResult(testResult{Name: t.name}, err))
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

// registrationPeerLinkResult returns the result of the latency or of the held back time of the link to a peer.
func registrationPeerLinkResult(name string, link pq.PeerLink) testResult {
	testRes := testResult{Name: name, Verdict: testVerdictOk}

	switch {
	case name == "HeldBack":
		// The time that the ceremony waited to send to the peer: the peer or the link to it was too slow.
		testRes.Measurement = link.HeldBack.Round(time.Second).String()
	case link.Latency == 0:
		return failedTestResult(testRes, errors.New("no ping came back"))
	default:
		testRes.Measurement = link.Latency.Round(time.Microsecond).String()
	}

	return testRes
}

// registrationClusterSummary returns the lines after the results: what the cluster did, and the time that the keys of the
// validators take at this speed.
func registrationClusterSummary(ceremony pq.TestResult, validators int) string {
	return "The cluster created " + strconv.Itoa(ceremony.Leaves) + " leaves in " +
		ceremony.Duration.Round(time.Second).String() + ", at " + registrationLeavesPerSecond(ceremony.LeavesPerSecond()) + ".\n" +
		registrationKeyTime(ceremony.LeavesPerSecond(), validators) + "\n\n"
}
