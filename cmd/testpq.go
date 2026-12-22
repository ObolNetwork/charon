// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
)

const (
	pqTestCategory = "pq"
	// pqMinOperators and pqMaxOperators are the smallest and the largest cluster the test accepts.
	pqMinOperators = 2
	pqMaxOperators = 10

	// pqKeyLeaves is the number of leaves of the key of one validator for 3 years of signing, in the gasper-v0 layout
	// of tlxmss: 256 one-off leaves, an attestation leaf for each of 246,544 epochs, and 16,384 leaves for each of the
	// 4 classes of rare duties (proposer, proposer preferences, PTC and aggregate).
	pqKeyLeaves = 256 + 246_544 + 4*16_384

	pqUnsupportedMsg = "charon is built without post-quantum support, build it with the pq build tag and the tlxmss library"
)

func errPQOperators(operators int) error {
	return errors.New("unsupported number of operators",
		z.Int("operators", operators), z.Int("min", pqMinOperators), z.Int("max", pqMaxOperators))
}

// pqSpeed is the speed of this machine as one operator of a key ceremony, with its peers and the network not
// limiting it.
type pqSpeed struct {
	LeavesPerSecond float64
	// BytesPerLeaf is the traffic the operator sends to all its peers together for one leaf. It is measured, and it
	// depends on the number of operators only, not on the machine. In MB, for 2 to 10 operators:
	// 1.12, 1.12, 1.41, 1.35, 1.51, 1.46, 1.56, 1.53, 1.60.
	BytesPerLeaf float64
	// LeavesPerBatch and RoundsPerBatch are the leaves and the network rounds of one batch of the ceremony. The rounds
	// of a batch follow each other, and each waits for the messages of the peers.
	LeavesPerBatch float64
	RoundsPerBatch int
}

type testPQConfig struct {
	testConfig

	Operators      int
	LockFile       string
	DefinitionFile string
	Duration       time.Duration
	// BatchesInFlight is the number of batches that the operator runs at the same time, 0 for two for each thread.
	BatchesInFlight int

	InternetTestServersOnly    []string
	InternetTestServersExclude []string
}

func newTestPQCmd(runFunc func(context.Context, io.Writer, testPQConfig) (testCategoryResult, error)) *cobra.Command {
	var config testPQConfig

	cmd := &cobra.Command{
		Use:   pqTestCategory,
		Short: "Run post-quantum key ceremony tests",
		Long:  `Run post-quantum key ceremony tests. Estimate how fast this machine creates the leaves of a leanXMSS key as one operator of the cluster, and how fast its internet connection lets it. Experimental: the test runs the work of one operator without its peers, no key is created. It needs a charon built with the pq build tag.`,
		Args:  cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			// Zero operators stand for no flag, so a zero from the flag is refused here.
			if cmd.Flags().Changed("operators") && config.Operators == 0 {
				return errPQOperators(config.Operators)
			}

			return mustOutputToFileOnQuiet(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := runFunc(cmd.Context(), cmd.OutOrStdout(), config)
			return err
		},
	}

	bindTestFlags(cmd, &config.testConfig)
	cmd.Flags().IntVar(&config.Operators, "operators", 0, "The number of operators in the cluster, instead of a definition or lock file.")
	cmd.Flags().StringVar(&config.LockFile, "lock-file", ".charon/cluster-lock.json", "The path to the cluster lock file defining the distributed validator cluster.")
	cmd.Flags().StringVar(&config.DefinitionFile, "definition-file", "", "The path to the cluster definition file or an HTTP URL, instead of a lock file.")
	cmd.Flags().DurationVar(&config.Duration, "duration", 5*time.Minute, "Time to run the key ceremony work for.")

	cmd.Flags().IntVar(&config.BatchesInFlight, "batches-in-flight", 0, "The number of batches that the operator runs at the same time in the key ceremony, for the leaves per second of the internet latency. 0 takes two for each CPU thread, the default of the key ceremony.")
	cmd.Flags().StringSliceVar(&config.InternetTestServersOnly, "internet-test-servers-only", []string{}, "List of specific server names to be included for the internet tests, the best performing one is chosen. If not provided, closest and best performing servers are chosen automatically.")
	cmd.Flags().StringSliceVar(&config.InternetTestServersExclude, "internet-test-servers-exclude", []string{}, "List of server names to be excluded from the tests. To be specified only if you experience issues with a server that is wrongly considered best performing.")

	cmd.MarkFlagsMutuallyExclusive("operators", "definition-file", "lock-file")

	return cmd
}

// pqTest is a test of the suite. It takes the speed of the key ceremony work, and it returns its result and the
// leaves per second that what it measures allows, or 0 if it fails.
type pqTest func(ctx context.Context, cfg *testPQConfig, speed pqSpeed) (testResult, float64)

// pqTestCase is a test and the name of what it measures, for the bottleneck of the summary.
type pqTestCase struct {
	limit string
	run   pqTest
}

func supportedPQTestCases() map[testCaseName]pqTestCase {
	return map[testCaseName]pqTestCase{
		{name: "CeremonySpeed", order: 1}:         {limit: "CPU", run: pqCeremonySpeedTest},
		{name: "InternetLatency", order: 2}:       {limit: "internet latency", run: pqInternetLatencyTest},
		{name: "InternetDownloadSpeed", order: 3}: {limit: "download bandwidth", run: pqInternetDownloadSpeedTest},
		{name: "InternetUploadSpeed", order: 4}:   {limit: "upload bandwidth", run: pqInternetUploadSpeedTest},
	}
}

func runTestPQ(ctx context.Context, w io.Writer, cfg testPQConfig) (res testCategoryResult, err error) {
	log.Info(ctx, "Starting post-quantum key ceremony test")

	if !pqSupported {
		return res, errors.New(pqUnsupportedMsg)
	}

	if cfg.Publish {
		return res, errors.New("publishing the post-quantum test results is not supported yet")
	}

	if cfg.BatchesInFlight < 0 {
		return res, errors.New("the batches in flight must not be negative", z.Int("batches_in_flight", cfg.BatchesInFlight))
	}

	// The test ends the batches it is in, so it takes longer than the duration.
	if cfg.Duration <= 0 || cfg.Duration >= cfg.Timeout {
		return res, errors.New("the duration must be positive and shorter than the timeout",
			z.Any("duration", cfg.Duration), z.Any("timeout", cfg.Timeout))
	}

	operators, validators, err := loadPQCluster(ctx, cfg)
	if err != nil {
		return res, err
	}

	if operators < pqMinOperators || operators > pqMaxOperators {
		return res, errPQOperators(operators)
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

	log.Info(ctx, "Running the key ceremony work of one operator...",
		z.Int("operators", operators), z.Any("duration", cfg.Duration),
		z.Int("batches_in_flight", pqBatchesInFlight(cfg.BatchesInFlight)))

	speed, err := runPQCeremony(timeoutCtx, operators, cfg.Duration)

	var (
		results []testResult
		// The bottleneck is the test that allows the fewest leaves per second.
		bottleneck string
		slowest    float64
	)

	for _, t := range queuedTests {
		if err != nil {
			results = append(results, failedTestResult(testResult{Name: t.name}, err))
			continue
		}

		result, leaves := testCases[t].run(timeoutCtx, &cfg, speed)
		results = append(results, result)

		if leaves > 0 && (bottleneck == "" || leaves < slowest) {
			bottleneck, slowest = testCases[t].limit, leaves
		}
	}

	// No score: the speeds of a good, an average and a poor verdict are not decided yet.
	res = testCategoryResult{
		CategoryName:  pqTestCategory,
		Targets:       map[string][]testResult{pqTarget(operators): results},
		ExecutionTime: Duration{time.Since(startTime)},
	}

	if !cfg.Quiet {
		err = writeResultToWriter(res, w)
		if err != nil {
			return res, err
		}

		if bottleneck != "" {
			_, err = io.WriteString(w, pqSummary(bottleneck, slowest, validators))
			if err != nil {
				return res, errors.Wrap(err, "write summary")
			}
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

// runPQCeremony returns the speed of measurePQCeremony, or an error once the context is done. The measurement cannot
// be interrupted: it then ends on its own after the duration.
func runPQCeremony(ctx context.Context, operators int, duration time.Duration) (pqSpeed, error) {
	type outcome struct {
		speed pqSpeed
		err   error
	}

	done := make(chan outcome, 1)

	go func() {
		speed, err := measurePQCeremony(operators, duration)
		done <- outcome{speed: speed, err: err}
	}()

	select {
	case <-ctx.Done():
		return pqSpeed{}, errors.Wrap(ctx.Err(), "key ceremony test interrupted")
	case o := <-done:
		return o.speed, o.err
	}
}

// loadPQCluster returns the numbers of operators and of validators of the cluster: of the definition file, else of
// the lock file. With the operators flag there is no cluster, and it returns the flag and one validator.
// The speed of the ceremony depends on the number of operators only.
func loadPQCluster(ctx context.Context, cfg testPQConfig) (operators, validators int, err error) {
	if cfg.Operators != 0 {
		return cfg.Operators, 1, nil
	}

	if cfg.DefinitionFile != "" {
		return loadPQDefinition(ctx, cfg.DefinitionFile)
	}

	f, err := os.ReadFile(cfg.LockFile)
	if err != nil {
		return 0, 0, errors.Wrap(err, "read lock file", z.Str("path", cfg.LockFile))
	}

	var lock cluster.Lock

	err = json.Unmarshal(f, &lock)
	if err != nil {
		return 0, 0, errors.Wrap(err, "unmarshal lock json", z.Str("path", cfg.LockFile))
	}

	return len(lock.Operators), lock.NumValidators, nil
}

// loadPQDefinition returns the numbers of operators and of validators of the definition at the path or URL. It does
// not verify the definition, so one that its operators have not signed yet is fine.
func loadPQDefinition(ctx context.Context, file string) (operators, validators int, err error) {
	var def cluster.Definition

	if validURI(file) {
		def, err = cluster.FetchDefinition(ctx, file)
		if err != nil {
			return 0, 0, errors.Wrap(err, "fetch definition", z.Str("url", file))
		}
	} else {
		b, err := os.ReadFile(file)
		if err != nil {
			return 0, 0, errors.Wrap(err, "read definition file", z.Str("path", file))
		}

		err = json.Unmarshal(b, &def)
		if err != nil {
			return 0, 0, errors.Wrap(err, "unmarshal definition json", z.Str("path", file))
		}
	}

	return len(def.Operators), def.NumValidators, nil
}

// pqCeremonySpeedTest reports the leaves this machine creates per second as one operator of the cluster.
func pqCeremonySpeedTest(_ context.Context, _ *testPQConfig, speed pqSpeed) (testResult, float64) {
	return testResult{
		Name:        "CeremonySpeed",
		Verdict:     testVerdictOk,
		Measurement: pqLeavesPerSecond(speed.LeavesPerSecond),
	}, speed.LeavesPerSecond
}

// pqSummary returns the lines after the results: the bottleneck, the leaves per second that it allows, and the time
// that the keys of the validators take at this speed.
func pqSummary(bottleneck string, leaves float64, validators int) string {
	keys := "1 validator key takes"
	if validators != 1 {
		keys = strconv.Itoa(validators) + " validator keys take"
	}

	seconds := float64(validators) * pqKeyLeaves / leaves

	return "The bottleneck is the " + bottleneck + ", at " + pqLeavesPerSecond(leaves) + ".\n" +
		"A validator key for 3 years of signing has about " + strconv.Itoa(pqKeyLeaves) + " leaves. " +
		keys + " about " + pqTimeString(time.Duration(seconds*float64(time.Second))) + " at this speed.\n\n"
}

// pqTimeString returns a time in days, hours and minutes, with its two largest units.
func pqTimeString(d time.Duration) string {
	minutes := int(d.Round(time.Minute) / time.Minute)
	days, hours, minutes := minutes/(24*60), minutes/60%24, minutes%60

	switch {
	case days > 0:
		return strconv.Itoa(days) + "d " + strconv.Itoa(hours) + "h"
	case hours > 0:
		return strconv.Itoa(hours) + "h " + strconv.Itoa(minutes) + "m"
	default:
		return strconv.Itoa(minutes) + "m"
	}
}

// pqTarget returns the name of the results of a ceremony of a number of operators.
func pqTarget(operators int) string {
	return strconv.Itoa(operators) + " operator ceremony"
}

// pqInternetLatencyTest reports the internet latency and the leaves per second that it allows.
func pqInternetLatencyTest(ctx context.Context, cfg *testPQConfig, speed pqSpeed) (testResult, float64) {
	testRes := testResult{Name: "InternetLatency"}

	latency, err := measureInternetLatency(ctx, pqInternetConfig(cfg))
	if err != nil {
		return failedTestResult(testRes, err), 0
	}

	leaves := pqLatencySpeed(latency, pqBatchesInFlight(cfg.BatchesInFlight), speed)
	testRes.Verdict = testVerdictOk
	testRes.Measurement = latency.Round(time.Microsecond).String() + ", " + pqLeavesPerSecond(leaves)

	return testRes, leaves
}

// pqInternetDownloadSpeedTest reports the internet download speed and the leaves per second that it allows.
func pqInternetDownloadSpeedTest(ctx context.Context, cfg *testPQConfig, speed pqSpeed) (testResult, float64) {
	testRes := testResult{Name: "InternetDownloadSpeed"}

	mbps, err := measureInternetDownloadSpeed(ctx, pqInternetConfig(cfg))
	if err != nil {
		return failedTestResult(testRes, err), 0
	}

	return pqBandwidthResult(testRes, mbps, speed)
}

// pqInternetUploadSpeedTest reports the internet upload speed and the leaves per second that it allows.
func pqInternetUploadSpeedTest(ctx context.Context, cfg *testPQConfig, speed pqSpeed) (testResult, float64) {
	testRes := testResult{Name: "InternetUploadSpeed"}

	mbps, err := measureInternetUploadSpeed(ctx, pqInternetConfig(cfg))
	if err != nil {
		return failedTestResult(testRes, err), 0
	}

	return pqBandwidthResult(testRes, mbps, speed)
}

// pqInternetConfig returns the config of the internet tests of the infra suite.
func pqInternetConfig(cfg *testPQConfig) *testInfraConfig {
	return &testInfraConfig{
		InternetTestServersOnly:    cfg.InternetTestServersOnly,
		InternetTestServersExclude: cfg.InternetTestServersExclude,
	}
}

// pqBandwidthResult reports a download or an upload speed and the leaves per second that it allows.
func pqBandwidthResult(testRes testResult, mbps float64, speed pqSpeed) (testResult, float64) {
	leaves := pqBandwidthSpeed(mbps, speed)
	testRes.Verdict = testVerdictOk
	testRes.Measurement = strconv.FormatFloat(mbps, 'f', 2, 64) + " Mb/s, " + pqLeavesPerSecond(leaves)

	return testRes, leaves
}

// pqBandwidthSpeed returns the leaves per second that a download or an upload speed allows. The operator sends
// BytesPerLeaf for a leaf, and it receives as much: each peer sends it the same share that it sends that peer.
func pqBandwidthSpeed(mbps float64, speed pqSpeed) float64 {
	return mbps * 1e6 / 8 / speed.BytesPerLeaf
}

// pqLatencySpeed returns the leaves per second that a latency allows with a number of batches in flight. Each round
// of a batch waits for the messages of the peers, which take half of the latency, a round trip.
func pqLatencySpeed(latency time.Duration, batches int, speed pqSpeed) float64 {
	batchSeconds := float64(speed.RoundsPerBatch) * latency.Seconds() / 2

	return float64(batches) * speed.LeavesPerBatch / batchSeconds
}

// pqBatchesInFlight returns the batches that the operator runs at the same time: those of the flag, else two for each
// thread, the default of tlxmss. More batches in flight hide the latency, and take more memory.
func pqBatchesInFlight(flag int) int {
	if flag != 0 {
		return flag
	}

	return 2 * runtime.NumCPU()
}

func pqLeavesPerSecond(leaves float64) string {
	return strconv.FormatFloat(leaves, 'f', 1, 64) + " leaves/s"
}
