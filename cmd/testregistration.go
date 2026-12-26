// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

const (
	// registrationGroupKeygen and registrationGroupRequests are the groups of charon alpha test registration: the
	// speed of this machine and its internet connection for a key ceremony, and the checks of the registration
	// requests.
	registrationGroupKeygen   = "keygen"
	registrationGroupRequests = "registration"

	// registrationMinOperators and registrationMaxOperators are the smallest and the largest cluster the keygen group accepts.
	registrationMinOperators = 2
	registrationMaxOperators = 10

	// registrationDefaultLock is the lock that the keygen group reads without --operators, --definition-file or
	// --lock-file.
	registrationDefaultLock = ".charon/cluster-lock.json"

	registrationUnsupportedMsg = "charon is built without post-quantum support, build it with the pq build tag and the tlxmss library"
)

func errRegistrationOperators(operators int) error {
	return errors.New("unsupported number of operators",
		z.Int("operators", operators), z.Int("min", registrationMinOperators), z.Int("max", registrationMaxOperators))
}

// registrationSpeed is the speed of this machine as one operator of a key ceremony, with its peers and the network not
// limiting it.
type registrationSpeed struct {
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

// bindRegistrationKeygenFlags binds the flags of the keygen group.
func bindRegistrationKeygenFlags(cmd *cobra.Command, config *testRegistrationConfig) {
	f := cmd.Flags()
	f.IntVar(&config.Operators, "operators", 0, "Keygen: the number of operators in the cluster, instead of a definition or lock file.")
	f.StringVar(&config.DefinitionFile, "definition-file", "", "Keygen: the path to the cluster definition file or an HTTP URL, instead of a lock file.")
	f.DurationVar(&config.Duration, "duration", 5*time.Minute, "Keygen: time to run the key ceremony work for.")
	f.IntVar(&config.BatchesInFlight, "batches-in-flight", 0, "Keygen: the number of batches that the operator runs at the same time in the key ceremony, for the leaves per second of the internet latency. 0 takes two for each CPU thread, the default of the key ceremony.")
	f.StringSliceVar(&config.InternetTestServersOnly, "internet-test-servers-only", []string{}, "Keygen: list of specific server names to be included for the internet tests, the best performing one is chosen. If not provided, closest and best performing servers are chosen automatically.")
	f.StringSliceVar(&config.InternetTestServersExclude, "internet-test-servers-exclude", []string{}, "Keygen: list of server names to be excluded from the tests. To be specified only if you experience issues with a server that is wrongly considered best performing.")

	cmd.MarkFlagsMutuallyExclusive("operators", "definition-file")
}

// checkRegistrationKeygenFlags refuses --operators 0, which stands for no flag.
func checkRegistrationKeygenFlags(cmd *cobra.Command, config testRegistrationConfig) error {
	if cmd.Flags().Changed("operators") && config.Operators == 0 {
		return errRegistrationOperators(config.Operators)
	}

	return nil
}

// registrationTest is a test of the suite. It takes the speed of the key ceremony work, and it returns its result and the
// leaves per second that what it measures allows, or 0 if it fails.
type registrationTest func(ctx context.Context, cfg *testRegistrationConfig, speed registrationSpeed) (testResult, float64)

// registrationTestCase is a test and the name of what it measures, for the bottleneck of the summary.
type registrationTestCase struct {
	limit string
	run   registrationTest
}

func supportedKeygenTestCases() map[testCaseName]registrationTestCase {
	return map[testCaseName]registrationTestCase{
		{name: "CeremonySpeed", order: 1}:         {limit: "CPU", run: registrationCeremonySpeedTest},
		{name: "InternetLatency", order: 2}:       {limit: "internet latency", run: registrationInternetLatencyTest},
		{name: "InternetDownloadSpeed", order: 3}: {limit: "download bandwidth", run: registrationInternetDownloadSpeedTest},
		{name: "InternetUploadSpeed", order: 4}:   {limit: "upload bandwidth", run: registrationInternetUploadSpeedTest},
	}
}

// registrationKeyTime is the name of the result that gives the bottleneck and the time of a key at its speed.
const registrationKeyTime = "KeyTime"

// runRegistrationKeygen runs the keygen group: the key ceremony work of one operator on this machine, then the tests
// of what limits it. It returns the target name, its results, and the summary lines of the bottleneck and the key time.
func runRegistrationKeygen(ctx context.Context, cfg *testRegistrationConfig, queuedTests []testCaseName) (string, []testResult, string, error) {
	if !pq.Supported {
		return "", nil, "", errors.New(registrationUnsupportedMsg)
	}

	if cfg.BatchesInFlight < 0 {
		return "", nil, "", errors.New("the batches in flight must not be negative", z.Int("batches_in_flight", cfg.BatchesInFlight))
	}

	// The test ends the batches it is in, so it takes longer than the duration.
	if cfg.Duration <= 0 || cfg.Duration >= cfg.Timeout {
		return "", nil, "", errors.New("the duration must be positive and shorter than the timeout",
			z.Any("duration", cfg.Duration), z.Any("timeout", cfg.Timeout))
	}

	operators, validators, err := loadRegistrationCluster(ctx, *cfg)
	if err != nil {
		return "", nil, "", err
	}

	if operators < registrationMinOperators || operators > registrationMaxOperators {
		return "", nil, "", errRegistrationOperators(operators)
	}

	keyLeaves, err := benchKeyLeaves(cfg.BenchLayout, cfg.BenchRole, cfg.LifetimeEpochs)
	if err != nil {
		return "", nil, "", usageErr(err)
	}

	testCases := supportedKeygenTestCases()

	log.Info(ctx, "Running the key ceremony work of one operator...",
		z.Int("operators", operators), z.Any("duration", cfg.Duration),
		z.Int("batches_in_flight", registrationBatchesInFlight(cfg.BatchesInFlight)))

	speed, err := runRegistrationCeremony(ctx, operators, cfg.Duration)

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

		if ctx.Err() != nil {
			results = append(results, failedTestResult(testResult{Name: t.name}, errTimeoutInterrupted))
			continue
		}

		result, leaves := testCases[t].run(ctx, cfg, speed)
		results = append(results, result)

		if leaves > 0 && (bottleneck == "" || leaves < slowest) {
			bottleneck, slowest = testCases[t].limit, leaves
		}
	}

	var summary string

	if bottleneck != "" {
		key := registrationKeyName(cfg)
		summary = registrationSummary(bottleneck, slowest, validators, keyLeaves, key)
		results = append(results, testResult{
			Name:    registrationKeyTime,
			Verdict: testVerdictOk,
			Measurement: registrationTimeString(registrationKeyDuration(slowest, 1, keyLeaves)) + " a key (" + key + ", " +
				strconv.FormatUint(keyLeaves, 10) + " leaves), the " + bottleneck + " is the bottleneck",
		})
	}

	return registrationTarget(operators), results, summary, nil
}

// runRegistrationCeremony returns the speed of the key ceremony work of one of the operators in tlxmss on all threads
// for about the duration, against peers that echo its messages (pq.DryRun), or an error once the context is done. The measurement cannot
// be interrupted: it then ends on its own after the duration.
func runRegistrationCeremony(ctx context.Context, operators int, duration time.Duration) (registrationSpeed, error) {
	type outcome struct {
		speed registrationSpeed
		err   error
	}

	done := make(chan outcome, 1)

	go func() {
		r, err := pq.DryRun(operators, 0, duration)
		done <- outcome{speed: registrationSpeed(r), err: err}
	}()

	select {
	case <-ctx.Done():
		return registrationSpeed{}, errors.Wrap(ctx.Err(), "key ceremony test interrupted")
	case o := <-done:
		return o.speed, o.err
	}
}

// loadRegistrationCluster returns the numbers of operators and of validators of the cluster: of the definition file, else of
// the lock file. With the operators flag there is no cluster, and it returns the flag and one validator.
// The speed of the ceremony depends on the number of operators only.
func loadRegistrationCluster(ctx context.Context, cfg testRegistrationConfig) (operators, validators int, err error) {
	if cfg.Operators != 0 {
		return cfg.Operators, 1, nil
	}

	if cfg.DefinitionFile != "" {
		return loadRegistrationDefinition(ctx, cfg.DefinitionFile)
	}

	lockFile := cfg.LockFile
	if lockFile == "" {
		lockFile = registrationDefaultLock
	}

	f, err := os.ReadFile(lockFile)
	if err != nil {
		return 0, 0, errors.Wrap(err, "read lock file", z.Str("path", lockFile))
	}

	var lock cluster.Lock

	err = json.Unmarshal(f, &lock)
	if err != nil {
		return 0, 0, errors.Wrap(err, "unmarshal lock json", z.Str("path", lockFile))
	}

	return len(lock.Operators), lock.NumValidators, nil
}

// loadRegistrationDefinition returns the numbers of operators and of validators of the definition at the path or URL. It does
// not verify the definition, so one that its operators have not signed yet is fine.
func loadRegistrationDefinition(ctx context.Context, file string) (operators, validators int, err error) {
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

// registrationCeremonySpeedTest reports the leaves this machine creates per second as one operator of the cluster.
func registrationCeremonySpeedTest(_ context.Context, _ *testRegistrationConfig, speed registrationSpeed) (testResult, float64) {
	return testResult{
		Name:        "CeremonySpeed",
		Verdict:     testVerdictOk,
		Measurement: registrationLeavesPerSecond(speed.LeavesPerSecond),
	}, speed.LeavesPerSecond
}

// registrationSummary returns the lines after the results: the bottleneck, the leaves per second that it allows, and the time
// that the keys of the validators take at this speed.
func registrationSummary(bottleneck string, leaves float64, validators int, keyLeaves uint64, key string) string {
	keys := "1 validator key takes"
	if validators != 1 {
		keys = strconv.Itoa(validators) + " validator keys take"
	}

	return "The bottleneck is the " + bottleneck + ", at " + registrationLeavesPerSecond(leaves) + ".\n" +
		"A validator key (" + key + ") has " + strconv.FormatUint(keyLeaves, 10) + " leaves. " +
		keys + " about " + registrationTimeString(registrationKeyDuration(leaves, validators, keyLeaves)) + " at this speed.\n\n"
}

// registrationKeyDuration returns the time that the keys of the validators take at leaves per second.
func registrationKeyDuration(leaves float64, validators int, keyLeaves uint64) time.Duration {
	return time.Duration(float64(validators) * float64(keyLeaves) / leaves * float64(time.Second))
}

// registrationKeyName describes the key that the key time is for: its layout, role and lifetime.
func registrationKeyName(cfg *testRegistrationConfig) string {
	name := cfg.BenchLayout
	if cfg.BenchLayout == dvlayout.OrbitV0 {
		name += " " + cfg.BenchRole
	}

	if cfg.LifetimeEpochs == dvlayout.MainnetLifetimeEpochs {
		return name + ", 3 years of signing"
	}

	return name + ", " + strconv.FormatUint(cfg.LifetimeEpochs, 10) + " epochs"
}

// registrationTimeString returns a time in days, hours and minutes, with its two largest units.
func registrationTimeString(d time.Duration) string {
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

// registrationTarget returns the name of the results of a ceremony of a number of operators.
func registrationTarget(operators int) string {
	return strconv.Itoa(operators) + " operator ceremony"
}

// registrationInternetLatencyTest reports the internet latency and the leaves per second that it allows.
func registrationInternetLatencyTest(ctx context.Context, cfg *testRegistrationConfig, speed registrationSpeed) (testResult, float64) {
	testRes := testResult{Name: "InternetLatency"}

	latency, err := measureInternetLatency(ctx, registrationInternetConfig(cfg))
	if err != nil {
		return failedTestResult(testRes, err), 0
	}

	leaves := registrationLatencySpeed(latency, registrationBatchesInFlight(cfg.BatchesInFlight), speed)
	testRes.Verdict = testVerdictOk
	testRes.Measurement = latency.Round(time.Microsecond).String() + ", " + registrationLeavesPerSecond(leaves)

	return testRes, leaves
}

// registrationInternetDownloadSpeedTest reports the internet download speed and the leaves per second that it allows.
func registrationInternetDownloadSpeedTest(ctx context.Context, cfg *testRegistrationConfig, speed registrationSpeed) (testResult, float64) {
	testRes := testResult{Name: "InternetDownloadSpeed"}

	mbps, err := measureInternetDownloadSpeed(ctx, registrationInternetConfig(cfg))
	if err != nil {
		return failedTestResult(testRes, err), 0
	}

	return registrationBandwidthResult(testRes, mbps, speed)
}

// registrationInternetUploadSpeedTest reports the internet upload speed and the leaves per second that it allows.
func registrationInternetUploadSpeedTest(ctx context.Context, cfg *testRegistrationConfig, speed registrationSpeed) (testResult, float64) {
	testRes := testResult{Name: "InternetUploadSpeed"}

	mbps, err := measureInternetUploadSpeed(ctx, registrationInternetConfig(cfg))
	if err != nil {
		return failedTestResult(testRes, err), 0
	}

	return registrationBandwidthResult(testRes, mbps, speed)
}

// registrationInternetConfig returns the config of the internet tests of the infra suite.
func registrationInternetConfig(cfg *testRegistrationConfig) *testInfraConfig {
	return &testInfraConfig{
		InternetTestServersOnly:    cfg.InternetTestServersOnly,
		InternetTestServersExclude: cfg.InternetTestServersExclude,
	}
}

// registrationBandwidthResult reports a download or an upload speed and the leaves per second that it allows.
func registrationBandwidthResult(testRes testResult, mbps float64, speed registrationSpeed) (testResult, float64) {
	leaves := registrationBandwidthSpeed(mbps, speed)
	testRes.Verdict = testVerdictOk
	testRes.Measurement = strconv.FormatFloat(mbps, 'f', 2, 64) + " Mb/s, " + registrationLeavesPerSecond(leaves)

	return testRes, leaves
}

// registrationBandwidthSpeed returns the leaves per second that a download or an upload speed allows. The operator sends
// BytesPerLeaf for a leaf, and it receives as much: each peer sends it the same share that it sends that peer.
func registrationBandwidthSpeed(mbps float64, speed registrationSpeed) float64 {
	return mbps * 1e6 / 8 / speed.BytesPerLeaf
}

// registrationLatencySpeed returns the leaves per second that a latency allows with a number of batches in flight. Each round
// of a batch waits for the messages of the peers, which take half of the latency, a round trip.
func registrationLatencySpeed(latency time.Duration, batches int, speed registrationSpeed) float64 {
	batchSeconds := float64(speed.RoundsPerBatch) * latency.Seconds() / 2

	return float64(batches) * speed.LeavesPerBatch / batchSeconds
}

// registrationBatchesInFlight returns the batches that the operator runs at the same time: those of the flag, else two for each
// thread, the default of tlxmss. More batches in flight hide the latency, and take more memory.
func registrationBatchesInFlight(flag int) int {
	if flag != 0 {
		return flag
	}

	return 2 * runtime.NumCPU()
}

func registrationLeavesPerSecond(leaves float64) string {
	return strconv.FormatFloat(leaves, 'f', 1, 64) + " leaves/s"
}
