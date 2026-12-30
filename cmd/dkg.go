// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util"
)

const (
	defaultDKGTimeout     = 2 * time.Minute
	defaultShutdownDelay  = 5 * time.Second
	defaultPublishTimeout = 1 * time.Minute
)

var defaultDKGRelays = []string{"https://4.relay.obol.dev"}

func newDKGCmd(runFunc func(context.Context, dkg.Config) error) *cobra.Command {
	var config dkg.Config

	cmd := &cobra.Command{
		Use:   "dkg",
		Short: "Participate in a Distributed Key Generation ceremony",
		Long: `Participate in a distributed key generation ceremony for a specific cluster definition that creates
distributed validator key shares and a final cluster lock configuration. Note that all other cluster operators should run
this command at the same time.`,
		Args: cobra.NoArgs,
		PreRunE: func(_ *cobra.Command, _ []string) error {
			if len(config.Nickname) > 32 {
				return errors.New("--nickname exceeds 32 character limit")
			}

			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error { //nolint:revive // keep args variable name for clarity
			if err := log.InitLogger(config.Log); err != nil {
				return err
			}

			routeLibP2PLogs() // Route libp2p logging to charon logger

			printLicense(cmd.Context())
			printFlags(cmd.Context(), cmd.Flags())

			return runFunc(cmd.Context(), config)
		},
	}

	bindDataDirFlag(cmd.Flags(), &config.DataDir)
	bindKeymanagerFlags(cmd.Flags(), &config.KeymanagerAddr, &config.KeymanagerAuthToken)
	bindDefDirFlag(cmd.Flags(), &config.DefFile)
	bindNoVerifyFlag(cmd.Flags(), &config.NoVerify)
	bindP2PFlags(cmd, &config.P2P, defaultDKGRelays...)
	bindLogFlags(cmd.Flags(), &config.Log)
	bindPublishFlags(cmd.Flags(), &config)
	bindShutdownDelayFlag(cmd.Flags(), &config.ShutdownDelay)
	bindEth1Flag(cmd.Flags(), &config.ExecutionEngineAddr)

	cmd.Flags().DurationVar(&config.Timeout, "timeout", defaultDKGTimeout, "Timeout for the DKG process, should be increased if DKG times out.")
	cmd.Flags().BoolVar(&config.Zipped, "zipped", false, "Create a tar archive compressed with gzip of the target directory after creation.")
	cmd.Flags().StringVar(&config.Nickname, "nickname", "", "Human friendly peer nickname. Maximum 32 characters.")

	flags := cmd.Flags()
	flags.StringVar(&config.LeanXMSS.StagingDir, "staging-dir", "", "Directory for the unencrypted key shares during each leanXMSS key ceremony, until their encrypted export. It must be RAM-backed (tmpfs) or encrypted storage outside --data-dir; each run gets its own subdirectory, wiped when the run ends, also on failure. Empty uses /dev/shm if present.")
	flags.IntVar(&config.LeanXMSS.Threads, "threads", 0, "Worker threads of each leanXMSS key ceremony; 0 uses all CPUs.")
	flags.IntVar(&config.LeanXMSS.BatchesInFlight, "batches-in-flight", 96, "MPC batches in flight per leanXMSS key ceremony; more hide more round-trip latency at the cost of memory.")
	flags.DurationVar(&config.LeanXMSS.CeremonyTimeout, "ceremony-timeout", 24*time.Hour, "Time limit of each validator's leanXMSS key ceremony.")
	flags.StringVar(&config.LeanXMSS.PasswordFile, "keystore-password-file", "", "File with the password of every keystore; empty generates a random password per keystore (keystore-<i>.txt).")
	flags.StringVar(&config.LeanXMSS.ReportFile, "report-file", "", "Write a JSON report of the key ceremonies (durations, bytes per peer, link info) to this file.")
	flags.StringVar(&config.LeanXMSS.Testnet.Name, "testnet-name", "", "Name of the definition's custom test network.")
	flags.StringVar(&config.LeanXMSS.Testnet.GenesisForkVersionHex, "testnet-fork-version", "", "Genesis fork version of the definition's custom test network (in hex).")
	flags.Uint64Var(&config.LeanXMSS.Testnet.ChainID, "testnet-chain-id", 0, "Chain ID of the definition's custom test network.")
	flags.Int64Var(&config.LeanXMSS.Testnet.GenesisTimestamp, "testnet-genesis-timestamp", 0, "Genesis timestamp of the definition's custom test network.")
	bindTestnetPQFlags(flags, &config.LeanXMSS.Testnet)

	return cmd
}

// runDKG runs the key ceremony of the definition: a leanXMSS key ceremony for a v2 definition. Charon v2 makes only
// leanXMSS keys; BLS keys need charon v1.x.
func runDKG(ctx context.Context, conf dkg.Config) error {
	if conf.LeanXMSS.Testnet.IsNonZero() {
		eth2util.AddTestNetwork(conf.LeanXMSS.Testnet)
	}

	pqConf := pq.Config{
		DefFile:             conf.DefFile,
		NoVerify:            conf.NoVerify,
		DataDir:             conf.DataDir,
		P2P:                 conf.P2P,
		Log:                 conf.Log,
		ExecutionEngineAddr: conf.ExecutionEngineAddr,
		ReportFile:          conf.LeanXMSS.ReportFile,
		BatchesInFlight:     conf.LeanXMSS.BatchesInFlight,
		PasswordFile:        conf.LeanXMSS.PasswordFile,
		StagingDir:          conf.LeanXMSS.StagingDir,
		CeremonyTimeout:     conf.LeanXMSS.CeremonyTimeout,
		Threads:             conf.LeanXMSS.Threads,
		ProgressInterval:    30 * time.Second,
	}

	def, err := pq.LoadDefinition(ctx, pqConf)
	if err != nil {
		return err
	}

	if !cluster.IsV2(def.Version) {
		return errors.New("this charon makes leanXMSS (v2) keys; a BLS definition needs charon v1.x", z.Str("version", def.Version))
	}

	return pq.Run(ctx, pqConf)
}

func bindKeymanagerFlags(flags *pflag.FlagSet, addr, authToken *string) {
	flags.StringVar(addr, "keymanager-address", "", "The keymanager URL to import validator keyshares.")
	flags.StringVar(authToken, "keymanager-auth-token", "", "Authentication bearer token to interact with keymanager API. Don't include the \"Bearer\" symbol, only include the api-token.")
}

func bindDefDirFlag(flags *pflag.FlagSet, dataDir *string) {
	flags.StringVar(dataDir, "definition-file", ".charon/cluster-definition.json", "The path to the cluster definition file or an HTTP URL.")
}

func bindDataDirFlag(flags *pflag.FlagSet, dataDir *string) {
	flags.StringVar(dataDir, "data-dir", ".charon", "The directory where charon will store all its internal data.")
}

func bindPublishFlags(flags *pflag.FlagSet, config *dkg.Config) {
	flags.StringVar(&config.PublishAddr, "publish-address", "https://api.obol.tech/v1", "The URL to publish the cluster to.")
	flags.DurationVar(&config.PublishTimeout, "publish-timeout", defaultPublishTimeout, "Timeout for publishing a cluster, consider increasing if the cluster contains more than 200 validators.")
	flags.BoolVar(&config.Publish, "publish", false, "Publish the created cluster and its signed proposer config to a remote API.")
}

func bindShutdownDelayFlag(flags *pflag.FlagSet, shutdownDelay *time.Duration) {
	flags.DurationVar(shutdownDelay, "shutdown-delay", defaultShutdownDelay, "Graceful shutdown delay.")
}

func bindEth1Flag(flags *pflag.FlagSet, executionEngineAddr *string) {
	flags.StringVar(executionEngineAddr, "execution-client-rpc-endpoint", "", "Optional address of an execution engine JSON-RPC API. Used to validate smart contract signatures for Node Operators in the cluster.")
}
