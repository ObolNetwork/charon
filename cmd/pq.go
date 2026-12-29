// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"io"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

func newPQCmd(cmds ...*cobra.Command) *cobra.Command {
	root := &cobra.Command{
		Use:   "pq",
		Short: "Experimental post-quantum (threshold leanXMSS) distributed validator tooling",
		Long:  "Experimental post-quantum distributed validator tooling, built on the work-in-progress threshold leanXMSS library tlxmss. Requires a charon built with the pq build tag. Not for use with real funds.",
	}

	root.AddCommand(cmds...)

	return root
}

func newPQDKGCmd(runFunc func(context.Context, pq.Config) error) *cobra.Command {
	var (
		config pq.Config
		role   string
		devnet bool
	)

	cmd := &cobra.Command{
		Use:   "dkg",
		Short: "Participate in an experimental post-quantum key ceremony of an existing cluster",
		Long: `Participate in a dealerless threshold leanXMSS key ceremony (tlxmss DKG) for the operators, threshold and validators
of an existing cluster definition or cluster lock. The BLS key material is not used or changed. It writes a keystore
and a public cache per validator and a v2.0.0 (experimental) PQ cluster lock under <data-dir>/pq. All other operators
must run this command at the same time with the same --pq-* flags. The ceremony runs only over libp2p connections with
the hybrid post-quantum key exchange X25519MLKEM768, as every charon host does; peer authentication stays secp256k1.
The unencrypted key shares are staged under --pq-staging-dir (tmpfs by default), never in the output.`,
		Args: cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("definition-file") && config.LockFile != "" {
				return errors.New("set only one of --definition-file and --lock-file")
			}

			return applyPQKeyFlags(cmd, &config, role, devnet)
		},
		RunE: func(cmd *cobra.Command, args []string) error { //nolint:revive // keep args variable name for clarity
			if err := log.InitLogger(config.Log); err != nil {
				return err
			}

			routeLibP2PLogs()

			printLicense(cmd.Context())
			printFlags(cmd.Context(), cmd.Flags())

			return runFunc(cmd.Context(), config)
		},
	}

	bindDataDirFlag(cmd.Flags(), &config.DataDir)
	bindDefDirFlag(cmd.Flags(), &config.DefFile)
	bindNoVerifyFlag(cmd.Flags(), &config.NoVerify)
	bindP2PFlags(cmd, &config.P2P, defaultDKGRelays...)
	bindLogFlags(cmd.Flags(), &config.Log)
	bindEth1Flag(cmd.Flags(), &config.ExecutionEngineAddr)

	flags := cmd.Flags()
	flags.StringVar(&config.LockFile, "lock-file", "", "An existing cluster lock file; its embedded definition gives the operators, threshold and validators instead of --definition-file. Its BLS material is not used.")
	flags.StringVar(&config.MonitoringAddr, "monitoring-address", "127.0.0.1:3620", "Listening address (ip and port) for the prometheus metrics of the ceremony; a busy address only logs a warning. Empty disables it.")
	flags.StringVar(&config.ReportFile, "report-file", "", "Write a JSON report of the ceremony (durations, rounds, bytes per peer, link info) to this file.")
	bindPQKeyFlags(flags, &config, &role, &devnet)
	flags.IntVar(&config.BatchesInFlight, "pq-batches-in-flight", 96, "tlxmss batches in flight per ceremony; more hide more round-trip latency at the cost of memory.")
	flags.IntVar(&config.Threshold, "pq-threshold", 0, "Threshold of the PQ keys; 0 uses the definition threshold. The DKG supports 2-of-3, 3-of-4, 3-of-5 and other t-of-(2t-1) shapes, not 5-of-7 or 5-of-6.")
	flags.IntVar(&config.Validators, "pq-validators", 0, "Validator keys to generate, one ceremony after another; 0 uses the definition validator count.")
	flags.StringVar(&config.StagingDir, "pq-staging-dir", "", "Directory for the unencrypted key shares during the ceremony, until their encrypted export. It must be RAM-backed (tmpfs) or encrypted storage outside --data-dir; a run gets its own subdirectory, wiped when the run ends, also on failure. Empty uses /dev/shm if present, else the system temp dir. A path that is not tmpfs only logs a warning.")
	flags.IntVar(&config.Threads, "pq-threads", 0, "Worker threads of a ceremony; 0 uses all CPUs.")
	flags.DurationVar(&config.CeremonyTimeout, "timeout", 24*time.Hour, "Time limit of each key ceremony.")
	flags.DurationVar(&config.ProgressInterval, "progress-interval", 30*time.Second, "Period of the progress logs.")

	return cmd
}

func newPQTestCmd(runFunc func(context.Context, pq.CheckConfig, io.Writer) error) *cobra.Command {
	var config pq.CheckConfig

	cmd := &cobra.Command{
		Use:   "test",
		Short: "Check the links to all operators before an experimental post-quantum key ceremony",
		Long: `Check the links to all operators before a multi-hour post-quantum key ceremony (charon alpha pq dkg). All
operators run this command at the same time, from the same cluster definition or lock and with the --pq-* flags they
plan to use. Per peer, it measures the connection type (direct or relayed), the round-trip time, and the throughput in
both directions with all links busy at once, using the framing and backpressure of the ceremony. It then estimates the
ceremony time and gives a go or no-go against --max-hours. A peer link without the hybrid post-quantum key exchange
X25519MLKEM768, which the ceremony requires, is a no-go. It exits with an error on a no-go, and, with
--require-direct, if a peer is reachable only via a relay. It works without the pq build tag.`,
		Args: cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("definition-file") && config.LockFile != "" {
				return errors.New("set only one of --definition-file and --lock-file")
			}

			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error { //nolint:revive // keep args variable name for clarity
			if err := log.InitLogger(config.Log); err != nil {
				return err
			}

			routeLibP2PLogs()

			printLicense(cmd.Context())
			printFlags(cmd.Context(), cmd.Flags())

			return runFunc(cmd.Context(), config, cmd.OutOrStdout())
		},
	}

	bindDataDirFlag(cmd.Flags(), &config.DataDir)
	bindDefDirFlag(cmd.Flags(), &config.DefFile)
	bindNoVerifyFlag(cmd.Flags(), &config.NoVerify)
	bindP2PFlags(cmd, &config.P2P, defaultDKGRelays...)
	bindLogFlags(cmd.Flags(), &config.Log)
	bindEth1Flag(cmd.Flags(), &config.ExecutionEngineAddr)

	flags := cmd.Flags()
	flags.StringVar(&config.LockFile, "lock-file", "", "An existing cluster lock file; its embedded definition gives the operators, threshold and validators instead of --definition-file.")
	flags.StringVar(&config.MonitoringAddr, "monitoring-address", "127.0.0.1:3620", "Listening address (ip and port) for the prometheus metrics of the test; a busy address only logs a warning. Empty disables it.")
	flags.StringVar(&config.ReportFile, "report-file", "", "Write a JSON report of the test (links, estimate, verdict) to this file.")
	flags.Uint32Var(&config.Leaves, "pq-leaves", 1024, "One-time keys per validator key of the planned ceremony, a power of two.")
	flags.IntVar(&config.Threshold, "pq-threshold", 0, "Threshold of the planned ceremony; 0 uses the definition threshold.")
	flags.IntVar(&config.Validators, "pq-validators", 0, "Validator keys of the planned ceremony; 0 uses the definition validator count.")
	flags.Int64Var(&config.TransferBytes, "transfer-bytes", 128<<20, "Bytes sent to each directly connected peer (and received from it) for the throughput test.")
	flags.Int64Var(&config.RelayTransferBytes, "relay-transfer-bytes", 4<<20, "Bytes sent to a peer reachable only via a relay, which limits circuit data.")
	flags.IntVar(&config.RTTSamples, "rtt-samples", 20, "Round-trip time samples (libp2p pings) per peer.")
	flags.DurationVar(&config.DirectTimeout, "direct-connection-timeout", 30*time.Second, "Time to try upgrading a relayed connection to a direct one.")
	flags.DurationVar(&config.Timeout, "timeout", 15*time.Minute, "Time limit of the whole test.")
	flags.Float64Var(&config.MaxHours, "max-hours", 24, "Time budget of the planned ceremony in hours; a longer estimate is a no-go. 0 disables it.")
	flags.BoolVar(&config.RequireDirect, "require-direct", false, "Fail if a peer is reachable only via a relay.")
	flags.Uint64Var(&config.BytesPerLeaf, "pq-bytes-per-leaf", 0, "Bytes one operator sends per leaf; 0 uses the model of the shape (2-of-3, 3-of-4 and 3-of-5 have one).")
	flags.Float64Var(&config.ComputeMsPerLeaf, "compute-ms-per-leaf", 2.5, "Ceremony compute per leaf in milliseconds; 2.5 is one 8-vCPU machine.")
	flags.IntVar(&config.BatchesInFlight, "batches-in-flight", 16, "MPC batches in flight (tlxmss concurrency, 2 x vCPUs by default).")

	return cmd
}

// pqForkEpochFlag names the network's post-quantum fork epoch, the anchor epoch of the PQ leaf layouts.
const pqForkEpochFlag = "pq-fork-epoch"

// pqStartEpochFlag names the first epoch of a key's attestation window.
const pqStartEpochFlag = "pq-start-epoch"

// bindPQKeyFlags binds the flags of the PQ keys' leaves and layout, shared by charon alpha pq dkg and charon create
// cluster --pq --dealer.
func bindPQKeyFlags(flags *pflag.FlagSet, config *pq.Config, role *string, devnet *bool) {
	flags.Uint32Var(&config.Leaves, "pq-leaves", 1024, "One-time keys (signatures) per validator key, a power of two: the leaves 0..pq-leaves-1. Ignored with --pq-layout.")
	flags.StringVar(&config.Layout, "pq-layout", "", "Leaf layout of the keys: empty for the first --pq-leaves leaves, gasper-v0 (consensus-specs pq: one-off leaves, the attestation leaves of --pq-lifetime-epochs epochs and --pq-class-leaves leaves per class: proposer, preferences, PTC, aggregate) or orbit-v0 (Izar at consensus-specs v1.7.3, with --pq-role: the same attestation window for both roles, signed only when selected, and no aggregate class).")
	flags.StringVar(role, "pq-role", "", "Attesting role of the validators under --pq-layout orbit-v0 when the keys are made: core or orbit. Both get the epoch-indexed attestation window, so a validator promoted or demoted keeps signing. Empty for gasper-v0.")
	flags.Uint64Var(&config.AnchorEpoch, pqForkEpochFlag, 0, "The network's post-quantum (Izar) fork epoch, the anchor of the leaf layout. Required with --pq-layout unless charon knows the network's fork epoch, and refused if it differs from it. Validator clients take it from their chain config, so keys made with another value can't sign.")
	flags.Uint64Var(&config.StartEpoch, pqStartEpochFlag, 0, "First epoch of the key's attestation window; when not given, the epoch of the definition timestamp (at least the anchor epoch).")
	flags.Uint64Var(&config.LifetimeEpochs, "pq-lifetime-epochs", dvlayout.MainnetLifetimeEpochs, "Epochs of the key's attestation window; 246544 is about three years.")
	flags.BoolVar(devnet, "pq-devnet-lifetime", false, "Use the devnet key lifetime of 12600 epochs (about 8 weeks) instead of --pq-lifetime-epochs.")
	flags.Uint32Var(&config.ClassLeaves, "pq-class-leaves", 0, "Leaves of every class of the leaf layout, a power of two up to 65536; 0 scales with --pq-lifetime-epochs: 16384 for three years, 1024 for --pq-devnet-lifetime (from 256 to 65536), and orbit-v0 PTC at the next power of two of lifetime/8. A devnet of few validators has more rare duties per validator: raise it there.")
	flags.Uint32Var(&config.PTCLeaves, "pq-ptc-leaves", 0, "Leaves of the PTC class, 1 to 65536, after --pq-class-leaves; 0 keeps it.")
	flags.Uint32Var(&config.VRFSlots, "pq-vrf-slots", 0, "VRF slots per validator key; 0 for none.")
	flags.StringVar(&config.PasswordFile, "pq-password-file", "", "File with the keystore password for all PQ keystores; empty generates a random password per keystore (keystore.txt).")
}

// applyPQKeyFlags applies --pq-devnet-lifetime and --pq-role to the config.
func applyPQKeyFlags(cmd *cobra.Command, config *pq.Config, role string, devnet bool) error {
	if devnet {
		if cmd.Flags().Changed("pq-lifetime-epochs") {
			return errors.New("set only one of --pq-devnet-lifetime and --pq-lifetime-epochs")
		}

		config.LifetimeEpochs = dvlayout.DevnetLifetimeEpochs
	}

	config.Role = dvlayout.Role(role)
	config.AnchorEpochSet = cmd.Flags().Changed(pqForkEpochFlag)
	config.StartEpochSet = cmd.Flags().Changed(pqStartEpochFlag)

	return nil
}
