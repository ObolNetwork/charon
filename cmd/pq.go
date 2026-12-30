// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/dkg/pq"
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
