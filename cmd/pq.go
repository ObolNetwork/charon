// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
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

func newPQDKGCmd(runFunc func(context.Context, pq.Config) error) *cobra.Command {
	var config pq.Config

	cmd := &cobra.Command{
		Use:   "dkg",
		Short: "Participate in an experimental post-quantum key ceremony of an existing cluster",
		Long: `Participate in a dealerless threshold leanXMSS key ceremony (tlxmss DKG) for the operators, threshold and validators
of an existing cluster definition or cluster lock. The BLS key material is not used or changed. It writes a keystore
and a public cache per validator and a v2.0.0 (experimental) PQ cluster lock under <data-dir>/pq. All other operators
must run this command at the same time with the same --pq-* flags.`,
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
	flags.Uint32Var(&config.Leaves, "pq-leaves", 1024, "One-time keys (signatures) per validator key, a power of two. 2^18 covers about three years of duties.")
	flags.Uint32Var(&config.VRFSlots, "pq-vrf-slots", 0, "VRF slots per validator key; 0 for none.")
	flags.IntVar(&config.Threshold, "pq-threshold", 0, "Threshold of the PQ keys; 0 uses the definition threshold. The DKG supports 2-of-3, 3-of-4, 3-of-5 and other t-of-(2t-1) shapes, not 5-of-7 or 5-of-6.")
	flags.IntVar(&config.Validators, "pq-validators", 0, "Validator keys to generate, one ceremony after another; 0 uses the definition validator count.")
	flags.StringVar(&config.PasswordFile, "pq-password-file", "", "File with the keystore password for all PQ keystores; empty generates a random password per keystore (keystore.txt).")
	flags.IntVar(&config.Threads, "pq-threads", 0, "Worker threads of a ceremony; 0 uses all CPUs.")
	flags.DurationVar(&config.CeremonyTimeout, "timeout", 24*time.Hour, "Time limit of each key ceremony.")
	flags.DurationVar(&config.ProgressInterval, "progress-interval", 30*time.Second, "Period of the progress logs.")

	return cmd
}
