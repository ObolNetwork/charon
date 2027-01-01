// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// bindLeanXMSSKeyFlags binds the flags of the leanXMSS keys of a new definition, shared by charon create cluster and
// charon create dkg.
func bindLeanXMSSKeyFlags(cmd *cobra.Command, lifetime *uint64) {
	cmd.Flags().Uint64Var(lifetime, "key-lifetime-epochs", dvlayout.MainnetLifetimeEpochs, fmt.Sprintf(
		"Epochs each validator key can attest for, from its start (the later of the network's Izar fork epoch and the definition timestamp); %d is about three years, %d about eight weeks. Keys also carry proposer and proposer-preferences leaves and, up to 65536 epochs, a PTC window of one leaf per epoch.",
		dvlayout.MainnetLifetimeEpochs, dvlayout.DevnetLifetimeEpochs))
}

// warnNoPTCWindow warns when the keys of the lifetime are too long for a PTC window (dvlayout.PTCWindowLeaves): they
// attest and propose but never vote in the payload timeliness committee.
func warnNoPTCWindow(ctx context.Context, lifetime uint64) {
	if dvlayout.HasPTCWindow(lifetime) {
		return
	}

	log.Warn(ctx, "The keys' lifetime is longer than 65536 epochs (about 291 days), so they have no PTC window: they will attest and propose but never vote in the payload timeliness committee", nil,
		z.U64("key_lifetime_epochs", lifetime))
}

// bindPQClusterFlags binds the leanXMSS flags of charon create cluster.
func bindPQClusterFlags(cmd *cobra.Command, conf *clusterConfig) {
	f := cmd.Flags()
	f.StringVar(&conf.PQConf.PasswordFile, "keystore-password-file", "", "File with the password of every keystore; empty generates a random password per keystore (keystore-<i>.txt).")
	bindLeanXMSSKeyFlags(cmd, &conf.KeyLifetimeEpochs)
}

// checkPQClusterFlags refuses the BLS-only features.
func checkPQClusterFlags(conf *clusterConfig) error {
	switch {
	case conf.SplitKeys || len(conf.KeymanagerAddrs) > 0 || conf.Publish || conf.Zipped:
		return errors.New("leanXMSS clusters do not support --split-existing-keys, --keymanager-addresses, --publish or --zipped")
	case len(conf.DepositAmounts) > 0 || conf.Compounding:
		return errors.New("--deposit-amounts and --compounding do not apply to a leanXMSS cluster: charon create deposit signs its EIP-8394 deposit proofs")
	}

	return nil
}

func runCreatePQCluster(ctx context.Context, w io.Writer, conf clusterConfig) error {
	if err := checkPQClusterFlags(&conf); err != nil {
		return err
	}

	if !pq.Supported {
		return pq.ErrUnsupported
	}

	if conf.DefFile != "" {
		return errors.New("a leanXMSS dealer makes its definition from the flags: --definition-file is not supported")
	}

	if len(conf.WithdrawalAddrs) == 0 {
		conf.WithdrawalAddrs = []string{zeroAddress} // The execution address is chosen when depositing.
	}

	if len(conf.FeeRecipientAddrs) == 0 {
		conf.FeeRecipientAddrs = []string{zeroAddress}
	}

	if err := validateCreateConfig(ctx, conf); err != nil {
		return err
	}

	_, network, err := networkFromConfig(conf)
	if err != nil {
		return err
	}

	if err := validateInsecureKeysFlag(ctx, conf.InsecureKeys, network); err != nil {
		return err
	}

	warnNoPTCWindow(ctx, conf.KeyLifetimeEpochs)

	// --insecure-keys: a cheap keystore KDF, for tests only.
	conf.PQConf.TestConfig.FastKDF = conf.InsecureKeys

	def, err := newDefFromConfig(ctx, conf)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(conf.ClusterDir, 0o755); err != nil {
		return errors.Wrap(err, "mkdir")
	}

	ops, nodeKeys, err := getOperators(len(def.Operators), conf.ClusterDir)
	if err != nil {
		return err
	}

	def.Operators = ops

	if def, err = def.SetDefinitionHashes(); err != nil {
		return err
	}

	nodeDirs := make([]string, len(ops))
	for i := range ops {
		nodeDirs[i] = nodeDir(conf.ClusterDir, i)
	}

	log.Warn(ctx, "Dealing leanXMSS keys: this machine sees every secret of every key until the keystores are written", nil)

	lock, err := pq.Deal(ctx, conf.PQConf, def, nodeDirs, nodeKeys)
	if err != nil {
		return err
	}

	var sb strings.Builder

	_, _ = fmt.Fprintf(&sb, "Created a leanXMSS cluster with a trusted dealer (lock hash %s):\n\n", lock.LockHash)
	_, _ = sb.WriteString(strings.TrimSuffix(conf.ClusterDir, "/") + "/\n")
	_, _ = fmt.Fprintf(&sb, "├─ node[0-%d]/\t\t\tDirectory for each node\n", len(nodeDirs)-1)
	_, _ = sb.WriteString("│  ├─ charon-enr-private-key\tCharon networking private key for node authentication\n")
	_, _ = sb.WriteString("│  ├─ cluster-lock.json\t\tCluster lock (v2.0.0), signed by every node\n")
	_, _ = sb.WriteString("│  ├─ caches/\t\t\tPublic cache of each validator key, for charon\n")
	_, _ = sb.WriteString("│  ├─ participation.json\t\tFresh restart-barrier mark, for charon\n")
	_, _ = sb.WriteString("│  └─ validator_keys/\t\tKeystore shares and passwords (keystore-<i>.json, .txt), for the validator client only\n")

	_, _ = fmt.Fprint(w, sb.String())

	log.Debug(ctx, "leanXMSS dealer cluster created", z.Int("validators", len(lock.Validators)))

	return nil
}
