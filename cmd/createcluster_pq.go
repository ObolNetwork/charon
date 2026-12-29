// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/dkg/pq"
)

// bindPQDealerFlags binds the flags of charon create cluster --pq --dealer.
func bindPQDealerFlags(cmd *cobra.Command, conf *clusterConfig) {
	f := cmd.Flags()
	f.BoolVar(&conf.PQ, "pq", false, "Experimental: make post-quantum (threshold leanXMSS) validator keys instead of BLS keys, with --dealer. Needs a charon built with the pq build tag. Not for use with real funds.")
	f.BoolVar(&conf.Dealer, "dealer", false, "With --pq: this command is a trusted dealer that makes every key alone and deals the shares, instead of a key ceremony (charon alpha pq dkg). The dealer sees every secret: use it for disposable keys, or where the dealer is trusted. The lock marks the keys as a dealer's, and every command that loads them needs --dealer too.")
	f.BoolVar(&conf.PQNoDeposit, "pq-no-deposit", false, "With --pq --dealer: make the keys without a deposit binding (the default since leaf 1 is dormant at consensus-specs v1.7.3).")
	f.StringVar(&conf.PQDepositContract, "pq-deposit-contract", "", "With --pq --dealer and --pq-enable-dormant-one-offs: sign each key's EIP-8394 deposit binding to its withdrawal address and this deposit contract now, writing deposits/deposit_data-<timestamp>.json to --cluster-dir. A binding is permanent.")
	f.BoolVar(&conf.PQEnableDormant, "pq-"+dormantOneOffsFlag, false, "With --pq-deposit-contract: "+dormantOneOffsHelp)
	f.Uint64Var(&conf.PQSweepETH, "pq-sweep-threshold", 0, "With --pq-deposit-contract: the signed sweep threshold in whole ETH, 0 for none or 32 to 2048.")
	bindPQKeyFlags(f, &conf.PQConf, &conf.pqRole, &conf.pqDevnet)
}

// checkPQDealerFlags refuses PQ dealer flags that do not go together, and applies the key flags.
func checkPQDealerFlags(cmd *cobra.Command, conf *clusterConfig) error {
	pqFlags := false

	cmd.Flags().Visit(func(f *pflag.Flag) {
		if strings.HasPrefix(f.Name, "pq-") {
			pqFlags = true
		}
	})

	switch {
	case !conf.PQ && !conf.Dealer && !pqFlags:
		return nil
	case !conf.PQ || !conf.Dealer:
		return errors.New("--pq and --dealer go together: the PQ keys of a key ceremony come from charon alpha pq dkg")
	case conf.PQNoDeposit && conf.PQDepositContract != "":
		return errors.New("--pq-no-deposit and --pq-deposit-contract exclude each other")
	case conf.PQDepositContract != "" && !conf.PQEnableDormant:
		return errors.New("--pq-deposit-contract signs the dormant leaf 1, which has no consensus consumer yet: give --pq-enable-dormant-one-offs too")
	case conf.PQConf.Layout == "":
		return errors.New("--pq --dealer needs --pq-layout: the deposit binding and the other one-offs sign at the layout's fixed leaves")
	case conf.PQDepositContract != "" && len(conf.WithdrawalAddrs) == 0:
		return errors.New("--pq-deposit-contract signs each binding to its withdrawal address: give --withdrawal-addresses, or use --pq-no-deposit")
	case conf.PQDepositContract != "" && !isHexAddress(conf.PQDepositContract):
		return errors.New("--pq-deposit-contract is not a 20-byte hex address", z.Str("address", conf.PQDepositContract))
	case conf.SplitKeys || len(conf.KeymanagerAddrs) > 0 || conf.Publish || conf.Zipped:
		return errors.New("--pq --dealer does not support --split-existing-keys, --keymanager-addresses, --publish or --zipped")
	}

	return applyPQKeyFlags(cmd, &conf.PQConf, conf.pqRole, conf.pqDevnet)
}

// isHexAddress returns whether s is a 0x-prefixed 20-byte hex address.
func isHexAddress(s string) bool {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	return err == nil && strings.HasPrefix(s, "0x") && len(b) == 20
}

// runCreatePQCluster makes the operators' p2p keys and a trusted dealer's PQ keys: each node directory gets its
// charon-enr-private-key and the pq directory of charon alpha pq dkg (keystores, caches, one-off records and rho, and
// a PQ lock of origin dealer signed by every node key). With --pq-deposit-contract it then signs every deposit binding
// with all shares, as charon alpha pq deposit sign --offline does.
func runCreatePQCluster(ctx context.Context, w io.Writer, conf clusterConfig) error {
	if !pq.Supported {
		return pq.ErrUnsupported
	}

	if conf.DefFile != "" {
		return errors.New("--pq --dealer makes its definition from the flags: --definition-file is not supported")
	}

	if len(conf.WithdrawalAddrs) == 0 {
		conf.WithdrawalAddrs = []string{zeroAddress} // No address yet: bind later with charon alpha pq deposit sign.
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

	log.Warn(ctx, "Dealing PQ keys: this machine sees every secret of every key until the keystores are written", nil)

	lock, err := pq.Deal(ctx, conf.PQConf, def, nodeDirs, nodeKeys)
	if err != nil {
		return err
	}

	if conf.PQDepositContract != "" {
		var keystores []string

		for _, dir := range nodeDirs {
			ks, err := filepath.Glob(filepath.Join(dir, pq.ValidatorKeysDirName, "validator_*", "keystore.json"))
			if err != nil {
				return errors.Wrap(err, "find keystores")
			}

			keystores = append(keystores, ks...)
		}

		dc := pqDepositConfig{
			LockFile:        filepath.Join(nodeDirs[0], "pq", "cluster-lock.json"),
			Keystores:       keystores,
			Message:         regKindDeposit,
			DepositContract: conf.PQDepositContract,
			SweepETH:        conf.PQSweepETH,
			AmountETH:       32,
			Offline:         true,
			OutputDir:       conf.ClusterDir,
			Dealer:          true,
			EnableDormant:   conf.PQEnableDormant,
		}

		if err := runOneOffLocal(ctx, dc.withResult()); err != nil {
			return errors.Wrap(err, "sign the deposit bindings")
		}
	}

	absDir, err := filepath.Abs(conf.ClusterDir)
	if err != nil {
		return errors.Wrap(err, "absolute path retrieval")
	}

	var sb strings.Builder

	_, _ = fmt.Fprintf(&sb, "Created an experimental PQ cluster with a trusted dealer (lock hash %s):\n\n", lock.LockHash)
	_, _ = sb.WriteString(strings.TrimSuffix(absDir, "/") + "/\n")
	_, _ = fmt.Fprintf(&sb, "├─ node[0-%d]/\t\t\tDirectory for each node\n", len(nodeDirs)-1)
	_, _ = sb.WriteString("│  ├─ charon-enr-private-key\tCharon networking private key for node authentication\n")
	_, _ = sb.WriteString("│  ├─ pq/cluster-lock.json\tPQ cluster lock, keys of origin dealer, signed by all nodes\n")
	_, _ = sb.WriteString("│  ├─ pq/validator_*/\t\tKeystore and password, public cache, one-off records and rho, deal.json\n")

	if conf.PQDepositContract != "" {
		_, _ = sb.WriteString("├─ deposits/deposit_data-*.json\tEIP-8394 deposit bindings with their calldata\n")
	} else {
		_, _ = sb.WriteString("\nNo deposit binding was signed (leaf 1 is dormant at consensus-specs v1.7.3: Izar deposits are unsigned).\n")
	}

	_, _ = fmt.Fprint(w, sb.String())

	log.Debug(ctx, "PQ dealer cluster created", z.Int("validators", len(lock.Validators)))

	return nil
}
