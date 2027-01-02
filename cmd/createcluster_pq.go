// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pq"
)

// defaultKeyLifetime is the default leanXMSS key lifetime. Izar has no key rotation; rotation is expected in a
// following fork, perhaps about nine months after Izar, so three years leaves a wide margin. Operators confident in the
// schedule may choose one or two years, for faster key generation.
const defaultKeyLifetime = "3y"

// epochSeconds is the length of an epoch, 32 slots of 12 s.
const epochSeconds = 32 * 12

// parseKeyLifetime returns the epochs (rounded up) of a key lifetime given as an integer and a unit: y (years of 365
// days), m (months of 30 days, not minutes), d (days) or h (hours, for tests and devnets).
func parseKeyLifetime(s string) (uint64, error) {
	units := map[byte]uint64{'y': 365 * 86400, 'm': 30 * 86400, 'd': 86400, 'h': 3600}

	if len(s) < 2 {
		return 0, errors.New("key lifetime is an integer and a unit: y (years), m (months of 30 days), d (days) or h (hours)", z.Str("lifetime", s))
	}

	unit, ok := units[s[len(s)-1]]
	n, err := strconv.ParseUint(s[:len(s)-1], 10, 32)

	if !ok || err != nil || n == 0 {
		return 0, errors.New("key lifetime is a positive integer and a unit: y (years), m (months of 30 days), d (days) or h (hours)", z.Str("lifetime", s))
	}

	return (n*unit + epochSeconds - 1) / epochSeconds, nil
}

// keyLifetimeFlag is the --key-lifetime flag: it keeps the epochs of the parsed lifetime in the config.
type keyLifetimeFlag struct {
	text   string
	epochs *uint64
}

func (f *keyLifetimeFlag) String() string { return f.text }

func (*keyLifetimeFlag) Type() string { return "lifetime" }

func (f *keyLifetimeFlag) Set(s string) error {
	epochs, err := parseKeyLifetime(s)
	if err != nil {
		return err
	}

	f.text, *f.epochs = s, epochs

	return nil
}

// bindLeanXMSSKeyFlags binds the flags of the leanXMSS keys of a new definition, shared by charon create cluster and
// charon create dkg.
func bindLeanXMSSKeyFlags(cmd *cobra.Command, lifetime *uint64, minimal *bool) {
	flag := &keyLifetimeFlag{epochs: lifetime}
	if err := flag.Set(defaultKeyLifetime); err != nil {
		panic(err) // A constant.
	}

	cmd.Flags().Var(flag, "key-lifetime", "How long each validator key can sign for, from its start (the later of the network's Izar fork and the definition's creation): an integer and a unit, y (years of 365 days), m (months of 30 days, not minutes), d (days) or h (hours, for tests and devnets). Izar has no key rotation, which is expected in a following fork, so the default of 3y leaves a wide margin; a shorter lifetime means faster key generation.")
	cmd.Flags().BoolVar(minimal, "minimal", false, "Smaller, faster key generation: these validators won't take part in the payload timeliness committee (PTC), which earns no rewards.")
}

// leanXMSSLayout returns the definition layout of the --minimal choice: orbit-v0-minimal, orbit-v0 without the PTC window.
func leanXMSSLayout(minimal bool) string {
	if minimal {
		return cluster.LayoutOrbitV0Minimal
	}

	return cluster.LayoutOrbitV0
}

// bindPQClusterFlags binds the leanXMSS flags of charon create cluster.
func bindPQClusterFlags(cmd *cobra.Command, conf *clusterConfig) {
	f := cmd.Flags()
	f.StringVar(&conf.PQConf.PasswordFile, "keystore-password-file", "", "File with the password of every keystore; empty generates a random password per keystore (keystore-<i>.txt).")
	bindLeanXMSSKeyFlags(cmd, &conf.KeyLifetimeEpochs, &conf.Minimal)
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
