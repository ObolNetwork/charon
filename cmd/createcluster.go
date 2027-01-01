// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"

	"github.com/obolnetwork/charon/app"
	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth1wrap"
	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/obolapi"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/cluster/proposerconfig"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/protocols"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/deposit"
	"github.com/obolnetwork/charon/eth2util/enr"
	"github.com/obolnetwork/charon/eth2util/keymanager"
	"github.com/obolnetwork/charon/eth2util/keystore"
	"github.com/obolnetwork/charon/eth2util/registration"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/tbls"
	"github.com/obolnetwork/charon/tbls/tblsconv"
)

const (
	defaultNetwork = "mainnet"
	minNodes       = 3
)

type clusterConfig struct {
	Name       string
	ClusterDir string
	DefFile    string
	Clean      bool

	KeymanagerAddrs      []string
	KeymanagerAuthTokens []string

	NumNodes          int
	Threshold         int
	FeeRecipientAddrs []string
	WithdrawalAddrs   []string
	Network           string
	NumDVs            int

	DepositAmounts []int // Amounts specified in ETH (integers).

	SplitKeys    bool
	SplitKeysDir string

	InsecureKeys bool

	PublishAddr string
	Publish     bool

	ConsensusProtocol string

	TargetGasLimit uint

	Compounding bool

	testnetConfig eth2util.Network

	ExecutionEngineAddr string

	Zipped bool

	// BuilderURLs are the builders of a new cluster definition.
	BuilderURLs []string

	// PQ makes a leanXMSS (v2) cluster with a trusted dealer: the charon create cluster command always sets it. The
	// BLS path remains for tests of the v1 tooling that call runCreateCluster directly.
	PQ bool
	// KeyLifetimeEpochs is the leanXMSS keys' attestation window in epochs.
	KeyLifetimeEpochs uint64
	PQConf            pq.Config
}

func newCreateClusterCmd(runFunc func(context.Context, io.Writer, clusterConfig) error) *cobra.Command {
	var conf clusterConfig

	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Create private keys and configuration files needed to run a distributed validator cluster locally",
		Long: "Creates a local charon cluster configuration including validator keys, charon p2p keys, cluster-lock.json and deposit-data.json file(s). " +
			"As in v1, this command is a trusted dealer: it makes every key on this machine and sees every secret. " +
			"For keys no single party ever holds, use charon create dkg, then charon dkg. " +
			"See flags for supported features.",
		RunE: func(cmd *cobra.Command, args []string) error { //nolint:revive // keep args variable name for clarity
			return runFunc(cmd.Context(), cmd.OutOrStdout(), conf)
		},
	}

	bindClusterFlags(cmd.Flags(), &conf)
	bindInsecureFlags(cmd.Flags(), &conf.InsecureKeys)
	bindNetworkFlags(cmd.Flags(), &conf.Network, &conf.testnetConfig)
	bindBuilderURLsFlag(cmd, &conf.BuilderURLs)
	bindPQClusterFlags(cmd, &conf)

	wrapPreRunE(cmd, func(cmd *cobra.Command, _ []string) error {
		conf.PQ = true

		thresholdPresent := cmd.Flags().Lookup("threshold").Changed

		if thresholdPresent {
			return cluster.ValidateThreshold(conf.Threshold, conf.NumNodes)
		}

		return nil
	})

	return cmd
}

func bindClusterFlags(flags *pflag.FlagSet, config *clusterConfig) {
	flags.StringVar(&config.Name, "name", "", "The cluster name")
	flags.StringVar(&config.ClusterDir, "cluster-dir", "./", "The target folder to create the cluster in.")
	flags.StringVar(&config.DefFile, "definition-file", "", "Optional path to a cluster definition file or an HTTP URL. This overrides all other configuration flags.")
	flags.StringSliceVar(&config.KeymanagerAddrs, "keymanager-addresses", nil, "Comma separated list of keymanager URLs to import validator key shares to. Note that multiple addresses are required, one for each node in the cluster, with node0's keyshares being imported to the first address, node1's keyshares to the second, and so on.")
	flags.StringSliceVar(&config.KeymanagerAuthTokens, "keymanager-auth-tokens", nil, "Authentication bearer tokens to interact with the keymanager URLs. Don't include the \"Bearer\" symbol, only include the api-token.")
	flags.IntVar(&config.NumNodes, "nodes", 0, "The number of charon nodes in the cluster. Minimum is 3.")
	flags.IntVar(&config.Threshold, "threshold", 0, "Optional override of threshold required for signature reconstruction. Defaults to ceil(n*2/3) if zero. Warning, non-default values decrease security.")
	flags.StringSliceVar(&config.FeeRecipientAddrs, "fee-recipient-addresses", nil, "Comma separated list of Ethereum addresses of the fee recipient for each validator. Either provide a single fee recipient address or fee recipient addresses for each validator. Used for the validators' builder registrations before the gloas fork, and as the proposer config's initial fee recipients, which apply from gloas.")
	flags.StringSliceVar(&config.WithdrawalAddrs, "withdrawal-addresses", nil, "Comma separated list of Ethereum addresses to receive the returned stake and accrued rewards for each validator. Either provide a single withdrawal address or withdrawal addresses for each validator.")
	flags.IntVar(&config.NumDVs, "num-validators", 0, "The number of distributed validators needed in the cluster.")
	flags.BoolVar(&config.SplitKeys, "split-existing-keys", false, "Split an existing validator's private key into a set of distributed validator private key shares. Deposit data files are re-created using the provided withdrawal addresses; do not submit deposits for validators that are already active.")
	flags.StringVar(&config.SplitKeysDir, "split-keys-dir", "", "Directory containing keys to split. Expects keys in keystore-*.json and passwords in keystore-*.txt. Requires --split-existing-keys.")
	flags.StringVar(&config.PublishAddr, "publish-address", "https://api.obol.tech/v1", "The URL to publish the lock file to.")
	flags.BoolVar(&config.Publish, "publish", false, "Publish the lock file and the signed proposer config to obol-api.")
	flags.IntSliceVar(&config.DepositAmounts, "deposit-amounts", nil, "List of partial deposit amounts (integers) in ETH. Values must sum up to at least 32ETH.")
	flags.StringVar(&config.ConsensusProtocol, "consensus-protocol", "", "Preferred consensus protocol name for the cluster. Selected automatically when not specified.")
	flags.UintVar(&config.TargetGasLimit, "target-gas-limit", 200000000, "Target gas limit of the validators' builder registrations, and of the initial proposer config. From gloas, the proposer config sets the gas limit.")
	flags.BoolVar(&config.Compounding, "compounding", false, "Enable compounding rewards for validators by using 0x02 withdrawal credentials.")
	flags.StringVar(&config.ExecutionEngineAddr, "execution-client-rpc-endpoint", "", "The address of the execution engine JSON-RPC API.")
	flags.BoolVar(&config.Zipped, "zipped", false, "Create a tar archive compressed with gzip of the cluster directory after creation.")
}

func bindNetworkFlags(flags *pflag.FlagSet, network *string, testnetConfig *eth2util.Network) {
	flags.StringVar(network, "network", "mainnet", "Ethereum network to create validators for. Options: mainnet, goerli, sepolia, hoodi, gnosis, chiado.")
	bindTestnetFlags(flags, testnetConfig)
}

// bindTestnetFlags binds a custom test network: commands that read a v2 lock need its network, as the keys' leaves
// derive from it.
func bindTestnetFlags(flags *pflag.FlagSet, testnetConfig *eth2util.Network) {
	flags.StringVar(&testnetConfig.Name, "testnet-name", "", "Name of the custom test network.")
	flags.StringVar(&testnetConfig.GenesisForkVersionHex, "testnet-fork-version", "", "Genesis fork version of the custom test network (in hex).")
	flags.Uint64Var(&testnetConfig.ChainID, "testnet-chain-id", 0, "Chain ID of the custom test network.")
	flags.Int64Var(&testnetConfig.GenesisTimestamp, "testnet-genesis-timestamp", 0, "Genesis timestamp of the custom test network.")
	bindTestnetPQFlags(flags, testnetConfig)
}

// bindTestnetPQFlags binds the custom test network's slot duration and Izar fork epoch: a leanXMSS key's leaves are
// anchored at the Izar fork epoch, and its start is the epoch of the definition timestamp.
func bindTestnetPQFlags(flags *pflag.FlagSet, testnetConfig *eth2util.Network) {
	flags.Uint64Var(&testnetConfig.SlotDuration, "testnet-slot-duration", 12, "Slot duration of the custom test network, in seconds.")
	flags.Var(&uint64Ptr{p: &testnetConfig.PQForkEpoch}, "testnet-izar-fork-epoch", "Izar (post-quantum) fork epoch of the custom test network.")
}

// uint64Ptr is a pflag.Value that sets *p only when the flag is given.
type uint64Ptr struct{ p **uint64 }

func (u *uint64Ptr) String() string {
	if u.p == nil || *u.p == nil {
		return ""
	}

	return strconv.FormatUint(**u.p, 10)
}

func (u *uint64Ptr) Set(s string) error {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return errors.Wrap(err, "parse uint64")
	}

	*u.p = &v

	return nil
}

func (*uint64Ptr) Type() string { return "uint64" }

func bindInsecureFlags(flags *pflag.FlagSet, insecureKeys *bool) {
	flags.BoolVar(insecureKeys, "insecure-keys", false, "Generates insecure keystore files. This should never be used. It is not supported on mainnet.")
}

func runCreateCluster(ctx context.Context, w io.Writer, conf clusterConfig) error {
	if conf.PQ {
		return runCreatePQCluster(ctx, w, conf)
	}

	// Map prater to goerli to ensure backwards compatibility with older cluster definitions and cluster locks.
	if conf.Network == eth2util.Prater {
		conf.Network = eth2util.Goerli.Name
	}

	var (
		def cluster.Definition
		err error
	)

	if conf.DefFile != "" { // Load definition from DefFile
		def, err = loadDefinition(ctx, conf.DefFile, conf.ExecutionEngineAddr)
		if err != nil {
			return err
		}

		conf.NumNodes = len(def.Operators)
		conf.Threshold = def.Threshold
	}

	if err = validateCreateConfig(ctx, conf); err != nil {
		return err
	}

	var network string
	if conf.DefFile != "" {
		network, err = eth2util.ForkVersionToNetwork(def.ForkVersion)
	} else {
		_, network, err = networkFromConfig(conf)
	}

	if err != nil {
		return err
	}

	// Reject insecure keys as soon as the network is known, before any keys are read or generated.
	if err := validateInsecureKeysFlag(ctx, conf.InsecureKeys, network); err != nil {
		return err
	}

	var secrets []tbls.PrivateKey

	// If we're splitting keys, read them from SplitKeysDir and set conf.NumDVs to the amount of
	// secrets we read.
	// If SplitKeys wasn't set, we wouldn't have reached this part of code because validateCreateConfig()
	// would've already errored.
	if conf.SplitKeys {
		// Load keys in strict file index order when per-validator addresses may differ,
		// so that keystore-N.json is paired with the Nth withdrawal and fee recipient address.
		useSequencedKeys := len(conf.WithdrawalAddrs) > 1 || len(conf.FeeRecipientAddrs) > 1
		if conf.DefFile != "" {
			// A definition file replicates a single provided address for each validator,
			// so only distinct addresses require strict key file ordering.
			useSequencedKeys = hasDistinctAddrs(def.WithdrawalAddresses()) || hasDistinctAddrs(def.FeeRecipientAddresses())
		}

		secrets, err = getKeys(conf.SplitKeysDir, useSequencedKeys)
		if err != nil {
			return err
		}

		log.Debug(ctx, "Read keys from split-keys-dir", z.Int("count", len(secrets)))

		// Needed if --split-existing-keys is called without a definition file.
		conf.NumDVs = len(secrets)
	}

	var depositAmounts []eth2p0.Gwei

	// Get a cluster definition, either from a definition file or from the config.
	if conf.DefFile != "" {
		eth1Cl := eth1wrap.NewDefaultEthClientRunner(conf.ExecutionEngineAddr)
		if err = eth1wrap.RunAndWait(ctx, eth1Cl); err != nil {
			return err
		}

		// Validate the provided definition.
		err = validateDef(ctx, conf.KeymanagerAddrs, def, network, eth1Cl)
		if err != nil {
			return err
		}

		conf.Network = network
		conf.TargetGasLimit = def.TargetGasLimit
		conf.Compounding = def.Compounding
		depositAmounts = def.DepositAmounts
	} else { // Create new definition from cluster config
		def, err = newDefFromConfig(ctx, conf)
		if err != nil {
			return err
		}

		depositAmounts = deposit.EthsToGweis(conf.DepositAmounts)
	}

	// Reject bad builders before any work: they are signed by every operator.
	err = proposerconfig.ValidateBuilderURLs("definition builders", def.BuilderURLs)
	if err != nil {
		return err
	}

	if len(depositAmounts) == 0 {
		depositAmounts = deposit.DefaultDepositAmounts(conf.Compounding)
	}

	if len(secrets) == 0 {
		// this is the case in which split-keys is undefined and user passed validator amount on CLI
		secrets, err = generateKeys(def.NumValidators)
		if err != nil {
			return err
		}
	}

	if len(secrets) != def.NumValidators {
		return errors.New("number of keys read from disk differs from cluster definition", z.Int("disk", len(secrets)), z.Int("definition", def.NumValidators))
	}

	numNodes := len(def.Operators)

	// Generate threshold bls key shares
	pubkeys, shareSets, err := getTSSShares(secrets, def.Threshold, numNodes)
	if err != nil {
		return err
	}

	// Create cluster directory at the given location.
	if err := os.MkdirAll(conf.ClusterDir, 0o755); err != nil {
		return errors.Wrap(err, "mkdir")
	}

	// Create operators and their enr node keys
	ops, nodeKeys, err := getOperators(numNodes, conf.ClusterDir)
	if err != nil {
		return err
	}

	def.Operators = ops

	keysToDisk := len(conf.KeymanagerAddrs) == 0
	if keysToDisk { // Save keys to disk
		if err = writeKeysToDisk(numNodes, conf.ClusterDir, conf.InsecureKeys, shareSets); err != nil {
			return err
		}
	} else { // Or else save keys to keymanager
		if err = writeKeysToKeymanager(ctx, conf, numNodes, shareSets); err != nil {
			return err
		}
	}

	depositDatas, err := createDepositDatas(def.WithdrawalAddresses(), network, secrets, depositAmounts, def.Compounding)
	if err != nil {
		return err
	}

	// Write deposit-data files
	if err = deposit.WriteClusterDepositDataFiles(depositDatas, network, conf.ClusterDir, numNodes); err != nil {
		return err
	}

	valRegs, err := createValidatorRegistrations(ctx, def.FeeRecipientAddresses(), secrets, def.ForkVersion, conf.SplitKeys, conf.TargetGasLimit)
	if err != nil {
		return err
	}

	vals, err := getValidators(pubkeys, shareSets, depositDatas, valRegs)
	if err != nil {
		return err
	}

	lock := cluster.Lock{
		Definition: def,
		Validators: vals,
	}

	lock, err = lock.SetLockHash()
	if err != nil {
		return err
	}

	lock.SignatureAggregate, err = aggSign(shareSets, lock.LockHash)
	if err != nil {
		return err
	}

	for _, opKey := range nodeKeys {
		nodeSig, err := k1util.Sign(opKey, lock.LockHash)
		if err != nil {
			return err
		}

		lock.NodeSignatures = append(lock.NodeSignatures, nodeSig)
	}

	if err := lock.VerifyContents(); err != nil {
		return errors.Wrap(err, "invalid cluster lock contents")
	}

	proposerConfig, err := signProposerConfig(lock, def.FeeRecipientAddresses(), proposerconfig.DefinitionSeed(def), nodeKeys)
	if err != nil {
		return err
	}

	// dashboardURL is the Launchpad dashboard url for a given lock file.
	// If empty, either conf.Publish wasn't specified or there was a processing error in publishing
	// the generated lock file.
	var dashboardURL string

	// Write cluster-lock file
	if conf.Publish {
		if dashboardURL, err = writeLockToAPI(ctx, conf.PublishAddr, lock); err != nil {
			log.Warn(ctx, "Couldn't publish lock file to Obol API", err)
		} else if err = writeProposerConfigToAPI(ctx, conf.PublishAddr, proposerConfig); err != nil {
			// After the lock, the Obol API verifies the proposer config against it.
			log.Warn(ctx, "Couldn't publish proposer config to Obol API", err)
		}
	}

	if err = writeLock(lock, conf.ClusterDir, numNodes); err != nil {
		return err
	}

	if err = writeProposerConfig(proposerConfig, lock, conf.ClusterDir); err != nil {
		return err
	}

	if conf.Zipped {
		if err = app.BundleOutput(conf.ClusterDir, "cluster.tar.gz"); err != nil {
			return err
		}
	}

	if conf.SplitKeys {
		writeWarning(w)
	}

	if err := writeOutput(w, conf.SplitKeys, conf.ClusterDir, numNodes, keysToDisk, conf.Zipped); err != nil {
		return err
	}

	if dashboardURL != "" {
		log.Info(ctx, "You can find your newly-created cluster dashboard here: "+dashboardURL)
	}

	return nil
}

// validateCreateConfig returns an error if any of the provided config parameters are invalid.
func validateCreateConfig(ctx context.Context, conf clusterConfig) error {
	if conf.NumNodes == 0 && conf.DefFile == "" { // if there's a definition file, infer this value from it later
		return errors.New("missing --nodes flag")
	}

	// Check for valid network configuration.
	if err := validateNetworkConfig(conf.Network, conf.testnetConfig); err != nil {
		return errors.Wrap(err, "get network config")
	}

	if err := detectNodeDirs(conf.ClusterDir, conf.NumNodes); err != nil {
		return err
	}

	// Ensure sufficient auth tokens are provided for the keymanager addresses
	if len(conf.KeymanagerAddrs) != len(conf.KeymanagerAuthTokens) {
		return errors.New("number of --keymanager-addresses does not match number of --keymanager-auth-tokens, please fix configuration flags")
	}

	if len(conf.DepositAmounts) > 0 {
		amounts := deposit.EthsToGweis(conf.DepositAmounts)

		if err := deposit.VerifyDepositAmounts(amounts, conf.Compounding); err != nil {
			return err
		}
	}

	for _, addr := range conf.KeymanagerAddrs {
		keymanagerURL, err := url.ParseRequestURI(addr)
		if err != nil {
			return errors.Wrap(err, "parse keymanager address", z.Str("addr", addr))
		}

		if keymanagerURL.Scheme == httpScheme {
			log.Warn(ctx, "Keymanager URL does not use https protocol", nil, z.Str("addr", addr))
		}
	}

	if conf.SplitKeys {
		if conf.NumDVs != 0 {
			return errors.New("--num-validators not supported with --split-existing-keys, fix configuration flags")
		}
	} else if conf.NumDVs == 0 && conf.DefFile == "" { // if there's a definition file, infer this value from it later
		return errors.New("missing --num-validators flag")
	}

	// Don't allow cluster size to be less than 3.
	if conf.NumNodes < minNodes {
		return errors.New("number of operators is below minimum", z.Int("operators", conf.NumNodes), z.Int("min", minNodes))
	}

	if len(conf.ConsensusProtocol) > 0 && !protocols.IsSupportedProtocolName(conf.ConsensusProtocol) {
		return errors.New("unsupported consensus protocol", z.Str("protocol", conf.ConsensusProtocol))
	}

	return nil
}

// detectNodeDirs returns error if there's a `nodeX`-style directory in clusterDir.
func detectNodeDirs(clusterDir string, nodeAmount int) error {
	for idx := range nodeAmount {
		absPath, err := filepath.Abs(nodeDir(clusterDir, idx))
		if err != nil {
			return errors.Wrap(err, "absolute path retrieval")
		}

		if _, err := os.Stat(filepath.Join(absPath, clusterLockFile)); err == nil {
			return errors.New("existing node directory found, please delete it before running this command", z.Str("node_path", absPath))
		}
	}

	return nil
}

// signDepositDatas returns a list of DepositData for each partial deposit amount.
func signDepositDatas(secrets []tbls.PrivateKey, withdrawalAddresses []string, network string, depositAmounts []eth2p0.Gwei, compouding bool) ([][]eth2p0.DepositData, error) {
	if len(secrets) != len(withdrawalAddresses) {
		return nil, errors.New("insufficient withdrawal addresses")
	}

	if len(depositAmounts) == 0 {
		return nil, errors.New("empty deposit amounts")
	}

	var dd [][]eth2p0.DepositData

	for _, depositAmount := range depositAmounts {
		var datas []eth2p0.DepositData

		for i, secret := range secrets {
			withdrawalAddr, err := eth2util.ChecksumAddress(withdrawalAddresses[i])
			if err != nil {
				return nil, err
			}

			pk, err := tbls.SecretToPublicKey(secret)
			if err != nil {
				return nil, errors.Wrap(err, "secret to pubkey")
			}

			msg, err := deposit.NewMessage(eth2p0.BLSPubKey(pk), withdrawalAddr, depositAmount, compouding)
			if err != nil {
				return nil, err
			}

			sigRoot, err := deposit.GetMessageSigningRoot(msg, network)
			if err != nil {
				return nil, err
			}

			sig, err := tbls.Sign(secret, sigRoot[:])
			if err != nil {
				return nil, err
			}

			datas = append(datas, eth2p0.DepositData{
				PublicKey:             msg.PublicKey,
				WithdrawalCredentials: msg.WithdrawalCredentials,
				Amount:                msg.Amount,
				Signature:             tblsconv.SigToETH2(sig),
			})
		}

		dd = append(dd, datas)
	}

	return dd, nil
}

// signValidatorRegistrations returns a slice of validator registrations for each private key in secrets.
func signValidatorRegistrations(secrets []tbls.PrivateKey, feeAddresses []string, forkVersion []byte, useCurrentTimestamp bool, targetGasLimit uint) ([]core.VersionedSignedValidatorRegistration, error) {
	if len(secrets) != len(feeAddresses) {
		return nil, errors.New("insufficient fee addresses")
	}

	var datas []core.VersionedSignedValidatorRegistration

	for i, secret := range secrets {
		feeAddress, err := eth2util.ChecksumAddress(feeAddresses[i])
		if err != nil {
			return nil, err
		}

		pk, err := tbls.SecretToPublicKey(secret)
		if err != nil {
			return nil, errors.Wrap(err, "secret to pubkey")
		}

		var timestamp time.Time
		if useCurrentTimestamp {
			// Used in --split-existing-keys mode
			timestamp = time.Now().UTC()
		} else {
			timestamp, err = eth2util.ForkVersionToGenesisTime(forkVersion)
			if err != nil {
				return nil, err
			}
		}

		unsignedReg, err := registration.NewMessage(
			eth2p0.BLSPubKey(pk),
			feeAddress,
			uint64(targetGasLimit),
			timestamp,
		)
		if err != nil {
			return nil, errors.Wrap(err, "registration creation")
		}

		sigRoot, err := registration.GetMessageSigningRoot(unsignedReg, eth2p0.Version(forkVersion))
		if err != nil {
			return nil, err
		}

		sig, err := tbls.Sign(secret, sigRoot[:])
		if err != nil {
			return nil, err
		}

		reg, err := core.NewVersionedSignedValidatorRegistration(&eth2api.VersionedSignedValidatorRegistration{
			Version: eth2spec.BuilderVersionV1,
			V1: &eth2v1.SignedValidatorRegistration{
				Message:   unsignedReg,
				Signature: tblsconv.SigToETH2(sig),
			},
		})
		if err != nil {
			return nil, errors.Wrap(err, "versioned signed validator registration creation")
		}

		datas = append(datas, reg)
	}

	return datas, nil
}

// getTSSShares splits the secrets and returns the threshold key shares.
func getTSSShares(secrets []tbls.PrivateKey, threshold, numNodes int) ([]tbls.PublicKey, [][]tbls.PrivateKey, error) {
	var (
		dvs    []tbls.PublicKey
		splits [][]tbls.PrivateKey
	)

	for _, secret := range secrets {
		shares, err := tbls.ThresholdSplit(secret, uint(numNodes), uint(threshold))
		if err != nil {
			return nil, nil, err
		}

		// preserve order when transforming from map of private shares to array of private keys
		secretSet := make([]tbls.PrivateKey, len(shares))
		for i := 1; i <= len(shares); i++ {
			secretSet[i-1] = shares[i]
		}

		splits = append(splits, secretSet)

		pubkey, err := tbls.SecretToPublicKey(secret)
		if err != nil {
			return nil, nil, err
		}

		dvs = append(dvs, pubkey)
	}

	return dvs, splits, nil
}

func writeWarning(w io.Writer) {
	var sb strings.Builder

	_, _ = sb.WriteString("\n")
	_, _ = sb.WriteString("***************** WARNING: Splitting keys **********************\n")
	_, _ = sb.WriteString(" Please make sure any existing validator has been shut down for\n")
	_, _ = sb.WriteString(" at least 2 finalized epochs before starting the charon cluster,\n")
	_, _ = sb.WriteString(" otherwise slashing could occur.                               \n")
	_, _ = sb.WriteString("****************************************************************\n")
	_, _ = sb.WriteString("\n")

	_, _ = w.Write([]byte(sb.String()))
}

// getKeys fetches secret keys from splitKeysDir.
func getKeys(splitKeysDir string, useSequencedKeys bool) ([]tbls.PrivateKey, error) {
	if splitKeysDir == "" {
		return nil, errors.New("--split-keys-dir required when splitting keys")
	}

	if useSequencedKeys {
		files, err := keystore.LoadFilesUnordered(splitKeysDir)
		if err != nil {
			return nil, err
		}

		return files.SequencedKeys()
	}

	files, err := keystore.LoadFilesRecursively(splitKeysDir)
	if err != nil {
		return nil, err
	}

	return files.Keys(), nil
}

// generateKeys generates numDVs amount of tbls.PrivateKeys.
func generateKeys(numDVs int) ([]tbls.PrivateKey, error) {
	var secrets []tbls.PrivateKey

	for range numDVs {
		secret, err := tbls.GenerateSecretKey()
		if err != nil {
			return nil, err
		}

		secrets = append(secrets, secret)
	}

	return secrets, nil
}

// createDepositDatas creates a slice of deposit datas using the provided parameters and returns it.
func createDepositDatas(withdrawalAddresses []string, network string, secrets []tbls.PrivateKey, depositAmounts []eth2p0.Gwei, compounding bool) ([][]eth2p0.DepositData, error) {
	if len(secrets) != len(withdrawalAddresses) {
		return nil, errors.New("insufficient withdrawal addresses")
	}

	if len(depositAmounts) == 0 {
		return nil, errors.New("empty deposit amounts")
	}

	depositAmounts = deposit.DedupAmounts(depositAmounts)

	return signDepositDatas(secrets, withdrawalAddresses, network, depositAmounts, compounding)
}

// createValidatorRegistrations creates a slice of builder validator registrations using the provided parameters and returns it.
func createValidatorRegistrations(ctx context.Context, feeAddresses []string, secrets []tbls.PrivateKey, forkVersion []byte, useCurrentTimestamp bool, targetGasLimit uint) ([]core.VersionedSignedValidatorRegistration, error) {
	if len(feeAddresses) != len(secrets) {
		return nil, errors.New("insufficient fee addresses")
	}

	if targetGasLimit == 0 {
		log.Warn(ctx, "", errors.New("custom target gas limit not supported, setting to default", z.Uint("default_gas_limit", registration.DefaultGasLimit)))
		targetGasLimit = registration.DefaultGasLimit
	}

	return signValidatorRegistrations(secrets, feeAddresses, forkVersion, useCurrentTimestamp, targetGasLimit)
}

// writeLock creates a cluster lock and writes it to disk for all peers.
func writeLock(lock cluster.Lock, clusterDir string, numNodes int) error {
	b, err := json.MarshalIndent(lock, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal cluster lock")
	}

	for i := range numNodes {
		lockPath := path.Join(nodeDir(clusterDir, i), "cluster-lock.json")

		err = os.WriteFile(lockPath, b, 0o400) // read-only
		if err != nil {
			return errors.Wrap(err, "write cluster lock")
		}
	}

	return nil
}

// signProposerConfig returns the lock's revision 1 proposer config signed by every operator key.
func signProposerConfig(lock cluster.Lock, feeRecipients []string, seed proposerconfig.Seed, nodeKeys []*k1.PrivateKey) (proposerconfig.Document, error) {
	cfg, err := proposerconfig.NewConfig(lock, feeRecipients, seed.GasLimit, seed.Builder())
	if err != nil {
		return proposerconfig.Document{}, errors.Wrap(err, "proposer config")
	}

	doc := proposerconfig.Document{
		Version:  proposerconfig.Version,
		LockHash: lock.LockHash,
		Revision: 1,
		Config:   cfg,
	}

	for i, key := range nodeKeys {
		sig, err := proposerconfig.Sign(doc, key)
		if err != nil {
			return proposerconfig.Document{}, errors.Wrap(err, "sign proposer config", z.Int("operator", i))
		}

		doc.Signatures = append(doc.Signatures, proposerconfig.Signature{Operator: i, Signature: sig})
	}

	err = proposerconfig.Verify(doc, lock)
	if err != nil {
		return proposerconfig.Document{}, errors.Wrap(err, "verify signed proposer config")
	}

	return doc, nil
}

// writeProposerConfig writes the proposer config to every node's vc-config directory, keyed by its pubshares.
func writeProposerConfig(doc proposerconfig.Document, lock cluster.Lock, clusterDir string) error {
	for i := range lock.Operators {
		err := proposerconfig.Write(proposerconfig.FilePath(nodeDir(clusterDir, i)), doc, lock, cluster.NodeIdx{PeerIdx: i, ShareIdx: i + 1})
		if err != nil {
			return errors.Wrap(err, "write proposer config", z.Int("node", i))
		}
	}

	return nil
}

// getValidators returns distributed validators from the provided dv public keys and keyshares.
// It creates new peers from the provided config and saves validator keys to disk for each peer.
func getValidators(
	dvsPubkeys []tbls.PublicKey,
	dvPrivShares [][]tbls.PrivateKey,
	depositDatas [][]eth2p0.DepositData,
	valRegs []core.VersionedSignedValidatorRegistration,
) ([]cluster.DistValidator, error) {
	depositDatasMap := make(map[tbls.PublicKey][]eth2p0.DepositData, len(dvsPubkeys))

	for amountIndex := range depositDatas {
		for ddIndex := range depositDatas[amountIndex] {
			dd := depositDatas[amountIndex][ddIndex]
			pk := tbls.PublicKey(dd.PublicKey)
			depositDatasMap[pk] = append(depositDatasMap[pk], dd)
		}
	}

	var vals []cluster.DistValidator

	for idx, dv := range dvsPubkeys {
		privShares := dvPrivShares[idx]

		var pubshares [][]byte

		for _, ps := range privShares {
			pubk, err := tbls.SecretToPublicKey(ps)
			if err != nil {
				return nil, errors.Wrap(err, "public key generation")
			}

			pubshares = append(pubshares, pubk[:])
		}

		regIdx := -1

		for i, reg := range valRegs {
			pubkey, err := reg.PubKey()
			if err != nil {
				return nil, err
			}

			if !bytes.Equal(dv[:], pubkey[:]) {
				continue
			}

			regIdx = i

			break
		}

		if regIdx == -1 {
			return nil, errors.New("validator registration not found")
		}

		clusterReg, err := builderRegistrationFromETH2(valRegs[regIdx])
		if err != nil {
			return nil, errors.Wrap(err, "builder registration to cluster object")
		}

		var partialDepositData []cluster.DepositData

		depositDatasList, ok := depositDatasMap[dv]
		if !ok {
			return nil, errors.New("deposit data not found for distributed validator", z.Str("dv", hex.EncodeToString(dv[:])))
		}

		for _, dd := range depositDatasList {
			partialDepositData = append(partialDepositData, cluster.DepositData{
				PubKey:                dd.PublicKey[:],
				WithdrawalCredentials: dd.WithdrawalCredentials,
				Amount:                int(dd.Amount),
				Signature:             dd.Signature[:],
			})
		}

		vals = append(vals, cluster.DistValidator{
			PubKey:              dv[:],
			PubShares:           pubshares,
			PartialDepositData:  partialDepositData,
			BuilderRegistration: clusterReg,
		})
	}

	return vals, nil
}

// writeKeysToKeymanager writes validator keys to the provided keymanager addresses.
func writeKeysToKeymanager(ctx context.Context, conf clusterConfig, numNodes int, shareSets [][]tbls.PrivateKey) error {
	// Ping all keymanager addresses to check if they are accessible to avoid partial writes
	var clients []keymanager.Client

	for i := range numNodes {
		cl := keymanager.New(conf.KeymanagerAddrs[i], conf.KeymanagerAuthTokens[i])
		if err := cl.VerifyConnection(ctx); err != nil {
			return err
		}

		clients = append(clients, cl)
	}

	for i := range numNodes {
		var (
			keystores []keystore.Keystore
			passwords []string
		)

		for _, shares := range shareSets {
			password, err := randomHex64()
			if err != nil {
				return err
			}

			passwords = append(passwords, password)

			var opts []keystorev4.Option
			if conf.InsecureKeys {
				opts = append(opts, keystorev4.WithCost(new(testing.T), 4))
			}

			store, err := keystore.Encrypt(shares[i], password, rand.Reader, opts...)
			if err != nil {
				return err
			}

			keystores = append(keystores, store)
		}

		err := clients[i].ImportKeystores(ctx, keystores, passwords)
		if err != nil {
			log.Error(ctx, "Failed to import validator keys to keymanager. Check keymanager API connectivity and authentication", err, z.Str("addr", conf.KeymanagerAddrs[i]))
			return err
		}

		log.Info(ctx, "Imported key shares to keymanager",
			z.Str("node", fmt.Sprintf("node%d", i)), z.Str("addr", conf.KeymanagerAddrs[i]))
	}

	log.Info(ctx, "Imported all validator keys to respective keymanagers")

	return nil
}

// writeKeysToDisk writes validator keyshares to disk. It assumes that the directory for each node already exists.
func writeKeysToDisk(numNodes int, clusterDir string, insecureKeys bool, shareSets [][]tbls.PrivateKey) error {
	for i := range numNodes {
		var secrets []tbls.PrivateKey
		for _, shares := range shareSets {
			secrets = append(secrets, shares[i])
		}

		keysDir, err := cluster.CreateValidatorKeysDir(nodeDir(clusterDir, i))
		if err != nil {
			return err
		}

		if insecureKeys {
			if err := keystore.StoreKeysInsecure(secrets, keysDir, keystore.ConfirmInsecureKeys); err != nil {
				return err
			}
		} else {
			if err := keystore.StoreKeys(secrets, keysDir); err != nil {
				return err
			}
		}
	}

	return nil
}

// getOperators returns a list of `n` operators and their respective identity private keys.
// It also creates a new directory corresponding to each node.
func getOperators(n int, clusterDir string) ([]cluster.Operator, []*k1.PrivateKey, error) {
	var (
		ops  []cluster.Operator
		keys []*k1.PrivateKey
	)

	for i := range n {
		record, identityKey, err := newPeer(clusterDir, i)
		if err != nil {
			return nil, nil, err
		}

		ops = append(ops, cluster.Operator{ENR: record.String()})
		keys = append(keys, identityKey)
	}

	return ops, keys, nil
}

// newDefFromConfig returns a new cluster definition using the provided config values.
func newDefFromConfig(ctx context.Context, conf clusterConfig) (cluster.Definition, error) {
	feeRecipientAddrs, withdrawalAddrs, err := validateAddresses(conf.NumDVs, conf.FeeRecipientAddrs, conf.WithdrawalAddrs)
	if err != nil {
		return cluster.Definition{}, err
	}

	forkVersion, network, err := networkFromConfig(conf)
	if err != nil {
		return cluster.Definition{}, err
	}

	// Validate and normalise addresses to their EIP-55 checksummed form before writing them into the definition.
	feeRecipientAddrs, withdrawalAddrs, err = checksumValidatorAddrs(ctx, feeRecipientAddrs, withdrawalAddrs, network, false)
	if err != nil {
		return cluster.Definition{}, err
	}

	var ops []cluster.Operator
	for range conf.NumNodes {
		ops = append(ops, cluster.Operator{})
	}

	threshold := safeThreshold(ctx, conf.NumNodes, conf.Threshold)

	var opts []func(*cluster.Definition)

	opts = append(opts, cluster.WithBuilderURLs(conf.BuilderURLs))

	depositAmounts, compounding := conf.DepositAmounts, conf.Compounding
	if conf.PQ {
		opts = append(opts, cluster.WithLeanXMSS(cluster.DKGAlgoDealer, cluster.LayoutOrbitV0, conf.KeyLifetimeEpochs))
		depositAmounts, compounding = nil, false
	}

	def, err := cluster.NewDefinition(conf.Name, conf.NumDVs, threshold, feeRecipientAddrs,
		withdrawalAddrs, forkVersion, cluster.Creator{}, ops, depositAmounts,
		conf.ConsensusProtocol, conf.TargetGasLimit, compounding, rand.Reader, opts...)
	if err != nil {
		return cluster.Definition{}, err
	}

	return def, nil
}

// networkFromConfig returns the fork version and network name from the network flags.
func networkFromConfig(conf clusterConfig) (forkVersion string, network string, err error) {
	if conf.testnetConfig.IsNonZero() {
		// Custom testnet config takes precedence (already registered in validateCreateConfig via validateNetworkConfig).
		forkVersion = conf.testnetConfig.GenesisForkVersionHex
	} else {
		forkVersion, err = eth2util.NetworkToForkVersion(conf.Network)
		if err != nil {
			return "", "", err
		}
	}

	forkVersionBytes, err := hex.DecodeString(strings.TrimPrefix(forkVersion, "0x"))
	if err != nil {
		return "", "", errors.Wrap(err, "decode fork version", z.Str("fork_version", forkVersion))
	}

	// Unknown (unregistered custom testnet) fork versions resolve to an empty network name, which is
	// never mainnet or gnosis, so the mainnet-only checks are still applied correctly.
	network, _ = eth2util.ForkVersionToNetwork(forkVersionBytes)

	return forkVersion, network, nil
}

// newPeer returns a new peer ENR, generating a p2pkey in node directory.
func newPeer(clusterDir string, peerIdx int) (enr.Record, *k1.PrivateKey, error) {
	dir := nodeDir(clusterDir, peerIdx)

	p2pKey, err := p2p.NewSavedPrivKey(dir)
	if err != nil {
		return enr.Record{}, nil, errors.Wrap(err, "create charon-enr-private-key")
	}

	record, err := enr.New(p2pKey)
	if err != nil {
		return enr.Record{}, nil, errors.Wrap(err, "create charon-enr-private-key")
	}

	return record, p2pKey, nil
}

// writeOutput writes the cluster generation output.
func writeOutput(out io.Writer, splitKeys bool, clusterDir string, numNodes int, keysToDisk, zipped bool) error {
	absClusterDir, err := filepath.Abs(clusterDir)
	if err != nil {
		return errors.Wrap(err, "absolute path retrieval")
	}

	var sb strings.Builder

	_, _ = sb.WriteString("Created charon cluster:\n")
	_, _ = fmt.Fprintf(&sb, " --split-existing-keys=%v\n", splitKeys)
	_, _ = sb.WriteString("\n")
	_, _ = sb.WriteString(strings.TrimSuffix(absClusterDir, "/") + "/\n")
	_, _ = fmt.Fprintf(&sb, "├─ node[0-%d]/\t\t\tDirectory for each node\n", numNodes-1)
	_, _ = sb.WriteString("│  ├─ charon-enr-private-key\tCharon networking private key for node authentication\n")
	_, _ = sb.WriteString("│  ├─ cluster-lock.json\t\tCluster lock defines the cluster lock file which is signed by all nodes\n")

	_, _ = sb.WriteString("│  ├─ vc-config/proposer-config.json\tProposer config signed by all nodes, read by charon run and the validator clients\n")

	_, _ = sb.WriteString("│  ├─ deposit-data-*.json\tDeposit data files are used to activate a Distributed Validator on the DV Launchpad\n")
	if keysToDisk {
		_, _ = sb.WriteString("│  ├─ validator_keys\t\tValidator keystores and password\n")
		_, _ = sb.WriteString("│  │  ├─ keystore-*.json\tValidator private share key for duty signing\n")
		_, _ = sb.WriteString("│  │  ├─ keystore-*.txt\t\tKeystore password files for keystore-*.json\n")
	}

	if zipped {
		_, _ = fmt.Fprintf(&sb, "\nFiles compressed and archived to:\n%s/cluster.tar.gz\n", absClusterDir)
	}

	_, _ = fmt.Fprint(out, sb.String())

	return nil
}

// nodeDir returns a node directory.
func nodeDir(clusterDir string, i int) string {
	return fmt.Sprintf("%s/node%d", clusterDir, i)
}

// validateDef returns an error if the provided cluster definition is invalid.
// The network is the one resolved from the definition's fork version.
func validateDef(ctx context.Context, keymanagerAddrs []string, def cluster.Definition, network string, eth1Cl eth1wrap.EthClientRunner) error {
	if def.NumValidators == 0 {
		return errors.New("--num-validators not set, specify at least one")
	}

	if len(def.Operators) < minNodes {
		return errors.New("insufficient number of nodes", z.Int("num_nodes", len(def.Operators)), z.Int("min", minNodes))
	}

	err := cluster.ValidateThreshold(def.Threshold, len(def.Operators))
	if err != nil {
		return err
	}

	if len(keymanagerAddrs) > 0 && (len(keymanagerAddrs) != len(def.Operators)) {
		return errors.New("number of keymanager addresses does not match number of operators", z.Int("expected", len(def.Operators)), z.Int("got", len(keymanagerAddrs)))
	}

	if len(def.DepositAmounts) > 0 {
		if err := deposit.VerifyDepositAmounts(def.DepositAmounts, def.Compounding); err != nil {
			return errors.Wrap(err, "verify deposit amounts")
		}
	}

	if def.Name == "" {
		return errors.New("name not provided")
	}

	err = def.VerifyHashes()
	if err != nil {
		return err
	}

	err = def.VerifySignatures(eth1Cl)
	if err != nil {
		return err
	}

	if !eth2util.ValidNetwork(network) {
		return errors.New("unsupported network", z.Str("network", network))
	}

	if len(def.ConsensusProtocol) > 0 && !protocols.IsSupportedProtocolName(def.ConsensusProtocol) {
		return errors.New("unsupported consensus protocol", z.Str("protocol", def.ConsensusProtocol))
	}

	// Addresses in an existing definition are covered by its hashes and signatures, so they are
	// only validated here, not normalised.
	_, _, err = checksumValidatorAddrs(ctx, def.FeeRecipientAddresses(), def.WithdrawalAddresses(), network, true)

	return err
}

// validateInsecureKeysFlag returns an error if insecure keys are requested on mainnet or gnosis,
// otherwise it logs a warning when insecure keys are requested.
func validateInsecureKeysFlag(ctx context.Context, insecureKeys bool, network string) error {
	if !insecureKeys {
		return nil
	}

	if isMainOrGnosis(network) {
		return errors.New("insecure keys not supported on mainnet")
	}

	log.Warn(ctx, "Insecure keystores configured. ONLY DO THIS DURING TESTING", nil)

	return nil
}

// aggSign returns a bls aggregate signatures of the message signed by all the shares.
func aggSign(secrets [][]tbls.PrivateKey, message []byte) ([]byte, error) {
	var sigs []tbls.Signature

	for _, shares := range secrets {
		for _, share := range shares {
			sig, err := tbls.Sign(share, message)
			if err != nil {
				return nil, err
			}

			sigs = append(sigs, sig)
		}
	}

	aggSig, err := tbls.Aggregate(sigs)
	if err != nil {
		return nil, errors.Wrap(err, "aggregate signatures")
	}

	return aggSig[:], nil
}

// readFileOrURL returns the content of a local file or of an http(s) URL.
func readFileOrURL(ctx context.Context, source string) ([]byte, error) {
	if validURI(source) {
		return cluster.FetchFile(ctx, source)
	}

	b, err := os.ReadFile(source)
	if err != nil {
		return nil, errors.Wrap(err, "read file")
	}

	return b, nil
}

// loadDefinition returns the cluster definition from disk or an HTTP URL. It also verifies signatures
// and hashes before returning the definition.
func loadDefinition(ctx context.Context, defFile, execEngineAddr string) (cluster.Definition, error) {
	var def cluster.Definition

	// Fetch definition from network if URI is provided
	if validURI(defFile) {
		var err error

		def, err = cluster.FetchDefinition(ctx, defFile)
		if err != nil {
			return cluster.Definition{}, errors.Wrap(err, "read definition")
		}

		log.Info(ctx, "Cluster definition downloaded from URL", z.Str("URL", defFile),
			z.Str("definition_hash", fmt.Sprintf("%#x", def.DefinitionHash)))
	} else { // Fetch definition from disk
		buf, err := os.ReadFile(defFile)
		if err != nil {
			return cluster.Definition{}, errors.Wrap(err, "read definition")
		}

		if err = json.Unmarshal(buf, &def); err != nil {
			return cluster.Definition{}, errors.Wrap(err, "unmarshal definition")
		}

		log.Info(ctx, "Cluster definition loaded from disk", z.Str("path", defFile),
			z.Str("definition_hash", fmt.Sprintf("%#x", def.DefinitionHash)))
	}

	eth1Cl := eth1wrap.NewDefaultEthClientRunner(execEngineAddr)
	if err := eth1wrap.RunAndWait(ctx, eth1Cl); err != nil {
		return cluster.Definition{}, err
	}

	if err := def.VerifySignatures(eth1Cl); err != nil {
		return cluster.Definition{}, err
	}

	if err := def.VerifyHashes(); err != nil {
		return cluster.Definition{}, err
	}

	if def.NumValidators == 0 {
		return cluster.Definition{}, errors.New("no validators specified in the given definition")
	}

	return def, nil
}

// validURI returns true if the input string is a valid HTTP/HTTPS URI.
func validURI(str string) bool {
	u, err := url.ParseRequestURI(str)

	return err == nil && (u.Scheme == httpScheme || u.Scheme == httpsScheme) && u.Host != ""
}

// safeThreshold logs a warning when a non-standard threshold is provided.
func safeThreshold(ctx context.Context, numNodes, threshold int) int {
	safe := cluster.Threshold(numNodes)
	if threshold == 0 {
		return safe
	}

	if threshold != safe {
		log.Warn(ctx, "Non standard threshold provided, this will affect cluster safety", nil,
			z.Int("num_nodes", numNodes), z.Int("threshold", threshold), z.Int("safe_threshold", safe))
	}

	return threshold
}

// randomHex64 returns a random 64 character hex string. It uses crypto/rand.
func randomHex64() (string, error) {
	b := make([]byte, 32)

	_, err := rand.Read(b)
	if err != nil {
		return "", errors.Wrap(err, "read random")
	}

	return hex.EncodeToString(b), nil
}

// writeLockToAPI posts the lock file to obol-api and returns the Launchpad dashboard URL.
func writeLockToAPI(ctx context.Context, publishAddr string, lock cluster.Lock) (string, error) {
	cl, err := obolapi.New(publishAddr)
	if err != nil {
		return "", err
	}

	if err := cl.PublishLock(ctx, lock); err != nil {
		return "", err
	}

	log.Info(ctx, "Published lock file", z.Str("addr", publishAddr))

	return cl.LaunchpadURLForLock(lock), nil
}

// writeProposerConfigToAPI posts the signed proposer config revision to obol-api.
func writeProposerConfigToAPI(ctx context.Context, publishAddr string, doc proposerconfig.Document) error {
	cl, err := obolapi.New(publishAddr)
	if err != nil {
		return err
	}

	if err := cl.PublishProposerConfig(ctx, doc); err != nil {
		return err
	}

	log.Info(ctx, "Published proposer config", z.U64("revision", doc.Revision), z.Str("addr", publishAddr))

	return nil
}

// hasDistinctAddrs returns true if addrs contains more than one distinct address (ignoring case).
func hasDistinctAddrs(addrs []string) bool {
	for _, addr := range addrs {
		if !strings.EqualFold(addr, addrs[0]) {
			return true
		}
	}

	return false
}

func builderRegistrationFromETH2(reg core.VersionedSignedValidatorRegistration) (cluster.BuilderRegistration, error) {
	feeRecipient, err := reg.FeeRecipient()
	if err != nil {
		return cluster.BuilderRegistration{}, errors.Wrap(err, "get fee recipient")
	}

	gasLimit, err := reg.GasLimit()
	if err != nil {
		return cluster.BuilderRegistration{}, errors.Wrap(err, "get gasLimit")
	}

	timestamp, err := reg.Timestamp()
	if err != nil {
		return cluster.BuilderRegistration{}, errors.Wrap(err, "get timestamp")
	}

	pubKey, err := reg.PubKey()
	if err != nil {
		return cluster.BuilderRegistration{}, errors.Wrap(err, "get pubKey")
	}

	return cluster.BuilderRegistration{
		Message: cluster.Registration{
			FeeRecipient: feeRecipient[:],
			GasLimit:     int(gasLimit),
			Timestamp:    timestamp,
			PubKey:       pubKey[:],
		},
		Signature: reg.Signature(),
	}, nil
}
