// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"

	"github.com/obolnetwork/charon/app"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/cluster/proposerconfig"
	"github.com/obolnetwork/charon/dkg"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/deposit"
	"github.com/obolnetwork/charon/eth2util/keystore"
	"github.com/obolnetwork/charon/tbls"
	"github.com/obolnetwork/charon/tbls/tblsconv"
	"github.com/obolnetwork/charon/testutil"
)

//go:generate go test . -run=TestCreateCluster -update

const (
	feeRecipientAddr = "0x0000000000000000000000000000000000000000"
)

func TestCreateCluster(t *testing.T) {
	defPath := "../cluster/examples/cluster-definition-006.json"
	def, err := loadDefinition(context.Background(), defPath, "")
	require.NoError(t, err)

	defPathTwoNodes := "../cluster/examples/cluster-definition-001.json"
	defTwoNodes, err := loadDefinition(context.Background(), defPathTwoNodes, "")
	require.NoError(t, err)

	tests := []struct {
		Name            string
		Config          clusterConfig
		Prep            func(*testing.T, clusterConfig) clusterConfig
		defFileProvider func() []byte
		expectedErr     string
	}{
		{
			Name: "simnet",
			Config: clusterConfig{
				NumNodes:  4,
				Threshold: 3,
				NumDVs:    1,
				Network:   eth2util.Goerli.Name,
			},
		},
		{
			Name: "two partial deposits",
			Config: clusterConfig{
				NumNodes:       4,
				Threshold:      3,
				NumDVs:         1,
				Network:        eth2util.Goerli.Name,
				DepositAmounts: []int{31, 1},
			},
		},
		{
			Name: "four partial deposits",
			Config: clusterConfig{
				NumNodes:       4,
				Threshold:      3,
				NumDVs:         1,
				Network:        eth2util.Goerli.Name,
				DepositAmounts: []int{8, 8, 8, 8},
			},
		},
		{
			Name: "splitkeys",
			Config: clusterConfig{
				NumNodes:  4,
				Threshold: 3,
				SplitKeys: true,
				Network:   eth2util.Goerli.Name,
			},
			Prep: func(t *testing.T, config clusterConfig) clusterConfig {
				t.Helper()

				keyDir := t.TempDir()

				secret1, err := tbls.GenerateSecretKey()
				require.NoError(t, err)
				secret2, err := tbls.GenerateSecretKey()
				require.NoError(t, err)

				err = keystore.StoreKeysInsecure([]tbls.PrivateKey{secret1, secret2}, keyDir, keystore.ConfirmInsecureKeys)
				require.NoError(t, err)

				config.SplitKeysDir = keyDir

				return config
			},
		},
		{
			Name: "splitkeys with cluster definition",
			Config: clusterConfig{
				DefFile:   defPath,
				SplitKeys: true,
				Network:   defaultNetwork,
			},
			Prep: func(t *testing.T, config clusterConfig) clusterConfig {
				t.Helper()

				keyDir := t.TempDir()

				secret1, err := tbls.GenerateSecretKey()
				require.NoError(t, err)
				secret2, err := tbls.GenerateSecretKey()
				require.NoError(t, err)

				err = keystore.StoreKeysInsecure([]tbls.PrivateKey{secret1, secret2}, keyDir, keystore.ConfirmInsecureKeys)
				require.NoError(t, err)

				config.SplitKeysDir = keyDir

				return config
			},
		},
		{
			Name: "splitkeys with cluster definition, but amount of keys read from disk differ",
			Config: clusterConfig{
				DefFile:   defPath,
				SplitKeys: true,
				Network:   defaultNetwork,
			},
			Prep: func(t *testing.T, config clusterConfig) clusterConfig {
				t.Helper()

				keyDir := t.TempDir()

				secret1, err := tbls.GenerateSecretKey()
				require.NoError(t, err)

				err = keystore.StoreKeysInsecure([]tbls.PrivateKey{secret1}, keyDir, keystore.ConfirmInsecureKeys)
				require.NoError(t, err)

				config.SplitKeysDir = keyDir

				return config
			},
			expectedErr: "number of keys read from disk differs from cluster definition",
		},
		{
			Name: "missing nodes amount flag",
			Config: clusterConfig{
				Network: defaultNetwork,
			},
			expectedErr: "missing --nodes flag",
		},
		{
			Name: "missing network flag",
			Config: clusterConfig{
				NumNodes: 4,
			},
			expectedErr: "missing --network flag",
		},
		{
			Name: "missing numdvs with no split keys set",
			Config: clusterConfig{
				NumNodes:  4,
				Threshold: 3,
				NumDVs:    0,
				Network:   defaultNetwork,
			},
			expectedErr: "missing --num-validators flag",
		},
		{
			Name: "splitkeys with numdvs set",
			Config: clusterConfig{
				NumNodes:  4,
				Threshold: 3,
				SplitKeys: true,
				NumDVs:    1,
				Network:   defaultNetwork,
			},
			expectedErr: "--num-validators not supported with --split-existing-keys, fix configuration flags",
		},
		{
			Name: "goerli",
			Config: clusterConfig{
				NumNodes:  minNodes,
				Threshold: 3,
				NumDVs:    2,
				Network:   "goerli",
			},
		},
		{
			Name: "solo flow definition from disk",
			Config: clusterConfig{
				DefFile: defPath,
				Network: eth2util.Goerli.Name,
			},
		},
		{
			Name: "solo flow definition from network",
			Config: clusterConfig{
				Network: eth2util.Goerli.Name,
			},
			defFileProvider: func() []byte {
				data, err := json.Marshal(def)
				require.NoError(t, err)

				return data
			},
		},
		{
			Name: "test with fee recipient and withdrawal addresses",
			Config: clusterConfig{
				Name:      "test_cluster",
				NumNodes:  3,
				Threshold: 3,
				NumDVs:    5,
				Network:   eth2util.Goerli.Name,
			},
			Prep: func(t *testing.T, config clusterConfig) clusterConfig {
				t.Helper()

				config.FeeRecipientAddrs = []string{testutil.RandomChecksummedETHAddress(t, 1)}
				config.WithdrawalAddrs = []string{testutil.RandomChecksummedETHAddress(t, 2)}

				return config
			},
		},
		{
			Name: "custom testnet flags",
			Config: clusterConfig{
				Name:      "testnet",
				NumNodes:  4,
				Threshold: 3,
				NumDVs:    3,
				testnetConfig: eth2util.Network{
					ChainID:               243,
					Name:                  "obolnetwork",
					GenesisForkVersionHex: "0x00000101",
					GenesisTimestamp:      time.Now().Unix(),
				},
			},
		},
		{
			Name: "preferred consensus protocol",
			Config: clusterConfig{
				Name:              "test_cluster",
				NumNodes:          4,
				Threshold:         3,
				NumDVs:            3,
				Network:           defaultNetwork,
				ConsensusProtocol: "unreal",
			},
			expectedErr: "unsupported consensus protocol",
		},
		{
			Name: "test with number of nodes below minimum",
			Config: clusterConfig{
				Name:      "test_cluster",
				NumNodes:  2,
				Threshold: 2,
				NumDVs:    1,
				Network:   eth2util.Goerli.Name,
			},
			defFileProvider: func() []byte {
				data, err := json.Marshal(defTwoNodes)
				require.NoError(t, err)

				return data
			},
			expectedErr: "number of operators is below minimum",
		},
		{
			Name: "custom target gas limit",
			Config: clusterConfig{
				Name:           "test_cluster",
				NumNodes:       4,
				Threshold:      3,
				NumDVs:         3,
				Network:        eth2util.Hoodi.Name,
				TargetGasLimit: 36000000,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.Name, func(t *testing.T) {
			if test.defFileProvider != nil {
				// Serve definition over network
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, err := w.Write(test.defFileProvider())
					require.NoError(t, err)
				}))

				defer srv.Close()

				test.Config.DefFile = srv.URL
			}

			test.Config.InsecureKeys = true
			test.Config.WithdrawalAddrs = []string{zeroAddress}

			test.Config.FeeRecipientAddrs = []string{zeroAddress}
			if test.Config.TargetGasLimit == 0 && test.defFileProvider == nil {
				test.Config.TargetGasLimit = 30000000
			}

			if test.Prep != nil {
				test.Config = test.Prep(t, test.Config)
			}

			testCreateCluster(t, test.Config, def, test.expectedErr)
		})
	}
}

func testCreateCluster(t *testing.T, conf clusterConfig, def cluster.Definition, expectedErr string) {
	t.Helper()

	dir := t.TempDir()
	conf.ClusterDir = dir
	conf.Name = t.Name()

	var buf bytes.Buffer

	err := runCreateCluster(context.Background(), &buf, conf)
	if err != nil {
		log.Error(context.Background(), "runCreateCluster error in test", err)
	}

	if expectedErr != "" {
		require.ErrorContains(t, err, expectedErr)
		return
	}

	require.NoError(t, err)

	t.Run("output", func(t *testing.T) {
		out := bytes.ReplaceAll(buf.Bytes(), []byte(dir), []byte("charon"))
		testutil.RequireGoldenBytes(t, out)
	})

	t.Run("files", func(t *testing.T) {
		l1files, err := filepath.Glob(path.Join(dir, "*"))
		require.NoError(t, err)
		l2files, err := filepath.Glob(path.Join(dir, "*/*"))
		require.NoError(t, err)

		var files []string
		for _, file := range append(l1files, l2files...) {
			files = append(files, strings.TrimPrefix(file, dir+"/"))
		}

		testutil.RequireGoldenJSON(t, files)
	})

	t.Run("valid lock", func(t *testing.T) {
		// Since `cluster-lock.json` is copied into each node directory, use any one of them.
		b, err := os.ReadFile(path.Join(nodeDir(conf.ClusterDir, 0), "cluster-lock.json"))
		require.NoError(t, err)

		var lock cluster.Lock
		require.NoError(t, json.Unmarshal(b, &lock))
		require.NoError(t, lock.VerifyHashes())
		require.NoError(t, lock.VerifySignatures(nil))

		// check that there are lock.Definition.NumValidators different public keys in the validator slice
		vals := make(map[string]struct{})

		amounts := deposit.DedupAmounts(deposit.EthsToGweis(conf.DepositAmounts))
		if len(amounts) == 0 {
			amounts = deposit.DefaultDepositAmounts(conf.Compounding)
		}

		for _, val := range lock.Validators {
			vals[val.PublicKeyHex()] = struct{}{}
			require.Len(t, val.PartialDepositData, len(amounts))

			for i, pdd := range val.PartialDepositData {
				require.EqualValues(t, amounts[i], pdd.Amount)
			}
		}

		require.Len(t, vals, lock.NumValidators)

		if conf.DefFile != "" {
			// Config hash and creator should remain the same
			require.Equal(t, def.ConfigHash, lock.ConfigHash)
			require.Equal(t, def.Creator, lock.Creator)

			for i := range len(def.Operators) {
				// ENRs should be populated
				require.NotNil(t, lock.Operators[i].ENR)
			}
		}

		previousVersions := []string{"v1.0.0", "v1.1.0", "v1.2.0", "v1.3.0", "v1.4.0", "v1.5.0"}
		nowUTC := time.Now().UTC()

		for _, val := range lock.Validators {
			if isAnyVersion(lock.Version, previousVersions...) {
				break
			}

			if isAnyVersion(lock.Version, "v1.6.0", "v1.7.0") {
				require.Len(t, val.PartialDepositData, 1)
			}

			if isAnyVersion(lock.Version, "v1.7.0") {
				require.NotEmpty(t, val.BuilderRegistration)
			}

			if conf.SplitKeys {
				// For SplitKeys mode, builder registration timestamp must be close to Now().
				// This assumes the test does not execute longer than five minutes.
				// We just need to make sure the message timestamp is not a genesis time.
				require.Less(t, nowUTC.Sub(val.BuilderRegistration.Message.Timestamp), 5*time.Minute, "likely a genesis timestamp")
			}
		}

		if isAnyVersion(lock.Version, "v1.7.0") {
			require.NotEmpty(t, lock.NodeSignatures)

			for _, ns := range lock.NodeSignatures {
				require.NotEmpty(t, ns)
			}
		}
	})
}

func TestValidateDef(t *testing.T) {
	ctx := context.Background()
	conf := clusterConfig{
		Name:           "test",
		NumNodes:       4,
		NumDVs:         4,
		Threshold:      3,
		TargetGasLimit: 30000000,
		Network:        eth2util.Goerli.Name,
	}

	for range conf.NumDVs {
		conf.FeeRecipientAddrs = append(conf.FeeRecipientAddrs, testutil.RandomETHAddress())
		conf.WithdrawalAddrs = append(conf.WithdrawalAddrs, zeroAddress)
	}

	definition, err := newDefFromConfig(ctx, conf)
	require.NoError(t, err)

	defPath := "../cluster/examples/cluster-definition-002.json"
	remoteDef, err := loadDefinition(context.Background(), defPath, "")
	require.NoError(t, err)

	t.Run("threshold of half the nodes", func(t *testing.T) {
		def := definition
		def.Threshold = 2

		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Goerli.Name, nil)
		require.ErrorContains(t, err, "threshold below minimum")
	})

	t.Run("zero address", func(t *testing.T) {
		def := definition
		gnosis, err := hex.DecodeString(strings.TrimPrefix(eth2util.Gnosis.GenesisForkVersionHex, "0x"))
		require.NoError(t, err)

		def.ForkVersion = gnosis

		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Gnosis.Name, nil)
		require.Error(t, err, "zero address")
	})

	t.Run("fork versions", func(t *testing.T) {
		def := definition
		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Goerli.Name, nil)
		require.NoError(t, err)

		mainnet, err := hex.DecodeString(strings.TrimPrefix(eth2util.Mainnet.GenesisForkVersionHex, "0x"))
		require.NoError(t, err)

		def.ForkVersion = mainnet

		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Mainnet.Name, nil)
		require.Error(t, err, "zero address")
	})

	t.Run("insufficient keymanager addresses", func(t *testing.T) {
		conf := conf
		conf.KeymanagerAddrs = []string{"127.0.0.1:1234"}

		err = validateDef(ctx, conf.KeymanagerAddrs, definition, eth2util.Goerli.Name, nil)
		require.Error(t, err)
	})

	t.Run("insufficient number of nodes", func(t *testing.T) {
		def := definition
		def.Operators = nil
		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Goerli.Name, nil)
		require.ErrorContains(t, err, "insufficient number of nodes")
	})

	t.Run("name not provided", func(t *testing.T) {
		def := definition
		def.Name = ""
		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Goerli.Name, nil)
		require.ErrorContains(t, err, "name not provided")
	})

	t.Run("zero validators provided", func(t *testing.T) {
		def := definition
		def.NumValidators = 0
		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Goerli.Name, nil)
		require.ErrorContains(t, err, "--num-validators not set, specify at least one")
	})

	t.Run("invalid hash", func(t *testing.T) {
		def := remoteDef
		def.NumValidators = 3
		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Sepolia.Name, nil)
		require.ErrorContains(t, err, "invalid config hash")
	})

	t.Run("invalid config signatures", func(t *testing.T) {
		def := remoteDef
		def.NumValidators = 3
		def, err = def.SetDefinitionHashes()
		require.NoError(t, err)
		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Sepolia.Name, nil)
		require.ErrorContains(t, err, "invalid creator config signature")
	})

	t.Run("unsupported consensus protocol", func(t *testing.T) {
		def := definition
		def.ConsensusProtocol = "unreal"
		err = validateDef(ctx, conf.KeymanagerAddrs, def, eth2util.Goerli.Name, nil)
		require.Error(t, err, "unsupported consensus protocol")
	})
}

// TestNewDefFromConfigValidation verifies that creating a cluster from flags (no --definition-file)
// applies the same address checks as a definition file.
func TestNewDefFromConfigValidation(t *testing.T) {
	ctx := t.Context()
	badChecksum := "0xFB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"

	tests := []struct {
		name         string
		network      string
		feeRecipient string
		withdrawal   string
		expectedErr  string
	}{
		{
			name:         "mainnet valid",
			network:      eth2util.Mainnet.Name,
			feeRecipient: validEthAddr,
			withdrawal:   validEthAddr,
		},
		{
			name:         "mainnet lowercase normalised",
			network:      eth2util.Mainnet.Name,
			feeRecipient: strings.ToLower(validEthAddr),
			withdrawal:   strings.ToLower(validEthAddr),
		},
		{
			name:         "testnet zero addresses",
			network:      eth2util.Hoodi.Name,
			feeRecipient: zeroAddress,
			withdrawal:   zeroAddress,
		},
		{
			// Zero addresses only warn: split existing keys of active validators never use deposit data.
			name:         "mainnet zero withdrawal",
			network:      eth2util.Mainnet.Name,
			feeRecipient: validEthAddr,
			withdrawal:   zeroAddress,
		},
		{
			name:         "mainnet zero fee recipient",
			network:      eth2util.Mainnet.Name,
			feeRecipient: zeroAddress,
			withdrawal:   validEthAddr,
		},
		{
			name:         "bad withdrawal checksum",
			network:      eth2util.Hoodi.Name,
			feeRecipient: validEthAddr,
			withdrawal:   badChecksum,
			expectedErr:  "invalid withdrawal address",
		},
		{
			name:         "malformed fee recipient",
			network:      eth2util.Hoodi.Name,
			feeRecipient: "0xabc",
			withdrawal:   validEthAddr,
			expectedErr:  "invalid fee recipient address",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conf := clusterConfig{
				Name:              "test",
				NumNodes:          4,
				NumDVs:            2,
				Threshold:         3,
				TargetGasLimit:    30000000,
				Network:           test.network,
				FeeRecipientAddrs: []string{test.feeRecipient},
				WithdrawalAddrs:   []string{test.withdrawal},
			}

			def, err := newDefFromConfig(ctx, conf)
			if test.expectedErr != "" {
				require.ErrorContains(t, err, test.expectedErr)
				return
			}

			require.NoError(t, err)

			wantFee, err := eth2util.ChecksumAddress(test.feeRecipient)
			require.NoError(t, err)
			wantWd, err := eth2util.ChecksumAddress(test.withdrawal)
			require.NoError(t, err)

			require.Equal(t, []string{wantFee, wantFee}, def.FeeRecipientAddresses())
			require.Equal(t, []string{wantWd, wantWd}, def.WithdrawalAddresses())
		})
	}
}

// TestCreateClusterInsecureKeys verifies insecure keys are rejected on mainnet and gnosis before any keys are read.
func TestCreateClusterInsecureKeys(t *testing.T) {
	mainnetForkVersion, err := eth2util.NetworkToForkVersionBytes(eth2util.Mainnet.Name)
	require.NoError(t, err)

	lock, _, _ := cluster.NewForT(t, 1, 3, 4, 0, rand.New(rand.NewSource(0)), func(d *cluster.Definition) {
		d.ForkVersion = mainnetForkVersion
	})

	defBytes, err := json.Marshal(lock.Definition)
	require.NoError(t, err)

	mainnetDefFile := filepath.Join(t.TempDir(), "cluster-definition.json")
	require.NoError(t, os.WriteFile(mainnetDefFile, defBytes, 0o644))

	tests := []struct {
		name    string
		network string
		defFile string
	}{
		{name: "mainnet flag", network: eth2util.Mainnet.Name},
		{name: "gnosis flag", network: eth2util.Gnosis.Name},
		// The definition file's network takes precedence over the network flag.
		{name: "mainnet definition file", network: eth2util.Hoodi.Name, defFile: mainnetDefFile},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conf := clusterConfig{
				Name:              t.Name(),
				ClusterDir:        t.TempDir(),
				DefFile:           test.defFile,
				NumNodes:          4,
				Threshold:         3,
				Network:           test.network,
				FeeRecipientAddrs: []string{validEthAddr},
				WithdrawalAddrs:   []string{validEthAddr},
				TargetGasLimit:    30000000,
				InsecureKeys:      true,
				// A missing keys dir proves the check runs before any keys are read.
				SplitKeys:    true,
				SplitKeysDir: filepath.Join(t.TempDir(), "missing"),
			}

			err := runCreateCluster(t.Context(), io.Discard, conf)
			require.ErrorContains(t, err, "insecure keys not supported")
		})
	}
}

func TestSplitKeys(t *testing.T) {
	tests := []struct {
		name           string
		numSplitKeys   int
		conf           clusterConfig
		expectKeyOrder bool
		expectedErrMsg string
	}{
		{
			name:         "split keys from local definition",
			numSplitKeys: 2,
			conf: clusterConfig{
				DefFile:    "../cluster/examples/cluster-definition-004.json",
				ClusterDir: t.TempDir(),
				NumNodes:   4,
				Network:    defaultNetwork,
			},
		},
		{
			name:         "split keys from config with one num-validators",
			numSplitKeys: 3,
			conf: clusterConfig{
				Name:              "test split keys",
				NumNodes:          minNodes,
				Threshold:         3,
				FeeRecipientAddrs: []string{zeroAddress},
				WithdrawalAddrs:   []string{zeroAddress},
				ClusterDir:        t.TempDir(),
			},
		},
		{
			name:         "split keys with distinct fee recipient addresses",
			numSplitKeys: 3,
			conf: clusterConfig{
				Name:              "test split keys",
				NumNodes:          minNodes,
				Threshold:         3,
				FeeRecipientAddrs: []string{testutil.RandomETHAddress(), testutil.RandomETHAddress(), testutil.RandomETHAddress()},
				WithdrawalAddrs:   []string{zeroAddress},
				ClusterDir:        t.TempDir(),
			},
			expectKeyOrder: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var keys []tbls.PrivateKey

			for range test.numSplitKeys {
				secret, err := tbls.GenerateSecretKey()
				require.NoError(t, err)

				keys = append(keys, secret)
			}

			keysDir := t.TempDir()

			err := keystore.StoreKeysInsecure(keys, keysDir, keystore.ConfirmInsecureKeys)
			require.NoError(t, err)

			test.conf.SplitKeysDir = keysDir
			test.conf.SplitKeys = true
			test.conf.InsecureKeys = true
			test.conf.Network = eth2util.Goerli.Name
			test.conf.TargetGasLimit = 30000000

			var buf bytes.Buffer

			err = runCreateCluster(context.Background(), &buf, test.conf)
			if test.expectedErrMsg != "" {
				require.ErrorContains(t, err, test.expectedErrMsg)
			} else {
				testutil.RequireNoError(t, err)

				// Since `cluster-lock.json` is copied into each node directory, use any one of them.
				b, err := os.ReadFile(path.Join(nodeDir(test.conf.ClusterDir, 0), "cluster-lock.json"))
				require.NoError(t, err)

				var lock cluster.Lock
				require.NoError(t, json.Unmarshal(b, &lock))
				require.NoError(t, lock.VerifyHashes())
				require.NoError(t, lock.VerifySignatures(nil))

				require.Equal(t, test.numSplitKeys, lock.NumValidators)

				if test.expectKeyOrder {
					// With per-validator addresses, keystore-N.json must map to the Nth validator
					// so that fee recipient and withdrawal addresses are paired correctly.
					for i, key := range keys {
						pubkey, err := tbls.SecretToPublicKey(key)
						require.NoError(t, err)
						require.Equal(t, "0x"+hex.EncodeToString(pubkey[:]), lock.Validators[i].PublicKeyHex())
					}
				}
			}
		})
	}
}

func TestMultipleAddresses(t *testing.T) {
	t.Run("insufficient fee recipient addresses", func(t *testing.T) {
		err := runCreateCluster(context.Background(), io.Discard, clusterConfig{
			NumDVs:            4,
			NumNodes:          4,
			Threshold:         3,
			Network:           defaultNetwork,
			FeeRecipientAddrs: []string{},
			WithdrawalAddrs:   []string{},
		})
		require.ErrorContains(t, err, "mismatching --num-validators and --fee-recipient-addresses")
	})

	t.Run("insufficient withdrawal addresses", func(t *testing.T) {
		err := runCreateCluster(context.Background(), io.Discard, clusterConfig{
			NumDVs:            1,
			NumNodes:          4,
			Threshold:         3,
			Network:           defaultNetwork,
			FeeRecipientAddrs: []string{feeRecipientAddr},
			WithdrawalAddrs:   []string{},
		})
		require.ErrorContains(t, err, "mismatching --num-validators and --withdrawal-addresses")
	})

	t.Run("insufficient addresses from remote URL", func(t *testing.T) {
		seed := 1
		random := rand.New(rand.NewSource(int64(seed)))
		lock, _, _ := cluster.NewForT(t, 2, 3, 4, seed, random, func(d *cluster.Definition) {
			d.ValidatorAddresses = []cluster.ValidatorAddresses{}
		})

		def := lock.Definition

		// Serve definition over network
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defBytes, err := def.MarshalJSON()
			require.NoError(t, err)

			_, err = w.Write(defBytes)
			require.NoError(t, err)
		}))
		defer srv.Close()

		err := runCreateCluster(context.Background(), io.Discard, clusterConfig{DefFile: srv.URL, NumNodes: minNodes, NumDVs: 2, Network: defaultNetwork})
		require.ErrorContains(t, err, "num_validators does not match validators length")
	})
}

func TestTargetGasLimit(t *testing.T) {
	tests := []struct {
		name                   string
		conf                   clusterConfig
		expectedTargetGasLimit uint
		expectedErrMsg         string
	}{
		{
			name: "target gas limit from unsupported version",
			conf: clusterConfig{
				DefFile:    "../cluster/examples/cluster-definition-005.json",
				ClusterDir: t.TempDir(),
				NumNodes:   4,
				Network:    defaultNetwork,
			},
			expectedTargetGasLimit: 0,
		},
		{
			name: "target gas limit from supported version",
			conf: clusterConfig{
				DefFile:    "../cluster/examples/cluster-definition-006.json",
				ClusterDir: t.TempDir(),
				NumNodes:   4,
				Network:    defaultNetwork,
			},
			expectedTargetGasLimit: 30000000,
		},
		{
			name: "target gas limit with default version",
			conf: clusterConfig{
				Name:              t.Name(),
				ClusterDir:        t.TempDir(),
				NumNodes:          4,
				Threshold:         3,
				NumDVs:            1,
				Network:           eth2util.Hoodi.Name,
				WithdrawalAddrs:   []string{zeroAddress},
				FeeRecipientAddrs: []string{zeroAddress},
				InsecureKeys:      true,
				TargetGasLimit:    36000000,
			},
			expectedTargetGasLimit: 36000000,
		},
		{
			name: "no target gas limit with default version",
			conf: clusterConfig{
				Name:              t.Name(),
				ClusterDir:        t.TempDir(),
				NumNodes:          4,
				Threshold:         3,
				NumDVs:            1,
				Network:           eth2util.Hoodi.Name,
				WithdrawalAddrs:   []string{zeroAddress},
				FeeRecipientAddrs: []string{zeroAddress},
				InsecureKeys:      true,
			},
			expectedErrMsg: "target gas limit not set",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var buf bytes.Buffer

			err := runCreateCluster(context.Background(), &buf, test.conf)
			if test.expectedErrMsg != "" {
				require.ErrorContains(t, err, test.expectedErrMsg)
			} else {
				testutil.RequireNoError(t, err)

				// Since `cluster-lock.json` is copied into each node directory, use any one of them.
				b, err := os.ReadFile(path.Join(nodeDir(test.conf.ClusterDir, 0), "cluster-lock.json"))
				require.NoError(t, err)

				var lock cluster.Lock
				require.NoError(t, json.Unmarshal(b, &lock))
				require.NoError(t, lock.VerifyHashes())
				require.NoError(t, lock.VerifySignatures(nil))

				require.Equal(t, test.expectedTargetGasLimit, lock.TargetGasLimit)
			}
		})
	}
}

func TestDefinitionFileIsAuthoritative(t *testing.T) {
	ctx := context.Background()

	const (
		numNodes  = 4
		numDVs    = 2
		threshold = 3
	)

	network := eth2util.Hoodi.Name

	defConf := clusterConfig{
		Name:           "authoritative-test",
		NumNodes:       numNodes,
		NumDVs:         numDVs,
		Threshold:      threshold,
		Network:        network,
		TargetGasLimit: 30000000,
		Compounding:    true,
	}
	for range numDVs {
		defConf.FeeRecipientAddrs = append(defConf.FeeRecipientAddrs, testutil.RandomETHAddress())
		defConf.WithdrawalAddrs = append(defConf.WithdrawalAddrs, zeroAddress)
	}

	def, err := newDefFromConfig(ctx, defConf)
	require.NoError(t, err)

	defBytes, err := json.MarshalIndent(def, "", " ")
	require.NoError(t, err)

	defPath := filepath.Join(t.TempDir(), "cluster-definition.json")
	require.NoError(t, os.WriteFile(defPath, defBytes, 0o600))

	clusterDir := t.TempDir()
	runConf := clusterConfig{
		DefFile:        defPath,
		ClusterDir:     clusterDir,
		InsecureKeys:   true,
		Network:        network,
		TargetGasLimit: 60000000,
		Compounding:    false,
	}
	require.NoError(t, runCreateCluster(ctx, io.Discard, runConf))

	b, err := os.ReadFile(path.Join(nodeDir(clusterDir, 0), "cluster-lock.json"))
	require.NoError(t, err)

	var lock cluster.Lock
	require.NoError(t, json.Unmarshal(b, &lock))
	require.NoError(t, lock.VerifyHashes())
	require.NoError(t, lock.VerifySignatures(nil))

	require.Equal(t, def.TargetGasLimit, lock.TargetGasLimit)
	require.Equal(t, def.Compounding, lock.Compounding)
	require.Equal(t, def.DepositAmounts, lock.DepositAmounts)
	require.Equal(t, def.FeeRecipientAddresses(), lock.FeeRecipientAddresses())

	expectedAmounts := lock.DepositAmounts
	if len(expectedAmounts) == 0 {
		expectedAmounts = deposit.DefaultDepositAmounts(lock.Compounding)
	}

	wantCredPrefix := byte(0x01)
	if lock.Compounding {
		wantCredPrefix = 0x02
	}

	require.NotEmpty(t, lock.Validators)

	for _, val := range lock.Validators {
		require.Equal(t, int(lock.TargetGasLimit), val.BuilderRegistration.Message.GasLimit)
		require.Len(t, val.PartialDepositData, len(expectedAmounts))

		for i, pdd := range val.PartialDepositData {
			require.EqualValues(t, expectedAmounts[i], pdd.Amount)
			require.NotEmpty(t, pdd.WithdrawalCredentials)
			require.Equal(t, wantCredPrefix, pdd.WithdrawalCredentials[0])
		}
	}
}

// TestDefinitionFileInvalidBuilders checks that builders of a definition file are validated before any work.
func TestDefinitionFileInvalidBuilders(t *testing.T) {
	ctx := context.Background()

	defConf := clusterConfig{
		Name:              "invalid-builders",
		NumNodes:          4,
		NumDVs:            1,
		Threshold:         3,
		Network:           eth2util.Hoodi.Name,
		TargetGasLimit:    30000000,
		FeeRecipientAddrs: []string{testutil.RandomETHAddress()},
		WithdrawalAddrs:   []string{zeroAddress},
		BuilderURLs:       []string{"https://:8080"}, // Not validated here: the flag's PreRunE does that.
	}

	def, err := newDefFromConfig(ctx, defConf)
	require.NoError(t, err)

	defBytes, err := json.Marshal(def)
	require.NoError(t, err)

	defPath := filepath.Join(t.TempDir(), "cluster-definition.json")
	require.NoError(t, os.WriteFile(defPath, defBytes, 0o600))

	clusterDir := t.TempDir()
	err = runCreateCluster(ctx, io.Discard, clusterConfig{DefFile: defPath, ClusterDir: clusterDir, InsecureKeys: true, Network: eth2util.Hoodi.Name})
	require.ErrorContains(t, err, "definition builders entry has no usable host")

	entries, err := os.ReadDir(clusterDir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

// TestKeymanager tests keymanager support by letting create cluster command split a single secret and then receiving those keyshares using test
// keymanager servers. These shares are then combined to create the combined share which is then compared to the original secret that was split.
func TestKeymanager(t *testing.T) {
	ctx := t.Context()

	const testAuthToken = "api-token-test"

	// Create secret
	secret1, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	// Store secret
	keyDir := t.TempDir()
	err = keystore.StoreKeysInsecure([]tbls.PrivateKey{secret1}, keyDir, keystore.ConfirmInsecureKeys)
	require.NoError(t, err)

	// Create minNodes test servers
	results := make(chan result, minNodes) // Buffered channel
	defer close(results)

	var (
		addrs, authTokens []string
		servers           []*httptest.Server
	)

	for i := range minNodes {
		srv := httptest.NewServer(newKeymanagerHandler(ctx, t, i, results))
		servers = append(servers, srv)
		addrs = append(addrs, srv.URL)
		authTokens = append(authTokens, testAuthToken)
	}

	defer func() {
		for _, srv := range servers {
			srv.Close()
		}
	}()

	// Create cluster config
	conf := clusterConfig{
		Name:                 t.Name(),
		SplitKeysDir:         keyDir,
		SplitKeys:            true,
		NumNodes:             minNodes,
		Threshold:            2,
		TargetGasLimit:       30000000,
		KeymanagerAddrs:      addrs,
		KeymanagerAuthTokens: authTokens,
		Network:              eth2util.Goerli.Name,
		WithdrawalAddrs:      []string{zeroAddress},
		FeeRecipientAddrs:    []string{zeroAddress},
		Clean:                true,
		InsecureKeys:         true,
	}
	conf.ClusterDir = t.TempDir()

	t.Run("all successful", func(t *testing.T) {
		require.NoError(t, os.RemoveAll(conf.ClusterDir))

		// Run create cluster command
		var buf bytes.Buffer

		err = runCreateCluster(context.Background(), &buf, conf)
		if err != nil {
			log.Error(context.Background(), "runCreateCluster error in TestKeymanager/all_successful", err)
		}

		require.NoError(t, err)

		// Receive secret shares from all keymanager servers
		shares := make(map[int]tbls.PrivateKey)
		for len(shares) < minNodes {
			res := <-results
			shares[res.id+1] = res.secret
		}

		// Combine the shares and test equality with original share
		csb, err := tbls.RecoverSecret(shares, minNodes, 3)
		require.NoError(t, err)

		require.Equal(t, secret1, csb)
	})

	t.Run("some unsuccessful", func(t *testing.T) {
		require.NoError(t, os.RemoveAll(conf.ClusterDir))

		// Close one server so that request to it fails
		servers[0].Close()

		// Run create cluster command
		var buf bytes.Buffer

		err = runCreateCluster(context.Background(), &buf, conf)
		if err != nil {
			log.Error(context.Background(), "runCreateCluster error in TestKeymanager/some_unsuccessful", err)
		}

		require.ErrorContains(t, err, "ping address")
	})

	t.Run("lengths don't match", func(t *testing.T) {
		require.NoError(t, os.RemoveAll(conf.ClusterDir))

		// Construct an incorrect config where len(KeymanagerAuthTokens) = len(KeymanagerAddresses)-1
		incorrectConf := conf
		incorrectConf.KeymanagerAuthTokens = incorrectConf.KeymanagerAuthTokens[1:]

		err = runCreateCluster(context.Background(), nil, incorrectConf)
		require.ErrorContains(t, err, "number of --keymanager-addresses does not match number of --keymanager-auth-tokens")
	})
}

// TestPublish tests support for uploading the cluster lockfile to obol-api.
func TestPublish(t *testing.T) {
	ctx := t.Context()

	result := make(chan string, 2) // The posted paths, buffered
	defer close(result)

	srv := httptest.NewServer(newObolAPIHandler(ctx, t, result))
	addr := srv.URL

	defer func() {
		srv.Close()
	}()

	// Create cluster config
	conf := clusterConfig{
		Name:              t.Name(),
		NumNodes:          minNodes,
		Threshold:         2,
		NumDVs:            1,
		TargetGasLimit:    30000000,
		Network:           eth2util.Goerli.Name,
		WithdrawalAddrs:   []string{zeroAddress},
		FeeRecipientAddrs: []string{zeroAddress},
		PublishAddr:       addr,
		Publish:           true,
		InsecureKeys:      true,
	}
	conf.ClusterDir = t.TempDir()

	t.Run("upload successful", func(t *testing.T) {
		// Run create cluster command
		var buf bytes.Buffer

		err := runCreateCluster(context.Background(), &buf, conf)
		if err != nil {
			log.Error(context.Background(), "runCreateCluster error in TestPublish/upload_successful", err)
		}

		require.NoError(t, err)

		lock, err := dkg.LoadAndVerifyClusterLock(ctx, path.Join(nodeDir(conf.ClusterDir, 0), clusterLockFile), "", true)
		require.NoError(t, err)

		// The proposer config is published after the lock, which the Obol API verifies it against.
		require.Equal(t, "/lock", <-result)
		require.Equal(t, "/proposer_config/0x"+hex.EncodeToString(lock.LockHash), <-result)
	})
}

func TestClusterCLI(t *testing.T) {
	feeRecipientArg := "--fee-recipient-addresses=" + validEthAddr
	withdrawalArg := "--withdrawal-addresses=" + validEthAddr

	tests := []struct {
		name          string
		network       string
		nodes         string
		numValidators string
		feeRecipient  string
		withdrawal    string
		threshold     string
		extra         []string
		expectedErr   string
	}{
		{
			name:          "threshold below minimum",
			nodes:         "--nodes=3",
			network:       "--network=hoodi",
			numValidators: "--num-validators=1",
			feeRecipient:  feeRecipientArg,
			withdrawal:    withdrawalArg,
			threshold:     "--threshold=1",
			expectedErr:   "threshold below minimum",
		},
		{
			name:          "threshold of half the nodes",
			nodes:         "--nodes=4",
			network:       "--network=hoodi",
			numValidators: "--num-validators=1",
			feeRecipient:  feeRecipientArg,
			withdrawal:    withdrawalArg,
			threshold:     "--threshold=2",
			expectedErr:   "threshold below minimum",
		},
		{
			name:          "threshold above maximum",
			nodes:         "--nodes=4",
			network:       "--network=hoodi",
			numValidators: "--num-validators=1",
			feeRecipient:  feeRecipientArg,
			withdrawal:    withdrawalArg,
			threshold:     "--threshold=5",
			expectedErr:   "threshold exceeds number of nodes",
		},
		{
			name:          "no threshold provided",
			nodes:         "--nodes=3",
			network:       "--testnet-fork-version=0x9c9c0002",
			numValidators: "--num-validators=1",
			feeRecipient:  feeRecipientArg,
			withdrawal:    withdrawalArg,
			threshold:     "",
			// A leanXMSS dealer on a test network with Izar at genesis, with tiny keys.
			extra: []string{
				"--dealer", "--insecure-keys", "--key-lifetime-epochs=1", "--testnet-name=cli-test", "--testnet-chain-id=39997",
				"--testnet-genesis-timestamp=1700000000", "--testnet-izar-fork-epoch=0",
			},
			expectedErr: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clusterDir := "--cluster-dir=" + t.TempDir()

			cmd := newCreateCmd(newCreateClusterCmd(runCreateCluster))

			args := []string{"cluster", clusterDir, test.nodes, test.feeRecipient, test.withdrawal, test.network, test.numValidators}
			if test.threshold != "" {
				args = append(args, test.threshold)
			}

			cmd.SetArgs(append(args, test.extra...))

			err := cmd.Execute()

			switch {
			case test.expectedErr != "":
				require.ErrorContains(t, err, test.expectedErr)
			case !pq.Supported:
				require.ErrorIs(t, err, pq.ErrUnsupported, "leanXMSS keys need the pq build")
			default:
				require.NoError(t, err)
			}
		})
	}
}

func TestZipped(t *testing.T) {
	ctx := t.Context()
	conf := clusterConfig{
		Name:              "test",
		NumNodes:          4,
		NumDVs:            4,
		Threshold:         3,
		TargetGasLimit:    30000000,
		Network:           eth2util.Goerli.Name,
		WithdrawalAddrs:   []string{zeroAddress},
		FeeRecipientAddrs: []string{zeroAddress},
		InsecureKeys:      true,
	}

	conf.ClusterDir = t.TempDir()
	backupDir := t.TempDir()

	var buf bytes.Buffer
	require.NoError(t, runCreateCluster(ctx, &buf, conf))

	// Backup cluster dir since bundleOutput is destructive
	require.NoError(t, os.CopyFS(backupDir, os.DirFS(conf.ClusterDir)))

	require.NoError(t, app.BundleOutput(conf.ClusterDir, "cluster.tar.gz"))

	unzippedDir := t.TempDir()
	require.NoError(t, testutil.ExtractArchive(filepath.Join(conf.ClusterDir, "cluster.tar.gz"), unzippedDir))

	err := os.RemoveAll(filepath.Join(conf.ClusterDir, "cluster.tar.gz"))
	require.NoError(t, err)

	// Compare directories using the shared function
	err = testutil.CompareDirectories(backupDir, unzippedDir)
	require.NoError(t, err, "unzipped directory should match original directory structure")
}

// mockKeymanagerReq is a mock keymanager request for use in tests.
type mockKeymanagerReq struct {
	Keystores []string `json:"keystores"`
	Passwords []string `json:"passwords"`
}

// decrypt returns the secret from the encrypted keystore.
func decrypt(t *testing.T, store keystore.Keystore, password string) (tbls.PrivateKey, error) {
	t.Helper()

	decryptor := keystorev4.New()
	secretBytes, err := decryptor.Decrypt(store.Crypto, password)
	require.NoError(t, err)

	return tblsconv.PrivkeyFromBytes(secretBytes)
}

// result is a struct for receiving secrets along with their id.
// This is needed as tbls.CombineShares needs shares in the correct (original) order.
type result struct {
	id     int
	secret tbls.PrivateKey
}

// newKeymanagerHandler returns http handler for a test keymanager API server.
func newKeymanagerHandler(ctx context.Context, t *testing.T, id int, results chan<- result) http.Handler {
	t.Helper()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		require.NoError(t, err)

		defer func() {
			require.NoError(t, r.Body.Close())
		}()

		var req mockKeymanagerReq
		require.NoError(t, json.Unmarshal(data, &req))

		require.Len(t, req.Passwords, len(req.Keystores))
		require.Len(t, req.Keystores, 1) // Since we split only 1 key

		var ks keystore.Keystore
		require.NoError(t, json.Unmarshal([]byte(req.Keystores[0]), &ks))
		secret, err := decrypt(t, ks, req.Passwords[0])
		require.NoError(t, err)

		res := result{
			id:     id,
			secret: secret,
		}

		w.WriteHeader(http.StatusOK)

		select {
		case <-ctx.Done():
			return
		case results <- res:
		}
	})
}

// newObolAPIHandler returns http handler for a test obol-api server.
// newObolAPIHandler returns a handler accepting the lock and the proposer config, which sends the posted paths to result.
func newObolAPIHandler(ctx context.Context, t *testing.T, result chan<- string) http.Handler {
	t.Helper()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		require.NoError(t, err)

		defer r.Body.Close()

		if strings.HasPrefix(r.URL.Path, "/proposer_config/") {
			doc, err := proposerconfig.Unmarshal(data)
			require.NoError(t, err)
			require.Equal(t, uint64(1), doc.Revision)
		} else {
			var req cluster.Lock
			require.NoError(t, json.Unmarshal(data, &req))
		}

		w.WriteHeader(http.StatusOK)

		select {
		case <-ctx.Done():
			return
		case result <- r.URL.Path:
		}
	})
}

func isAnyVersion(version string, versions ...string) bool {
	return slices.Contains(versions, version)
}

func TestCreateClusterProposerConfig(t *testing.T) {
	const (
		flagURL = "https://flag.example.com"
		defURL  = "https://definition.example.com"
	)

	// A BLS definition holding a builder (the charon create dkg command makes leanXMSS definitions in charon v2).
	defDir := t.TempDir()
	require.NoError(t, runCreateDKG(t.Context(), createDKGConfig{
		OutputDir: defDir, Name: "test", Threshold: 3, NumValidators: 1, OperatorENRs: testOperatorENRs,
		FeeRecipientAddrs: []string{validEthAddr}, WithdrawalAddrs: []string{validEthAddr}, Network: "goerli",
		DKGAlgo: "default", TargetGasLimit: 60_000_000, BuilderURLs: []string{defURL},
	}))

	conf := clusterConfig{
		NumNodes:          4,
		Threshold:         3,
		NumDVs:            2,
		TargetGasLimit:    60_000_000,
		Network:           eth2util.Goerli.Name,
		FeeRecipientAddrs: []string{feeRecipientAddr},
		WithdrawalAddrs:   []string{feeRecipientAddr},
	}

	t.Run("builder urls flag", func(t *testing.T) {
		conf := conf
		conf.BuilderURLs = []string{flagURL}
		testCreateClusterProposerConfig(t, conf, []string{flagURL})
	})

	t.Run("no builders", func(t *testing.T) {
		testCreateClusterProposerConfig(t, conf, nil)
	})

	t.Run("definition file wins over the flag", func(t *testing.T) {
		conf := clusterConfig{
			DefFile:     path.Join(defDir, "cluster-definition.json"),
			Network:     eth2util.Goerli.Name,
			NumNodes:    len(testOperatorENRs),
			BuilderURLs: []string{flagURL},
		}
		testCreateClusterProposerConfig(t, conf, []string{defURL})
	})
}

// testCreateClusterProposerConfig creates a cluster and checks the lock's builders and every node's signed proposer config.
func testCreateClusterProposerConfig(t *testing.T, conf clusterConfig, builderURLs []string) {
	t.Helper()

	dir := t.TempDir()
	conf.ClusterDir = dir

	require.NoError(t, runCreateCluster(context.Background(), io.Discard, conf))

	var lock cluster.Lock

	b, err := os.ReadFile(nodeDir(dir, 0) + "/cluster-lock.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &lock))
	require.Equal(t, "v1.12.0", lock.Version)
	require.Equal(t, builderURLs, lock.BuilderURLs)

	want := proposerconfig.DefinitionSeed(lock.Definition).Builder()
	if builderURLs != nil {
		require.Equal(t, "100", want.BuilderBoostFactor)
		require.Len(t, want.Builders, len(builderURLs))
	}

	var hashes [][32]byte

	for i := range lock.Operators {
		file := filepath.Join(nodeDir(dir, i), "vc-config", "proposer-config.json")
		doc, err := proposerconfig.Load(file, lock, cluster.NodeIdx{PeerIdx: i, ShareIdx: i + 1})
		require.NoError(t, err)
		require.NoError(t, proposerconfig.Verify(doc, lock))
		require.Equal(t, uint64(1), doc.Revision)
		require.Len(t, doc.Signatures, len(lock.Operators))
		require.Equal(t, "60000000", doc.Config.DefaultConfig.GasLimit)
		require.Equal(t, want, doc.Config.DefaultConfig.Builder)

		hash, err := doc.Hash()
		require.NoError(t, err)

		hashes = append(hashes, hash)
	}

	for _, h := range hashes {
		require.Equal(t, hashes[0], h)
	}
}
