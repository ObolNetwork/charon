// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/testutil"
)

const validEthAddr = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359" // Taken from https://eips.ethereum.org/EIPS/eip-55

// testOperatorENRs are valid operator ENRs for a cluster definition.
var testOperatorENRs = []string{
	"enr:-JG4QFI0llFYxSoTAHm24OrbgoVx77dL6Ehl1Ydys39JYoWcBhiHrRhtGXDTaygWNsEWFb1cL7a1Bk0klIdaNuXplKWGAYGv0Gt7gmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQL6bcis0tFXnbqG4KuywxT5BLhtmijPFApKCDJNl3mXFYN0Y3CCDhqDdWRwgg4u",
	"enr:-JG4QPnqHa7FU3PBqGxpV5L0hjJrTUqv8Wl6_UTHt-rELeICWjvCfcVfwmax8xI_eJ0ntI3ly9fgxAsmABud6-yBQiuGAYGv0iYPgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQMLLCMZ5Oqi_sdnBfdyhmysZMfFm78PgF7Y9jitTJPSroN0Y3CCPoODdWRwgj6E",
	"enr:-JG4QDKNYm_JK-w6NuRcUFKvJAlq2L4CwkECelzyCVrMWji4YnVRn8AqQEL5fTQotPL2MKxiKNmn2k6XEINtq-6O3Z2GAYGvzr_LgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKlO7fSaBa3h48CdM-qb_Xb2_hSrJOy6nNjR0mapAqMboN0Y3CCDhqDdWRwgg4u",
	"enr:-JG4QKu734_MXQklKrNHe9beXIsIV5bqv58OOmsjWmp6CF5vJSHNinYReykn7-IIkc5-YsoF8Hva1Q3pl7_gUj5P9cOGAYGv0jBLgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQMM3AvPhXGCUIzBl9VFOw7VQ6_m8dGifVfJ1YXrvZsaZoN0Y3CCDhqDdWRwgg4u",
}

func TestCreateDkgValid(t *testing.T) {
	temp := t.TempDir()

	conf := createDKGConfig{
		OutputDir:         temp,
		NumValidators:     1,
		Threshold:         3,
		FeeRecipientAddrs: []string{validEthAddr},
		WithdrawalAddrs:   []string{validEthAddr},
		Network:           defaultNetwork,
		DKGAlgo:           "default",
		DepositAmounts:    []int{8, 16, 4, 4},
		ConsensusProtocol: "qbft",
		TargetGasLimit:    30000000,
		OperatorENRs:      testOperatorENRs,
	}

	err := runCreateDKG(context.Background(), conf)
	require.NoError(t, err)
}

func TestCreateDkgInvalid(t *testing.T) {
	validENRs := []string{
		"enr:-JG4QFI0llFYxSoTAHm24OrbgoVx77dL6Ehl1Ydys39JYoWcBhiHrRhtGXDTaygWNsEWFb1cL7a1Bk0klIdaNuXplKWGAYGv0Gt7gmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQL6bcis0tFXnbqG4KuywxT5BLhtmijPFApKCDJNl3mXFYN0Y3CCDhqDdWRwgg4u",
		"enr:-JG4QPnqHa7FU3PBqGxpV5L0hjJrTUqv8Wl6_UTHt-rELeICWjvCfcVfwmax8xI_eJ0ntI3ly9fgxAsmABud6-yBQiuGAYGv0iYPgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQMLLCMZ5Oqi_sdnBfdyhmysZMfFm78PgF7Y9jitTJPSroN0Y3CCPoODdWRwgj6E",
		"enr:-JG4QDKNYm_JK-w6NuRcUFKvJAlq2L4CwkECelzyCVrMWji4YnVRn8AqQEL5fTQotPL2MKxiKNmn2k6XEINtq-6O3Z2GAYGvzr_LgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKlO7fSaBa3h48CdM-qb_Xb2_hSrJOy6nNjR0mapAqMboN0Y3CCDhqDdWRwgg4u",
	}

	tests := []struct {
		conf   createDKGConfig
		errMsg string
	}{
		{
			conf: createDKGConfig{
				OperatorENRs: append([]string{
					"-JG4QDKNYm_JK-w6NuRcUFKvJAlq2L4CwkECelzyCVrMWji4YnVRn8AqQEL5fTQotPL2MKxiKNmn2k6XEINtq-6O3Z2GAYGvzr_LgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKlO7fSaBa3h48CdM-qb_Xb2_hSrJOy6nNjR0mapAqMboN0Y3CCDhqDdWRwgg4u",
				}, validENRs...),
				Threshold: 3,
				Network:   defaultNetwork,
			},
			errMsg: "invalid ENR: missing 'enr:' prefix",
		},
		{
			conf: createDKGConfig{
				OperatorENRs: append([]string{
					"enr:JG4QDKNYm_JK-w6NuRcUFKvJAlq2L4CwkECelzyCVrMWji4YnVRn8AqQEL5fTQotPL2MKxiKNmn2k6XEINtq-6O3Z2GAYGvzr_LgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKlO7fSaBa3h48CdM-qb_Xb2_hSrJOy6nNjR0mapAqMboN0Y3CCDhqDdWRwgg4u",
				}, validENRs...),
				Threshold: 3,
				Network:   defaultNetwork,
			},
			errMsg: "invalid ENR: invalid enr record, too few elements",
		},
		{
			conf: createDKGConfig{
				OperatorENRs: append([]string{
					"enrJG4QDKNYm_JK-w6NuRcUFKvJAlq2L4CwkECelzyCVrMWji4YnVRn8AqQEL5fTQotPL2MKxiKNmn2k6XEINtq-6O3Z2GAYGvzr_LgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKlO7fSaBa3h48CdM-qb_Xb2_hSrJOy6nNjR0mapAqMboN0Y3CCDhqDdWRwgg4u",
				}, validENRs...),
				Threshold: 3,
				Network:   defaultNetwork,
			},
			errMsg: "invalid ENR: missing 'enr:' prefix",
		},
		{
			conf: createDKGConfig{
				OperatorENRs: append([]string{
					"JG4QDKNYm_JK-w6NuRcUFKvJAlq2L4CwkECelzyCVrMWji4YnVRn8AqQEL5fTQotPL2MKxiKNmn2k6XEINtq-6O3Z2GAYGvzr_LgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKlO7fSaBa3h48CdM-qb_Xb2_hSrJOy6nNjR0mapAqMboN0Y3CCDhqDdWRwgg4u",
				}, validENRs...),
				Threshold: 3,
				Network:   defaultNetwork,
			},
			errMsg: "invalid ENR: missing 'enr:' prefix",
		},
		{
			conf:   createDKGConfig{OperatorENRs: []string{""}},
			errMsg: "number of operators is below minimum",
		},
		{
			conf:   createDKGConfig{},
			errMsg: "number of operators is below minimum",
		},
		{
			conf: createDKGConfig{
				OperatorENRs:      validENRs,
				Threshold:         3,
				Network:           defaultNetwork,
				ConsensusProtocol: "unreal",
			},
			errMsg: "unsupported consensus protocol",
		},
	}

	for _, test := range tests {
		t.Run(test.errMsg, func(t *testing.T) {
			err := runCreateDKG(context.Background(), test.conf)
			require.EqualError(t, err, test.errMsg)
		})
	}
}

func TestCreateDkgAddresses(t *testing.T) {
	enrs := []string{
		"enr:-JG4QFI0llFYxSoTAHm24OrbgoVx77dL6Ehl1Ydys39JYoWcBhiHrRhtGXDTaygWNsEWFb1cL7a1Bk0klIdaNuXplKWGAYGv0Gt7gmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQL6bcis0tFXnbqG4KuywxT5BLhtmijPFApKCDJNl3mXFYN0Y3CCDhqDdWRwgg4u",
		"enr:-JG4QPnqHa7FU3PBqGxpV5L0hjJrTUqv8Wl6_UTHt-rELeICWjvCfcVfwmax8xI_eJ0ntI3ly9fgxAsmABud6-yBQiuGAYGv0iYPgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQMLLCMZ5Oqi_sdnBfdyhmysZMfFm78PgF7Y9jitTJPSroN0Y3CCPoODdWRwgj6E",
		"enr:-JG4QDKNYm_JK-w6NuRcUFKvJAlq2L4CwkECelzyCVrMWji4YnVRn8AqQEL5fTQotPL2MKxiKNmn2k6XEINtq-6O3Z2GAYGvzr_LgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKlO7fSaBa3h48CdM-qb_Xb2_hSrJOy6nNjR0mapAqMboN0Y3CCDhqDdWRwgg4u",
		"enr:-JG4QKu734_MXQklKrNHe9beXIsIV5bqv58OOmsjWmp6CF5vJSHNinYReykn7-IIkc5-YsoF8Hva1Q3pl7_gUj5P9cOGAYGv0jBLgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQMM3AvPhXGCUIzBl9VFOw7VQ6_m8dGifVfJ1YXrvZsaZoN0Y3CCDhqDdWRwgg4u",
	}

	badChecksum := "0xFB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"

	tests := []struct {
		name         string
		network      string
		feeRecipient string
		withdrawal   string
		expectedErr  string
	}{
		{
			name:         "checksummed",
			network:      eth2util.Mainnet.Name,
			feeRecipient: validEthAddr,
			withdrawal:   validEthAddr,
		},
		{
			name:         "lowercase normalised",
			network:      eth2util.Mainnet.Name,
			feeRecipient: strings.ToLower(validEthAddr),
			withdrawal:   strings.ToLower(validEthAddr),
		},
		{
			name:         "invalid fee recipient checksum",
			network:      eth2util.Mainnet.Name,
			feeRecipient: badChecksum,
			withdrawal:   validEthAddr,
			expectedErr:  "invalid fee recipient address",
		},
		{
			name:         "malformed fee recipient",
			network:      eth2util.Hoodi.Name,
			feeRecipient: "0x1234",
			withdrawal:   validEthAddr,
			expectedErr:  "invalid fee recipient address",
		},
		{
			// A zero fee recipient only warns.
			name:         "zero fee recipient on mainnet",
			network:      eth2util.Mainnet.Name,
			feeRecipient: zeroAddress,
			withdrawal:   validEthAddr,
		},
		{
			name:         "zero fee recipient on testnet",
			network:      eth2util.Hoodi.Name,
			feeRecipient: zeroAddress,
			withdrawal:   validEthAddr,
		},
		{
			name:         "zero withdrawal on gnosis",
			network:      eth2util.Gnosis.Name,
			feeRecipient: validEthAddr,
			withdrawal:   zeroAddress,
			expectedErr:  "zero withdrawal address forbidden on this network",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			conf := createDKGConfig{
				OutputDir:         dir,
				NumValidators:     1,
				FeeRecipientAddrs: []string{test.feeRecipient},
				WithdrawalAddrs:   []string{test.withdrawal},
				Network:           test.network,
				DKGAlgo:           "default",
				TargetGasLimit:    30000000,
				OperatorENRs:      enrs,
			}

			err := runCreateDKG(context.Background(), conf)
			if test.expectedErr != "" {
				require.ErrorContains(t, err, test.expectedErr)
				return
			}

			require.NoError(t, err)

			b, err := os.ReadFile(path.Join(dir, "cluster-definition.json"))
			require.NoError(t, err)

			var def cluster.Definition
			require.NoError(t, json.Unmarshal(b, &def))

			wantFee, err := eth2util.ChecksumAddress(test.feeRecipient)
			require.NoError(t, err)
			wantWd, err := eth2util.ChecksumAddress(test.withdrawal)
			require.NoError(t, err)

			require.Equal(t, []string{wantFee}, def.FeeRecipientAddresses())
			require.Equal(t, []string{wantWd}, def.WithdrawalAddresses())
		})
	}
}

func TestRequireOperatorENRFlag(t *testing.T) {
	tests := []struct {
		name string
		args []string
		err  string
	}{
		{
			name: "no operator ENRs",
			args: []string{"dkg"},
			err:  "required flag(s) \"operator-enrs\" not set",
		},
		{
			name: "operator ENRs less than threshold",
			args: []string{"dkg", "--operator-enrs=enr:-JG4QG472ZVvl8ySSnUK9uNVDrP_hjkUrUqIxUC75aayzmDVQedXkjbqc7QKyOOS71VmlqnYzri_taV8ZesFYaoQSIOGAYHtv1WsgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKwwq_CAld6oVKOrixE-JzMtvvNgb9yyI-_rwq4NFtajIN0Y3CCDhqDdWRwgg4u", "--fee-recipient-addresses=0xa6430105220d0b29688b734b8ea0f3ca9936e846", "--withdrawal-addresses=0xa6430105220d0b29688b734b8ea0f3ca9936e846"},
			err:  "number of operators is below minimum",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cmd := newCreateCmd(newCreateDKGCmd(runCreateDKG))
			cmd.SetArgs(test.args)
			require.EqualError(t, cmd.Execute(), test.err)
		})
	}
}

func TestExistingClusterDefinition(t *testing.T) {
	charonDir := testutil.CreateTempCharonDir(t)
	b := []byte("sample definition")
	require.NoError(t, os.WriteFile(path.Join(charonDir, "cluster-definition.json"), b, 0o600))

	var enrs []string
	for range minNodes {
		enrs = append(enrs, "enr:-JG4QG472ZVvl8ySSnUK9uNVDrP_hjkUrUqIxUC75aayzmDVQedXkjbqc7QKyOOS71VmlqnYzri_taV8ZesFYaoQSIOGAYHtv1WsgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKwwq_CAld6oVKOrixE-JzMtvvNgb9yyI-_rwq4NFtajIN0Y3CCDhqDdWRwgg4u")
	}

	enrArg := "--operator-enrs=" + strings.Join(enrs, ",")
	feeRecipientArg := "--fee-recipient-addresses=" + validEthAddr
	withdrawalArg := "--withdrawal-addresses=" + validEthAddr
	outputDirArg := "--output-dir=" + charonDir
	thresholdArg := "--threshold=2"

	cmd := newCreateCmd(newCreateDKGCmd(runCreateDKG))
	cmd.SetArgs([]string{"dkg", enrArg, feeRecipientArg, withdrawalArg, outputDirArg, thresholdArg})

	require.EqualError(t, cmd.Execute(), "existing cluster-definition.json found. Try again after deleting it")
}

func TestValidateDKGConfig(t *testing.T) {
	t.Run("insufficient ENRs", func(t *testing.T) {
		numOperators := 2
		err := validateDKGConfig(numOperators, "", eth2util.Network{}, nil, "", false)
		require.ErrorContains(t, err, "number of operators is below minimum")
	})

	t.Run("invalid network", func(t *testing.T) {
		numOperators := 4
		err := validateDKGConfig(numOperators, "cosmos", eth2util.Network{}, nil, "", false)
		require.ErrorContains(t, err, "unsupported network")
	})

	t.Run("wrong deposit amounts sum", func(t *testing.T) {
		err := validateDKGConfig(4, "goerli", eth2util.Network{}, []int{8, 16}, "", false)
		require.ErrorContains(t, err, "sum of partial deposit amounts must be at least 32ETH, repetition is allowed")
	})

	t.Run("unsupported consensus protocol", func(t *testing.T) {
		err := validateDKGConfig(4, "goerli", eth2util.Network{}, nil, "unreal", false)
		require.ErrorContains(t, err, "unsupported consensus protocol")
	})
}

func TestDKGCLI(t *testing.T) {
	var enrs []string
	for range minNodes {
		enrs = append(enrs, "enr:-JG4QG472ZVvl8ySSnUK9uNVDrP_hjkUrUqIxUC75aayzmDVQedXkjbqc7QKyOOS71VmlqnYzri_taV8ZesFYaoQSIOGAYHtv1WsgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQKwwq_CAld6oVKOrixE-JzMtvvNgb9yyI-_rwq4NFtajIN0Y3CCDhqDdWRwgg4u")
	}

	enrArg := "--operator-enrs=" + strings.Join(enrs, ",")
	feeRecipientArg := "--fee-recipient-addresses=" + validEthAddr
	withdrawalArg := "--withdrawal-addresses=" + validEthAddr
	outputDirArg := "--output-dir=.charon"

	tests := []struct {
		name         string
		enr          string
		feeRecipient string
		withdrawal   string
		outputDir    string
		threshold    string
		expectedErr  string
		prepare      func(*testing.T)
		cleanup      func(*testing.T)
	}{
		{
			name:         "threshold below minimum",
			enr:          enrArg,
			feeRecipient: feeRecipientArg,
			withdrawal:   withdrawalArg,
			outputDir:    outputDirArg,
			threshold:    "--threshold=1",
			expectedErr:  "threshold below minimum",
		},
		{
			name:         "threshold above maximum",
			enr:          enrArg,
			feeRecipient: feeRecipientArg,
			withdrawal:   withdrawalArg,
			outputDir:    outputDirArg,
			threshold:    "--threshold=4",
			expectedErr:  "threshold exceeds number of nodes",
		},
		{
			name:         "no threshold provided",
			enr:          enrArg,
			feeRecipient: feeRecipientArg,
			withdrawal:   withdrawalArg,
			outputDir:    outputDirArg,
			threshold:    "",
			expectedErr:  "",
			prepare: func(t *testing.T) {
				t.Helper()
				charonDir := testutil.CreateTempCharonDir(t)
				b := []byte("sample definition")
				require.NoError(t, os.WriteFile(path.Join(charonDir, "cluster-definition.json"), b, 0o600))
			},
			cleanup: func(t *testing.T) {
				t.Helper()

				err := os.RemoveAll(".charon")
				require.NoError(t, err)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.prepare != nil {
				test.prepare(t)
			}

			cmd := newCreateCmd(newCreateDKGCmd(runCreateDKG))

			args := []string{"dkg", test.enr, test.feeRecipient, test.withdrawal, test.outputDir}
			if test.threshold != "" {
				args = append(args, test.threshold)
			}

			// A test network with an Izar fork epoch, which leanXMSS keys anchor to.
			cmd.SetArgs(append(args, "--testnet-name=dkg-cli", "--testnet-fork-version=0x9c9c0005", "--testnet-chain-id=40000",
				"--testnet-genesis-timestamp=1700000000", "--testnet-izar-fork-epoch=0"))

			err := cmd.Execute()
			if test.expectedErr != "" {
				require.ErrorContains(t, err, test.expectedErr)
			} else {
				require.NoError(t, err)
			}

			if test.cleanup != nil {
				test.cleanup(t)
			}
		})
	}
}

func TestLaunchpadLink(t *testing.T) {
	tests := []struct {
		name       string
		network    string
		configHash []byte
		result     string
	}{
		{
			name:       "mainnet",
			network:    "mainnet",
			configHash: []byte("123abc"),
			result:     "https://launchpad.obol.org/dv#0x313233616263",
		},
		{
			name:       "hoodi",
			network:    "hoodi",
			configHash: []byte("123abc"),
			result:     "https://hoodi.launchpad.obol.org/dv#0x313233616263",
		},
		{
			name:       "sepolia",
			network:    "sepolia",
			configHash: []byte("123abc"),
			result:     "https://sepolia.launchpad.obol.org/dv#0x313233616263",
		},
		{
			name:       "unknown",
			network:    "testnet-1",
			configHash: []byte("123abc"),
			result:     "https://launchpad.obol.org/dv#0x313233616263",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.result, generateLaunchpadLink(test.configHash, test.network))
		})
	}
}

func TestCreateDkgBuilderURLs(t *testing.T) {
	createDKG := func(t *testing.T, dir string, args ...string) error {
		t.Helper()

		cmd := newCreateCmd(newCreateDKGCmd(runCreateDKG))
		cmd.SetArgs(append([]string{
			"dkg", "--operator-enrs=" + strings.Join(testOperatorENRs, ","), "--fee-recipient-addresses=" + validEthAddr,
			"--withdrawal-addresses=" + validEthAddr, "--output-dir=" + dir,
			// A test network with an Izar fork epoch, which leanXMSS keys anchor to.
			"--testnet-name=builder-urls", "--testnet-fork-version=0x9c9c0004", "--testnet-chain-id=39999",
			"--testnet-genesis-timestamp=1700000000", "--testnet-izar-fork-epoch=0",
		}, args...))

		return cmd.Execute()
	}

	loadDef := func(t *testing.T, dir string) cluster.Definition {
		t.Helper()

		b, err := os.ReadFile(path.Join(dir, "cluster-definition.json"))
		require.NoError(t, err)

		var def cluster.Definition
		require.NoError(t, json.Unmarshal(b, &def))
		require.NoError(t, def.VerifyHashes())

		return def
	}

	t.Run("builder urls go into the definition", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, createDKG(t, dir, "--proposer-config-builder-urls=https://a.example.com,https://b.example.com"))

		def := loadDef(t, dir)
		require.Equal(t, cluster.VersionV2, def.Version)
		require.Equal(t, cluster.SchemeLeanXMSS, def.Scheme)
		require.Equal(t, cluster.DKGAlgoLeanXMSS, def.DKGAlgorithm)
		require.Equal(t, []string{"https://a.example.com", "https://b.example.com"}, def.BuilderURLs)
		require.NoFileExists(t, path.Join(dir, "proposer-config-seed.json"))
	})

	t.Run("no builder urls", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, createDKG(t, dir))
		require.Empty(t, loadDef(t, dir).BuilderURLs)
	})

	t.Run("invalid builder url", func(t *testing.T) {
		dir := t.TempDir()
		err := createDKG(t, dir, "--proposer-config-builder-urls=ftp://a.example.com")
		require.ErrorContains(t, err, "proposer-config-builder-urls entry is not a valid http(s) URL")
		require.NoFileExists(t, path.Join(dir, "cluster-definition.json"))
	})

	for _, flag := range []string{
		"proposer-config-gas-limit", "proposer-config-builder-min-bid", "proposer-config-builder-boost-factor",
		"proposer-config-builder-max-execution-payment", "proposer-config-seed-file",
	} {
		t.Run("no "+flag, func(t *testing.T) {
			require.ErrorContains(t, createDKG(t, t.TempDir(), "--"+flag+"=1"), "unknown flag: --"+flag)
		})
	}
}
