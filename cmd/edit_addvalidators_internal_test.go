// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/obolnetwork/charon/app"
	"github.com/obolnetwork/charon/app/eth1wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/cluster/proposerconfig"
	"github.com/obolnetwork/charon/dkg"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/deposit"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/relay"
)

func TestNewAddValidatorsCmd(t *testing.T) {
	cmd := newAddValidatorsCmd(runAddValidators)
	require.NotNil(t, cmd)
	require.Equal(t, "add-validators", cmd.Use)
	require.Equal(t, "Add new validators to an existing distributed validator cluster", cmd.Short)
	require.Empty(t, cmd.Flags().Args())
}

func TestRunAddValidators(t *testing.T) {
	// This test creates a solo cluster with all charon data for all nodes.
	// Then it runs add-validators on each node in parallel to add 2 validators per node.
	// Two sub-tests are run: with the `--unverified` flag and without.
	conf := clusterConfig{
		ClusterDir:        t.TempDir(),
		Name:              t.Name(),
		NumNodes:          4,
		Threshold:         3,
		NumDVs:            3,
		Network:           eth2util.Hoodi.Name,
		TargetGasLimit:    36000000,
		FeeRecipientAddrs: []string{feeRecipientAddr, feeRecipientAddr, feeRecipientAddr},
		WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr, feeRecipientAddr},
	}

	var buf bytes.Buffer

	err := runCreateCluster(t.Context(), &buf, conf)
	require.NoError(t, err)

	entries, err := os.ReadDir(conf.ClusterDir)
	require.NoError(t, err)
	require.Len(t, entries, 4)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	const testAuthToken = "test-auth-token"

	var allReceivedKeystores atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearerAuthToken := strings.Split(r.Header.Get("Authorization"), " ")
		require.Equal(t, bearerAuthToken[0], "Bearer")
		require.Equal(t, bearerAuthToken[1], testAuthToken)

		testutil.WriteKeymanagerImportResp(t, w, r, "imported")

		allReceivedKeystores.Add(1)
	}))
	defer srv.Close()

	relayAddr := relay.StartRelay(ctx, t)

	runAddCommand := func(t *testing.T, dstDir string, unverified bool) {
		t.Helper()

		var eg errgroup.Group

		for i := 0; i < conf.NumNodes; i++ {
			ddir := nodeDir(conf.ClusterDir, i)

			addConf := addValidatorsConfig{
				PrivateKeyPath:    path.Join(ddir, enrPrivateKeyFile),
				LockFilePath:      path.Join(ddir, clusterLockFile),
				ValidatorKeysDir:  path.Join(ddir, validatorKeysSubDir),
				OutputDir:         nodeDir(dstDir, i),
				NumValidators:     2,
				WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr},
				FeeRecipientAddrs: []string{feeRecipientAddr, feeRecipientAddr},
				Unverified:        unverified,
				// Neither exists: the carried config is the initial config from the lock.
				ProposerConfigFile: filepath.Join(ddir, "vc-config", "proposer-config.json"),
				OverridesFile:      filepath.Join(ddir, "builder_registrations_overrides.json"),
				DKG: dkg.Config{
					P2P: p2p.Config{
						Relays:   []string{relayAddr},
						TCPAddrs: []string{testutil.AvailableAddr(t).String()},
					},
					Log:           log.DefaultConfig(),
					ShutdownDelay: 1 * time.Second,
					Timeout:       8 * time.Second,
					NoVerify:      true,
				},
			}

			if unverified {
				err = os.RemoveAll(filepath.Join(nodeDir(conf.ClusterDir, i), validatorKeysSubDir))
				require.NoError(t, err)

				addConf.DKG.KeymanagerAddr = srv.URL
				addConf.DKG.KeymanagerAuthToken = testAuthToken
			}

			eg.Go(func() error {
				peerCtx := log.WithCtx(ctx, z.Int("peer_index", i))

				err := runAddValidators(peerCtx, addConf)
				if err != nil {
					cancel()
				}

				return err
			})

			time.Sleep(time.Millisecond * 100)
		}

		err = eg.Wait()
		testutil.SkipIfBindErr(t, err)
		testutil.RequireNoError(t, err)
	}

	verifyAddCommandResults := func(t *testing.T, dstDir string, unverified bool) {
		t.Helper()

		for n := 0; n < conf.NumNodes; n++ {
			nd := nodeDir(dstDir, n)
			require.True(t, app.FileExists(nd))
			require.True(t, app.FileExists(filepath.Join(nd, clusterLockFile)))

			if !unverified {
				require.True(t, app.FileExists(filepath.Join(nd, validatorKeysSubDir)))

				keyFiles, err := os.ReadDir(filepath.Join(nd, validatorKeysSubDir))
				require.NoError(t, err)

				require.Len(t, keyFiles, 10) // 5 total validators * two files per key
			} else {
				require.EqualValues(t, 4, allReceivedKeystores.Load())
			}

			var lock cluster.Lock

			lockFilePath := filepath.Join(nd, clusterLockFile)
			lockFile, err := os.ReadFile(lockFilePath)
			require.NoError(t, err)
			err = json.Unmarshal(lockFile, &lock)
			require.NoError(t, err)

			require.Equal(t, 5, lock.NumValidators)
			require.Len(t, lock.Validators, 5)

			err = lock.VerifyHashes()
			require.NoError(t, err)

			if !unverified {
				err = lock.VerifySignatures(eth1wrap.NewDefaultEthClientRunner(""))
				require.NoError(t, err)
			}

			dd, err := deposit.ReadDepositDataFiles(nd)
			require.NoError(t, err)
			require.Len(t, dd, 2) // two default amounts: 1eth and 32eth
			require.Len(t, dd[0], lock.NumValidators)
			require.Len(t, dd[1], lock.NumValidators)

			// The proposer config is signed at revision 1 for the new lock, with --unverified too.
			doc, err := proposerconfig.Load(filepath.Join(nd, "vc-config", "proposer-config.json"), lock, cluster.NodeIdx{PeerIdx: n, ShareIdx: n + 1})
			require.NoError(t, err)
			require.NoError(t, proposerconfig.Verify(doc, lock))
			require.EqualValues(t, 1, doc.Revision)
			require.Len(t, doc.Signatures, conf.NumNodes)
			require.Equal(t, strconv.FormatUint(uint64(conf.TargetGasLimit), 10), doc.Config.DefaultConfig.GasLimit) // From the definition.
			require.Nil(t, doc.Config.DefaultConfig.Builder)

			for _, fee := range doc.Config.FeeRecipients(lock) {
				require.Equal(t, strings.ToLower(feeRecipientAddr), fee)
			}
		}
	}

	t.Run("add validators without unverified flag", func(t *testing.T) {
		dir := t.TempDir()
		runAddCommand(t, dir, false)
		verifyAddCommandResults(t, dir, false)
	})

	t.Run("add validators with unverified flag", func(t *testing.T) {
		dir := t.TempDir()
		runAddCommand(t, dir, true)
		verifyAddCommandResults(t, dir, true)
	})
}

func TestRunAddValidatorsInvalidLock(t *testing.T) {
	conf := clusterConfig{
		ClusterDir:        t.TempDir(),
		Name:              "test_cluster",
		NumNodes:          4,
		Threshold:         3,
		NumDVs:            3,
		Network:           eth2util.Hoodi.Name,
		TargetGasLimit:    36000000,
		FeeRecipientAddrs: []string{feeRecipientAddr, feeRecipientAddr, feeRecipientAddr},
		WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr, feeRecipientAddr},
	}

	var (
		buf    bytes.Buffer
		dstDir = t.TempDir()
	)

	err := runCreateCluster(t.Context(), &buf, conf)
	require.NoError(t, err)

	ddir := nodeDir(conf.ClusterDir, 0)

	addConf := addValidatorsConfig{
		PrivateKeyPath:    path.Join(ddir, enrPrivateKeyFile),
		LockFilePath:      path.Join(ddir, clusterLockFile),
		ValidatorKeysDir:  path.Join(ddir, validatorKeysSubDir),
		OutputDir:         nodeDir(dstDir, 0),
		NumValidators:     2,
		WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr},
		FeeRecipientAddrs: []string{feeRecipientAddr, feeRecipientAddr},
		DKG: dkg.Config{
			P2P: p2p.Config{
				Relays:   []string{"http://localhost:1234"},
				TCPAddrs: []string{testutil.AvailableAddr(t).String()},
			},
			Log:           log.DefaultConfig(),
			ShutdownDelay: 1 * time.Second,
			Timeout:       8 * time.Second,
			NoVerify:      false,
		},
	}

	lockFilePath := filepath.Join(nodeDir(conf.ClusterDir, 0), clusterLockFile)
	lock := mustLoadTestLockFile(t, lockFilePath)
	require.NoError(t, os.Remove(lockFilePath))

	t.Run("invalid lock file", func(t *testing.T) {
		lockBytes, err := json.Marshal(lock)
		require.NoError(t, err)

		lockBytes = []byte(strings.Replace(string(lockBytes), hex.EncodeToString(lock.LockHash), "invalid_hash", 1))

		require.NoError(t, os.WriteFile(lockFilePath, lockBytes, 0o444))

		err = runAddValidators(t.Context(), addConf)
		require.ErrorContains(t, err, "unmarshal cluster-lock.json")
	})
}

func TestValidateConfigAddValidators(t *testing.T) {
	realDir := t.TempDir()
	err := os.WriteFile(filepath.Join(realDir, clusterLockFile), []byte("{}"), 0o444)
	require.NoError(t, err)
	err = os.WriteFile(filepath.Join(realDir, enrPrivateKeyFile), []byte("{}"), 0o444)
	require.NoError(t, err)

	validatorKeysDir := filepath.Join(realDir, validatorKeysSubDir)
	err = app.CreateNewEmptyDir(validatorKeysDir)
	require.NoError(t, err)
	err = os.WriteFile(filepath.Join(validatorKeysDir, "keystore-0.json"), []byte("{}"), 0o444)
	require.NoError(t, err)

	tests := []struct {
		name   string
		conf   addValidatorsConfig
		numOps int
		errMsg string
	}{
		{
			name: "insufficient validators",
			conf: addValidatorsConfig{
				NumValidators: 0,
			},
			errMsg: "num-validators not set",
		},
		{
			name: "output dir is required",
			conf: addValidatorsConfig{
				OutputDir:     "",
				NumValidators: 1,
			},
			errMsg: "output-dir is required",
		},
		{
			name: "private-key-file is required",
			conf: addValidatorsConfig{
				OutputDir:     ".",
				NumValidators: 1,
			},
			errMsg: "private-key-file is required",
		},
		{
			name: "lock-file is required",
			conf: addValidatorsConfig{
				PrivateKeyPath: path.Join(realDir, enrPrivateKeyFile),
				OutputDir:      ".",
				NumValidators:  1,
			},
			errMsg: "lock-file is required",
		},
		{
			name: "addrs length mismatch",
			conf: addValidatorsConfig{
				OutputDir:         ".",
				PrivateKeyPath:    path.Join(realDir, enrPrivateKeyFile),
				LockFilePath:      path.Join(realDir, clusterLockFile),
				ValidatorKeysDir:  validatorKeysDir,
				NumValidators:     1,
				WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr},
				FeeRecipientAddrs: []string{feeRecipientAddr},
			},
			errMsg: "mismatching --num-validators and --withdrawal-addresses",
		},
		{
			name: "single addr for all validators",
			conf: addValidatorsConfig{
				OutputDir:         ".",
				PrivateKeyPath:    path.Join(realDir, enrPrivateKeyFile),
				LockFilePath:      path.Join(realDir, clusterLockFile),
				ValidatorKeysDir:  validatorKeysDir,
				NumValidators:     2,
				WithdrawalAddrs:   []string{feeRecipientAddr},
				FeeRecipientAddrs: []string{feeRecipientAddr},
			},
		},
		{
			name: "count and addrs mismatch",
			conf: addValidatorsConfig{
				OutputDir:         ".",
				PrivateKeyPath:    path.Join(realDir, enrPrivateKeyFile),
				LockFilePath:      path.Join(realDir, clusterLockFile),
				ValidatorKeysDir:  validatorKeysDir,
				NumValidators:     2,
				WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr, feeRecipientAddr},
				FeeRecipientAddrs: []string{feeRecipientAddr, feeRecipientAddr, feeRecipientAddr},
			},
			errMsg: "mismatching --num-validators and --fee-recipient-addresses",
		},
		{
			name: "both --unverified flag for non empty validator_keys dir",
			conf: addValidatorsConfig{
				OutputDir:         ".",
				PrivateKeyPath:    path.Join(realDir, enrPrivateKeyFile),
				LockFilePath:      path.Join(realDir, clusterLockFile),
				ValidatorKeysDir:  validatorKeysDir,
				NumValidators:     2,
				Unverified:        true,
				WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr, feeRecipientAddr},
				FeeRecipientAddrs: []string{feeRecipientAddr, feeRecipientAddr, feeRecipientAddr},
			},
			errMsg: "the --unverified flag cannot be used when the validator_keys directory is present",
		},
		{
			name: "multiple addrs for multiple validators",
			conf: addValidatorsConfig{
				OutputDir:         ".",
				PrivateKeyPath:    path.Join(realDir, enrPrivateKeyFile),
				LockFilePath:      path.Join(realDir, clusterLockFile),
				ValidatorKeysDir:  validatorKeysDir,
				NumValidators:     2,
				WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr},
				FeeRecipientAddrs: []string{feeRecipientAddr, feeRecipientAddr},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateConfig(t.Context(), &tt.conf)
			if tt.errMsg != "" {
				require.Equal(t, tt.errMsg, err.Error())
			} else {
				require.NoError(t, err)
			}
		})
	}

	t.Run("empty validator_keys dir", func(t *testing.T) {
		srcDir := t.TempDir()
		err := os.WriteFile(filepath.Join(srcDir, clusterLockFile), []byte("{}"), 0o444)
		require.NoError(t, err)
		err = os.WriteFile(filepath.Join(srcDir, enrPrivateKeyFile), []byte("{}"), 0o444)
		require.NoError(t, err)

		cfg := addValidatorsConfig{
			LockFilePath:      path.Join(srcDir, clusterLockFile),
			PrivateKeyPath:    path.Join(srcDir, enrPrivateKeyFile),
			ValidatorKeysDir:  path.Join(srcDir, validatorKeysDir),
			OutputDir:         ".",
			NumValidators:     2,
			WithdrawalAddrs:   []string{feeRecipientAddr, feeRecipientAddr},
			FeeRecipientAddrs: []string{feeRecipientAddr, feeRecipientAddr},
		}

		err = validateConfig(t.Context(), &cfg)
		require.Equal(t, "validator_keys directory empty or --unverified flag required", err.Error())

		validatorKeysDir := filepath.Join(srcDir, validatorKeysSubDir)
		err = app.CreateNewEmptyDir(validatorKeysDir)
		require.NoError(t, err)

		err = validateConfig(t.Context(), &cfg)
		require.Equal(t, "validator_keys directory empty or --unverified flag required", err.Error())

		cfg.Unverified = true
		err = validateConfig(t.Context(), &cfg)
		require.Equal(t, "the --keymanager-address flag is required when the validator_keys directory is empty", err.Error())

		cfg.DKG.KeymanagerAddr = "http://localhost:1234"
		err = validateConfig(t.Context(), &cfg)
		require.NoError(t, err)
	})
}

func mustLoadTestLockFile(t *testing.T, path string) cluster.Lock {
	t.Helper()

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	var lock cluster.Lock

	err = json.Unmarshal(b, &lock)
	require.NoError(t, err)

	return lock
}

func TestRunAddValidatorsAddressValidation(t *testing.T) {
	conf := clusterConfig{
		ClusterDir:        t.TempDir(),
		Name:              "test_cluster",
		NumNodes:          4,
		Threshold:         3,
		NumDVs:            1,
		Network:           eth2util.Mainnet.Name,
		TargetGasLimit:    36000000,
		FeeRecipientAddrs: []string{validEthAddr},
		WithdrawalAddrs:   []string{validEthAddr},
	}

	var buf bytes.Buffer

	require.NoError(t, runCreateCluster(t.Context(), &buf, conf))

	ddir := nodeDir(conf.ClusterDir, 0)
	badChecksum := "0xFB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"

	tests := []struct {
		name         string
		feeRecipient string
		withdrawal   string
		expectedErr  string
	}{
		// Zero addresses only warn here (see TestChecksumValidatorAddrs), so they would proceed to a DKG.
		{
			name:         "bad withdrawal checksum",
			feeRecipient: validEthAddr,
			withdrawal:   badChecksum,
			expectedErr:  "invalid withdrawal address",
		},
		{
			name:         "malformed fee recipient",
			feeRecipient: "0x1234",
			withdrawal:   validEthAddr,
			expectedErr:  "invalid fee recipient address",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			addConf := addValidatorsConfig{
				PrivateKeyPath:    path.Join(ddir, enrPrivateKeyFile),
				LockFilePath:      path.Join(ddir, clusterLockFile),
				ValidatorKeysDir:  path.Join(ddir, validatorKeysSubDir),
				OutputDir:         nodeDir(t.TempDir(), 0),
				NumValidators:     1,
				WithdrawalAddrs:   []string{test.withdrawal},
				FeeRecipientAddrs: []string{test.feeRecipient},
				DKG: dkg.Config{
					Log:     log.DefaultConfig(),
					Timeout: time.Second,
				},
			}

			err := runAddValidators(t.Context(), addConf)
			require.ErrorContains(t, err, test.expectedErr)
		})
	}
}
