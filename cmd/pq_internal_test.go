// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg"
	"github.com/obolnetwork/charon/dkg/pq"
)

// TestDKGLeanXMSSFlags: charon dkg binds the leanXMSS ceremony's flags, which runDKG maps to the key ceremony.
func TestDKGLeanXMSSFlags(t *testing.T) {
	var got dkg.Config

	root := newRootCmd(newDKGCmd(func(_ context.Context, conf dkg.Config) error {
		got = conf
		return nil
	}))
	root.SetArgs([]string{
		"dkg",
		"--data-dir", "data",
		"--staging-dir", "/dev/shm/x",
		"--threads", "3",
		"--batches-in-flight", "12",
		"--ceremony-timeout", "1h",
		"--keystore-password-file", "pw.txt",
		"--report-file", "report.json",
		"--testnet-fork-version", "0x9b9b0001",
		"--testnet-genesis-timestamp", "1700000000",
		"--testnet-slot-duration", "6",
		"--testnet-izar-fork-epoch", "0",
	})
	require.NoError(t, root.Execute())

	require.Equal(t, "data", got.DataDir)
	require.Equal(t, "/dev/shm/x", got.LeanXMSS.StagingDir)
	require.Equal(t, 3, got.LeanXMSS.Threads)
	require.Equal(t, 12, got.LeanXMSS.BatchesInFlight)
	require.Equal(t, time.Hour, got.LeanXMSS.CeremonyTimeout)
	require.Equal(t, "pw.txt", got.LeanXMSS.PasswordFile)
	require.Equal(t, "report.json", got.LeanXMSS.ReportFile)
	require.Equal(t, "0x9b9b0001", got.LeanXMSS.Testnet.GenesisForkVersionHex)
	require.EqualValues(t, 6, got.LeanXMSS.Testnet.SlotDuration)
	require.NotNil(t, got.LeanXMSS.Testnet.PQForkEpoch)
	require.Zero(t, *got.LeanXMSS.Testnet.PQForkEpoch)
}

// TestDKGRefusesBLSDefinition: this charon makes leanXMSS keys only.
func TestDKGRefusesBLSDefinition(t *testing.T) {
	lock, _, _ := cluster.NewForT(t, 1, 2, 3, 0, rand.New(rand.NewSource(0)))

	b, err := json.Marshal(lock.Definition)
	require.NoError(t, err)

	defFile := filepath.Join(t.TempDir(), "cluster-definition.json")
	require.NoError(t, os.WriteFile(defFile, b, 0o644))

	err = runDKG(t.Context(), dkg.Config{DefFile: defFile, NoVerify: true, DataDir: t.TempDir()})
	require.ErrorContains(t, err, "a BLS definition needs charon v1.x")
}

func TestPQTestFlags(t *testing.T) {
	var got pq.CheckConfig

	root := newRootCmd(newAlphaCmd(newPQCmd(newPQTestCmd(func(_ context.Context, conf pq.CheckConfig, _ io.Writer) error {
		got = conf
		return nil
	}))))
	root.SetArgs([]string{
		"alpha", "pq", "test",
		"--lock-file", "lock.json",
		"--pq-leaves", "262144",
		"--pq-validators", "2",
		"--max-hours", "12",
		"--require-direct",
		"--transfer-bytes", "1048576000",
		"--rtt-samples", "5",
		"--compute-ms-per-leaf", "1.5",
		"--batches-in-flight", "32",
		"--pq-bytes-per-leaf", "1000",
		"--report-file", "report.json",
	})
	require.NoError(t, root.Execute())

	require.Equal(t, "lock.json", got.LockFile)
	require.Equal(t, uint32(262144), got.Leaves)
	require.Equal(t, 2, got.Validators)
	require.InDelta(t, 12.0, got.MaxHours, 0)
	require.True(t, got.RequireDirect)
	require.Equal(t, int64(1048576000), got.TransferBytes)
	require.Equal(t, int64(4<<20), got.RelayTransferBytes)
	require.Equal(t, 5, got.RTTSamples)
	require.InDelta(t, 1.5, got.ComputeMsPerLeaf, 0)
	require.Equal(t, 32, got.BatchesInFlight)
	require.Equal(t, uint64(1000), got.BytesPerLeaf)
	require.Equal(t, "report.json", got.ReportFile)
	require.Equal(t, 30*time.Second, got.DirectTimeout)
	require.Equal(t, 15*time.Minute, got.Timeout)
}
