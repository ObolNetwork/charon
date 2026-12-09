// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/dkg/pq"
)

func TestPQDKGFlags(t *testing.T) {
	var got pq.Config

	root := newRootCmd(newAlphaCmd(newPQCmd(newPQDKGCmd(func(_ context.Context, conf pq.Config) error {
		got = conf
		return nil
	}))))
	root.SetArgs([]string{
		"alpha", "pq", "dkg",
		"--lock-file", "lock.json",
		"--data-dir", "data",
		"--pq-leaves", "64",
		"--pq-vrf-slots", "16",
		"--pq-threshold", "3",
		"--pq-validators", "2",
		"--pq-password-file", "pw.txt",
		"--report-file", "report.json",
		"--monitoring-address", "",
		"--timeout", "1h",
		"--p2p-tcp-address", "127.0.0.1:3610",
	})
	require.NoError(t, root.Execute())

	require.Equal(t, "lock.json", got.LockFile)
	require.Equal(t, "data", got.DataDir)
	require.Equal(t, uint32(64), got.Leaves)
	require.Equal(t, uint32(16), got.VRFSlots)
	require.Equal(t, 3, got.Threshold)
	require.Equal(t, 2, got.Validators)
	require.Equal(t, "pw.txt", got.PasswordFile)
	require.Equal(t, "report.json", got.ReportFile)
	require.Empty(t, got.MonitoringAddr)
	require.Equal(t, time.Hour, got.CeremonyTimeout)
	require.Equal(t, []string{"127.0.0.1:3610"}, got.P2P.TCPAddrs)
	require.Equal(t, []string{"https://4.relay.obol.dev"}, got.P2P.Relays)
}

func TestPQDKGDefinitionOrLock(t *testing.T) {
	root := newRootCmd(newAlphaCmd(newPQCmd(newPQDKGCmd(func(context.Context, pq.Config) error { return nil }))))
	root.SetArgs([]string{"alpha", "pq", "dkg", "--lock-file", "lock.json", "--definition-file", "def.json"})
	require.ErrorContains(t, root.Execute(), "only one of --definition-file and --lock-file")
}

func TestPQDKGUnsupported(t *testing.T) {
	if pq.Supported {
		t.Skip("built with the pq tag")
	}

	root := newRootCmd(newAlphaCmd(newPQCmd(newPQDKGCmd(pq.Run))))
	root.SetArgs([]string{"alpha", "pq", "dkg", "--monitoring-address", ""})
	require.ErrorIs(t, root.Execute(), pq.ErrUnsupported)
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
