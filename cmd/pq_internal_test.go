// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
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
