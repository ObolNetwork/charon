// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app"
	"github.com/obolnetwork/charon/app/featureset"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

// TestPQDVCharonRun runs charon's own app.Run assembly (charon run) on node 0's v2 lock from the key ceremony, over
// HTTP to the Izar beacon mock. The readiness harness calls leanxmss.Wire directly and skips app.Run's shared setup,
// where a v2 lock once panicked (newETH2Client read its 40-byte leanXMSS keys as BLS keys).
//
//   - Against the mock that schedules Izar at the keys' anchor, charon run serves its validator API until stopped.
//   - Against a mock of the same chain that schedules Izar one epoch later, charon run refuses to start: the Izar
//     epoch it checks comes from the beacon node's spec.
func TestPQDVCharonRun(t *testing.T) {
	skipIfDisabled(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	h, _ := newPQCluster(t, ctx)
	dkgDir := filepath.Dir(filepath.Dir(h.vals[0].files[0].cache))

	lock, err := pq.ReadLock(filepath.Join(dkgDir, "cluster-lock.json"))
	require.NoError(t, err)

	// A beacon node of the lock's chain, scheduling Izar at izar: charon run checks that its fork schedule holds the
	// lock's fork version.
	newBN := func(izar uint64) string {
		bmock, err := beaconmock.New(ctx, append(slices.Clone(h.bmockOpts),
			beaconmock.WithSpecOverride("IZAR_FORK_EPOCH", strconv.FormatUint(izar, 10)),
			beaconmock.WithEndpoint("/eth/v1/config/fork_schedule", pqForkScheduleOf(t, lock.Definition.ForkVersion, izar)),
		)...)
		require.NoError(t, err)

		return bmock.Address()
	}

	config := func(bnAddr string) app.Config {
		return app.Config{
			Log:                     log.DefaultConfig(),
			Feature:                 featureset.DefaultConfig(),
			LockFile:                filepath.Join(dkgDir, "cluster-lock.json"),
			PrivKeyFile:             filepath.Join(t.TempDir(), "charon-enr-private-key"),
			NoVerify:                true, // The test definition carries no operator signatures.
			BeaconNodeAddrs:         []string{bnAddr},
			BeaconNodeTimeout:       2 * time.Second,
			BeaconNodeSubmitTimeout: 2 * time.Second,
			MonitoringAddr:          testutil.AvailableAddr(t).String(),
			ValidatorAPIAddr:        testutil.AvailableAddr(t).String(),
			P2P:                     p2p.Config{TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			TestConfig:              app.TestConfig{P2PKey: h.p2pKeys[0]},
		}
	}

	t.Run("serves", func(t *testing.T) {
		runCtx, stop := context.WithCancel(ctx)
		defer stop()

		conf := config(newBN(h.anchor))
		done := make(chan error, 1)

		go func() { done <- app.Run(runCtx, conf) }()

		require.Eventually(t, func() bool {
			select {
			case err := <-done:
				require.NoError(t, err, "charon run exited")
			default:
			}

			c, err := net.DialTimeout("tcp", conf.ValidatorAPIAddr, 100*time.Millisecond)
			if err != nil {
				return false
			}

			_ = c.Close()

			return true
		}, time.Minute, 100*time.Millisecond, "charon run never served its validator API")

		stop()

		select {
		case err := <-done:
			if err != nil {
				require.ErrorIs(t, err, context.Canceled)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("charon run did not stop")
		}
	})

	t.Run("izar epoch from the beacon node", func(t *testing.T) {
		runCtx, stop := context.WithTimeout(ctx, time.Minute)
		defer stop()

		err := app.Run(runCtx, config(newBN(h.anchor+1)))
		require.ErrorContains(t, err, "the beacon node's Izar fork epoch differs from the lock network's")
	})
}

// pqForkScheduleOf returns pqForkSchedule with genesis as its first fork's version.
func pqForkScheduleOf(t *testing.T, genesis []byte, izar uint64) string {
	t.Helper()

	var schedule struct {
		Data []map[string]string `json:"data"`
	}

	require.NoError(t, json.Unmarshal([]byte(pqForkSchedule(izar)), &schedule))

	version := fmt.Sprintf("%#x", genesis)
	schedule.Data[0]["previous_version"], schedule.Data[0]["current_version"] = version, version
	schedule.Data[1]["previous_version"] = version

	b, err := json.Marshal(schedule)
	require.NoError(t, err)

	return string(b)
}
