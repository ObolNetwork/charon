// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package eth2wrap_test

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/eth2wrap"
)

// izarFixtures maps the beacon API paths of charon's startup to Silver's Izar answers in testutil/beaconmock/testdata/izar
// (see the README there for their source).
var izarFixtures = map[string]string{
	"/eth/v1/beacon/genesis":          "genesis.json",
	"/eth/v1/config/spec":             "spec.json",
	"/eth/v1/config/fork_schedule":    "fork_schedule.json",
	"/eth/v1/node/version":            "node_version.json",
	"/eth/v1/node/syncing":            "node_syncing.json",
	"/eth/v1/beacon/states/head/fork": "state_fork.json",
}

// TestIzarStartup checks charon's beacon node startup calls against a beacon node in Izar (Silver's answers: Gloas at
// genesis, Heze at epoch 1, Izar at epoch 5, mainnet preset). It pins what works and what charon gets wrong today, so a
// change to either shows up here.
func TestIzarStartup(t *testing.T) {
	srv, requested := izarServer(t, "")

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	izarVersion := [4]byte{0x09, 0x00, 0x00, 0x00}

	cl, err := eth2wrap.NewMultiHTTP(ctx, 5*time.Second, izarVersion, nil, []string{srv.URL}, nil)
	require.NoError(t, err)

	// The fork schedule check of configureEth2Client (app.go): the lock's fork version must be in the schedule.
	schedule, err := cl.ForkSchedule(ctx, &eth2api.ForkScheduleOpts{})
	require.NoError(t, err)

	var found bool

	for _, fork := range schedule.Data {
		if fork.CurrentVersion == eth2p0.Version(izarVersion) {
			found = true
		}
	}

	require.True(t, found, "the Izar fork version is in the fork schedule")

	genesis, err := eth2wrap.FetchGenesisTime(ctx, cl)
	require.NoError(t, err)
	require.Equal(t, time.Unix(0, 0).UTC(), genesis.UTC())

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, cl)
	require.NoError(t, err)
	require.Equal(t, 12*time.Second, slotDuration)
	require.EqualValues(t, 32, slotsPerEpoch)

	lookahead, err := eth2wrap.FetchMaxSeedLookahead(ctx, cl)
	require.NoError(t, err)
	require.EqualValues(t, 4, lookahead)

	version, err := cl.NodeVersion(ctx, &eth2api.NodeVersionOpts{})
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(version.Data, "silver/"))

	syncing, err := cl.NodeSyncing(ctx, &eth2api.NodeSyncingOpts{})
	require.NoError(t, err)
	require.False(t, syncing.Data.IsSyncing)

	fork, err := cl.Fork(ctx, &eth2api.ForkOpts{State: "head"})
	require.NoError(t, err)
	require.Equal(t, eth2p0.Version(izarVersion), fork.Data.CurrentVersion)

	spec, err := cl.Spec(ctx, &eth2api.SpecOpts{})
	require.NoError(t, err)

	// go-eth2-client types the Heze and Izar fork keys like any other fork's, and the Izar-only domains are kept.
	require.Equal(t, eth2p0.Version(izarVersion), spec.Data["IZAR_FORK_VERSION"])
	require.EqualValues(t, 5, spec.Data["IZAR_FORK_EPOCH"])
	require.EqualValues(t, 1, spec.Data["HEZE_FORK_EPOCH"])
	require.Contains(t, spec.Data, "DOMAIN_ORBIT")

	// charon's fork list has Heze and Izar: an Izar epoch reports the fork "izar" (for Eth-Consensus-Version), and the
	// Gloas go-eth2-client objects (see ForkForkSchedule.DataVersion), with the Gloas slot timing.
	forks, err := eth2wrap.FetchForkConfig(ctx, cl)
	require.NoError(t, err)
	require.True(t, forks.Active(eth2wrap.Gloas, 0))
	require.True(t, forks.Active(eth2wrap.Heze, 1))
	require.True(t, forks.Active(eth2wrap.Izar, 5))
	require.False(t, forks.Active(eth2wrap.Izar, 4))
	require.Equal(t, eth2wrap.ForkSchedule{Version: izarVersion, Epoch: 5}, forks[eth2wrap.Izar])

	latest, ok := forks.ForkAt(5)
	require.True(t, ok)
	require.Equal(t, eth2wrap.Izar, latest)
	require.Equal(t, "izar", forks.ConsensusVersion(5))
	require.Equal(t, "heze", forks.ConsensusVersion(4))
	require.Equal(t, eth2spec.DataVersionGloas, forks.DataVersion(5))
	require.NotEqual(t, uint64(math.MaxUint64), uint64(forks[eth2wrap.Gloas].Epoch))

	// Silver schedules no fork charon doesn't know.
	require.NoError(t, eth2wrap.CheckUnknownForks(ctx, cl, 100))

	// Every request was answered from the fixtures: no other endpoint is on this path.
	for _, req := range requested() {
		_, ok := izarFixtures[strings.TrimPrefix(req, http.MethodGet+" ")]
		require.True(t, ok, "unexpected request %s", req)
	}
}

// TestIzarStartupOrbDevnet1 runs charon's startup calls against answers captured from a running orb-devnet-1 beacon
// node (Silver, every fork up to Izar at genesis; testdata/izar/orb-devnet-1).
func TestIzarStartupOrbDevnet1(t *testing.T) {
	srv, requested := izarServer(t, "orb-devnet-1")

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	izarVersion := [4]byte{0xa0, 0x00, 0x00, 0x38}

	cl, err := eth2wrap.NewMultiHTTP(ctx, 5*time.Second, izarVersion, nil, []string{srv.URL}, nil)
	require.NoError(t, err)

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, cl)
	require.NoError(t, err)
	require.Equal(t, 12*time.Second, slotDuration)
	require.EqualValues(t, 32, slotsPerEpoch)

	fork, err := cl.Fork(ctx, &eth2api.ForkOpts{State: "head"})
	require.NoError(t, err)
	require.Equal(t, eth2p0.Version(izarVersion), fork.Data.CurrentVersion)

	forks, err := eth2wrap.FetchForkConfig(ctx, cl)
	require.NoError(t, err)
	require.True(t, forks.Active(eth2wrap.Izar, 0))
	require.Equal(t, eth2wrap.ForkSchedule{Version: izarVersion, Epoch: 0}, forks[eth2wrap.Izar])
	require.Equal(t, "izar", forks.ConsensusVersion(0))
	require.NoError(t, eth2wrap.CheckUnknownForks(ctx, cl, 100))

	for _, req := range requested() {
		_, ok := izarFixtures[strings.TrimPrefix(req, http.MethodGet+" ")]
		require.True(t, ok, "unexpected request %s", req)
	}
}

// izarServer serves the startup fixtures of testutil/beaconmock/testdata/izar, or of its subdirectory dir, and returns
// the requests it got.
func izarServer(t *testing.T, dir string) (*httptest.Server, func() []string) {
	t.Helper()

	var (
		mu        sync.Mutex
		requested []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()

		requested = append(requested, r.Method+" "+r.URL.Path)
		mu.Unlock()

		name := izarFixtures[r.URL.Path]
		if name == "" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":404,"message":"not in the Izar startup fixtures"}`))

			return
		}

		b, err := os.ReadFile(filepath.Join("..", "..", "testutil", "beaconmock", "testdata", "izar", dir, name))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)

	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()

		return slices.Clone(requested)
	}
}
