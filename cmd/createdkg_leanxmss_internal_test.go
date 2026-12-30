// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// TestCreateDKGKeyPlan takes charon create dkg's definition the way charon dkg loads it, and checks the key plan of the
// definition and its test network: the anchor is the Izar fork epoch, the start the epoch of the definition timestamp.
func TestCreateDKGKeyPlan(t *testing.T) {
	const (
		genesis = 1_700_000_000
		izar    = 5
	)

	dir := t.TempDir()
	testnet := []string{
		"--testnet-name=create-dkg-plan", "--testnet-fork-version=0x9c9c0003", "--testnet-chain-id=39998",
		"--testnet-genesis-timestamp=1700000000", "--testnet-slot-duration=12", "--testnet-izar-fork-epoch=5",
	}

	cmd := newCreateCmd(newCreateDKGCmd(runCreateDKG))
	cmd.SetArgs(append([]string{
		"dkg", "--operator-enrs=" + strings.Join(testOperatorENRs, ","), "--fee-recipient-addresses=" + validEthAddr,
		"--withdrawal-addresses=" + validEthAddr, "--output-dir=" + dir, "--key-lifetime-epochs=8",
	}, testnet...))
	require.NoError(t, cmd.Execute())

	// charon dkg registers the test network from the same flags, then loads and verifies the definition.
	anchor := uint64(izar)
	eth2util.AddTestNetwork(eth2util.Network{
		ChainID: 39998, Name: "create-dkg-plan", GenesisForkVersionHex: "0x9c9c0003", GenesisTimestamp: genesis,
		SlotDuration: 12, PQForkEpoch: &anchor,
	})

	def, err := pq.LoadDefinition(t.Context(), pq.Config{
		DefFile: filepath.Join(dir, "cluster-definition.json"), Log: log.DefaultConfig(),
	})
	require.NoError(t, err)
	require.NoError(t, def.VerifyHashes())
	require.Equal(t, cluster.VersionV2, def.Version)
	require.EqualValues(t, 8, def.LifetimeEpochs)

	layout, ranges, err := pq.KeyPlan(def)
	require.NoError(t, err)
	require.EqualValues(t, izar, layout.AnchorEpoch)

	ts, err := time.Parse(time.RFC3339, def.Timestamp)
	require.NoError(t, err)

	start := uint64(ts.Unix()-genesis) / 12 / 32
	require.Equal(t, []dvlayout.Range{{First: 0, Last: 15}, {First: 1<<24 + uint32(start-izar), Last: 1<<24 + uint32(start-izar) + 7}}, ranges)
}

// TestCreateDKGNoIzar: charon create dkg accepts a network that hasn't scheduled Izar (keys made for a migration
// before the fork): the keys' window starts at the anchor, leaf A, whatever its epoch.
func TestCreateDKGNoIzar(t *testing.T) {
	dir := t.TempDir()
	cmd := newCreateCmd(newCreateDKGCmd(runCreateDKG))
	cmd.SetArgs([]string{
		"dkg", "--operator-enrs=" + strings.Join(testOperatorENRs, ","), "--fee-recipient-addresses=" + validEthAddr,
		"--withdrawal-addresses=" + validEthAddr, "--output-dir=" + dir, "--network=hoodi",
	})
	require.NoError(t, cmd.Execute())

	def, err := pq.LoadDefinition(t.Context(), pq.Config{
		DefFile: filepath.Join(dir, "cluster-definition.json"), Log: log.DefaultConfig(),
	})
	require.NoError(t, err)

	_, ranges, err := pq.KeyPlan(def)
	require.NoError(t, err)
	require.EqualValues(t, 1<<24, ranges[1].First)
}
