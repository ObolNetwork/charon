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
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// TestCreateDKGKeyPlan takes charon create dkg's definition on a custom test network the way charon dkg loads it, and
// checks the key plan: a custom network's Izar epoch isn't a flag, so the keys assume Izar at genesis (anchor 0), and
// the window starts at the definition epoch, at standard timing (12 s slots, 32 slots per epoch).
func TestCreateDKGKeyPlan(t *testing.T) {
	const genesis = 1_700_000_000

	dir := t.TempDir()
	testnet := []string{
		"--testnet-name=create-dkg-plan", "--testnet-fork-version=0x9c9c0003", "--testnet-chain-id=39998",
		"--testnet-genesis-timestamp=1700000000",
	}

	cmd := newCreateCmd(newCreateDKGCmd(runCreateDKG))
	cmd.SetArgs(append([]string{
		"dkg", "--operator-enrs=" + strings.Join(testOperatorENRs, ","), "--fee-recipient-addresses=" + validEthAddr,
		"--withdrawal-addresses=" + validEthAddr, "--output-dir=" + dir, "--key-lifetime=1h",
	}, testnet...))
	require.NoError(t, cmd.Execute())

	def, err := pq.LoadDefinition(t.Context(), pq.Config{
		DefFile: filepath.Join(dir, "cluster-definition.json"), Log: log.DefaultConfig(),
	})
	require.NoError(t, err)
	require.NoError(t, def.VerifyHashes())
	require.Equal(t, cluster.VersionV2, def.Version)
	require.EqualValues(t, 10, def.LifetimeEpochs) // 1h rounds up to 10 epochs of 384 s.

	layout, ranges, err := pq.KeyPlan(def)
	require.NoError(t, err)

	ts, err := time.Parse(time.RFC3339, def.Timestamp)
	require.NoError(t, err)

	defEpoch := uint32(uint64(ts.Unix()-genesis) / 12 / 32)

	require.Zero(t, layout.AnchorEpoch)

	want := append([]dvlayout.Range{{First: 0, Last: 15}, {First: 1<<24 + defEpoch, Last: 1<<24 + defEpoch + 9}}, dvlayout.ClassRanges(10, dvlayout.ProfileDevnet, true)...)
	require.Equal(t, want, ranges)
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

// TestCreateDKGMinimal: charon create dkg --minimal records the layout orbit-v0-minimal in the hashed definition, and
// the key plan leaves out the PTC window; a pre-defined network's keys get the mainnet-class counted classes.
func TestCreateDKGMinimal(t *testing.T) {
	for _, minimal := range []bool{false, true} {
		dir := t.TempDir()

		args := []string{
			"dkg", "--operator-enrs=" + strings.Join(testOperatorENRs, ","), "--fee-recipient-addresses=" + validEthAddr,
			"--withdrawal-addresses=" + validEthAddr, "--output-dir=" + dir, "--key-lifetime=1h", "--network=hoodi",
		}
		if minimal {
			args = append(args, "--minimal")
		}

		cmd := newCreateCmd(newCreateDKGCmd(runCreateDKG))
		cmd.SetArgs(args)
		require.NoError(t, cmd.Execute())

		def, err := pq.LoadDefinition(t.Context(), pq.Config{
			DefFile: filepath.Join(dir, "cluster-definition.json"), Log: log.DefaultConfig(),
		})
		require.NoError(t, err)
		require.NoError(t, def.VerifyHashes())

		want := cluster.LayoutOrbitV0
		if minimal {
			want = cluster.LayoutOrbitV0Minimal
		}

		require.Equal(t, want, def.Layout)

		layout, ranges, err := pq.KeyPlan(def)
		require.NoError(t, err)
		require.Equal(t, dvlayout.ProfileMainnet, layout.Profile)
		require.Equal(t, !minimal, layout.HasPTCWindow())
		require.Equal(t, !minimal, ranges[len(ranges)-1].First == dvlayout.PTCBase)
		require.Equal(t, dvlayout.Range{First: dvlayout.ProposerBase, Last: dvlayout.ProposerBase + dvlayout.MinCountedClassLeaves - 1}, ranges[2])
	}
}
