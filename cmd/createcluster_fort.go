// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

// CreateBLSClusterForT creates a v1 BLS cluster in clusterDir, for tests of the v1 tooling (reshare, operator
// changes, proposer config edits) now that the charon create cluster command makes only leanXMSS clusters.
func CreateBLSClusterForT(t *testing.T, clusterDir string, numNodes, threshold, numValidators int, network, feeRecipient, withdrawal string) {
	t.Helper()

	conf := clusterConfig{
		ClusterDir:        clusterDir,
		NumNodes:          numNodes,
		Threshold:         threshold,
		NumDVs:            numValidators,
		Network:           network,
		FeeRecipientAddrs: []string{feeRecipient},
		WithdrawalAddrs:   []string{withdrawal},
		TargetGasLimit:    200_000_000,
	}

	require.NoError(t, runCreateCluster(t.Context(), io.Discard, conf))
}
