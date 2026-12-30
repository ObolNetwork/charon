// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core/pqdv"
)

// TestOneOffUnsupported refuses to sign without the pq build tag, before touching any record.
func TestOneOffUnsupported(t *testing.T) {
	skipOneOffV2(t)

	f := newPQDepFixture(t)

	cfg := f.config(t, 0)
	cfg.Offline = true
	cfg.Keystores = []string{f.keystore(0), f.keystore(1), f.keystore(2)}

	err := runPQDepositSign(t.Context(), cfg)
	require.ErrorIs(t, err, pqdv.ErrUnsupported)
	require.NoDirExists(t, f.records(0))
}
