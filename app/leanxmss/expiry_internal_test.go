// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package leanxmss

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/promauto"
)

// remainingGauge returns the value of core_pqdv_key_remaining_epochs from charon's metrics registry.
func remainingGauge(t *testing.T) float64 {
	t.Helper()

	reg, err := promauto.NewRegistry(nil)
	require.NoError(t, err)

	mfs, err := reg.Gather()
	require.NoError(t, err)

	for _, mf := range mfs {
		if mf.GetName() == "core_pqdv_key_remaining_epochs" {
			return mf.GetMetric()[0].GetGauge().GetValue()
		}
	}

	t.Fatal("no core_pqdv_key_remaining_epochs gauge")

	return 0
}

// TestKeyExpiry: the gauge follows the remaining epochs; an info line at startup; a warning once as each of 90, 30, 7
// and 1 days is crossed, once at startup for the smallest threshold already inside, and once more at expiry.
func TestKeyExpiry(t *testing.T) {
	const day = 225 // epochs

	buf := &syncBuffer{}
	log.InitLogfmtForT(t, zapcore.AddSync(buf))

	warnings := func() int { return bytes.Count(buf.Bytes(), []byte("level=warn")) }

	k := &keyExpiry{lastEpoch: 1000 * day}

	k.check(t.Context(), 0, true)
	require.InDelta(t, float64(1000*day+1), remainingGauge(t), 0)
	require.Contains(t, buf.String(), "leanXMSS keys can sign for 2.7 years")
	require.Zero(t, warnings())

	// The epochs walk towards expiry: one warning per threshold crossed, none in between.
	for _, tc := range []struct {
		epoch    uint64
		warnings int
	}{
		{1000*day - 100*day, 0},
		{1000*day - 90*day + 1, 1}, // 90 days remaining (the last epoch counts).
		{1000*day - 60*day, 1},
		{1000*day - 30*day + 1, 2},
		{1000*day - 7*day + 1, 3},
		{1000*day - 5*day, 3},
		{1000*day - day + 1, 4},
		{1000 * day, 4},   // The last usable epoch: one epoch left, no new threshold.
		{1000*day + 1, 5}, // Expired.
		{1000*day + 50, 5},
	} {
		k.check(t.Context(), tc.epoch, false)
		require.Equal(t, tc.warnings, warnings(), "epoch %d", tc.epoch)
	}

	require.Contains(t, buf.String(), "leanXMSS keys have expired")
	require.Zero(t, remainingGauge(t))

	// A restart already inside the 7-day threshold warns once, for it, and then at each smaller one.
	buf2 := &syncBuffer{}
	log.InitLogfmtForT(t, zapcore.AddSync(buf2))

	late := &keyExpiry{lastEpoch: 1000 * day}
	late.check(t.Context(), 1000*day-3*day, true)
	require.Equal(t, 1, bytes.Count(buf2.Bytes(), []byte("level=warn")))
	require.Contains(t, buf2.String(), "expire in 3 days")
	late.check(t.Context(), 1000*day-3*day+1, false)
	require.Equal(t, 1, bytes.Count(buf2.Bytes(), []byte("level=warn")))

	require.Equal(t, "22 hours", humanEpochs(day-10)) // 215 epochs of 384 s, 22.9 h.
	require.Equal(t, "45 days", humanEpochs(45*day))
}
