// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/relay"
)

func TestEstimate(t *testing.T) {
	const mbps = 1e6 / 8 // bytes per second of 1 Mbit/s

	params := EstimateParams{Operators: 3, Threshold: 2, Leaves: 1 << 18, Validators: 1, MaxHours: 24}

	// 2-of-3, 2^18 leaves, 100 Mbit/s links and 2 ms RTT: upload-bound.
	links := []LinkMeasure{
		{UploadBps: 100 * mbps, DownloadBps: 100 * mbps, RTTMedianSecs: 0.002},
		{UploadBps: 100 * mbps, DownloadBps: 100 * mbps, RTTMedianSecs: 0.001},
	}

	est, err := estimate(params, links)
	require.NoError(t, err)

	leaves := float64(1 << 18)
	upload := leaves * 1_128_437
	// ceil(80 L / 128) chain batches and ceil(L / 128) commitment batches.
	batches := float64(80*(1<<18)/128 + (1<<18)/128)
	latency := 110 * batches / 16 * 0.002
	compute := leaves * 2.5 / 1000

	require.InDelta(t, batches, est.Batches, 1e-9)
	require.Equal(t, uint64(1_128_437), est.BytesPerLeaf)
	require.Equal(t, uint64(upload), est.UploadBytes)
	require.InDelta(t, upload/2/(100*mbps), est.UploadSecs, 1e-6)
	require.InDelta(t, latency, est.LatencySecs, 1e-6)
	require.InDelta(t, compute, est.ComputeSecs, 1e-6)
	require.InDelta(t, math.Max(est.UploadSecs, math.Hypot(compute, latency)), est.PerValidatorSecs, 1e-6)
	require.InDelta(t, est.PerValidatorSecs, est.TotalSecs, 1e-6)
	require.InDelta(t, 0.002, est.BottleneckRTTSecs, 1e-9)
	require.Equal(t, "upload", est.Limit)
	require.True(t, est.Go)

	// The slower direction of the slowest link gates the upload; validators add up; a budget turns it into a no-go.
	links[1].DownloadBps = 10 * mbps
	params.Validators = 4
	params.MaxHours = 1

	est, err = estimate(params, links)
	require.NoError(t, err)
	require.InDelta(t, upload/2/(10*mbps), est.UploadSecs, 1e-6)
	require.InDelta(t, 4*est.PerValidatorSecs, est.TotalSecs, 1e-6)
	require.False(t, est.Go)

	// Overrides: a fast network and slow compute is compute-bound; a slow RTT with many batches is latency-bound.
	fast := []LinkMeasure{{UploadBps: 1e12, DownloadBps: 1e12, RTTMedianSecs: 0.001}, {UploadBps: 1e12, DownloadBps: 1e12, RTTMedianSecs: 0.001}}
	est, err = estimate(EstimateParams{Operators: 3, Threshold: 2, Leaves: 1024, Validators: 1, ComputeMsPerLeaf: 10}, fast)
	require.NoError(t, err)
	require.Equal(t, "compute", est.Limit)
	require.InDelta(t, 10.24, est.ComputeSecs, 1e-9)
	require.True(t, est.Go, "no budget")

	fast[0].RTTMedianSecs = 0.3
	est, err = estimate(EstimateParams{Operators: 3, Threshold: 2, Leaves: 1024, Validators: 1, BatchesInFlight: 1}, fast)
	require.NoError(t, err)
	require.Equal(t, "latency", est.Limit)

	// Models exist for 3-of-4 and 3-of-5; other shapes need an override.
	four := []LinkMeasure{fast[0], fast[1], fast[0]}
	est, err = estimate(EstimateParams{Operators: 4, Threshold: 3, Leaves: 16, Validators: 1}, four)
	require.NoError(t, err)
	require.Equal(t, uint64(1_423_845), est.BytesPerLeaf)

	five := []LinkMeasure{fast[0], fast[1], fast[0], fast[1], fast[0]}
	_, err = estimate(EstimateParams{Operators: 6, Threshold: 3, Leaves: 16, Validators: 1}, five)
	require.ErrorContains(t, err, "no traffic model for a 3-of-6 ceremony")

	est, err = estimate(EstimateParams{Operators: 6, Threshold: 3, Leaves: 16, Validators: 1, BytesPerLeaf: 1000}, five)
	require.NoError(t, err)
	require.Equal(t, uint64(1000), est.BytesPerLeaf)

	// Bad inputs.
	_, err = estimate(params, links[:1])
	require.ErrorContains(t, err, "one link measurement per peer")

	links[0].UploadBps = 0
	_, err = estimate(params, links)
	require.ErrorContains(t, err, "without measured throughput")
}

func TestQuantile(t *testing.T) {
	sorted := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	require.InDelta(t, 1.0, quantile(sorted, 0), 0)
	require.InDelta(t, 5.0, quantile(sorted, 0.5), 0)
	require.InDelta(t, 9.0, quantile(sorted, 0.9), 0)
	require.InDelta(t, 10.0, quantile(sorted, 1), 0)
	require.InDelta(t, 0.0, quantile(nil, 0.5), 0)
}

// TestRunCheck runs charon alpha test dkg for three operators over libp2p on localhost. Operator 0 has a budget that no
// ceremony fits, so it alone reports a no-go.
func TestRunCheck(t *testing.T) {
	lock, keys, _ := cluster.NewForT(t, 2, 2, 3, 0, rand.New(rand.NewSource(0)))
	lock.Definition = V2DefinitionForT(t, lock.Definition, 64, false)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	relayAddr := relay.StartRelay(ctx, t)

	var (
		eg      errgroup.Group
		reports []string
		outputs = make([]bytes.Buffer, len(lock.Operators))
		errs    = make([]error, len(lock.Operators))
	)

	for i := range lock.Operators {
		def := lock.Definition
		dir := t.TempDir()
		reports = append(reports, filepath.Join(dir, "report.json"))

		conf := CheckConfig{
			DataDir:            dir,
			P2P:                p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Log:                log.DefaultConfig(),
			ReportFile:         reports[i],
			TransferBytes:      4 << 20,
			RelayTransferBytes: 2 << 20,
			RTTSamples:         3,
			DirectTimeout:      10 * time.Second,
			Timeout:            time.Minute,
			MaxHours:           24,
			TestConfig:         TestConfig{Def: &def, P2PKey: keys[i]},
		}

		if i == 0 {
			conf.MaxHours = 1e-9
		}

		eg.Go(func() error {
			errs[i] = RunCheck(log.WithCtx(ctx, z.Int("peer_index", i)), conf, &outputs[i])
			testutil.SkipIfBindErr(t, errs[i])

			return nil
		})
	}

	require.NoError(t, eg.Wait())

	require.ErrorContains(t, errs[0], "no-go")
	require.NoError(t, errs[1])
	require.NoError(t, errs[2])

	for i, path := range reports {
		var report CheckReport

		b, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, &report))

		require.Equal(t, i, report.OperatorIndex)
		require.Equal(t, i != 0, report.Go, report.Problems)
		require.Equal(t, 2, report.Validators)
		require.Len(t, report.Peers, 2)
		require.NotNil(t, report.Estimate)
		require.Positive(t, report.Estimate.TotalSecs)
		require.Equal(t, uint64(1_128_437), report.Estimate.BytesPerLeaf)
		require.Positive(t, report.AggregateUploadBps)

		for _, peer := range report.Peers {
			require.Empty(t, peer.Error)
			require.True(t, peer.Hybrid, "PQ test hosts negotiate the hybrid transport")
			require.Contains(t, []string{"/tls/1.0.0", "p2p-circuit"}, peer.Security)
			require.Equal(t, "direct", peer.Connection, "localhost peers connect directly")
			require.Len(t, peer.RTTMillis, 3)
			require.Positive(t, peer.RTTMedianMs)
			require.LessOrEqual(t, peer.RTTMinMs, peer.RTTMedianMs)
			require.LessOrEqual(t, peer.RTTMedianMs, peer.RTTP90Ms)
			require.Equal(t, uint64(4<<20), peer.UploadBytes)
			require.Equal(t, uint64(4<<20), peer.DownloadBytes)
			require.Positive(t, peer.UploadBps)
			require.Positive(t, peer.DownloadBps)
		}

		out := outputs[i].String()
		require.Contains(t, out, "Estimated ceremony time")

		if i == 0 {
			require.Contains(t, out, "Verdict: NO-GO")
			require.Contains(t, out, "exceeds --max-hours")
		} else {
			require.Contains(t, out, "Verdict: GO")
		}

		t.Log(fmt.Sprintf("operator %d:\n", i) + out)
	}
}
