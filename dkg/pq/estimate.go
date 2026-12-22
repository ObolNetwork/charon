// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"math"
	"strconv"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

const (
	// defaultComputeMsPerLeaf is the ceremony compute per leaf of one operator on one 8-vCPU machine.
	defaultComputeMsPerLeaf = 2.5
	// defaultBatchesInFlight is the tlxmss default concurrency (2 x available parallelism) of an 8-vCPU machine.
	defaultBatchesInFlight = 16
	// roundTripsPerBatch are the sequential communication rounds of one MPC batch. Uncalibrated: the tlxmss bench
	// counts 199 rounds per chain batch and 101 per commitment batch, and a round need not cost a full RTT.
	roundTripsPerBatch = 110
	// defaultBatchSize is the tlxmss batch size: the chains of a chain batch and the keys of a commitment batch.
	defaultBatchSize = 128
	// chainsPerLeaf is V, the hash chains of a leanXMSS key at leanVM bindings-v0.26.0 (as at 0.24.0-beta.1).
	chainsPerLeaf = 80
)

// bytesPerLeaf are the bytes that one operator sends per leaf in a tlxmss ceremony (to all peers together), by shape,
// measured at leanVM bindings-v0.24.0-beta.1 (N = 20, V = 80; bindings-v0.26.0 changes no size, only the order of the
// key, the leaf index encoding and the context): at 3-of-4 the mean of the tlxmss bench (256 leaves); at 2-of-3
// and 3-of-5 the bindings-v0.23.0 figures (1,015,593 B measured, 1,229,322 B scaled) times 80/72, the ratio of the
// chains, which the 3-of-4 bench matches (1.112).
var bytesPerLeaf = map[[2]int]uint64{
	{3, 2}: 1_128_437,
	{4, 3}: 1_423_845,
	{5, 3}: 1_365_913,
}

// EstimateParams are the inputs of a ceremony time estimate, besides the links.
type EstimateParams struct {
	Operators  int
	Threshold  int
	Leaves     uint32
	Validators int
	// BytesPerLeaf overrides the traffic model of the shape when non-zero; shapes without a model need it.
	BytesPerLeaf uint64
	// ComputeMsPerLeaf is the compute per leaf; 0 takes the default.
	ComputeMsPerLeaf float64
	// BatchesInFlight is the tlxmss concurrency; 0 takes the default.
	BatchesInFlight int
	// BatchSize is the tlxmss batch size; 0 takes the default (128).
	BatchSize int
	// MaxHours is the time budget of the go/no-go; 0 disables it.
	MaxHours float64
}

// LinkMeasure is the measured link to one peer.
type LinkMeasure struct {
	// UploadBps is the delivered throughput to the peer, bytes per second.
	UploadBps float64
	// DownloadBps is the throughput from the peer, bytes per second.
	DownloadBps float64
	// RTTMedianSecs is the median round-trip time.
	RTTMedianSecs float64
}

// Estimate is an estimated ceremony duration.
type Estimate struct {
	BytesPerLeaf      uint64  `json:"bytes_per_leaf"`
	ComputeMsPerLeaf  float64 `json:"compute_ms_per_leaf"`
	BatchesInFlight   int     `json:"batches_in_flight"`
	Batches           float64 `json:"batches_per_validator"`
	UploadBytes       uint64  `json:"upload_bytes_per_validator"`
	UploadSecs        float64 `json:"upload_seconds_per_validator"`
	LatencySecs       float64 `json:"latency_seconds_per_validator"`
	ComputeSecs       float64 `json:"compute_seconds_per_validator"`
	PerValidatorSecs  float64 `json:"seconds_per_validator"`
	TotalSecs         float64 `json:"total_seconds"`
	BottleneckRTTSecs float64 `json:"bottleneck_rtt_seconds"`
	// Limit is the dominant term: upload, latency or compute.
	Limit    string  `json:"limit"`
	MaxHours float64 `json:"max_hours,omitempty"`
	Go       bool    `json:"go"`
}

// estimate returns the estimated ceremony time of the operator with the given links, one per peer.
//
// Per validator, the operator sends leaves x bytes-per-leaf, split evenly over its n-1 peers on links that run at the
// same time, so the slowest link (the lower of its two directions) gates the upload. The latency term is 110 round
// trips per batch, with ceil(80 leaves / b) chain batches and ceil(leaves / b) commitment batches at batch size b, of
// which batches-in-flight run at once, each round at the RTT of
// the slowest peer. Compute and latency overlap only partly, so the duration is max(upload, sqrt(compute^2 + latency^2)).
// Validators run one after another.
func estimate(p EstimateParams, links []LinkMeasure) (Estimate, error) {
	if len(links) == 0 || len(links) != p.Operators-1 {
		return Estimate{}, errors.New("need one link measurement per peer", z.Int("links", len(links)), z.Int("operators", p.Operators))
	}

	if p.Leaves == 0 || p.Validators <= 0 {
		return Estimate{}, errors.New("leaves and validators must be positive")
	}

	perLeaf := p.BytesPerLeaf
	if perLeaf == 0 {
		var ok bool
		if perLeaf, ok = bytesPerLeaf[[2]int{p.Operators, p.Threshold}]; !ok {
			return Estimate{}, errors.New("no traffic model for a " + strconv.Itoa(p.Threshold) + "-of-" + strconv.Itoa(p.Operators) +
				" ceremony; set --pq-bytes-per-leaf (models exist for 2-of-3, 3-of-4 and 3-of-5)")
		}
	}

	compute := p.ComputeMsPerLeaf
	if compute == 0 {
		compute = defaultComputeMsPerLeaf
	}

	inFlight := p.BatchesInFlight
	if inFlight == 0 {
		inFlight = defaultBatchesInFlight
	}

	leaves := float64(p.Leaves)
	upload := uint64(p.Leaves) * perLeaf
	perLink := float64(upload) / float64(len(links))

	var uploadSecs, rtt float64

	for _, l := range links {
		bps := math.Min(l.UploadBps, l.DownloadBps)
		if bps <= 0 {
			return Estimate{}, errors.New("link without measured throughput")
		}

		uploadSecs = math.Max(uploadSecs, perLink/bps)
		rtt = math.Max(rtt, l.RTTMedianSecs)
	}

	batchSize := uint64(p.BatchSize)
	if batchSize == 0 {
		batchSize = defaultBatchSize
	}

	batches := float64(ceilDiv(chainsPerLeaf*uint64(p.Leaves), batchSize) + ceilDiv(uint64(p.Leaves), batchSize))
	latencySecs := roundTripsPerBatch * batches / float64(inFlight) * rtt
	computeSecs := leaves * compute / 1000
	overlapped := math.Hypot(computeSecs, latencySecs)

	resp := Estimate{
		BytesPerLeaf:      perLeaf,
		ComputeMsPerLeaf:  compute,
		BatchesInFlight:   inFlight,
		Batches:           batches,
		UploadBytes:       upload,
		UploadSecs:        uploadSecs,
		LatencySecs:       latencySecs,
		ComputeSecs:       computeSecs,
		PerValidatorSecs:  math.Max(uploadSecs, overlapped),
		BottleneckRTTSecs: rtt,
		MaxHours:          p.MaxHours,
	}

	resp.TotalSecs = resp.PerValidatorSecs * float64(p.Validators)

	switch {
	case uploadSecs >= overlapped:
		resp.Limit = "upload"
	case latencySecs >= computeSecs:
		resp.Limit = "latency"
	default:
		resp.Limit = "compute"
	}

	resp.Go = p.MaxHours <= 0 || resp.TotalSecs <= p.MaxHours*3600

	return resp, nil
}

// ceilDiv returns ceil(a / b) for b > 0.
func ceilDiv(a, b uint64) uint64 {
	return (a + b - 1) / b
}

// quantile returns the q-quantile (nearest rank) of sorted values.
func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}

	i := int(math.Ceil(q*float64(len(sorted)))) - 1

	return sorted[max(0, min(i, len(sorted)-1))]
}
