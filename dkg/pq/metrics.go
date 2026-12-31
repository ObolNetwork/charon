// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/obolnetwork/charon/app/promauto"
)

// Failure reasons of the pq_dkg_failures_total counter.
const (
	reasonConfig   = "config"
	reasonConnect  = "connect"
	reasonPeerGone = "peer_gone"
	reasonCeremony = "ceremony"
	reasonExport   = "export"
	reasonLock     = "lock_mismatch"
	reasonErasure  = "erasure"
	reasonOneOffs  = "one_offs"
)

var (
	sentBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "sent_bytes_total",
		Help:      "Bytes of PQ DKG frames sent to each peer, headers included.",
	}, []string{"peer"})

	receivedBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "received_bytes_total",
		Help:      "Bytes of PQ DKG frames received from each peer, headers included.",
	}, []string{"peer"})

	hybridRefusedCounter = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "non_hybrid_streams_total",
		Help:      "PQ DKG and PQ test streams refused because their connection is not hybrid post-quantum, per peer.",
	}, []string{"peer"})

	ceremonyDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "ceremony_duration_seconds",
		Help:      "Duration of a successful PQ key ceremony of one validator.",
		Buckets:   prometheus.ExponentialBuckets(1, 2, 18), // 1s .. ~36h
	})

	roundsGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "rounds",
		Help:      "Most communication rounds of a finished batch of the current PQ key ceremony.",
	})

	batchesDoneGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "batches_done",
		Help:      "Finished MPC batches of the current PQ key ceremony.",
	})

	batchesTotalGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "batches",
		Help:      "All MPC batches of the current PQ key ceremony, 0 until its seed generation ends.",
	})

	validatorsDoneGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "validators_done",
		Help:      "Validators whose PQ key ceremony finished.",
	})

	validatorsTotalGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "validators",
		Help:      "Validators of the PQ key ceremonies.",
	})

	failuresCounter = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pq",
		Subsystem: "dkg",
		Name:      "failures_total",
		Help:      "PQ DKG failures by reason: config, connect, peer_gone, ceremony, export, lock_mismatch, erasure.",
	}, []string{"reason"})

	testRTTGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "test",
		Name:      "rtt_seconds",
		Help:      "Round-trip time to each peer measured by charon alpha test dkg, by stat: min, median, p90.",
	}, []string{"peer", "stat"})

	testUploadGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "test",
		Name:      "upload_bytes_per_second",
		Help:      "Throughput to each peer measured by charon alpha test dkg, with all links busy.",
	}, []string{"peer"})

	testDownloadGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "test",
		Name:      "download_bytes_per_second",
		Help:      "Throughput from each peer measured by charon alpha test dkg, with all links busy.",
	}, []string{"peer"})

	testDirectGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "test",
		Name:      "direct",
		Help:      "Set to 1 if charon alpha test dkg reached the peer over a direct connection, 0 if only via a relay.",
	}, []string{"peer"})

	testEstimateGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "test",
		Name:      "estimated_ceremony_seconds",
		Help:      "PQ key ceremony time estimated by charon alpha test dkg.",
	})

	testGoGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "pq",
		Subsystem: "test",
		Name:      "go",
		Help:      "Set to 1 if charon alpha test dkg found the links fit for the planned PQ key ceremony, else 0.",
	})
)
