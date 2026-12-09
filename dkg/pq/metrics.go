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
		Help:      "PQ DKG failures by reason: config, connect, peer_gone, ceremony, export, lock_mismatch.",
	}, []string{"reason"})
)
