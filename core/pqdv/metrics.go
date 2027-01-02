// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/obolnetwork/charon/app/promauto"
)

// round1Rejected counts, by peer, the slots in which an operator's round-1 shares failed their commitment while a
// quorum without it formed rho.
var round1Rejected = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "core",
	Subsystem: "pqdv",
	Name:      "round1_share_rejected_total",
	Help:      "Total count of slots in which a peer's PQ round-1 shares failed their commitment while rho formed without them",
}, []string{"peer"})

// recoveryUntil is the first slot this node takes part in PQ duties after its restart barrier recovered a missing or
// unreadable participation fence, or 0.
var recoveryUntil = promauto.NewGauge(prometheus.GaugeOpts{
	Namespace: "core",
	Subsystem: "pqdv",
	Name:      "restart_recovery_until_slot",
	Help:      "First slot this node takes part in PQ duties after recovering a missing or unreadable participation fence, or 0",
})

// rhoOutcomes counts the DVs of decided PQ duties by how rho formed at this node: "decided" from the decided COMMITs,
// "waited" when it did not and charon waits for a later COMMIT of the decided round and value, "later" when one
// formed it. A wait that ends without one (waited minus later) is a duty missed at this node.
var rhoOutcomes = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "core",
	Subsystem: "pqdv",
	Name:      "rho_total",
	Help:      "Total count of decided PQ duties' validators by how rho formed: decided (from the decided COMMITs), waited (not from them), later (from a later COMMIT)",
}, []string{"outcome"})

// fenceWrite is the duration of the participation fence's durable write (a synced temporary file, a rename and a
// synced directory), which happens before this node's first consensus message of a PQ duty's slot.
var fenceWrite = promauto.NewHistogram(prometheus.HistogramOpts{
	Namespace: "core",
	Subsystem: "pqdv",
	Name:      "participation_fence_write_seconds",
	Help:      "Duration of the PQ participation fence's durable write before this node's first consensus message of a slot",
	Buckets:   []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5},
})

// keyExhausted counts, once per epoch per key, the epochs in which a key had no leaf left for a duty (it expired).
var keyExhausted = promauto.NewCounter(prometheus.CounterOpts{
	Namespace: "core",
	Subsystem: "pqdv",
	Name:      "key_exhausted_total",
	Help:      "Total count of epochs, per key, in which a leanXMSS key had no leaf left for a duty; its duties are skipped",
})

// keyRemainingEpochs is the epochs the cluster's leanXMSS keys can still sign for, the least across keys (every key of
// a cluster shares one key plan, so they expire together).
var keyRemainingEpochs = promauto.NewGauge(prometheus.GaugeOpts{
	Namespace: "core",
	Subsystem: "pqdv",
	Name:      "key_remaining_epochs",
	Help:      "Epochs the cluster's leanXMSS keys can still sign for, the least across keys; 0 once they have expired",
})

// SetKeyRemainingEpochs sets the gauge of the epochs the cluster's leanXMSS keys can still sign for.
func SetKeyRemainingEpochs(epochs uint64) {
	keyRemainingEpochs.Set(float64(epochs))
}
