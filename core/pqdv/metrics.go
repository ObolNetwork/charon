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

