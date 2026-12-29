// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/obolnetwork/charon/app/promauto"
)

// round1Rejected counts, by 0-based operator index, the slots in which an operator's round-1 shares failed their
// commitment while a quorum without it formed rho.
var round1Rejected = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "core",
	Subsystem: "pqdv",
	Name:      "round1_share_rejected_total",
	Help:      "Total count of slots in which an operator's PQ round-1 shares failed their commitment while rho formed without them, by operator index",
}, []string{"operator"})
