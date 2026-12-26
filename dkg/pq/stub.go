// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package pq

import (
	"time"

	"github.com/obolnetwork/charon/core/pqdv"
)

// Supported is true when charon is built with the `pq` build tag and the tlxmss library.
const Supported = false

// defaultEngine returns no engine: this build has no PQ support.
func defaultEngine() engine {
	return nil
}

// DryRun needs tlxmss: this build has no PQ support.
func DryRun(int, int, time.Duration) (DryRunResult, error) {
	return DryRunResult{}, pqdv.ErrUnsupported
}
