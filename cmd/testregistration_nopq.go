// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package cmd

import (
	"github.com/obolnetwork/charon/core/pqdv"
)

// signOneOff needs tlxmss: this build has no PQ support.
func signOneOff([]regKeystore, uint64, uint32, [pqdv.RootSize]byte, bool) ([]byte, error) {
	return nil, pqdv.ErrUnsupported
}
