// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package cmd

import (
	"github.com/obolnetwork/charon/core/pqdv"
)

// openOneOffSigner needs tlxmss: this build has no PQ support.
func openOneOffSigner(oneOffShare, bool) (oneOffSigner, error) {
	return nil, pqdv.ErrUnsupported
}

// openOneOffCombiner needs tlxmss: this build has no PQ support.
func openOneOffCombiner(pqdv.Pin, string) (oneOffCombiner, error) {
	return nil, pqdv.ErrUnsupported
}

// recordsHeld is never reached without PQ support.
func recordsHeld(string) (bool, error) {
	return false, pqdv.ErrUnsupported
}
