// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package leanxmss

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCheckIzarAnchor: the beacon node's Izar fork epoch must equal the keys' anchor, a known network's Izar epoch or 0
// (Izar at genesis) on a custom network; a beacon node without Izar is refused.
func TestCheckIzarAnchor(t *testing.T) {
	for _, tc := range []struct {
		name      string
		known     bool
		anchor    uint64
		bnIzar    uint64
		scheduled bool
		err       string
	}{
		{name: "no Izar at the beacon node", known: true, anchor: 5, scheduled: false, err: "schedules no Izar"},
		{name: "known network, same epoch", known: true, anchor: 5, bnIzar: 5, scheduled: true},
		{name: "known network, beacon node earlier", known: true, anchor: 5, bnIzar: 4, scheduled: true, err: "differs"},
		{name: "known network, beacon node later", known: true, anchor: 5, bnIzar: 6, scheduled: true, err: "differs"},
		{name: "custom network, Izar at genesis", anchor: 0, bnIzar: 0, scheduled: true},
		{name: "custom network, Izar later", anchor: 0, bnIzar: 3, scheduled: true, err: "assume Izar at genesis"},
		{name: "custom network, anchor not genesis", anchor: 7, bnIzar: 0, scheduled: true, err: "differs from the keys' anchor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkIzarAnchor(tc.known, tc.anchor, tc.bnIzar, tc.scheduled)
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.err)
			}
		})
	}
}
