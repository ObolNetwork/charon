// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import "testing"

// skipOneOffV2 skips a test of the alpha one-off tooling (deposit bindings, proof-of-possession registrations, and
// registrations validated from locks). These tests use fixed key vectors from before the v2 lock, whose leaf ranges
// a v2 lock can't carry (it derives them from the definition and network), and a registration needs a VRF root that
// v2.0 keys don't have. They come back on dealt v2 keys once the VRF question is settled (design log 31).
func skipOneOffV2(t *testing.T) {
	t.Helper()
	t.Skip("one-off tooling test with pre-v2 key vectors; v2 registrations need a VRF root decision (design log 31)")
}
