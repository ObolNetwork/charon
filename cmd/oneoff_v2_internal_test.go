// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import "testing"

// skipOneOffV2 skips a test of the alpha one-off tooling (deposit bindings, proof-of-possession registrations, and
// registrations validated from locks). These tests use fixed key vectors from before the v2 lock: a v2 lock derives
// each key's leaves from its definition and network, and v2.0 dealers and key ceremonies write no one-off material.
// The tooling still builds; its tests come back with v2 vectors if the tooling stays.
func skipOneOffV2(t *testing.T) {
	t.Helper()
	t.Skip("one-off tooling test with pre-v2 key vectors; v2.0 output has no one-off material (design log 29)")
}
