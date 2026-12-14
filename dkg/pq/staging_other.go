// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !linux

package pq

// ramBacked cannot tell RAM-backed storage outside Linux: it returns false, which only logs a warning.
func ramBacked(string) bool {
	return false
}

// freeBytes is unknown on this platform: the preflight only logs.
func freeBytes(string) (uint64, bool) {
	return 0, false
}
