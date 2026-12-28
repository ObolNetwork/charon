// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package pq

// defaultEngine returns no engine: this build has no post-quantum support.
func defaultEngine() engine {
	return nil
}
