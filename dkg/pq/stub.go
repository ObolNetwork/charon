// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package pq

// Supported is true when charon is built with the pq build tag and the tlxmss library.
const Supported = false

// defaultEngine returns no engine: this build has no post-quantum support.
func defaultEngine() engine {
	return nil
}
