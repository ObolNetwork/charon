// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

// DryRunResult is the speed of this machine as one operator of a key ceremony (DryRun), with its peers and the network
// not limiting it.
type DryRunResult struct {
	LeavesPerSecond float64
	// BytesPerLeaf is the traffic the operator sends to all its peers together for one leaf. It depends on the number
	// of operators only, not on the machine.
	BytesPerLeaf float64
	// LeavesPerBatch and RoundsPerBatch are the leaves and the network rounds of one chain batch. The rounds of a batch
	// follow each other, and each waits for the messages of the peers.
	LeavesPerBatch float64
	RoundsPerBatch int
}
