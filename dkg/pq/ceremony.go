// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pq runs the experimental post-quantum (threshold leanXMSS) key ceremony of tlxmss between the operators of a
// cluster over libp2p. For now it only runs a test ceremony, whose key is thrown away.
package pq

import "time"

// MaxLeaves is the most leaves of a key that tlxmss supports.
const MaxLeaves = 1 << 31

// ceremonyParams are the parameters of the tlxmss key ceremony of one operator.
type ceremonyParams struct {
	OperatorIdx int
	Operators   int
	Threshold   int
	// Leaves is the number of leaves of the key: the leaves 0 to Leaves-1.
	Leaves int
	// StagingDir holds the unencrypted key share while the ceremony runs.
	StagingDir string
	// OutputDir is where the outputs of the ceremony go.
	OutputDir string
	// BatchesInFlight bounds the batches that run at the same time, 0 for the default of tlxmss.
	BatchesInFlight int
	Timeout         time.Duration
}

// ceremonyStats are the counters of a ceremony.
type ceremonyStats struct {
	BatchesDone  uint64
	BatchesTotal uint64
}

// sendFunc queues one frame to a peer. The words are only valid during the call. It returns false once the peer is
// gone. It is called from any thread.
type sendFunc func(peer int, tag uint64, words []uint64) bool

// ceremony is a running key ceremony.
type ceremony interface {
	// Deliver passes a frame from a peer, in the order the peer sent them.
	Deliver(peer int, tag uint64, words []uint64) error
	// PeerGone marks the transport to a peer as broken.
	PeerGone(peer int) error
	// Wait waits up to timeout and returns true once the ceremony is done, or the error of a failed ceremony.
	Wait(timeout time.Duration) (bool, error)
	Stats() (ceremonyStats, error)
	// Close stops the ceremony and frees it. The sendFunc may be called during Close, never after.
	Close()
}

// engine creates ceremonies.
type engine interface {
	// CheckShape returns an error if the ceremony does not support a threshold of the operators.
	CheckShape(operators, threshold int) error
	NewCeremony(params ceremonyParams, send sendFunc) (ceremony, error)
	// CleanupStaging wipes the staging dir of a closed ceremony.
	CleanupStaging(dir string) error
}
