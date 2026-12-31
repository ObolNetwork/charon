// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"time"

	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// ceremonyParams are the parameters of one tlxmss key ceremony of one operator.
type ceremonyParams struct {
	OperatorIdx int
	Operators   int
	Threshold   int
	Ranges      []dvlayout.Range
	VRFSlots    uint32
	// Session is the same at all operators and new for each ceremony on one transport (validator index + 1).
	Session uint32
	// StagingDir is the ceremony's directory of the unencrypted key share, in the run's staging dir (RAM-backed or
	// encrypted, apart from OutputDir).
	StagingDir string
	// OutputDir is where the keystore and the public cache of the key go.
	OutputDir string
	BatchSize int
	// BatchesInFlight bounds the tlxmss batches in flight; 0 is the library default.
	BatchesInFlight int
	Threads         int
	Timeout         time.Duration
}

// vrfRootSize is the size of the root of a key's VRF tree.
const vrfRootSize = 40

// ceremonyResult is the public outcome of a finished ceremony.
type ceremonyResult struct {
	PublicKey  [pqdv.PublicKeySize]byte
	VRFRoot    [vrfRootSize]byte
	HasVRFRoot bool
	// ErasureFailed is set when the key is complete in the staging dir but erasing the ceremony's MPC keys failed
	// (TLXMSS_ERASURE): the key can be exported, and the staging storage must then be destroyed.
	ErasureFailed bool
}

// ceremonyStats are the counters of a ceremony.
type ceremonyStats struct {
	BytesSent    uint64
	Rounds       uint64
	BatchesDone  uint64
	BatchesTotal uint64
	Elapsed      time.Duration
}

// sendFunc queues one frame to a peer. The words are only valid during the call. It returns false once the peer is gone.
// It is called from any thread.
type sendFunc func(peer int, tag uint64, words []uint64) bool

// ceremony is a running key ceremony.
type ceremony interface {
	// Deliver passes a frame from a peer, in the order the peer sent them.
	Deliver(peer int, tag uint64, words []uint64) error
	// PeerGone marks the transport to a peer as broken.
	PeerGone(peer int) error
	// Wait waits up to timeout and returns the result and true once done, or the error of a failed ceremony.
	Wait(timeout time.Duration) (ceremonyResult, bool, error)
	Stats() (ceremonyStats, error)
	// Close stops the ceremony and frees it; sendFunc may be called during Close, never after.
	Close()
}

// exportParams are the parameters of a keystore export.
type exportParams struct {
	// StagingDir is the ceremony's staging directory of the unencrypted key share.
	StagingDir string
	// Password is owned by the caller, who zeroes it; engines must not keep it.
	Password []byte
	Keystore string
	Cache    string
	// Layout is the keystore's `layout`, the leaf layout of the key (orbit-v0); empty for none.
	Layout string
	// ChainID is the keystore's chain_id, 1 to 2^31-1.
	ChainID uint32
	FastKDF bool
}

// ceremonySizes are the sizes of a ceremony of some leaves, for the preflight before it starts.
type ceremonySizes struct {
	Leaves uint64
	// StagedTreeBytes is the tree the ceremony writes to its staging dir, from the actual spans of the ranges.
	StagedTreeBytes uint64
	// CacheBytes is the public cache the export writes to the output dir.
	CacheBytes        uint64
	ChainBatches      uint64
	CommitmentBatches uint64
}

// engine creates ceremonies and exports their keys.
type engine interface {
	// Sizes returns the sizes of a ceremony of the ranges at the batch size (0 for the default).
	Sizes(ranges []dvlayout.Range, batchSize int) (ceremonySizes, error)
	NewCeremony(params ceremonyParams, send sendFunc) (ceremony, error)
	// Export writes the keystore and the public cache of a finished ceremony directory and returns the public key.
	Export(params exportParams) ([pqdv.PublicKeySize]byte, error)
	// CheckKeystore loads a keystore with its cache, as a signer would, running the full cache check, and returns its
	// public key and the cache's SSZ hash_tree_root, computed from the bytes that check verified.
	CheckKeystore(keystore string, password []byte, cache string) ([pqdv.PublicKeySize]byte, [32]byte, error)
	// OpenOneOffSigner opens an exported key share under its lock pin with fresh leaf records in records (the first
	// open, TLXMSS_OPEN_PROVISION), for the one-off files written after the ceremonies.
	OpenOneOffSigner(keystore string, password []byte, cache, records string, pin pqdv.Pin) (oneOffSigner, error)
	// CleanupStaging wipes the staging dir of a ceremony after it is closed (and exported): the only step that removes
	// its plaintext. It returns an error naming what may still hold secrets.
	CleanupStaging(dir string) error
}
