// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package pqdv

// Supported is false: charon is built without the `pq` build tag.
const Supported = false

// Signer is unavailable without the `pq` build tag.
type Signer struct{}

// OpenSigner returns ErrUnsupported without the `pq` build tag.
func OpenSigner(_ string, _ []byte, _, _ string, _ OpenMode, _ Pin) (*Signer, error) {
	return nil, ErrUnsupported
}

// OpenProvedSigner returns ErrUnsupported without the `pq` build tag.
func OpenProvedSigner(_ string, _ []byte, _ string, _ OpenMode, _ Pin) (*Signer, error) {
	return nil, ErrUnsupported
}

// Combiner is unavailable without the `pq` build tag.
type Combiner struct{}

// OpenCombiner returns ErrUnsupported without the `pq` build tag.
func OpenCombiner(_, _ string, _ Pin) (*Combiner, error) {
	return nil, ErrUnsupported
}

// Verify returns false without the `pq` build tag.
func Verify(_ [PublicKeySize]byte, _ [RootSize]byte, _ []byte) bool {
	return false
}
