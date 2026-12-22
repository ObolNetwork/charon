// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration

import (
	"encoding/binary"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// Format is a leanXMSS wire format: the order of the key's halves, the leaf index's byte order and the signed context.
// A signature of one format does not verify in another.
type Format string

const (
	// FormatLeanXMSS is the format of ethereum/lean-xmss (627950c and later), which leanVM signs since bindings-v0.25.0
	// and charon's tlxmss pin (bindings-v0.26.0) signs: the key is P ‖ root, the leaf index big-endian in the
	// signature's first 4 bytes, the signed context leanXMSS:160-v1. The EIP-8483 contracts of sys-asm#62 verify it.
	FormatLeanXMSS Format = "leanxmss-160-v1"

	// PinnedFormat is the format of charon's tlxmss pin, the default and the only one.
	PinnedFormat = FormatLeanXMSS

	// formatLeanVM024 is the earlier format of leanVM bindings-v0.24.0-beta.1 (root ‖ P, little-endian leaf index),
	// refused by name.
	formatLeanVM024 = "leanvm-0.24"
)

// ParseFormat returns the format of a flag value.
func ParseFormat(s string) (Format, error) {
	switch f := Format(s); f {
	case FormatLeanXMSS:
		return f, nil
	case formatLeanVM024:
		return "", errors.New("the leanVM 0.24 format (root ‖ P, little-endian leaf index) is no longer supported: charon signs the lean-xmss format", z.Str("format", s))
	default:
		return "", errors.New("unknown leanXMSS format, expected "+string(FormatLeanXMSS), z.Str("format", s))
	}
}

// LeafIndex returns the leaf index that a signature of the format carries in its first 4 bytes.
func (f Format) LeafIndex(sig []byte) (uint32, error) {
	if len(sig) != SignatureSize {
		return 0, errors.New("leanXMSS signature has the wrong size", z.Int("size", len(sig)), z.Int("expected", SignatureSize))
	}

	return binary.BigEndian.Uint32(sig[:LeafIndexSize]), nil
}
