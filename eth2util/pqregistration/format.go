// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqregistration

import (
	"encoding/binary"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// Format is a leanXMSS wire format. The sizes are the same in both; the key's halves, the leaf index's byte order and
// the signed context differ, so a signature of one format does not verify in the other.
type Format string

const (
	// FormatLeanVM is leanVM bindings-v0.24.0-beta.1, which charon's tlxmss pin signs: the key is root ‖ P and the leaf
	// index little-endian. sys-asm#62 at bc5fa024 and the EIP-8394 text of EIPs#12968 use it.
	FormatLeanVM Format = "leanvm-0.24"
	// FormatLeanXMSSSpec is the ethereum/lean-xmss spec format (leanVM 0.25 and later, EIP-8483 on main): the key is
	// P ‖ root, the leaf index big-endian and the context leanXMSS:160-v1. tlxmss has it behind its lean-xmss-spec
	// feature; charon's pin does not sign it yet, so charon only decodes it.
	FormatLeanXMSSSpec Format = "lean-xmss-spec"

	// PinnedFormat is the format of charon's tlxmss pin, the default.
	PinnedFormat = FormatLeanVM
)

// ParseFormat returns the format of a flag value.
func ParseFormat(s string) (Format, error) {
	switch f := Format(s); f {
	case FormatLeanVM, FormatLeanXMSSSpec:
		return f, nil
	default:
		return "", errors.New("unknown leanXMSS format, expected leanvm-0.24 or lean-xmss-spec", z.Str("format", s))
	}
}

// LeafIndex returns the leaf index that a signature of the format carries in its first 4 bytes.
func (f Format) LeafIndex(sig []byte) (uint32, error) {
	if len(sig) != SignatureSize {
		return 0, errors.New("leanXMSS signature has the wrong size", z.Int("size", len(sig)), z.Int("expected", SignatureSize))
	}

	if f == FormatLeanXMSSSpec {
		return binary.BigEndian.Uint32(sig[:LeafIndexSize]), nil
	}

	return binary.LittleEndian.Uint32(sig[:LeafIndexSize]), nil
}
