// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFrameWords(t *testing.T) {
	words := []uint64{0, 1, 1 << 63, ^uint64(0)}
	require.Equal(t, words, decodeWords(encodeWords(words)))
	require.Empty(t, decodeWords(encodeWords(nil)))
}
