// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSession(t *testing.T) {
	session := newSession(testPurpose, []byte("definition"), 64)
	require.Len(t, session, 32)
	require.Equal(t, session, newSession(testPurpose, []byte("definition"), 64))
	require.NotEqual(t, session, newSession(testPurpose, []byte("definition"), 128))
	require.NotEqual(t, session, newSession(testPurpose, []byte("other"), 64))
	require.NotEqual(t, session, newSession("other", []byte("definition"), 64))
}
