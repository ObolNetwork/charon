// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWithin(t *testing.T) {
	require.True(t, within("/a/b", "/a/b"))
	require.True(t, within("/a/b/c", "/a/b"))
	require.False(t, within("/a/bc", "/a/b"))
	require.False(t, within("/a", "/a/b"))
	require.False(t, within("/x/y", "/a/b"))
}

func TestNewStagingRefusesDataDir(t *testing.T) {
	data := t.TempDir()

	for _, base := range []string{data, filepath.Join(data, workDirName), filepath.Join(data, "x", "..", "caches")} {
		require.NoError(t, os.MkdirAll(base, 0o700))

		_, err := newStaging(t.Context(), base, data)
		require.ErrorContains(t, err, "outside the data dir", base)
	}

	// Through a symlink, too.
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(data, link))

	_, err := newStaging(t.Context(), link, data)
	require.ErrorContains(t, err, "outside the data dir")
}

func TestStagingWipe(t *testing.T) {
	staging, err := newStaging(t.Context(), t.TempDir(), t.TempDir())
	require.NoError(t, err)

	st, err := os.Stat(staging.Dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), st.Mode().Perm())

	share := filepath.Join(staging.Dir, "validator_0", "share")
	require.NoError(t, os.MkdirAll(share, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(share, "key"), make([]byte, 100_000), 0o400))

	finishStaging(t.Context(), &staging)
	require.True(t, staging.Wiped, staging.Error)

	_, err = os.Stat(staging.Dir)
	require.True(t, os.IsNotExist(err))
}

func TestStagingRAMBacked(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("statfs check is Linux only")
	}

	if st, err := os.Stat(defaultStagingBase); err != nil || !st.IsDir() {
		t.Skip("no /dev/shm")
	}

	require.Equal(t, defaultStagingBase, stagingBase(""))
	require.True(t, ramBacked(defaultStagingBase))
}

// TestPreflightSpace: the staging dir must hold the staged tree plus headroom, the output dir every validator's cache.
func TestPreflightSpace(t *testing.T) {
	dir := t.TempDir()

	free, ok := freeBytes(dir)
	if !ok {
		t.Skip("free space unknown on this platform")
	}

	small := ceremonySizes{StagedTreeBytes: 1 << 20, CacheBytes: 1 << 20}
	require.NoError(t, preflightSpace(t.Context(), dir, dir, small, 2))

	tooBig := ceremonySizes{StagedTreeBytes: free, CacheBytes: 1}
	require.ErrorContains(t, preflightSpace(t.Context(), dir, dir, tooBig, 1), "staging")

	outputs := ceremonySizes{StagedTreeBytes: 1, CacheBytes: free / 2}
	require.ErrorContains(t, preflightSpace(t.Context(), dir, dir, outputs, 3), "output")
}
