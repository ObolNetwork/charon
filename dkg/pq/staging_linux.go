// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build linux

package pq

import "syscall"

// Magic numbers of the statfs(2) file system types that live in RAM.
const (
	tmpfsMagic = 0x01021994
	ramfsMagic = 0x858458f6
)

// ramBacked returns whether path is on tmpfs or ramfs, and false if that cannot be determined.
func ramBacked(path string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return false
	}

	//nolint:unconvert // Statfs_t.Type differs in type between architectures.
	typ := int64(st.Type)

	return typ == tmpfsMagic || typ == ramfsMagic
}

// freeBytes returns the bytes available to an unprivileged writer in the file system of path.
func freeBytes(path string) (uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, false
	}

	//nolint:gosec,unconvert // Bsize is positive; its type differs between architectures.
	return uint64(st.Bavail) * uint64(st.Bsize), true
}
