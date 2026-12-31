// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package dvlayout_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

const (
	anchor = 500_000
	life   = dvlayout.MainnetLifetimeEpochs
)

func r(first, last uint32) dvlayout.Range {
	return dvlayout.Range{First: first, Last: last}
}

func TestNew(t *testing.T) {
	for _, tc := range []struct {
		name string
		role dvlayout.Role
		ok   bool
	}{
		{dvlayout.OrbitV0, dvlayout.RoleCore, true},
		{dvlayout.OrbitV0, dvlayout.RoleOrbit, true},
		{dvlayout.OrbitV0, "", false},
		{dvlayout.OrbitV0, "other", false},
		{"gasper-v0", "", false},
		{"dv-v1", "", false},
	} {
		_, err := dvlayout.New(tc.name, tc.role, anchor)
		require.Equal(t, tc.ok, err == nil, "%s %s", tc.name, tc.role)
	}
}

// TestKeyRanges: a key covers the one-off leaves and the attestation leaves of its epochs.
func TestKeyRanges(t *testing.T) {
	l, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor)
	require.NoError(t, err)

	ranges, err := l.KeyRanges(anchor+1000, 64)
	require.NoError(t, err)

	a := dvlayout.AttestationBase + 1000
	require.Equal(t, []dvlayout.Range{r(0, 15), r(a, a+63)}, ranges)
	require.EqualValues(t, 16+64, dvlayout.Count(ranges))
	require.NoError(t, l.CheckRanges(ranges))

	for _, epoch := range []uint64{anchor + 1000, anchor + 1063} {
		leaf, err := l.AttestationLeaf(epoch)
		require.NoError(t, err)
		require.True(t, dvlayout.Contains(ranges, leaf))
	}

	for _, epoch := range []uint64{anchor + 999, anchor + 1064} {
		leaf, err := l.AttestationLeaf(epoch)
		require.NoError(t, err)
		require.False(t, dvlayout.Contains(ranges, leaf))
	}

	_, err = l.AttestationLeaf(anchor - 1)
	require.Error(t, err)
	_, err = l.KeyRanges(anchor-1, 10)
	require.Error(t, err)
	_, err = l.KeyRanges(anchor, 0)
	require.Error(t, err)
	_, err = l.KeyRanges(^uint64(0), 2)
	require.Error(t, err)

	// The attestation region ends at the first rare-duty leaf.
	epochs := uint64(dvlayout.RareBase - dvlayout.AttestationBase)
	leaf, err := l.AttestationLeaf(anchor + epochs - 1)
	require.NoError(t, err)
	require.Equal(t, dvlayout.RareBase-1, leaf)
	_, err = l.AttestationLeaf(anchor + epochs)
	require.Error(t, err)
}

// TestRoles: every key has the epoch window whatever its role at generation, so a promoted or demoted validator signs at
// the same leaves.
func TestRoles(t *testing.T) {
	core, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor)
	require.NoError(t, err)
	orbit, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleOrbit, anchor)
	require.NoError(t, err)

	coreRanges, err := core.KeyRanges(anchor, 100)
	require.NoError(t, err)
	orbitRanges, err := orbit.KeyRanges(anchor, 100)
	require.NoError(t, err)
	require.Equal(t, coreRanges, orbitRanges)

	leaf, err := orbit.AttestationLeaf(anchor + 7)
	require.NoError(t, err)
	require.Equal(t, dvlayout.AttestationBase+7, leaf)
}

func TestLeafCounts(t *testing.T) {
	require.EqualValues(t, 3*36525*225/100+1, dvlayout.MainnetLifetimeEpochs)
	require.EqualValues(t, 8*7*225, dvlayout.DevnetLifetimeEpochs)

	l, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor)
	require.NoError(t, err)

	for _, tc := range []struct{ lifetime, leaves uint64 }{
		{life, 16 + 246_544},
		{dvlayout.DevnetLifetimeEpochs, 16 + 12_600},
	} {
		ranges, err := l.KeyRanges(anchor, tc.lifetime)
		require.NoError(t, err)
		require.Equal(t, tc.leaves, dvlayout.Count(ranges), "%d", tc.lifetime)
	}
}

func TestCanonical(t *testing.T) {
	_, err := dvlayout.Canonical(nil)
	require.Error(t, err)
	_, err = dvlayout.Canonical([]dvlayout.Range{r(5, 4)})
	require.Error(t, err)
	_, err = dvlayout.Canonical([]dvlayout.Range{r(0, 4), r(4, 6)})
	require.Error(t, err)

	got, err := dvlayout.Canonical([]dvlayout.Range{r(5, 9), r(0, 4), r(20, 21)})
	require.NoError(t, err)
	require.Equal(t, []dvlayout.Range{r(0, 9), r(20, 21)}, got)
	require.Equal(t, "[0, 9] [20, 21]", dvlayout.String(got))
}

// TestPartitionsAndCheckRanges: the partitions of a key follow the regions whatever the canonical form merges, as the
// tlxmss leaf guard keeps them, and the check refuses ranges outside the one-off prefix and the attestation region.
func TestPartitionsAndCheckRanges(t *testing.T) {
	l, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, 0)
	require.NoError(t, err)

	region := func(k uint32) dvlayout.Range {
		return r(dvlayout.RareBase+k*dvlayout.ClassRegion, dvlayout.RareBase+(k+1)*dvlayout.ClassRegion-1)
	}

	// A merged range across two class regions is two partitions.
	require.Equal(t, []dvlayout.Range{region(0), region(1)},
		dvlayout.Partitions([]dvlayout.Range{r(dvlayout.RareBase, dvlayout.RareBase+2*dvlayout.ClassRegion-1)}))

	for _, tc := range []struct {
		ranges []dvlayout.Range
		ok     bool
	}{
		{[]dvlayout.Range{r(0, 15)}, true},
		{[]dvlayout.Range{r(0, 16)}, false},
		{[]dvlayout.Range{r(1, 15)}, false},
		{[]dvlayout.Range{r(dvlayout.AttestationBase, dvlayout.RareBase-1)}, true},
		{[]dvlayout.Range{r(16, 16)}, false},
		{[]dvlayout.Range{region(0)}, false},
	} {
		err := l.CheckRanges(tc.ranges)
		require.Equal(t, tc.ok, err == nil, "%v: %v", tc.ranges, err)
	}
}
