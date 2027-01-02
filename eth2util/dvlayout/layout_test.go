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

// TestKeyRanges: a key covers the one-off leaves, the attestation leaves of its epochs and the class ranges.
func TestKeyRanges(t *testing.T) {
	l, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor)
	require.NoError(t, err)

	ranges, err := l.KeyRanges(anchor+1000, 64)
	require.NoError(t, err)

	a := dvlayout.AttestationBase + 1000
	p, q, c := dvlayout.ProposerBase, dvlayout.PreferencesBase, dvlayout.PTCBase
	// A 64-epoch key keeps the 8-week pace: 32 proposer and 16 preferences leaves, and 64 PTC leaves.
	require.Equal(t, []dvlayout.Range{r(0, 15), r(a, a+63), r(p, p+31), r(q, q+15), r(c, c+63)}, ranges)
	require.EqualValues(t, 16+64+32+16+64, dvlayout.Count(ranges))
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
		{life, 16 + 246_544 + 2*16_384 + 246_544},                             // The devnet profile (the default), PTC window included.
		{dvlayout.DevnetLifetimeEpochs, 16 + 12_600 + 4_096 + 2_048 + 12_600}, // 31,360.
		{8, 16 + 8 + 4 + 2 + 8},
	} {
		ranges, err := l.KeyRanges(anchor, tc.lifetime)
		require.NoError(t, err)
		require.Equal(t, tc.leaves, dvlayout.Count(ranges), "%d", tc.lifetime)
	}

	// The mainnet profile: 507,878 leaves for 3 years with the PTC window, 261,334 for minimal keys.
	for _, tc := range []struct {
		minimal bool
		leaves  uint64
	}{{false, 16 + 246_544 + 2*7_387 + 246_544}, {true, 16 + 246_544 + 2*7_387}} {
		ml, err := dvlayout.New(layoutName(tc.minimal), dvlayout.RoleCore, anchor)
		require.NoError(t, err)
		ranges, err := ml.WithProfile(dvlayout.ProfileMainnet).KeyRanges(anchor, life)
		require.NoError(t, err)
		require.Equal(t, tc.leaves, dvlayout.Count(ranges))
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
		{[]dvlayout.Range{region(0)}, true},
		{[]dvlayout.Range{region(2)}, false}, // Class 2 (counted PTC) is gasper-v0's: orbit-v0's PTC window is at PTCBase.
		{[]dvlayout.Range{r(dvlayout.PTCBase, dvlayout.PTCBase+99)}, true},
		{[]dvlayout.Range{r(dvlayout.PTCBase+1, dvlayout.PTCBase+99)}, false}, // Not at the window's base.
		{[]dvlayout.Range{region(3)}, false},                                  // Aggregates: not in orbit-v0.
		{[]dvlayout.Range{region(4)}, false},                                  // Counted orbit attestations: not in charon's keys.
		{[]dvlayout.Range{r(dvlayout.RareBase-1, dvlayout.RareBase)}, true},   // Split: the last epoch, and class 0 from its base.
	} {
		err := l.CheckRanges(tc.ranges)
		require.Equal(t, tc.ok, err == nil, "%v: %v", tc.ranges, err)
	}
}

// TestClassSizes pins the class sizes to tlxmss's orbit_class_leaves and ptc_window_leaves vectors
// (the_orbit_v0_class_sizes_follow_the_lifetime).
func TestClassSizes(t *testing.T) {
	for _, tc := range []struct {
		lifetime             uint64
		proposer, prefs, ptc uint32
	}{
		{0, 1, 1, 0},
		{8, 4, 2, 8},
		{64, 32, 16, 64},
		{1_000, 512, 256, 1_000},
		{dvlayout.DevnetLifetimeEpochs, 4_096, 2_048, 12_600},
		{25_200, 4_096, 2_048, 25_200},
		{65_536, 8_192, 8_192, 65_536},
		{65_537, 8_192, 8_192, 65_537},
		{dvlayout.MainnetLifetimeEpochs, 16_384, 16_384, 246_544},
	} {
		require.Equal(t, tc.proposer, dvlayout.OrbitClassLeaves(tc.lifetime, dvlayout.ProposerPaceLeaves), "proposer %d", tc.lifetime)
		require.Equal(t, tc.prefs, dvlayout.OrbitClassLeaves(tc.lifetime, dvlayout.PreferencesPaceLeaves), "preferences %d", tc.lifetime)
		require.Equal(t, tc.ptc, dvlayout.PTCWindowLeaves(tc.lifetime), "ptc %d", tc.lifetime)
		p, q := dvlayout.ProfileClassLeaves(tc.lifetime, dvlayout.ProfileDevnet)
		require.Equal(t, []uint32{tc.proposer, tc.prefs}, []uint32{p, q})
	}
}

// TestMainnetProfile pins the mainnet profile to tlxmss's mainnet_counted_class_leaves vectors
// (the_mainnet_profile_sizes_the_counted_classes_from_the_proposal_rate): ceil(2 × 2 × 32 × L × 8,192 / 35,000,000)
// leaves for proposer and preferences alike, twice the expected leaves of a maximum-balance validator on 35M ETH.
func TestMainnetProfile(t *testing.T) {
	for _, tc := range []struct {
		lifetime uint64
		leaves   uint32
	}{
		{1, 16},
		{500, 16},
		{dvlayout.DevnetLifetimeEpochs, 378},
		{82_181, 2_463},
		{dvlayout.MainnetLifetimeEpochs, 7_387},
		{10_000_000, dvlayout.ClassRegion},
	} {
		require.Equal(t, tc.leaves, dvlayout.MainnetCountedClassLeaves(tc.lifetime), "mainnet %d", tc.lifetime)
		p, q := dvlayout.ProfileClassLeaves(tc.lifetime, dvlayout.ProfileMainnet)
		require.Equal(t, []uint32{tc.leaves, tc.leaves}, []uint32{p, q})
	}

	count := func(profile dvlayout.Profile, minimal bool) uint64 {
		l, err := dvlayout.New(layoutName(minimal), dvlayout.RoleCore, 0)
		require.NoError(t, err)
		ranges, err := l.WithProfile(profile).KeyRanges(0, dvlayout.DevnetLifetimeEpochs)
		require.NoError(t, err)
		require.NoError(t, l.CheckRanges(ranges))

		return dvlayout.Count(ranges)
	}
	require.EqualValues(t, 16+12_600+378+378+12_600, count(dvlayout.ProfileMainnet, false))
	require.EqualValues(t, 16+12_600+378+378, count(dvlayout.ProfileMainnet, true))
	require.EqualValues(t, 31_360, count(dvlayout.ProfileDevnet, false))
	require.EqualValues(t, 18_760, count(dvlayout.ProfileDevnet, true))
}

// TestRegionsDisjoint: every profile's keys, short and long, full and minimal (no PTC window), keep each part in its
// region: the one-offs below 2^4, the attestation window in [2^24, 2^30), the counted classes from their bases within
// 2^16, and the PTC window from 2^31 within the tree of height 32.
func TestRegionsDisjoint(t *testing.T) {
	for _, profile := range []dvlayout.Profile{dvlayout.ProfileMainnet, dvlayout.ProfileDevnet} {
		for _, noPTC := range []bool{false, true} {
			for _, lifetime := range []uint64{8, dvlayout.DevnetLifetimeEpochs, 65_537, 82_181, dvlayout.MainnetLifetimeEpochs} {
				l, err := dvlayout.New(layoutName(noPTC), dvlayout.RoleCore, anchor)
				require.NoError(t, err)

				l = l.WithProfile(profile)
				ranges, err := l.KeyRanges(anchor+3, lifetime)
				require.NoError(t, err)
				require.NoError(t, l.CheckRanges(ranges))

				parts := dvlayout.Partitions(ranges)

				want := 5
				if noPTC {
					want = 4
				}

				require.Len(t, parts, want, "%s %v %d", profile, noPTC, lifetime)
				require.Equal(t, r(0, dvlayout.OneOffEnd-1), parts[0])
				require.True(t, parts[1].First >= dvlayout.AttestationBase && parts[1].Last < dvlayout.RareBase)
				require.Equal(t, dvlayout.ProposerBase, parts[2].First)
				require.Less(t, parts[2].Last, dvlayout.PreferencesBase)
				require.Equal(t, dvlayout.PreferencesBase, parts[3].First)
				require.Less(t, parts[3].Last, dvlayout.PreferencesBase+dvlayout.ClassRegion)

				if !noPTC {
					require.Equal(t, r(dvlayout.PTCBase, dvlayout.PTCBase+uint32(lifetime)-1), parts[4])
				}
			}
		}
	}
}

// TestPTCWindow pins the PTC window's rule: one leaf per epoch of the key, at PTCBase + (epoch − start), which is exact
// only while a validator holds at most one PTC seat per epoch (consensus-specs v1.7.5, specs/izar/beacon-chain.md:
// get_active_validator_indices is Izar's attesting set, an epoch's committees partition it, and compute_ptc draws a
// slot's seats from that slot's committees). PTC_SIZE (32 → 64 in v1.7.5) and the core size don't enter the window's
// size; a spec change that lets a validator sit in two slots' committees of an epoch breaks this test's premise and the
// window must change (two PTC duties of one epoch would share a leaf: the leaf guard refuses the second, a missed duty).
func TestPTCWindow(t *testing.T) {
	const lifetime = dvlayout.DevnetLifetimeEpochs

	for _, profile := range []dvlayout.Profile{dvlayout.ProfileMainnet, dvlayout.ProfileDevnet} {
		ranges := dvlayout.ClassRanges(lifetime, profile, true)
		require.Len(t, ranges, 3)
		require.Equal(t, r(dvlayout.PTCBase, dvlayout.PTCBase+uint32(lifetime)-1), ranges[2])
		// The window's size is the lifetime in epochs, not a function of PTC_SIZE or the validator count.
		require.Equal(t, lifetime, ranges[2].Count())
		// A cluster that opts out of the PTC has no window.
		require.Len(t, dvlayout.ClassRanges(lifetime, profile, false), 2)
	}
	// A 3-year key keeps its window, in its own region.
	long := dvlayout.ClassRanges(dvlayout.MainnetLifetimeEpochs, dvlayout.ProfileMainnet, true)
	require.Equal(t, r(dvlayout.PTCBase, dvlayout.PTCBase+uint32(dvlayout.MainnetLifetimeEpochs)-1), long[2])

	l, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor)
	require.NoError(t, err)
	leaf, err := l.PTCLeaf(anchor+107, anchor+100, lifetime)
	require.NoError(t, err)
	require.Equal(t, dvlayout.PTCBase+7, leaf)

	_, err = l.PTCLeaf(anchor+99, anchor+100, lifetime)
	require.Error(t, err)
	_, err = l.PTCLeaf(anchor+100+lifetime, anchor+100, lifetime)
	require.Error(t, err)
	minimal, err := dvlayout.New(dvlayout.OrbitV0Minimal, dvlayout.RoleCore, anchor)
	require.NoError(t, err)
	_, err = minimal.PTCLeaf(anchor+100, anchor+100, lifetime)
	require.Error(t, err)
	require.False(t, minimal.HasPTCWindow())
	require.True(t, l.HasPTCWindow())

	_, err = dvlayout.New("orbit-v1", dvlayout.RoleCore, anchor)
	require.Error(t, err)
}

// layoutName returns the layout of full or minimal keys.
func layoutName(minimal bool) string {
	if minimal {
		return dvlayout.OrbitV0Minimal
	}

	return dvlayout.OrbitV0
}

func TestPTCLeaf(t *testing.T) {
	l, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, 0)
	require.NoError(t, err)

	const start, lifetime = 100, dvlayout.DevnetLifetimeEpochs

	leaf, err := l.PTCLeaf(start, start, lifetime)
	require.NoError(t, err)
	require.Equal(t, dvlayout.PTCBase, leaf)

	leaf, err = l.PTCLeaf(start+7, start, lifetime)
	require.NoError(t, err)
	require.Equal(t, dvlayout.PTCBase+7, leaf)

	// The last epoch of the window is the key's last leaf of its PTC range.
	leaf, err = l.PTCLeaf(start+lifetime-1, start, lifetime)
	require.NoError(t, err)
	require.True(t, dvlayout.Contains(dvlayout.ClassRanges(lifetime, dvlayout.ProfileDevnet, true), leaf))

	_, err = l.PTCLeaf(start-1, start, lifetime)
	require.ErrorContains(t, err, "before the key's start")
	_, err = l.PTCLeaf(start+lifetime, start, lifetime)
	require.ErrorContains(t, err, "past the key's PTC window")

	// Minimal keys have no PTC window; long keys keep it (the PTC region from 2^31).
	minimal, err := dvlayout.New(dvlayout.OrbitV0Minimal, dvlayout.RoleCore, 0)
	require.NoError(t, err)
	_, err = minimal.PTCLeaf(start, start, lifetime)
	require.ErrorContains(t, err, "no PTC window")
	_, err = l.PTCLeaf(start, start, dvlayout.MainnetLifetimeEpochs)
	require.NoError(t, err)
}
