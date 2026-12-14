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

var gasperClasses = []dvlayout.RareClass{dvlayout.ClassProposer, dvlayout.ClassPreferences, dvlayout.ClassPTC, dvlayout.ClassAggregate}

func class(k uint32) dvlayout.Range {
	return r(dvlayout.RareBase+k<<16, dvlayout.RareBase+k<<16+1<<14-1)
}

func duty(kind dvlayout.DutyKind, slot uint64) dvlayout.Duty {
	return dvlayout.Duty{Slot: slot, Kind: kind}
}

// TestKeyRanges pins the vectors of the tlxmss layout tests (src/layout.rs).
func TestKeyRanges(t *testing.T) {
	l := dvlayout.NewGasperV0(anchor, life)
	require.Equal(t, "gasper-v0", l.ID())

	ranges, err := l.KeyRanges(anchor+1000, 64)
	require.NoError(t, err)

	a := dvlayout.AttestationBase + 1000
	require.Equal(t, []dvlayout.Range{r(0, 255), r(a, a+63), class(0), class(1), class(2), class(3)}, ranges)
	require.EqualValues(t, 256+64+4*(1<<14), dvlayout.Count(ranges))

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

	for _, c := range gasperClasses {
		leaf, err := l.RareLeaf(c, 1<<14-1)
		require.NoError(t, err)
		require.True(t, dvlayout.Contains(ranges, leaf))

		_, err = l.RareLeaf(c, 1<<14)
		require.Error(t, err)
	}

	_, err = l.RareLeaf(dvlayout.ClassAttestation, 0)
	require.Error(t, err)

	// The whole region of each class: the four regions touch and merge into one range.
	full, err := l.WithClasses(1<<16, gasperClasses...)
	require.NoError(t, err)

	ranges, err = full.KeyRanges(anchor, 1)
	require.NoError(t, err)
	require.Equal(t, r(dvlayout.RareBase, dvlayout.RareBase+4*(1<<16)-1), ranges[2])

	_, err = l.WithClassLeaves(1 << 17)
	require.Error(t, err)
	_, err = l.WithClassLeaves(3)
	require.Error(t, err)
	_, err = l.WithClasses(1<<10, dvlayout.ClassAttestation)
	require.Error(t, err)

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

func TestNew(t *testing.T) {
	for _, tc := range []struct {
		name string
		role dvlayout.Role
		ok   bool
	}{
		{dvlayout.GasperV0, "", true},
		{dvlayout.GasperV0, dvlayout.RoleCore, false},
		{dvlayout.OrbitV0, dvlayout.RoleCore, true},
		{dvlayout.OrbitV0, dvlayout.RoleOrbit, true},
		{dvlayout.OrbitV0, "", false},
		{dvlayout.OrbitV0, "other", false},
		{"dv-v1", "", false},
	} {
		_, err := dvlayout.New(tc.name, tc.role, anchor, life)
		require.Equal(t, tc.ok, err == nil, "%s %s", tc.name, tc.role)
	}
}

// TestDefaultClassLeaves pins the vectors of the tlxmss default class leaves (src/layout.rs).
func TestDefaultClassLeaves(t *testing.T) {
	for _, tc := range []struct {
		lifetime uint64
		leaves   uint32
	}{
		{0, 256},
		{1, 256},
		{3_852, 256},
		{3_853, 512},
		{dvlayout.DevnetLifetimeEpochs, 1_024},
		{life / 2, 8_192},
		{life, 16_384},
		{life + 1, 32_768},
		{2 * life, 32_768},
		{4*life - 1, 65_536},
		{4 * life, 65_536},
		{^uint64(0), 65_536},
	} {
		require.Equal(t, tc.leaves, dvlayout.DefaultClassLeaves(tc.lifetime), "lifetime %d", tc.lifetime)
	}

	l := dvlayout.NewGasperV0(anchor, dvlayout.DevnetLifetimeEpochs)
	require.EqualValues(t, 1_024, l.ClassLeaves)
	require.EqualValues(t, 1_024, l.OrbitAttestationLeaves)

	// 0 keeps the leaves of the lifetime.
	kept, err := l.WithClassLeaves(0)
	require.NoError(t, err)
	require.EqualValues(t, 1_024, kept.ClassLeaves)
}

// TestLeafCounts gives the leaves of a 3-year and of an 8-week (devnet) key of each layout at the default class size
// of its lifetime.
func TestLeafCounts(t *testing.T) {
	require.EqualValues(t, 3*36525*225/100+1, dvlayout.MainnetLifetimeEpochs)
	require.EqualValues(t, 8*7*225, dvlayout.DevnetLifetimeEpochs)

	const devnet = dvlayout.DevnetLifetimeEpochs

	for _, tc := range []struct {
		name     string
		role     dvlayout.Role
		lifetime uint64
		leaves   uint64
	}{
		{dvlayout.GasperV0, "", life, 312_336},
		{dvlayout.GasperV0, "", devnet, 16_952},
		{dvlayout.OrbitV0, dvlayout.RoleCore, life, 16 + 246_544 + 3*16_384},
		{dvlayout.OrbitV0, dvlayout.RoleCore, devnet, 16 + 12_600 + 3*1_024},
		{dvlayout.OrbitV0, dvlayout.RoleOrbit, life, 16 + 4*16_384},
		{dvlayout.OrbitV0, dvlayout.RoleOrbit, devnet, 16 + 4*1_024},
	} {
		l, err := dvlayout.New(tc.name, tc.role, anchor, tc.lifetime)
		require.NoError(t, err)

		ranges, err := l.KeyRanges(anchor, tc.lifetime)
		require.NoError(t, err)
		require.Equal(t, tc.leaves, dvlayout.Count(ranges), "%s %s %d", tc.name, tc.role, tc.lifetime)
	}
}

func TestOneOffs(t *testing.T) {
	g := dvlayout.NewGasperV0(anchor, life)
	leaf, err := g.OneOffLeaf(254)
	require.NoError(t, err)
	require.EqualValues(t, 255, leaf)
	_, err = g.OneOffLeaf(255)
	require.Error(t, err)

	o, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor, life)
	require.NoError(t, err)
	leaf, err = o.OneOffLeaf(0)
	require.NoError(t, err)
	require.EqualValues(t, 1, leaf)
	leaf, err = o.OneOffLeaf(14)
	require.NoError(t, err)
	require.EqualValues(t, 15, leaf)
	_, err = o.OneOffLeaf(15)
	require.Error(t, err)
}

// TestPlanGasper: a plan is canonical for a set of planned duties and refuses a just-in-time one.
func TestPlanGasper(t *testing.T) {
	l, err := dvlayout.NewGasperV0(anchor, life).WithClasses(4, gasperClasses...)
	require.NoError(t, err)

	duties := []dvlayout.Duty{
		duty(dvlayout.DutyAggregate, 33),
		duty(dvlayout.DutyPayloadEnvelope, 40),
		duty(dvlayout.DutyPTC, 35),
		duty(dvlayout.DutyProposal, 40),
		duty(dvlayout.DutyAggregate, 33),
	}

	planned, counters, err := l.Plan(dvlayout.Counters{0, 0, 0, 2, 0}, duties)
	require.NoError(t, err)

	p, ptc, g := dvlayout.ClassProposer.Base(), dvlayout.ClassPTC.Base(), dvlayout.ClassAggregate.Base()
	require.Equal(t, []dvlayout.Allocated{
		{duty(dvlayout.DutyAggregate, 33), g + 2},
		{duty(dvlayout.DutyPTC, 35), ptc},
		{duty(dvlayout.DutyProposal, 40), p},
		{duty(dvlayout.DutyPayloadEnvelope, 40), p + 1},
	}, planned)
	require.Equal(t, dvlayout.Counters{2, 0, 1, 3, 0}, counters)

	// Any order of the same set gives the same plan.
	reversed := []dvlayout.Duty{duties[4], duties[3], duties[2], duties[1], duties[0]}
	again, againCounters, err := l.Plan(dvlayout.Counters{0, 0, 0, 2, 0}, reversed)
	require.NoError(t, err)
	require.Equal(t, planned, again)
	require.Equal(t, counters, againCounters)

	// A planned class does not take leaves in signing order, and a plan takes no just-in-time duty.
	_, _, err = l.Allocate(counters, []dvlayout.Duty{duty(dvlayout.DutyProposal, 41)})
	require.Error(t, err)
	_, _, err = l.Plan(counters, []dvlayout.Duty{duty(dvlayout.DutyPTC, 41), duty(dvlayout.DutyProposerPreferences, 64)})
	require.Error(t, err)

	// A class that runs out refuses the whole plan.
	_, _, err = l.Plan(counters, []dvlayout.Duty{duty(dvlayout.DutyAggregate, 100), duty(dvlayout.DutyAggregate, 101), duty(dvlayout.DutyAggregate, 102)})
	require.Error(t, err)
}

// TestAllocate: just-in-time duties take leaves in signing order and refuse a planned one.
func TestAllocate(t *testing.T) {
	l, err := dvlayout.NewGasperV0(anchor, life).WithClasses(4, gasperClasses...)
	require.NoError(t, err)

	f := dvlayout.ClassPreferences.Base()
	signing := []dvlayout.Duty{duty(dvlayout.DutyProposerPreferences, 96), duty(dvlayout.DutyProposerPreferences, 64)}

	allocated, counters, err := l.Allocate(dvlayout.Counters{5, 1, 0, 0, 0}, signing)
	require.NoError(t, err)
	require.Equal(t, []dvlayout.Allocated{{signing[0], f + 1}, {signing[1], f + 2}}, allocated)
	require.Equal(t, dvlayout.Counters{5, 3, 0, 0, 0}, counters)

	swapped, _, err := l.Allocate(dvlayout.Counters{5, 1, 0, 0, 0}, []dvlayout.Duty{signing[1], signing[0]})
	require.NoError(t, err)
	require.Equal(t, []dvlayout.Allocated{{signing[1], f + 1}, {signing[0], f + 2}}, swapped)

	_, _, err = l.Allocate(counters, []dvlayout.Duty{signing[0], duty(dvlayout.DutyPTC, 70)})
	require.Error(t, err)

	_, counters, err = l.Allocate(counters, signing[:1])
	require.NoError(t, err)
	_, _, err = l.Allocate(counters, signing[:1])
	require.Error(t, err)
}

// TestOrbitCore: a core validator of orbit-v0 attests at epoch-indexed leaves as in gasper-v0, its key has 15 one-offs
// and no aggregate class; it may add the orbit attestation class for a move to the orbit. Its allocator plans
// proposer and PTC duties and allocates preferences, and refuses aggregates and orbit attestations.
func TestOrbitCore(t *testing.T) {
	l, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor, life)
	require.NoError(t, err)
	require.Equal(t, "orbit-v0", l.ID())

	ranges, err := l.KeyRanges(anchor+1000, 64)
	require.NoError(t, err)

	a := dvlayout.AttestationBase + 1000
	require.Equal(t, []dvlayout.Range{r(0, 15), r(a, a+63), class(0), class(1), class(2)}, ranges)

	leaf, err := l.AttestationLeaf(anchor + 1000)
	require.NoError(t, err)
	require.Equal(t, a, leaf)

	_, err = l.RareLeaf(dvlayout.ClassAggregate, 0)
	require.Error(t, err)
	_, err = l.RareLeaf(dvlayout.ClassAttestation, 0)
	require.Error(t, err)
	_, _, err = l.Plan(dvlayout.Counters{}, []dvlayout.Duty{duty(dvlayout.DutyAggregate, 3)})
	require.Error(t, err)
	_, _, err = l.Plan(dvlayout.Counters{}, []dvlayout.Duty{duty(dvlayout.DutyAttestation, 64)})
	require.Error(t, err)
	_, err = l.WithClasses(1<<10, dvlayout.ClassAggregate)
	require.Error(t, err)

	planned, counters, err := l.Plan(dvlayout.Counters{}, []dvlayout.Duty{duty(dvlayout.DutyPTC, 70), duty(dvlayout.DutyProposal, 64)})
	require.NoError(t, err)
	require.Equal(t, []dvlayout.Allocated{
		{duty(dvlayout.DutyProposal, 64), dvlayout.ClassProposer.Base()},
		{duty(dvlayout.DutyPTC, 70), dvlayout.ClassPTC.Base()},
	}, planned)

	allocated, counters, err := l.Allocate(counters, []dvlayout.Duty{duty(dvlayout.DutyProposerPreferences, 96)})
	require.NoError(t, err)
	require.Equal(t, dvlayout.ClassPreferences.Base(), allocated[0].Leaf)
	require.Equal(t, dvlayout.Counters{1, 1, 1, 0, 0}, counters)

	for _, al := range append(planned, allocated...) {
		require.True(t, dvlayout.Contains(ranges, al.Leaf))
	}

	// A core key that may drop to the orbit covers both attestation schemes.
	both, err := l.WithClasses(1<<14, dvlayout.ClassProposer, dvlayout.ClassPreferences, dvlayout.ClassPTC, dvlayout.ClassAttestation)
	require.NoError(t, err)

	ranges, err = both.KeyRanges(anchor+1000, 64)
	require.NoError(t, err)
	require.Equal(t, []dvlayout.Range{r(0, 15), r(a, a+63), class(0), class(1), class(2), class(4)}, ranges)

	leaf, err = both.AttestationLeaf(anchor + 1063)
	require.NoError(t, err)
	require.True(t, dvlayout.Contains(ranges, leaf))

	planned, _, err = both.Plan(dvlayout.Counters{}, []dvlayout.Duty{duty(dvlayout.DutyAttestation, 64)})
	require.NoError(t, err)
	require.True(t, dvlayout.Contains(ranges, planned[0].Leaf))
}

// TestOrbitOrbit: an orbit validator of orbit-v0 has no epoch-indexed attestation leaf: its attestations take the next
// leaves of the planned attestation class, one per planned epoch, canonically, up to OrbitAttestationLeaves. Here an
// 8-week devnet key.
func TestOrbitOrbit(t *testing.T) {
	l, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleOrbit, anchor, life)
	require.NoError(t, err)
	l, err = l.WithOrbitAttestationLeaves(1000)
	require.NoError(t, err)

	_, err = l.AttestationLeaf(anchor)
	require.Error(t, err)

	ranges, err := l.KeyRanges(anchor+5000, dvlayout.DevnetLifetimeEpochs)
	require.NoError(t, err)

	o := dvlayout.ClassAttestation.Base()
	require.Equal(t, dvlayout.RareBase+4<<16, o)
	require.Equal(t, []dvlayout.Range{r(0, 15), class(0), class(1), class(2), r(o, o+999)}, ranges)
	require.EqualValues(t, 16+3*(1<<14)+1000, dvlayout.Count(ranges))

	// The orbit of epochs 7 and 9, learned two epochs ahead in any order, with a PTC seat: one leaf each.
	attest := func(epoch uint64) dvlayout.Duty { return duty(dvlayout.DutyAttestation, 32*epoch) }

	planned, counters, err := l.Plan(dvlayout.Counters{0, 0, 0, 0, 4}, []dvlayout.Duty{attest(9), duty(dvlayout.DutyPTC, 300), attest(7)})
	require.NoError(t, err)
	require.Equal(t, []dvlayout.Allocated{
		{attest(7), o + 4},
		{attest(9), o + 5},
		{duty(dvlayout.DutyPTC, 300), dvlayout.ClassPTC.Base()},
	}, planned)
	require.Equal(t, dvlayout.Counters{0, 0, 1, 0, 6}, counters)

	for _, al := range planned {
		require.True(t, dvlayout.Contains(ranges, al.Leaf))
	}

	// The class refuses once it has used its leaves.
	leaf, err := l.RareLeaf(dvlayout.ClassAttestation, 999)
	require.NoError(t, err)
	require.Equal(t, o+999, leaf)
	_, err = l.RareLeaf(dvlayout.ClassAttestation, 1000)
	require.Error(t, err)
	_, _, err = l.Plan(dvlayout.Counters{0, 0, 0, 0, 1000}, []dvlayout.Duty{attest(20)})
	require.Error(t, err)
	_, _, err = l.Allocate(counters, []dvlayout.Duty{attest(10)})
	require.Error(t, err)
	_, _, err = l.Plan(counters, []dvlayout.Duty{duty(dvlayout.DutyAggregate, 300)})
	require.Error(t, err)

	// The attestation class stays with a smaller choice of the other classes.
	small, err := l.WithClasses(1<<10, dvlayout.ClassProposer)
	require.NoError(t, err)
	require.True(t, small.HasClass(dvlayout.ClassAttestation))
	require.False(t, small.HasClass(dvlayout.ClassPTC))

	ranges, err = small.KeyRanges(anchor, 100)
	require.NoError(t, err)
	require.Equal(t, []dvlayout.Range{r(0, 15), r(dvlayout.RareBase, dvlayout.RareBase+1<<10-1), r(o, o+999)}, ranges)

	_, err = l.WithOrbitAttestationLeaves(0)
	require.Error(t, err)
	_, err = l.WithOrbitAttestationLeaves(dvlayout.ClassRegion + 1)
	require.Error(t, err)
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

func r(first, last uint32) dvlayout.Range {
	return dvlayout.Range{First: first, Last: last}
}

func TestWithinRegion(t *testing.T) {
	g := dvlayout.NewGasperV0(anchor, life)
	core, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, anchor, life)
	require.NoError(t, err)
	orbit, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleOrbit, anchor, life)
	require.NoError(t, err)

	agg, att := dvlayout.ClassAggregate.Base(), dvlayout.ClassAttestation.Base()

	for _, tc := range []struct {
		layout dvlayout.Layout
		r      dvlayout.Range
		want   bool
	}{
		{g, r(0, 255), true},
		{g, r(0, 256), false},
		{g, r(dvlayout.AttestationBase, dvlayout.RareBase-1), true},
		{g, r(dvlayout.AttestationBase, dvlayout.RareBase), false},
		{g, r(dvlayout.ClassPTC.Base(), dvlayout.ClassPTC.Base()+10), true},
		{g, r(dvlayout.ClassPTC.Base(), agg), false},
		{g, r(256, 256), false},
		{g, r(agg, agg+10), true},
		{g, r(att, att+10), false},
		{core, r(0, 15), true},
		{core, r(0, 16), false},
		{core, r(dvlayout.AttestationBase, dvlayout.AttestationBase+10), true},
		{core, r(agg, agg+10), false},
		{core, r(att, att+10), true},
		{orbit, r(dvlayout.AttestationBase, dvlayout.AttestationBase+10), false},
		{orbit, r(att, att+10), true},
		{orbit, r(att+dvlayout.ClassRegion, att+dvlayout.ClassRegion), false},
	} {
		require.Equal(t, tc.want, tc.layout.WithinRegion(tc.r), "%s %s %v", tc.layout.Name, tc.layout.Role, tc.r)
	}
}
