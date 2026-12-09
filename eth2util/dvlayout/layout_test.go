// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package dvlayout_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

const anchor = 500_000

// TestKeyRanges pins the vectors of the tlxmss layout tests (src/layout.rs).
func TestKeyRanges(t *testing.T) {
	l, err := dvlayout.New(anchor, 0)
	require.NoError(t, err)
	require.Equal(t, "dv-v1", l.ID())

	ranges, err := l.KeyRanges(anchor+1000, 64)
	require.NoError(t, err)

	a := dvlayout.AttestationBase + 1000
	c := dvlayout.RareBase
	require.Equal(t, []dvlayout.Range{
		r(0, 255),
		r(a, a+63),
		r(c, c+1<<14-1),
		r(c+1<<16, c+1<<16+1<<14-1),
		r(c+2<<16, c+2<<16+1<<14-1),
	}, ranges)
	require.EqualValues(t, 256+64+3*(1<<14), dvlayout.Count(ranges))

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

	for _, class := range []dvlayout.RareClass{dvlayout.ClassProposer, dvlayout.ClassPTC, dvlayout.ClassAggregate} {
		leaf, err := l.RareLeaf(class, 1<<14-1)
		require.NoError(t, err)
		require.True(t, dvlayout.Contains(ranges, leaf))

		_, err = l.RareLeaf(class, 1<<14)
		require.Error(t, err)
	}

	// All classes adjacent merge into one range.
	full, err := dvlayout.New(anchor, 1<<16)
	require.NoError(t, err)

	ranges, err = full.KeyRanges(anchor, 1)
	require.NoError(t, err)
	require.Equal(t, dvlayout.Range{First: c, Last: c + 3*(1<<16) - 1}, ranges[2])

	_, err = dvlayout.New(anchor, 1<<17)
	require.Error(t, err)
	_, err = dvlayout.New(anchor, 3)
	require.Error(t, err)

	// Three years of epochs.
	ranges, err = l.KeyRanges(anchor, 246_544)
	require.NoError(t, err)
	require.EqualValues(t, 295_952, dvlayout.Count(ranges))

	_, err = l.AttestationLeaf(anchor - 1)
	require.Error(t, err)
	_, err = l.KeyRanges(anchor, 0)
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
	for r, want := range map[dvlayout.Range]bool{
		{First: 0, Last: dvlayout.ReservedEnd - 1}:                              true,
		{First: 0, Last: dvlayout.ReservedEnd}:                                  false,
		{First: dvlayout.AttestationBase, Last: dvlayout.RareBase - 1}:          true,
		{First: dvlayout.AttestationBase, Last: dvlayout.RareBase}:              false,
		{First: dvlayout.ClassPTC.Base(), Last: dvlayout.ClassPTC.Base() + 10}:  true,
		{First: dvlayout.ClassPTC.Base(), Last: dvlayout.ClassAggregate.Base()}: false,
		{First: dvlayout.ReservedEnd, Last: dvlayout.ReservedEnd}:               false,
	} {
		require.Equal(t, want, dvlayout.WithinRegion(r), "%v", r)
	}
}
