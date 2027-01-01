// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package integration_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/promauto"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/testutil/validatormock"
)

// TestPQDVLiveness runs the readiness cluster through the recovery and liveness faults of the viability review, one
// cluster per scenario, with the mock VCs. Epoch E is the first measured epoch; the VCs post E+1's round-1 shares at
// slot 20 of E. Every scenario asserts safety (every (key, leaf) opens one signing root at every VC, every combined
// signature verifies, one signature per duty across the nodes) and reports the duties combined and missed by epoch,
// the latency after the attestation kickoff, and how rho formed (core_pqdv_rho_total, summed over the nodes).
//
//   - post-restart: a node restarts at slot 21 of E, after posting E+1's shares to its old process. The new process
//     holds none of E's or E+1's shares; the other three form a quorum, so no duty is lost.
//   - post-restart-offline: the same restart, and another node offline from then until the end of E+1. Only two
//     nodes hold shares for the rest of E and all of E+1, so those duties are lost at every node; at E+2 the restarted
//     node holds the shares its VC posted to it, so three do, and every duty combines again.
//   - delayed-commits: one node's COMMITs leave 300 to 800 ms late (its instance pauses while it waits) through E and
//     E+1; the other three decide and form rho, so no duty is lost.
func TestPQDVLiveness(t *testing.T) {
	skipIfDisabled(t)

	if testing.Short() {
		t.Skip("minutes of wall clock")
	}

	require.Empty(t, *pqSilverVC, "the liveness scenarios run with the mock VCs")

	for _, tc := range []struct {
		name string
		run  func(t *testing.T, ctx context.Context, h *pqHarness, e uint64) (last uint64, expect func(pqOutcome))
	}{
		{name: "post-restart", run: pqPostRestart(false)},
		{name: "post-restart-offline", run: pqPostRestart(true)},
		{name: "delayed-commits", run: pqDelayedCommits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			h, e := newPQCluster(t, ctx)
			before := pqRhoCounts(t)

			last, expect := tc.run(t, ctx, h, e)
			h.sleepUntil(t, h.slotStart(last+1).Add(h.slotDuration))

			out := h.outcomes(t, e*pqSlotsPerEpoch, last)
			out.rho = pqRhoDelta(before, pqRhoCounts(t))
			out.log(t, tc.name)
			expect(out)
		})
	}
}

// pqPostRestart restarts node 1 at slot 21 of E, after the VCs' post of E+1's shares; with offline, node 3 is also
// down from then until the end of E+1. It measures E to E+2.
func pqPostRestart(offline bool) func(t *testing.T, ctx context.Context, h *pqHarness, e uint64) (uint64, func(pqOutcome)) {
	return func(t *testing.T, _ context.Context, h *pqHarness, e uint64) (uint64, func(pqOutcome)) {
		t.Helper()

		const restarting, down = 1, 3

		startPQCluster(t, h)

		restartSlot := e*pqSlotsPerEpoch + 21
		h.sleepUntil(t, h.slotStart(restartSlot))

		// Every VC posted E+1's shares at slot 20, to the node's old process.
		require.Eventually(t, func() bool { return h.posted(e+1) == pqOperators }, h.slotDuration, 50*time.Millisecond,
			"the VCs did not post epoch %d's shares", e+1)

		h.stop(restarting)
		time.Sleep(500 * time.Millisecond)
		h.start(t, restarting)

		if offline {
			h.stop(down)
			h.sleepUntil(t, h.slotStart((e+2)*pqSlotsPerEpoch))
			h.start(t, down)
		}

		last := (e+3)*pqSlotsPerEpoch - 1

		return last, func(o pqOutcome) {
			if !offline {
				require.Zero(t, o.lost(), "a restart after the post lost duties with three nodes holding shares")
				return
			}

			// The rest of E and all of E+1 have two nodes with shares: every duty there is lost. E+2 recovers.
			for slot, d := range o.slots {
				switch {
				case slot > restartSlot && slot < (e+2)*pqSlotsPerEpoch:
					require.Zero(t, d.combined, "slot %d combined with two nodes holding shares", slot)
				case slot >= (e+2)*pqSlotsPerEpoch:
					require.Equal(t, d.expected, d.combined, "slot %d did not recover", slot)
				}
			}
		}
	}
}

// pqDelayedCommits delays node 2's COMMITs by 300 to 800 ms through E and E+1.
func pqDelayedCommits(t *testing.T, _ context.Context, h *pqHarness, e uint64) (uint64, func(pqOutcome)) {
	t.Helper()

	const slow = 2

	first, last := e*pqSlotsPerEpoch, (e+2)*pqSlotsPerEpoch-1

	h.commitDelay = func(node int, slot uint64) time.Duration {
		if node != slow || slot < first || slot > last {
			return 0
		}

		return 300*time.Millisecond + time.Duration(slot*137%501)*time.Millisecond
	}

	startPQCluster(t, h)

	return last, func(o pqOutcome) {
		require.Zero(t, o.lost(), "a late COMMIT from one node lost duties")
	}
}

// pqOutcome is the outcome of a scenario's measured slots.
type pqOutcome struct {
	first, last uint64
	slots       map[uint64]pqSlotOutcome
	kick        []time.Duration // Combined, from the attestation kickoff, every node and duty.
	noSelection int             // VC reports without a selection (no rho at that node).
	rho         map[string]float64
}

type pqSlotOutcome struct {
	expected, combined int
}

func (o pqOutcome) lost() int {
	var n int
	for _, d := range o.slots {
		n += d.expected - d.combined
	}

	return n
}

func (o pqOutcome) log(t *testing.T, name string) {
	t.Helper()

	type tally struct{ expected, combined int }

	epochs := make(map[uint64]*tally)

	var lostSlots []string

	for slot := o.first; slot <= o.last; slot++ {
		d, ok := o.slots[slot]
		if !ok {
			continue
		}

		e := slot / pqSlotsPerEpoch
		if epochs[e] == nil {
			epochs[e] = new(tally)
		}

		epochs[e].expected += d.expected
		epochs[e].combined += d.combined

		if d.combined < d.expected {
			lostSlots = append(lostSlots, fmt.Sprintf("%d(+%d):%d/%d", slot, slot%pqSlotsPerEpoch, d.expected-d.combined, d.expected))
		}
	}

	var byEpoch []string

	for e := o.first / pqSlotsPerEpoch; e <= o.last/pqSlotsPerEpoch; e++ {
		if ty := epochs[e]; ty != nil {
			byEpoch = append(byEpoch, fmt.Sprintf("epoch %d %d/%d", e, ty.combined, ty.expected))
		}
	}

	t.Logf("%s: combined by epoch: %s; lost %d", name, strings.Join(byEpoch, ", "), o.lost())
	t.Logf("%s: lost duties by slot (slot(+slot of epoch):lost/expected): %s", name, strings.Join(lostSlots, " "))
	t.Logf("%s: combined after kickoff p50/p95/max: %s; VC reports without a selection: %d; rho per node and duty: %v",
		name, pqKickStats(o.kick), o.noSelection, o.rho)
}

// outcomes asserts safety over the slots first..last and collects their outcomes: every (validator, leaf) opened one
// root at every VC, every combined signature verifies at its leaf, and the nodes that combined a duty hold one
// signature for it.
func (h *pqHarness) outcomes(t *testing.T, first, last uint64) pqOutcome {
	t.Helper()

	h.evMu.Lock()
	defer h.evMu.Unlock()

	roots := make(map[[2]uint64]map[[32]byte]bool)

	out := pqOutcome{first: first, last: last, slots: make(map[uint64]pqSlotOutcome)}

	for _, r := range h.vcReports {
		if r.Root != ([32]byte{}) {
			k := [2]uint64{uint64(r.Validator), uint64(r.Leaf)}
			if roots[k] == nil {
				roots[k] = make(map[[32]byte]bool)
			}

			roots[k][r.Root] = true
		}

		if r.Slot >= first && r.Slot <= last && errors.Is(r.Err, validatormock.ErrNoSelection) {
			out.noSelection++
		}
	}

	for k, rs := range roots {
		require.Len(t, rs, 1, "validator %d leaf %d opened for %d roots", k[0], k[1], len(rs))
	}

	for slot := first; slot <= last; slot++ {
		duties := h.duties(slot)
		if len(duties) == 0 {
			continue
		}

		kickoff := h.slotStart(slot).Add(h.slotOffset(core.NewAttesterDuty(slot)))
		leaf, err := h.layout.AttestationLeaf(slot / pqSlotsPerEpoch)
		require.NoError(t, err)

		d := pqSlotOutcome{expected: len(duties)}

		for _, duty := range duties {
			v := h.validator(duty.ValidatorIndex)

			var sig *[pqdv.SignatureSize]byte

			for _, c := range h.combined[pqDutyKey{slot: slot, validator: duty.ValidatorIndex}] {
				require.Equal(t, leaf, c.leaf)
				require.Equal(t, c.leaf, binary.BigEndian.Uint32(c.sig[:4]))
				require.True(t, pqdv.Verify(v.xmss, pqdv.PadRoot(c.root), c.sig[:]), "slot %d validator %d", slot, duty.ValidatorIndex)

				if sig == nil {
					sig = &c.sig
				} else {
					require.Equal(t, *sig, c.sig, "slot %d validator %d: one signature per duty", slot, duty.ValidatorIndex)
				}

				out.kick = append(out.kick, c.at.Sub(kickoff))
			}

			if sig != nil {
				d.combined++
			}
		}

		out.slots[slot] = d
	}

	return out
}

// posted returns how many VCs posted an epoch's round-1 shares without an error.
func (h *pqHarness) posted(epoch uint64) int {
	h.evMu.Lock()
	defer h.evMu.Unlock()

	var n int

	for _, p := range h.vcPosts {
		if p.Epoch == epoch && p.Err == nil && p.Entries > 0 {
			n++
		}
	}

	return n
}

// pqRhoCounts returns core_pqdv_rho_total by outcome, summed over this process's nodes.
func pqRhoCounts(t *testing.T) map[string]float64 {
	t.Helper()

	reg, err := promauto.NewRegistry(nil)
	require.NoError(t, err)

	mfs, err := reg.Gather()
	require.NoError(t, err)

	resp := make(map[string]float64)

	for _, mf := range mfs {
		if mf.GetName() != "core_pqdv_rho_total" {
			continue
		}

		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "outcome" {
					resp[l.GetValue()] += m.GetCounter().GetValue()
				}
			}
		}
	}

	return resp
}

func pqRhoDelta(before, after map[string]float64) map[string]float64 {
	resp := make(map[string]float64)

	keys := slices.Sorted(func(yield func(string) bool) {
		for k := range after {
			if !yield(k) {
				return
			}
		}
	})

	for _, k := range keys {
		resp[k] = after[k] - before[k]
	}

	return resp
}
