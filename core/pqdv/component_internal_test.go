// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/core"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// xorKey is a fake combining key: rho is the XOR of the round-1 shares and must equal the key's rho.
type xorKey struct {
	rho [ShareSize]byte
}

func (xorKey) PublicKey() [32]byte { return [32]byte{} }

func (xorKey) Ranges() []dvlayout.Range {
	return []dvlayout.Range{{First: dvlayout.AttestationBase, Last: dvlayout.AttestationBase + 100}}
}

func (k xorKey) CombineRound1(_ uint32, _ []int, shares [][ShareSize]byte) ([ShareSize]byte, error) {
	var rho [ShareSize]byte
	for _, s := range shares {
		for i := range rho {
			rho[i] ^= s[i]
		}
	}

	if rho != k.rho {
		return rho, errors.New("rho mismatch")
	}

	return rho, nil
}

func (xorKey) CombineRound2(uint32, [32]byte, []int, [ShareSize]byte, [][]byte) ([SignatureSize]byte, error) {
	return [SignatureSize]byte{}, errors.New("unused")
}

const (
	testN   = 4
	testT   = 3
	testK   = 2
	testVal = 7
)

var testPubkey = core.PubKey("0xaa")

// testShares returns each operator's round-0 blob (16 bytes per quorum containing it, canonical order), such that
// every quorum XORs to rho: member k < t-1 of J takes a fixed value per (member, J), the last member the remainder.
func testShares(rho [ShareSize]byte) map[int][]byte {
	share := func(set uint16, m int) [ShareSize]byte {
		members := Members(set)
		acc := rho

		for k, mm := range members {
			var sh [ShareSize]byte
			if k < len(members)-1 {
				sh[0], sh[1] = byte(mm+1), byte(set)
				for i := range acc {
					acc[i] ^= sh[i]
				}
			} else {
				sh = acc
			}

			if mm == m {
				return sh
			}
		}

		return [ShareSize]byte{}
	}

	resp := make(map[int][]byte)

	for m := range testN {
		for _, set := range Quorums(testN, testT, m) {
			sh := share(set, m)
			resp[m] = append(resp[m], sh[:]...)
		}
	}

	return resp
}

func newTestComponent(t *testing.T, idx int, boot uint64) *Component {
	t.Helper()

	layout, err := dvlayout.New(0, 1)
	require.NoError(t, err)

	c, err := New(Config{
		Operators:     testN,
		Threshold:     testT,
		Index:         idx,
		Layout:        layout,
		SlotsPerEpoch: 16,
		Rounds:        map[core.DutyType]int{core.DutyAttester: testK},
		Keys:          map[core.PubKey]ValidatorKey{testPubkey: {Key: xorKey{rho: [ShareSize]byte{9}}, Index: testVal}},
		SigningRoot:   func(context.Context, eth2p0.AttestationData) ([32]byte, error) { return [32]byte{}, nil },
		Verify:        func(_, _ [32]byte, _ []byte) bool { return true },
		CurrentSlot:   func() uint64 { return boot },
		RhoWait:       time.Second,
		Round0Timeout: 3 * time.Second,
		FencePath:     filepath.Join(t.TempDir(), "pq-fence.json"),
	})
	require.NoError(t, err)

	return c
}

func entry(slot uint64, rounds ...[]byte) []byte {
	e := SharesEntry{
		ValidatorIndex: strconv.Itoa(testVal),
		Duty:           dutyAttestationJS,
		Slot:           strconv.FormatUint(slot, 10),
		LeafIndex:      strconv.FormatUint(uint64(dvlayout.AttestationBase+uint32(slot/16)), 10),
	}

	for _, r := range rounds {
		e.RandomnessShares = append(e.RandomnessShares, "0x"+hex.EncodeToString(r))
	}

	b, _ := json.Marshal([]SharesEntry{e})

	return b
}

func TestDefaultRounds(t *testing.T) {
	require.Equal(t, 3, DefaultRounds(core.DutyAttester))
	require.Equal(t, 1, DefaultRounds(core.DutyPayloadAttestation))
	require.Equal(t, 3, DefaultRounds(core.DutyProposer))
	require.Equal(t, 1, DefaultRounds(core.DutyAggregator))
}

// TestRound0NeverOnCommit checks the share layout: index 0 is round 0, never attached to a COMMIT; rounds 1..K are;
// a round-0-only entry is accepted; another length is refused.
func TestRound0NeverOnCommit(t *testing.T) {
	c := newTestComponent(t, 0, 0)
	ctx := t.Context()
	slot := uint64(20)
	r0, r1, r2 := make([]byte, 48), make([]byte, 48), make([]byte, 48)
	r0[0], r1[0], r2[0] = 0, 1, 2

	require.Error(t, c.SubmitShares(ctx, entry(slot, r0, r1)))
	require.NoError(t, c.SubmitShares(ctx, entry(slot, r0, r1, r2)))
	require.NoError(t, c.SubmitShares(ctx, entry(slot, r0))) // A duplicate round 0.

	for round, want := range map[int64][]byte{0: nil, 1: r1, 2: r2, 3: nil} {
		resp, err := c.CommitShares(ctx, core.NewAttesterDuty(slot), round)
		require.NoError(t, err)

		if want == nil {
			require.Empty(t, resp, "round %d", round)
		} else {
			require.Len(t, resp, 1)
			require.Equal(t, want, resp[0].GetShares(), "round %d", round)
		}
	}
}

// TestRestartedInstance checks the restart fence: a node never attaches shares to an instance that may have started
// before it booted, as the round timer's lead (timer.Lead, here the Gloas attester's 3 s) defines it.
func TestRestartedInstance(t *testing.T) {
	const slotDuration = 12 * time.Second

	genesis := time.Unix(1_000_000, 0)
	slotStart := func(slot uint64) time.Time { return genesis.Add(slotDuration * time.Duration(slot)) }
	earliest := EarliestStartFunc(genesis, slotDuration, nil, func(core.Duty) time.Duration { return 3 * time.Second })

	for _, tc := range []struct {
		name    string
		boot    time.Time
		slot    uint64
		precise bool
		fenced  bool
	}{
		{name: "fallback: boot slot", slot: 15, fenced: true},
		{name: "fallback: next slot within MaxLead", slot: 16, fenced: true},
		{name: "fallback: later slot", slot: 17, fenced: false},
		{name: "booted after the lead began", precise: true, boot: slotStart(16).Add(-2 * time.Second), slot: 16, fenced: true},
		{name: "booted within the margin before the lead began", precise: true, boot: slotStart(16).Add(-4 * time.Second), slot: 16, fenced: true},
		{name: "booted before the lead and margin began", precise: true, boot: slotStart(16).Add(-4*time.Second - time.Nanosecond), slot: 16, fenced: false},
		{name: "booted in the previous slot, next duty", precise: true, boot: slotStart(15).Add(time.Second), slot: 17, fenced: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestComponent(t, 0, 15)
			if tc.precise {
				c.conf.EarliestStart = earliest
				c.bootTime = tc.boot
			}

			r := make([]byte, 48)
			require.NoError(t, c.SubmitShares(t.Context(), entry(tc.slot, r, r, r)))

			resp, err := c.CommitShares(t.Context(), core.NewAttesterDuty(tc.slot), 1)
			require.NoError(t, err)
			require.Equal(t, tc.fenced, len(resp) == 0)
		})
	}

	require.Equal(t, uint64(1), newTestComponent(t, 0, 0).fenceSlots, "the 3 s lead spans one slot")
}

// TestRestartBarrier checks the restart barrier (Observer) at its exact boundary with a fake clock read once at
// construction: the consensus never votes in a PQ instance whose earliest start is at or before boot + restartMargin,
// it votes in later ones, and BLS duty types are never barred.
func TestRestartBarrier(t *testing.T) {
	const lead = 3 * time.Second

	genesis := time.Unix(1_000_000, 0)
	earliest := EarliestStartFunc(genesis, 12*time.Second, nil, func(core.Duty) time.Duration { return lead })
	duty := core.NewAttesterDuty(16)
	boundary := genesis.Add(16 * 12 * time.Second).Add(-lead - restartMargin) // Boot time at which duty is just barred.

	newComp := func(boot time.Time) *Component {
		conf := newTestComponent(t, 0, 0).conf
		conf.EarliestStart = earliest

		var reads int

		conf.Now = func() time.Time {
			reads++
			require.Equal(t, 1, reads, "the clock is read once, at construction")

			return boot
		}

		c, err := New(conf)
		require.NoError(t, err)

		return c
	}

	for _, tc := range []struct {
		name     string
		boot     time.Time
		observer bool
	}{
		{name: "booted at the boundary", boot: boundary, observer: true},
		{name: "booted after the boundary", boot: boundary.Add(time.Nanosecond), observer: true},
		{name: "booted mid-slot", boot: boundary.Add(5 * time.Second), observer: true},
		{name: "booted 1 ns before the boundary", boot: boundary.Add(-time.Nanosecond), observer: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newComp(tc.boot)
			require.Equal(t, tc.observer, c.Observer(duty))
			require.Equal(t, tc.observer, c.restarted(duty), "the share fence matches the barrier")
			require.False(t, c.Observer(core.NewAttesterDuty(duty.Slot+1)), "the next slot's duty votes")

			for _, typ := range []core.DutyType{core.DutyProposer, core.DutyAggregator, core.DutySyncMessage, core.DutyPayloadAttestation} {
				require.False(t, c.Observer(core.Duty{Slot: duty.Slot, Type: typ}), "BLS %s duties keep today's behaviour", typ)
			}
		})
	}
}

// TestRestartFenceFailsClosed asserts the component refuses to run without a clock for its restart fence and barrier,
// and runs with either one.
func TestRestartFenceFailsClosed(t *testing.T) {
	conf := newTestComponent(t, 0, 0).conf

	conf.CurrentSlot, conf.EarliestStart = nil, nil
	_, err := New(conf)
	require.ErrorContains(t, err, "pq restart fence needs EarliestStart or CurrentSlot")

	conf.EarliestStart = func(core.Duty) time.Time { return time.Time{} }
	_, err = New(conf)
	require.NoError(t, err)

	conf.CurrentSlot, conf.EarliestStart = func() uint64 { return 0 }, nil
	_, err = New(conf)
	require.NoError(t, err)
}

// TestParticipationFence checks the persisted participation fence: a process records the slots it votes in before its
// first message, and a later process on the same file observes every PQ instance at or below that mark, whatever the
// clock, while it votes above it. The mark read at boot never moves with the new process's own votes.
func TestParticipationFence(t *testing.T) {
	ctx := t.Context()
	conf := newTestComponent(t, 0, 0).conf // Boot slot 0: the clock fence covers slots 0 and 1 only.

	first, err := New(conf)
	require.NoError(t, err)
	require.False(t, first.Observer(core.NewAttesterDuty(20)), "no mark yet")

	_, err = os.Stat(conf.FencePath)
	require.ErrorIs(t, err, os.ErrNotExist, "nothing is written before a vote")

	require.NoError(t, first.Participating(ctx, core.NewAttesterDuty(20)))
	require.NoError(t, first.Participating(ctx, core.NewAttesterDuty(18)), "a lower slot keeps the mark")
	require.NoError(t, first.Participating(ctx, core.Duty{Slot: 50, Type: core.DutyProposer}), "BLS duties are not recorded")

	mark, ok, err := readFence(conf.FencePath)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, uint64(20), mark)

	// The process voting in slot 20 keeps voting there.
	require.False(t, first.Observer(core.NewAttesterDuty(20)))

	// A restart: the new process observes slots up to 20, and votes above.
	second, err := New(conf)
	require.NoError(t, err)

	for slot, observer := range map[uint64]bool{5: true, 19: true, 20: true, 21: false, 40: false} {
		require.Equal(t, observer, second.Observer(core.NewAttesterDuty(slot)), "slot %d", slot)
	}

	require.False(t, second.Observer(core.Duty{Slot: 20, Type: core.DutyProposer}), "BLS duties keep today's behaviour")

	// Round >= 1 shares of a fenced slot are kept as round 0 only, never attached to a COMMIT.
	r := make([]byte, 48)
	require.NoError(t, second.SubmitShares(ctx, entry(20, r, r, r)))

	shares, err := second.CommitShares(ctx, core.NewAttesterDuty(20), 1)
	require.NoError(t, err)
	require.Empty(t, shares)

	// Its own votes raise the recorded mark, not the boot mark it observes by.
	require.NoError(t, second.Participating(ctx, core.NewAttesterDuty(30)))
	require.False(t, second.Observer(core.NewAttesterDuty(25)))

	third, err := New(conf)
	require.NoError(t, err)
	require.True(t, third.Observer(core.NewAttesterDuty(30)))
	require.False(t, third.Observer(core.NewAttesterDuty(31)))
}

// TestParticipationFenceFailsClosed asserts the component refuses to run without a usable fence file: no path, a
// missing directory, or a file that does not parse. A failed write refuses the vote.
func TestParticipationFenceFailsClosed(t *testing.T) {
	conf := newTestComponent(t, 0, 0).conf

	bad := conf
	bad.FencePath = ""
	_, err := New(bad)
	require.ErrorContains(t, err, "needs a file path")

	bad.FencePath = filepath.Join(t.TempDir(), "missing", "pq-fence.json")
	_, err = New(bad)
	require.ErrorContains(t, err, "directory does not exist")

	for _, content := range []string{"", "{", `{"version":2,"participated_slot":"1"}`, `{"version":1,"participated_slot":"x"}`} {
		require.NoError(t, os.WriteFile(conf.FencePath, []byte(content), 0o600))
		_, err = New(conf)
		require.Error(t, err, "content %q", content)
	}

	require.NoError(t, os.Remove(conf.FencePath))

	c, err := New(conf)
	require.NoError(t, err)

	// The directory disappears: the vote is refused.
	c.conf.FencePath = filepath.Join(t.TempDir(), "gone", "pq-fence.json")
	require.Error(t, c.Participating(t.Context(), core.NewAttesterDuty(20)))
	require.Error(t, c.Participating(t.Context(), core.NewAttesterDuty(20)), "still unrecorded")
}

// TestRound0Fallback decides without COMMIT shares: rho forms from round 0, the node's own and the peers' that hold a
// certificate for the same value. A peer answers nothing before its decision or for another value.
func TestRound0Fallback(t *testing.T) {
	ctx := t.Context()
	slot := uint64(20)
	rho := [ShareSize]byte{9}
	shares := testShares(rho)
	hash := [32]byte{1}
	duty := core.NewAttesterDuty(slot)

	var nodes []*Component
	for i := range testN {
		c := newTestComponent(t, i, 0)
		require.NoError(t, c.SubmitShares(ctx, entry(slot, shares[i], make([]byte, 48), make([]byte, 48))))
		nodes = append(nodes, c)
	}

	for i, c := range nodes {
		c.RegisterRound0(func(ctx context.Context, peer int, req *pbv1.QBFTPQRound0Request) (*pbv1.QBFTPQRound0Response, error) {
			return nodes[peer].HandleRound0(ctx, i, req), nil
		})
	}

	req := &pbv1.QBFTPQRound0Request{Duty: &pbv1.Duty{Slot: slot, Type: int32(core.DutyAttester)}, ValueHash: hash[:], Pubkeys: [][]byte{[]byte(testPubkey)}}

	// Undecided: no answer.
	require.False(t, nodes[1].HandleRound0(ctx, 0, req).GetDecided())

	// Nodes 1 and 2 decide the value; node 3 decides another one (a faulty view).
	nodes[1].Decided(ctx, duty, hash, 5, nil)
	nodes[2].Decided(ctx, duty, hash, 5, nil)
	nodes[3].Decided(ctx, duty, [32]byte{2}, 5, nil)

	resp := nodes[1].HandleRound0(ctx, 0, req)
	require.True(t, resp.GetDecided())
	require.Len(t, resp.GetShares(), 1)
	require.Equal(t, shares[1], resp.GetShares()[0].GetShares())
	require.False(t, nodes[3].HandleRound0(ctx, 0, req).GetDecided(), "another value")

	other := &pbv1.QBFTPQRound0Request{Duty: req.GetDuty(), ValueHash: []byte{3}, Pubkeys: req.GetPubkeys()}
	require.False(t, nodes[1].HandleRound0(ctx, 0, other).GetDecided(), "another value requested")

	// Node 0 decides (round 5 > K: no COMMIT shares) and forms rho from its own round 0 and nodes 1 and 2.
	nodes[0].Decided(ctx, duty, hash, 5, nil)

	sels, err := nodes[0].Selections(ctx, slot)
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.NotNil(t, sels[0].Rho)
	require.Equal(t, rho, *sels[0].Rho)
	require.True(t, sels[0].Round0)
	require.Equal(t, uint16(0b0111), sels[0].Decided)
	require.Equal(t, uint16(0b0111), sels[0].Quorums[0])

	// After the decision, a round >= 1 post is late for a DV with rho.
	err = nodes[0].SubmitShares(ctx, entry(slot, shares[0], make([]byte, 48), make([]byte, 48)))
	require.ErrorContains(t, err, "some entries failed")
}

// TestSupplementaryPartials checks the partial store keyed by (sender, quorum) for a decided (leaf, root): a partial
// for a new quorum is supplementary, an exact repeat is idempotent, another block for a stored quorum is a conflict.
func TestSupplementaryPartials(t *testing.T) {
	c := newTestComponent(t, 0, 0)
	s := c.slot(20)
	block := func(q uint16, b byte) QuorumBlock { return QuorumBlock{Quorum: q, Shares: []byte{b, b}} }
	p := func(leaf uint32, blocks ...QuorumBlock) Partial {
		return Partial{Operator: 1, Leaf: leaf, Chains: 1, Blocks: blocks}
	}

	added, err := c.mergePartialUnsafe(s, testPubkey, p(5, block(7, 1)))
	require.NoError(t, err)
	require.True(t, added)

	added, err = c.mergePartialUnsafe(s, testPubkey, p(5, block(7, 1)))
	require.NoError(t, err)
	require.False(t, added, "an exact repeat")

	added, err = c.mergePartialUnsafe(s, testPubkey, p(5, block(7, 1), block(11, 2)))
	require.NoError(t, err)
	require.True(t, added, "a supplementary quorum")

	_, err = c.mergePartialUnsafe(s, testPubkey, p(5, block(11, 3)))
	require.ErrorContains(t, err, "another block")

	_, err = c.mergePartialUnsafe(s, testPubkey, p(6, block(13, 1)))
	require.ErrorContains(t, err, "another leaf")

	stored := s.partials[testPubkey][1]
	require.Len(t, stored.Blocks, 2)

	b, ok := stored.Block(11)
	require.True(t, ok)
	require.Equal(t, []byte{2, 2}, b)
}
