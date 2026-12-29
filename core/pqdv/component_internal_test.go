// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/core"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// xorKey is a fake combining key: rho is the XOR of the round-1 shares and must equal the key's rho.
type xorKey struct {
	rho [ShareSize]byte
}

func (xorKey) PublicKey() [PublicKeySize]byte { return [PublicKeySize]byte{} }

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

func (xorKey) CombineRound2(uint32, [RootSize]byte, []int, [ShareSize]byte, [][]byte) ([SignatureSize]byte, error) {
	return [SignatureSize]byte{1}, nil
}

// proofCalls counts the CommitmentProof calls of every xorKey.
var proofCalls atomic.Int64

// CommitmentProof returns a fake proof that names its leaf.
func (xorKey) CommitmentProof(leaf uint32) (CommitmentProof, error) {
	proofCalls.Add(1)

	var p CommitmentProof
	binary.BigEndian.PutUint32(p.Commitment[:], leaf)
	p.RowsRoot[0] = 1
	p.Branch = [][32]byte{{2}, {3}}

	return p, nil
}

const (
	testN   = 4
	testT   = 3
	testK   = 2
	testVal = 7
)

var (
	// testDeadline is the usefulness deadline of every duty in the tests that do not move the clock.
	testDeadline = time.Now().Add(time.Hour)

	testPubkey = core.PubKey("0xaa")
	// testOther is a second DV of the cluster, only in tests that add it (newTestComponentKeys).
	testOther   = core.PubKey("0xbb")
	testIndices = map[core.PubKey]eth2p0.ValidatorIndex{testPubkey: testVal, testOther: testVal + 1}
)

// testShares returns each operator's round-0 blob (18 bytes per quorum containing it, canonical order), such that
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

	return newTestComponentKeys(t, idx, boot, testPubkey)
}

// newTestComponentKeys returns a test component with the given DVs (testPubkey, testOther), all with rho {9}.
func newTestComponentKeys(t *testing.T, idx int, boot uint64, pubkeys ...core.PubKey) *Component {
	t.Helper()

	keys := make(map[core.PubKey]ValidatorKey)
	for _, pubkey := range pubkeys {
		keys[pubkey] = ValidatorKey{Key: xorKey{rho: [ShareSize]byte{9}}, Index: testIndices[pubkey]}
	}

	layout, err := dvlayout.NewGasperV0(0, dvlayout.DevnetLifetimeEpochs).WithClassLeaves(1)
	require.NoError(t, err)

	c, err := New(Config{
		Operators:     testN,
		Threshold:     testT,
		Index:         idx,
		PeerNames:     testPeerNames,
		Layout:        layout,
		SlotsPerEpoch: 16,
		Rounds:        map[core.DutyType]int{core.DutyAttester: testK},
		Keys:          keys,
		SigningRoot:   func(context.Context, eth2p0.AttestationData) ([32]byte, error) { return [32]byte{}, nil },
		Verify:        func([PublicKeySize]byte, [RootSize]byte, []byte) bool { return true },
		CurrentSlot:   func() uint64 { return boot },
		RhoWait:       time.Second,
		Deadline:      func(core.Duty) time.Time { return testDeadline },
		FencePath:     filepath.Join(t.TempDir(), "pq-fence.json"),
		FenceMode:     FenceProvision,
	})
	require.NoError(t, err)

	c.conf.FenceMode = FenceResume // A later New of this config is a restart.

	return c
}

// testValue returns the QBFT value of the attester duty of a slot with entries for the given DVs.
func testValue(t *testing.T, slot uint64, pubkeys ...core.PubKey) proto.Message {
	t.Helper()

	set := make(core.UnsignedDataSet)

	for _, pubkey := range pubkeys {
		set[pubkey] = core.AttestationData{
			Data: eth2p0.AttestationData{
				Slot:   eth2p0.Slot(slot),
				Source: &eth2p0.Checkpoint{},
				Target: &eth2p0.Checkpoint{Epoch: eth2p0.Epoch(slot / 16)},
			},
			Duty: eth2v1.AttesterDuty{Slot: eth2p0.Slot(slot), ValidatorIndex: testIndices[pubkey]},
		}
	}

	pb, err := core.UnsignedDataSetToProto(set)
	require.NoError(t, err)

	return pb
}

func entry(slot uint64, rounds ...[]byte) []byte {
	return entryFor(testVal, slot, rounds...)
}

func entryFor(vIdx eth2p0.ValidatorIndex, slot uint64, rounds ...[]byte) []byte {
	e := SharesEntry{
		ValidatorIndex: strconv.FormatUint(uint64(vIdx), 10),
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

// TestSharesResults: every entry gets a result in request order, with the leaf's commitment and proof whenever its leaf
// is the agreed leaf and in the key's ranges: a stored, a duplicate, a malformed, a late and a refetched (round 0
// alone) entry all get it, in a 200 or a 400 body; a wrong leaf, an unknown validator and a leaf out of range get null.
// Proofs are cached by (key, leaf).
func TestSharesResults(t *testing.T) {
	c := newTestComponent(t, 0, 0)
	ctx := t.Context()
	r := make([]byte, 3*ShareSize)
	slot := uint64(20)
	leaf := dvlayout.AttestationBase + uint32(slot/16)

	var batch []SharesEntry
	for _, b := range [][]byte{
		entry(slot, r, r, r),
		entry(slot, r, r, r), // A duplicate.
		entry(slot, r, r),    // Bad shares, at the agreed leaf.
		entryFor(testVal+5, slot, r, r, r),
	} {
		var es []SharesEntry
		require.NoError(t, json.Unmarshal(b, &es))
		batch = append(batch, es...)
	}

	mismatch := batch[0]
	mismatch.LeafIndex = strconv.FormatUint(uint64(leaf+1), 10)
	batch = append(batch, mismatch)

	body, err := json.Marshal(batch)
	require.NoError(t, err)

	calls := proofCalls.Load()
	results, err := c.SubmitShares(ctx, body)
	require.Nil(t, results)

	var rerr RequestError
	require.ErrorAs(t, err, &rerr)
	require.Equal(t, []int{2, 3, 4}, failureIndices(rerr.Failures))

	data, ok := rerr.Data.([]SharesResult)
	require.True(t, ok)
	require.Len(t, data, len(batch))

	want, err := xorKey{}.CommitmentProof(leaf)
	require.NoError(t, err)

	for i, res := range data {
		require.Equal(t, batch[i].ValidatorIndex, res.ValidatorIndex)
		require.Equal(t, batch[i].LeafIndex, res.LeafIndex)

		p, has, err := res.CommitmentProof()
		require.NoError(t, err)

		if i >= 3 {
			require.False(t, has, "entry %d", i)
			require.Nil(t, res.Commitment)
			require.Nil(t, res.Proof)

			continue
		}

		require.True(t, has, "entry %d", i)
		require.Equal(t, want, p)
	}

	require.Equal(t, calls+2, proofCalls.Load(), "one proof computed, cached for the batch (plus the reference)")

	// A refetch: round 0 alone of a stored duty is a duplicate, a 200 with the proof.
	results, err = c.SubmitShares(ctx, entry(slot, r))
	require.NoError(t, err)
	require.Len(t, results, 1)
	p, has, err := results[0].CommitmentProof()
	require.NoError(t, err)
	require.True(t, has)
	require.Equal(t, want, p)

	// Past the duty's cutoff: LATE, and still the proof.
	c.conf.Deadline = func(core.Duty) time.Time { return time.Now().Add(-time.Hour) }
	_, err = c.SubmitShares(ctx, entry(slot, r))
	require.ErrorAs(t, err, &rerr)
	require.Contains(t, rerr.Failures[0].Message, codeLate)
	_, has, err = rerr.Data.([]SharesResult)[0].CommitmentProof()
	require.NoError(t, err)
	require.True(t, has)

	// A leaf the key does not cover: no proof.
	far := uint64(101 * 16)
	c = newTestComponent(t, 0, far)
	_, err = c.SubmitShares(ctx, entry(far+1, r, r, r))
	require.ErrorAs(t, err, &rerr)
	require.Contains(t, rerr.Failures[0].Message, codeLeafRange)
	require.Nil(t, rerr.Data.([]SharesResult)[0].Proof)

	// A whole-request error has no results.
	_, err = c.SubmitShares(ctx, []byte("{"))
	require.ErrorAs(t, err, &rerr)
	require.Nil(t, rerr.Data)
}

// TestProofCacheBound: the proofs by (key, leaf) are bounded by maxProofs, oldest evicted first.
func TestProofCacheBound(t *testing.T) {
	c := newTestComponent(t, 0, 0)
	pubkey := testPubkey

	for i := range maxProofs + 3 {
		c.proofMu.Lock()
		lk := leafKey{pubkey: pubkey, leaf: uint32(1_000_000 + i)}
		if len(c.proofOrder) >= maxProofs {
			delete(c.proofs, c.proofOrder[0])
			c.proofOrder = c.proofOrder[1:]
		}
		c.proofs[lk] = CommitmentProof{}
		c.proofOrder = append(c.proofOrder, lk)
		c.proofMu.Unlock()
	}

	r := make([]byte, 3*ShareSize)
	_, err := c.SubmitShares(t.Context(), entry(20, r, r, r))
	require.NoError(t, err)
	require.Len(t, c.proofs, maxProofs)
	require.Len(t, c.proofOrder, maxProofs)
	_, ok := c.proofs[leafKey{pubkey: pubkey, leaf: dvlayout.AttestationBase + 1}]
	require.True(t, ok)
}

func failureIndices(fs []Failure) []int {
	var resp []int
	for _, f := range fs {
		resp = append(resp, f.Index)
	}

	return resp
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
	r0, r1, r2 := make([]byte, 3*ShareSize), make([]byte, 3*ShareSize), make([]byte, 3*ShareSize)
	r0[0], r1[0], r2[0] = 0, 1, 2

	require.Error(t, submitErr(c, ctx, entry(slot, r0, r1)))
	require.NoError(t, submitErr(c, ctx, entry(slot, r0, r1, r2)))
	require.NoError(t, submitErr(c, ctx, entry(slot, r0))) // A duplicate round 0.

	for round, want := range map[int64][]byte{0: nil, 1: r1, 2: r2, 3: nil} {
		resp, err := c.CommitShares(ctx, core.NewAttesterDuty(slot), round, testValue(t, slot, testPubkey))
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

			r := make([]byte, 3*ShareSize)
			require.NoError(t, submitErr(c, t.Context(), entry(tc.slot, r, r, r)))

			resp, err := c.CommitShares(t.Context(), core.NewAttesterDuty(tc.slot), 1, testValue(t, tc.slot, testPubkey))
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

// TestBootFenceEpoch: the first target after a fenced start is C + 3 at K = 1 (F = C + K + 1, F < target).
func TestBootFenceEpoch(t *testing.T) {
	require.Equal(t, uint64(1), uint64(LookaheadK))
	require.Equal(t, uint64(3), BootFenceEpoch(0))
	require.Equal(t, uint64(103), BootFenceEpoch(100))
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

	_, hasMark, exists, err := readFence(conf.FencePath)
	require.NoError(t, err)
	require.True(t, exists, "provisioned")
	require.False(t, hasMark, "no mark before a vote")

	require.NoError(t, first.Participating(ctx, core.NewAttesterDuty(20)))
	require.NoError(t, first.Participating(ctx, core.NewAttesterDuty(18)), "a lower slot keeps the mark")
	require.NoError(t, first.Participating(ctx, core.Duty{Slot: 50, Type: core.DutyProposer}), "BLS duties are not recorded")

	mark, ok, _, err := readFence(conf.FencePath)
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
	r := make([]byte, 3*ShareSize)
	require.NoError(t, submitErr(second, ctx, entry(20, r, r, r)))

	shares, err := second.CommitShares(ctx, core.NewAttesterDuty(20), 1, testValue(t, 20, testPubkey))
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

	// A missing file is not a first start: a resume refuses it, and no mode refuses too.
	_, err = New(conf)
	require.ErrorContains(t, err, "fence missing")

	bad = conf
	bad.FenceMode = 0
	_, err = New(bad)
	require.ErrorContains(t, err, "explicit mode")

	prov := conf
	prov.FenceMode = FenceProvision
	c, err := New(prov)
	require.NoError(t, err)

	_, err = New(prov)
	require.ErrorContains(t, err, "provision is for the first start only")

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
	value := testValue(t, slot, testPubkey)

	var nodes []*Component
	for i := range testN {
		c := newTestComponent(t, i, 0)
		require.NoError(t, submitErr(c, ctx, entry(slot, shares[i], make([]byte, 3*ShareSize), make([]byte, 3*ShareSize))))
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
	nodes[1].Decided(ctx, duty, hash, value, 5, nil)
	nodes[2].Decided(ctx, duty, hash, value, 5, nil)
	nodes[3].Decided(ctx, duty, [32]byte{2}, value, 5, nil)

	resp := nodes[1].HandleRound0(ctx, 0, req)
	require.True(t, resp.GetDecided())
	require.Len(t, resp.GetShares(), 1)
	require.Equal(t, shares[1], resp.GetShares()[0].GetShares())
	require.False(t, nodes[3].HandleRound0(ctx, 0, req).GetDecided(), "another value")

	other := &pbv1.QBFTPQRound0Request{Duty: req.GetDuty(), ValueHash: []byte{3}, Pubkeys: req.GetPubkeys()}
	require.False(t, nodes[1].HandleRound0(ctx, 0, other).GetDecided(), "another value requested")

	// Node 0 decides (round 5 > K: no COMMIT shares) and forms rho from its own round 0 and nodes 1 and 2.
	nodes[0].Decided(ctx, duty, hash, value, 5, nil)

	sels, err := nodes[0].Selections(ctx, slot)
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.NotNil(t, sels[0].Rho)
	require.Equal(t, rho, *sels[0].Rho)
	require.True(t, sels[0].Round0)
	require.Equal(t, uint16(0b0111), sels[0].Decided)
	require.Equal(t, uint16(0b0111), sels[0].Quorums[0])

	// After the decision, a round >= 1 post is late for a DV with rho.
	err = submitErr(nodes[0], ctx, entry(slot, shares[0], make([]byte, 3*ShareSize), make([]byte, 3*ShareSize)))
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

// TestDecidedMembership covers two different duty views: node 0 prepares a value with entries for two DVs, the others
// a value with the first only, and the cluster decides the latter. Randomness leaves a node only for a DV whose entry
// is in the value: round-1 shares on a COMMIT for the prepared value's entries, round 0 and the selections for the
// decided value's entries that the node validated itself. The DV missing from the decided value gets nothing released.
func TestDecidedMembership(t *testing.T) {
	ctx := t.Context()
	slot := uint64(20)
	duty := core.NewAttesterDuty(slot)
	hash := [32]byte{1}
	shares := testShares([ShareSize]byte{9})
	r1 := make([]byte, 3*ShareSize)

	both := testValue(t, slot, testPubkey, testOther)
	onlyFirst := testValue(t, slot, testPubkey)

	var nodes []*Component

	for i := range testN {
		c := newTestComponentKeys(t, i, 0, testPubkey, testOther)
		require.NoError(t, submitErr(c, ctx, entryFor(testVal, slot, shares[i], r1, r1)))
		require.NoError(t, submitErr(c, ctx, entryFor(testVal+1, slot, shares[i], r1, r1)))
		nodes = append(nodes, c)
	}

	pubkeys := func(entries []*pbv1.QBFTPQRound1) []core.PubKey {
		var resp []core.PubKey
		for _, e := range entries {
			resp = append(resp, core.PubKey(e.GetPubkey()))
		}

		return resp
	}

	// COMMIT shares follow the prepared value of each view.
	resp, err := nodes[0].CommitShares(ctx, duty, 1, both)
	require.NoError(t, err)
	require.ElementsMatch(t, []core.PubKey{testPubkey, testOther}, pubkeys(resp))

	resp, err = nodes[1].CommitShares(ctx, duty, 1, onlyFirst)
	require.NoError(t, err)
	require.Equal(t, []core.PubKey{testPubkey}, pubkeys(resp))

	// An entry that does not validate (another validator index for the DV) releases nothing for it.
	bad := testValue(t, slot, testPubkey, testOther).(*pbv1.UnsignedDataSet)
	bad.Set[string(testOther)] = onlyFirst.(*pbv1.UnsignedDataSet).GetSet()[string(testPubkey)]

	resp, err = nodes[0].CommitShares(ctx, duty, 1, bad)
	require.NoError(t, err)
	require.Equal(t, []core.PubKey{testPubkey}, pubkeys(resp))

	// Not an unsigned data set: nothing.
	resp, err = nodes[0].CommitShares(ctx, duty, 1, &pbv1.Duty{})
	require.NoError(t, err)
	require.Empty(t, resp)

	for i, c := range nodes {
		c.RegisterRound0(func(ctx context.Context, peer int, req *pbv1.QBFTPQRound0Request) (*pbv1.QBFTPQRound0Response, error) {
			return nodes[peer].HandleRound0(ctx, i, req), nil
		})
	}

	// The decided value is the one without the second DV; a round above K, so rho comes from round 0. Node 0's COMMIT
	// view even carries shares of the second DV: they are ignored.
	for i := 1; i < testN; i++ {
		nodes[i].Decided(ctx, duty, hash, onlyFirst, 5, nil)
	}

	nodes[0].Decided(ctx, duty, hash, onlyFirst, 5, map[int64][]*pbv1.QBFTPQRound1{
		0: {{Pubkey: []byte(testOther), Shares: shares[0]}},
	})

	// The round-0 responder answers only for the DV of its own validated decision.
	req := &pbv1.QBFTPQRound0Request{Duty: core.DutyToProto(duty), ValueHash: hash[:], Pubkeys: [][]byte{[]byte(testPubkey), []byte(testOther)}}
	answer := nodes[1].HandleRound0(ctx, 0, req)
	require.True(t, answer.GetDecided())
	require.Equal(t, []core.PubKey{testPubkey}, pubkeys(answer.GetShares()))

	// The selection gate serves the first DV only.
	sels, err := nodes[0].Selections(ctx, slot)
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.Equal(t, testPubkey, sels[0].PubKey)
	require.NotNil(t, sels[0].Rho)

	// A just-in-time post for the missing DV does not open a selection.
	err = submitErr(nodes[0], ctx, entryFor(testVal+1, slot, shares[0]))
	require.ErrorContains(t, err, "some entries failed")

	nodes[0].mu.Lock()
	_, ok := nodes[0].slots[slot].selections[testOther]
	nodes[0].mu.Unlock()
	require.False(t, ok)

	// A partial for the missing DV is refused.
	code, _ := nodes[0].submitAttestation(ctx, submittedAttestation{
		AttesterIndex: strconv.Itoa(testVal + 1),
		Data:          &eth2p0.AttestationData{Slot: eth2p0.Slot(slot), Source: &eth2p0.Checkpoint{}, Target: &eth2p0.Checkpoint{}},
		Signature:     "0x" + hex.EncodeToString(testPartial(t, 0)),
	})
	require.Equal(t, codeNoSelection, code)
}

// testPartial returns an encoded partial of an operator for the test leaf of slot 20.
func testPartial(t *testing.T, op int) []byte {
	t.Helper()

	quorum := uint16(0b0111)
	if op == 3 {
		quorum = 0b1110
	}

	b, err := EncodePartial(Partial{Operator: op, Leaf: dvlayout.AttestationBase + 1, Chains: 1, Blocks: []QuorumBlock{{Quorum: quorum, Shares: make([]byte, ShareSize)}}})
	require.NoError(t, err)

	return b
}

// TestRound0SilentPeer covers a silent and a slow round-0 peer: the node forms rho from its own round-0 shares and the
// two prompt peers', without waiting for the third, and cancels its request. The cutoff is an hour away and nothing
// else bounds the request. The prompt peers answer only once the late peer has been asked: the node asks each peer
// from its own goroutine and asks none once rho is formed, so without that the late peer may never be asked.
func TestRound0SilentPeer(t *testing.T) {
	for _, silent := range []bool{true, false} {
		t.Run(map[bool]string{true: "silent", false: "slow"}[silent], func(t *testing.T) {
			testRound0SilentPeer(t, silent)
		})
	}
}

func testRound0SilentPeer(t *testing.T, silent bool) {
	t.Helper()

	ctx := t.Context()
	slot := uint64(20)
	duty := core.NewAttesterDuty(slot)
	hash := [32]byte{1}
	value := testValue(t, slot, testPubkey)
	shares := testShares([ShareSize]byte{9})

	var nodes []*Component

	for i := range testN {
		c := newTestComponent(t, i, 0)
		require.NoError(t, submitErr(c, ctx, entry(slot, shares[i], make([]byte, 3*ShareSize), make([]byte, 3*ShareSize))))
		nodes = append(nodes, c)
	}

	const late = 3

	var (
		cancelled = make(chan struct{})
		asked     = make(chan struct{})
		askedOnce sync.Once
	)

	nodes[0].RegisterRound0(func(ctx context.Context, peer int, req *pbv1.QBFTPQRound0Request) (*pbv1.QBFTPQRound0Response, error) {
		if peer != late {
			select {
			case <-asked:
			case <-ctx.Done():
				return nil, ctx.Err()
			}

			return nodes[peer].HandleRound0(ctx, 0, req), nil
		}

		askedOnce.Do(func() { close(asked) })

		if silent {
			<-ctx.Done()
			close(cancelled)

			return nil, ctx.Err()
		}

		// Slow: it answers after the per-request timeout of the p2p protocol (2 s), unless cancelled.
		select {
		case <-ctx.Done():
			close(cancelled)
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
		}

		return nodes[peer].HandleRound0(ctx, 0, req), nil
	})

	for i := 1; i < testN; i++ {
		nodes[i].Decided(ctx, duty, hash, value, 5, nil)
	}

	t0 := time.Now()

	nodes[0].Decided(ctx, duty, hash, value, 5, nil)

	sels, err := nodes[0].Selections(ctx, slot)
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.NotNil(t, sels[0].Rho)
	require.Equal(t, uint16(0b0111), sels[0].Decided, "from node 0 and the prompt peers 1 and 2")
	require.Less(t, time.Since(t0), 500*time.Millisecond)

	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("the silent peer's request was not cancelled")
	}
}

// testClock is a settable wall clock.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *testClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = now
}

// TestDutyCutoff covers the absolute duty limits: at the cutoff (deadline - SignBudget) share posts are refused,
// COMMITs carry no shares, round 0 is neither served nor fetched, and a decision expires without a selection; a
// selection without rho is no longer listed. At the deadline partials are refused, and a signature combined late is
// not published.
func TestDutyCutoff(t *testing.T) {
	ctx := t.Context()
	slot := uint64(20)
	duty := core.NewAttesterDuty(slot)
	hash := [32]byte{1}
	value := testValue(t, slot, testPubkey)
	shares := testShares([ShareSize]byte{9})
	deadline := time.Unix(1_000_000, 0)
	cutoff := deadline.Add(-SignBudget)

	newNode := func(idx int, clock *testClock) *Component {
		conf := newTestComponent(t, idx, 0).conf
		conf.Now = clock.Now
		conf.Deadline = func(core.Duty) time.Time { return deadline }

		c, err := New(conf)
		require.NoError(t, err)

		return c
	}

	t.Run("stale requests at the cutoff", func(t *testing.T) {
		clock := &testClock{now: cutoff.Add(-time.Millisecond)}
		c := newNode(0, clock)
		peer := newNode(1, clock)

		require.NoError(t, submitErr(c, ctx, entry(slot, shares[0], make([]byte, 3*ShareSize), make([]byte, 3*ShareSize))))
		require.NoError(t, submitErr(peer, ctx, entry(slot, shares[1], make([]byte, 3*ShareSize), make([]byte, 3*ShareSize))))

		resp, err := c.CommitShares(ctx, duty, 1, value)
		require.NoError(t, err)
		require.Len(t, resp, 1, "before the cutoff")

		peer.Decided(ctx, duty, hash, value, 5, nil)

		req := &pbv1.QBFTPQRound0Request{Duty: core.DutyToProto(duty), ValueHash: hash[:], Pubkeys: [][]byte{[]byte(testPubkey)}}
		require.True(t, peer.HandleRound0(ctx, 0, req).GetDecided(), "before the cutoff")

		clock.Set(cutoff)

		err = submitErr(c, ctx, entry(slot+1, shares[0], make([]byte, 3*ShareSize), make([]byte, 3*ShareSize)))
		require.ErrorContains(t, err, "some entries failed")

		var rerr RequestError
		require.ErrorAs(t, err, &rerr)
		require.Contains(t, rerr.Failures[0].Message, codeLate)

		resp, err = c.CommitShares(ctx, duty, 1, value)
		require.NoError(t, err)
		require.Empty(t, resp)

		require.False(t, peer.HandleRound0(ctx, 0, req).GetDecided())

		// A decision at the cutoff expires: no selection, no round-0 service.
		c.Decided(ctx, duty, hash, value, 1, nil)

		sels, err := c.Selections(ctx, slot)
		require.NoError(t, err)
		require.Empty(t, sels)
		require.False(t, c.HandleRound0(ctx, 1, req).GetDecided())
	})

	t.Run("no rho at the cutoff", func(t *testing.T) {
		clock := &testClock{now: cutoff.Add(-time.Second)}
		c := newNode(0, clock)
		require.NoError(t, submitErr(c, ctx, entry(slot, shares[0], make([]byte, 3*ShareSize), make([]byte, 3*ShareSize))))

		// No peer answers: rho stays missing.
		c.Decided(ctx, duty, hash, value, 5, nil)

		c.mu.Lock()
		_, ok := c.slots[slot].selections[testPubkey]
		c.mu.Unlock()
		require.True(t, ok)

		clock.Set(cutoff)

		sels, err := c.Selections(ctx, slot)
		require.NoError(t, err)
		require.Empty(t, sels, "a selection without rho is not listed past the cutoff")
	})

	t.Run("partials and publication at the deadline", func(t *testing.T) {
		for _, late := range []bool{false, true} {
			clock := &testClock{now: cutoff.Add(-time.Second)}
			c := newNode(0, clock)

			var published []Signed

			c.Subscribe(func(_ context.Context, s Signed) { published = append(published, s) })

			// rho from the decided COMMITs of operators 0, 1 and 2.
			commits := make(map[int64][]*pbv1.QBFTPQRound1)
			for op := range 3 {
				blob := shares[op]
				commits[int64(op)] = []*pbv1.QBFTPQRound1{{Pubkey: []byte(testPubkey), Shares: blob}}
			}

			c.Decided(ctx, duty, hash, value, 1, commits)

			sels, err := c.Selections(ctx, slot)
			require.NoError(t, err)
			require.Len(t, sels, 1)
			require.NotNil(t, sels[0].Rho)

			// Past the cutoff, before the deadline: a selection with rho is still listed, and partials are accepted.
			clock.Set(cutoff)

			sels, err = c.Selections(ctx, slot)
			require.NoError(t, err)
			require.Len(t, sels, 1)

			for op := 1; op < 3; op++ {
				require.NoError(t, c.HandlePeerPartials(ctx, duty, core.ParSignedDataSet{testPubkey: {
					SignedData: core.PQPartial{Partial: testPartial(t, op)},
					ShareIdx:   op + 1,
				}}))
			}

			if late {
				clock.Set(deadline)

				code, _ := c.submitAttestation(ctx, submittedAttestation{
					AttesterIndex: strconv.Itoa(testVal),
					Data:          &eth2p0.AttestationData{Slot: eth2p0.Slot(slot), Source: &eth2p0.Checkpoint{}, Target: &eth2p0.Checkpoint{}},
					Signature:     "0x" + hex.EncodeToString(testPartial(t, 0)),
				})
				require.Equal(t, codeLate, code)

				require.ErrorContains(t, c.HandlePeerPartials(ctx, duty, core.ParSignedDataSet{testPubkey: {
					SignedData: core.PQPartial{Partial: testPartial(t, 3)},
					ShareIdx:   4,
				}}), "past the duty's deadline")

				// The third partial arrives in time, but the combine ends past the deadline: not published.
				c.mu.Lock()
				_, err := c.mergePartialUnsafe(c.slots[slot], testPubkey, Partial{Operator: 0, Leaf: dvlayout.AttestationBase + 1, Chains: 1, Blocks: []QuorumBlock{{Quorum: 0b0111, Shares: make([]byte, ShareSize)}}})
				c.mu.Unlock()
				require.NoError(t, err)

				c.tryCombine(ctx, duty, testPubkey)
				require.Empty(t, published)

				continue
			}

			code, msg := c.submitAttestation(ctx, submittedAttestation{
				AttesterIndex: strconv.Itoa(testVal),
				Data:          &eth2p0.AttestationData{Slot: eth2p0.Slot(slot), Source: &eth2p0.Checkpoint{}, Target: &eth2p0.Checkpoint{}},
				Signature:     "0x" + hex.EncodeToString(testPartial(t, 0)),
			})
			require.Empty(t, code, msg)
			require.Len(t, published, 1)
		}
	})
}

// TestWireSizes pins the bytes of an Eth-DV-Selections header entry and of a distributed_validator_selections request
// entry at 3-of-4 (a 7-digit validator index, an attestation leaf of 8 digits, 20-byte rho and shares, three quorums
// of the operator, K = 3), and the validators whose selections fit a header of 4 and 8 KiB.
func TestWireSizes(t *testing.T) {
	rho := "0x" + strings.Repeat("ab", ShareSize)
	sel := selectionJSON{
		ValidatorIndex: "1234567",
		Leaf:           strconv.FormatUint(uint64(dvlayout.AttestationBase+246_543), 10),
		Rho:            &rho,
		Quorums:        []string{"7", "11", "13"},
	}

	b, err := json.Marshal(sel)
	require.NoError(t, err)
	require.Len(t, b, 130)

	// A header of n entries is n × 130 bytes, n - 1 commas and the brackets.
	fit := func(limit int) int { return (limit - 1) / (len(b) + 1) }
	require.Equal(t, 31, fit(4096))
	require.Equal(t, 62, fit(8192))

	quorums := len(Quorums(testN, testT, 0))
	shares := make([]string, DefaultAttesterRounds+1)
	for r := range shares {
		shares[r] = "0x" + strings.Repeat("00", ShareSize*quorums)
	}

	require.Equal(t, 240, ShareSize*quorums*(DefaultAttesterRounds+1))

	b, err = json.Marshal(SharesEntry{
		ValidatorIndex:   "1234567",
		Duty:             dutyAttestationJS,
		Slot:             "12345678",
		LeafIndex:        sel.Leaf,
		RandomnessShares: shares,
	})
	require.NoError(t, err)
	require.Len(t, b, 614)
	require.Less(t, 8192*(len(b)+1), 16<<20, "the body limit of core/validatorapi")
}

// TestRound0LocalShareAfterDecision covers the first local round-0 share of a DV arriving after a decision that had no
// local or COMMIT shares for it: the slot had resolved with no selection, and the just-in-time post must open a fresh
// wait, so the fetch asks the peers and a refetch of the selections waits for rho. The control posts before the
// decision.
func TestRound0LocalShareAfterDecision(t *testing.T) {
	for _, after := range []bool{true, false} {
		t.Run(map[bool]string{true: "after decision", false: "before decision"}[after], func(t *testing.T) {
			ctx, slot := t.Context(), uint64(20)
			c := newTestComponent(t, 0, 0)
			shares := testShares([ShareSize]byte{9})

			c.RegisterRound0(func(ctx context.Context, peer int, _ *pbv1.QBFTPQRound0Request) (*pbv1.QBFTPQRound0Response, error) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(5 * time.Millisecond):
					return &pbv1.QBFTPQRound0Response{Decided: true, Shares: []*pbv1.QBFTPQRound1{{Pubkey: []byte(testPubkey), Shares: shares[peer]}}}, nil
				}
			})

			decide := func() {
				c.Decided(ctx, core.NewAttesterDuty(slot), [32]byte{1}, testValue(t, slot, testPubkey), 5, nil)
			}

			if after {
				decide()

				sels, err := c.Selections(ctx, slot)
				require.NoError(t, err)
				require.Empty(t, sels, "no shares anywhere: no selection")
			}

			// The just-in-time round 0 gets the leaf's proof in its result, before or after the decision.
			results, err := c.SubmitShares(ctx, entry(slot, shares[0]))
			require.NoError(t, err)
			require.Len(t, results, 1)
			_, hasProof, err := results[0].CommitmentProof()
			require.NoError(t, err)
			require.True(t, hasProof)

			if !after {
				decide()
			}

			sels, err := c.Selections(ctx, slot)
			require.NoError(t, err)
			require.Len(t, sels, 1)
			require.NotNil(t, sels[0].Rho, "the late round-0 shares resolve")
			require.Equal(t, [ShareSize]byte{9}, *sels[0].Rho)
		})
	}
}

// TestCombineWhenRhoArrives covers a quorum of partials that is complete before rho: the decision-time combine sees
// every partial and returns without rho, so the round-0 rho must trigger the combine itself.
func TestCombineWhenRhoArrives(t *testing.T) {
	ctx, slot := t.Context(), uint64(20)
	duty := core.NewAttesterDuty(slot)
	c := newTestComponent(t, 0, 0)
	shares := testShares([ShareSize]byte{9})

	release := make(chan struct{})

	c.RegisterRound0(func(ctx context.Context, peer int, _ *pbv1.QBFTPQRound0Request) (*pbv1.QBFTPQRound0Response, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
			return &pbv1.QBFTPQRound0Response{Decided: true, Shares: []*pbv1.QBFTPQRound1{{Pubkey: []byte(testPubkey), Shares: shares[peer]}}}, nil
		}
	})

	signed := make(chan Signed, 1)
	c.Subscribe(func(_ context.Context, s Signed) { signed <- s })

	require.NoError(t, submitErr(c, ctx, entry(slot, shares[0])))
	c.Decided(ctx, duty, [32]byte{1}, testValue(t, slot, testPubkey), 5, nil)

	// Three peers' partials of quorum {1, 2, 3} before rho.
	for op := 1; op <= 3; op++ {
		p, err := EncodePartial(Partial{Operator: op, Leaf: dvlayout.AttestationBase + 1, Chains: 1, Blocks: []QuorumBlock{{Quorum: 0b1110, Shares: make([]byte, ShareSize)}}})
		require.NoError(t, err)

		set := core.ParSignedDataSet{testPubkey: core.ParSignedData{SignedData: core.PQPartial{Root: [32]byte{}, Partial: p}, ShareIdx: op + 1}}
		require.NoError(t, c.HandlePeerPartials(ctx, duty, set))
	}

	select {
	case <-signed:
		require.Fail(t, "signed without rho")
	default:
	}

	close(release)

	select {
	case s := <-signed:
		require.Equal(t, uint16(0b1110), s.Quorum)
	case <-time.After(5 * time.Second):
		require.Fail(t, "no combine once rho formed")
	}
}

// TestSupplementaryDeadline covers recovery from first partials that complete no quorum (operator 0 withholds, and
// operators 1, 2 and 3 first send two blocks with operator 0 each) against the duty's one absolute deadline: the
// supplementary blocks of the all-honest quorum combine just before it, and are refused at it, with nothing
// published.
func TestSupplementaryDeadline(t *testing.T) {
	ctx := t.Context()
	slot := uint64(20)
	duty := core.NewAttesterDuty(slot)
	deadline := time.Unix(1_000_000, 0)
	shares := testShares([ShareSize]byte{9})
	honest := uint16(0b1110)

	partial := func(op int, quorums ...uint16) core.ParSignedDataSet {
		p := Partial{Operator: op, Leaf: dvlayout.AttestationBase + 1, Chains: 1}
		for _, q := range quorums {
			p.Blocks = append(p.Blocks, QuorumBlock{Quorum: q, Shares: make([]byte, ShareSize)})
		}

		b, err := EncodePartial(p)
		require.NoError(t, err)

		return core.ParSignedDataSet{testPubkey: {SignedData: core.PQPartial{Partial: b}, ShareIdx: op + 1}}
	}

	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{false: "before the deadline", true: "at the deadline"}[late], func(t *testing.T) {
			clock := &testClock{now: deadline.Add(-SignBudget - time.Second)}

			conf := newTestComponent(t, 0, 0).conf
			conf.Now = clock.Now
			conf.Deadline = func(core.Duty) time.Time { return deadline }

			c, err := New(conf)
			require.NoError(t, err)

			var published []Signed

			c.Subscribe(func(_ context.Context, s Signed) { published = append(published, s) })

			commits := make(map[int64][]*pbv1.QBFTPQRound1)
			for op := range 3 {
				commits[int64(op)] = []*pbv1.QBFTPQRound1{{Pubkey: []byte(testPubkey), Shares: shares[op]}}
			}

			c.Decided(ctx, duty, [32]byte{1}, testValue(t, slot, testPubkey), 1, commits)

			// The first partials: each operator's two quorums with operator 0.
			for op := 1; op <= 3; op++ {
				var first []uint16

				for _, q := range Quorums(testN, testT, op) {
					if q != honest {
						first = append(first, q)
					}
				}

				require.NoError(t, c.HandlePeerPartials(ctx, duty, partial(op, first...)))
			}

			require.Empty(t, published, "no quorum completes from the first partials")

			if late {
				clock.Set(deadline)
			} else {
				clock.Set(deadline.Add(-time.Millisecond))
			}

			for op := 1; op <= 3; op++ {
				err := c.HandlePeerPartials(ctx, duty, partial(op, honest))
				if late {
					require.ErrorContains(t, err, "past the duty's deadline")
				} else {
					require.NoError(t, err)
				}
			}

			if late {
				require.Empty(t, published)
				return
			}

			require.Len(t, published, 1)
			require.Equal(t, honest, published[0].Quorum)
		})
	}
}

// TestParticipationFenceRecover: after a wipe or a rollback of the data directory, FenceRecover sets the earliest
// participation time: the mark becomes at least the last slot of the current epoch C + 2, durably, and the node
// observes every PQ instance up to it, whatever the older mark said. It first takes part in C + 3, as the signer's
// boot fence.
func TestParticipationFenceRecover(t *testing.T) {
	conf := newTestComponent(t, 0, 0).conf
	conf.CurrentSlot = func() uint64 { return 100 }

	current := 100 / conf.SlotsPerEpoch
	earliest := (current+3)*conf.SlotsPerEpoch - 1
	require.Equal(t, uint64(143), earliest, "epoch 6 at 16 slots: observe through epoch 8, take part from epoch 9")
	require.Equal(t, earliest, recoverMark(100, conf.SlotsPerEpoch))
	require.Equal(t, earliest, recoverMark(current*conf.SlotsPerEpoch, conf.SlotsPerEpoch), "first slot of the epoch")
	require.Equal(t, earliest, recoverMark((current+1)*conf.SlotsPerEpoch-1, conf.SlotsPerEpoch), "last slot of the epoch")

	// A wiped directory: the file is gone.
	require.NoError(t, os.Remove(conf.FencePath))

	conf.FenceMode = FenceRecover
	c, err := New(conf)
	require.NoError(t, err)
	require.True(t, c.Observer(core.NewAttesterDuty(earliest)))
	require.False(t, c.Observer(core.NewAttesterDuty(earliest+1)))

	mark, ok, _, err := readFence(conf.FencePath)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, earliest, mark)

	// A rolled-back file with an older mark is raised too; a later mark is kept.
	require.NoError(t, writeFence(conf.FencePath, 5))
	c, err = New(conf)
	require.NoError(t, err)
	require.True(t, c.Observer(core.NewAttesterDuty(earliest)))

	require.NoError(t, writeFence(conf.FencePath, earliest+50))
	c, err = New(conf)
	require.NoError(t, err)
	require.True(t, c.Observer(core.NewAttesterDuty(earliest+50)))

	// Recovery needs the clock.
	conf.CurrentSlot = nil
	conf.EarliestStart = func(core.Duty) time.Time { return time.Now() }
	_, err = New(conf)
	require.ErrorContains(t, err, "needs the current slot")
}

// submitErr submits a selections body and returns only its error.
func submitErr(c *Component, ctx context.Context, body []byte) error {
	_, err := c.SubmitShares(ctx, body)

	return err
}
