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
	promtest "github.com/prometheus/client_golang/prometheus/testutil"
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
	indices := make(map[core.PubKey]eth2p0.ValidatorIndex)

	for _, pubkey := range pubkeys {
		keys[pubkey] = ValidatorKey{Key: xorKey{rho: [ShareSize]byte{9}}}
		indices[pubkey] = testIndices[pubkey]
	}

	layout, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, 0)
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
		Indices:       indices,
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
// is the agreed leaf and in the key's ranges: a stored, a duplicate, a malformed, a late and a refetched (the same
// entry again) entry all get it, in a 200 or a 400 body; a wrong leaf, an unknown validator and a leaf out of range get null.
// Proofs are cached by (key, leaf).
func TestSharesResults(t *testing.T) {
	c := newTestComponent(t, 0, 0)
	ctx := t.Context()
	r := make([]byte, 3*ShareSize)
	slot := uint64(20)
	leaf := dvlayout.AttestationBase + uint32(slot/16)

	var batch []SharesEntry
	for _, b := range [][]byte{
		entry(slot, r, r),
		entry(slot, r, r), // A duplicate.
		entry(slot, r),    // Bad shares, at the agreed leaf.
		entryFor(testVal+5, slot, r, r),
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

	// A refetch: the same entry again is a duplicate, a 200 with the proof.
	results, err = c.SubmitShares(ctx, entry(slot, r, r))
	require.NoError(t, err)
	require.Len(t, results, 1)
	p, has, err := results[0].CommitmentProof()
	require.NoError(t, err)
	require.True(t, has)
	require.Equal(t, want, p)

	// Past the duty's cutoff: LATE, and still the proof.
	c.conf.Deadline = func(core.Duty) time.Time { return time.Now().Add(-time.Hour) }
	_, err = c.SubmitShares(ctx, entry(slot, r, r))
	require.ErrorAs(t, err, &rerr)
	require.Contains(t, rerr.Failures[0].Message, codeLate)
	_, has, err = rerr.Data.([]SharesResult)[0].CommitmentProof()
	require.NoError(t, err)
	require.True(t, has)

	// A leaf the key does not cover (the key has expired): no proof, and the exhaustion is counted once per epoch per
	// key, however many entries name it.
	far := uint64(101 * 16)
	c = newTestComponent(t, 0, far)
	before := promtest.ToFloat64(keyExhausted)
	_, err = c.SubmitShares(ctx, entry(far+1, r, r))
	require.ErrorAs(t, err, &rerr)
	require.Contains(t, rerr.Failures[0].Message, codeLeafRange)
	require.Nil(t, rerr.Data.([]SharesResult)[0].Proof)

	_, err = c.SubmitShares(ctx, entry(far+1, r, r))
	require.ErrorAs(t, err, &rerr)
	require.InDelta(t, before+1, promtest.ToFloat64(keyExhausted), 0)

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
	_, err := c.SubmitShares(t.Context(), entry(20, r, r))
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

// TestShareRounds checks the share layout: the entry holds QBFT rounds 1..K, round r at index r-1, each attached only
// to a COMMIT of its round; no round 0 and nothing above K is attached; another length is refused.
func TestShareRounds(t *testing.T) {
	c := newTestComponent(t, 0, 0)
	ctx := t.Context()
	slot := uint64(20)
	r1, r2 := make([]byte, 3*ShareSize), make([]byte, 3*ShareSize)
	r1[0], r2[0] = 1, 2

	require.Error(t, submitErr(c, ctx, entry(slot, r1)))
	require.Error(t, submitErr(c, ctx, entry(slot, r1, r2, r2)))
	require.NoError(t, submitErr(c, ctx, entry(slot, r1, r2)))
	require.NoError(t, submitErr(c, ctx, entry(slot, r1, r2))) // A duplicate.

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

			err := submitErr(c, t.Context(), entry(tc.slot, r, r))
			if tc.fenced {
				require.ErrorContains(t, err, codeLate)
			} else {
				require.NoError(t, err)
			}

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

	// Shares of a fenced slot are refused as LATE, never attached to a COMMIT.
	r := make([]byte, 3*ShareSize)
	require.ErrorContains(t, submitErr(second, ctx, entry(20, r, r)), codeLate)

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

	// A missing file is not a first start: an explicit resume refuses it.
	_, err = New(conf)
	require.ErrorContains(t, err, "fence missing")

	// The default mode recovers from a missing or an unreadable file, never a first start: the mark rises to the
	// last slot before C + 3, durably.
	auto := conf
	auto.FenceMode = FenceAuto

	for _, content := range []string{"", "{"} {
		if content == "" {
			require.NoError(t, os.RemoveAll(auto.FencePath))
		} else {
			require.NoError(t, os.WriteFile(auto.FencePath, []byte(content), 0o600))
		}

		ac, err := New(auto)
		require.NoError(t, err, "content %q", content)

		want := recoverMark(auto.CurrentSlot(), auto.SlotsPerEpoch)
		mark, ok, exists, err := readFence(auto.FencePath)
		require.NoError(t, err)
		require.True(t, ok && exists)
		require.Equal(t, want, mark)
		require.True(t, ac.Observer(core.NewAttesterDuty(want)), "observes up to the recovery mark")
		ac.Close()
	}

	// A readable file resumes in the default mode.
	ac, err := New(auto)
	require.NoError(t, err)
	ac.Close()

	require.NoError(t, os.Remove(conf.FencePath))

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

// TestNoRhoMissesDuty covers a decision whose COMMITs give no complete quorum (a round above K carries no shares):
// once RhoWait passes the DV has no selection, the header lists nothing and a partial is refused, so the duty is
// missed with nothing released. A decision in a round with a quorum of COMMIT shares forms rho at once.
func TestNoRhoMissesDuty(t *testing.T) {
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
		c.conf.RhoWait = 50 * time.Millisecond
		require.NoError(t, submitErr(c, ctx, entry(slot, shares[i], make([]byte, 3*ShareSize))))
		nodes = append(nodes, c)
	}

	// Node 0 decides in round 5 > K: no COMMIT shares, no rho.
	nodes[0].Decided(ctx, duty, hash, value, 5, nil)

	sels, err := nodes[0].Selections(ctx, core.NewAttesterDuty(slot))
	require.NoError(t, err)
	require.Empty(t, sels)

	header, err := nodes[0].SelectionHeader(ctx, slot, eth2p0.AttestationData{Slot: eth2p0.Slot(slot), Source: &eth2p0.Checkpoint{}, Target: &eth2p0.Checkpoint{Epoch: 1}})
	require.NoError(t, err)
	require.Contains(t, header, `"selections":[]`)

	code, _ := nodes[0].submitAttestation(ctx, submittedAttestation{
		AttesterIndex: strconv.Itoa(testVal),
		Data:          &eth2p0.AttestationData{Slot: eth2p0.Slot(slot), Source: &eth2p0.Checkpoint{}, Target: &eth2p0.Checkpoint{Epoch: 1}},
		Signature:     "0x" + hex.EncodeToString(testPartial(t, 0)),
	})
	require.Equal(t, codeNoSelection, code)

	// Node 1 decides in round 1 with the COMMIT shares of nodes 0, 1 and 2: rho at once.
	nodes[1].Decided(ctx, duty, hash, value, 1, map[int64][]*pbv1.QBFTPQRound1{
		0: {{Pubkey: []byte(testPubkey), Shares: shares[0]}},
		1: {{Pubkey: []byte(testPubkey), Shares: shares[1]}},
		2: {{Pubkey: []byte(testPubkey), Shares: shares[2]}},
	})

	sels, err = nodes[1].Selections(ctx, core.NewAttesterDuty(slot))
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.Equal(t, rho, *sels[0].Rho)
	require.Equal(t, uint16(0b0111), sels[0].Decided)
	require.Equal(t, uint16(0b0111), sels[0].Quorums[0])
}

// TestSupplementaryPartials checks the partial store keyed by (sender, quorum) for a decided (leaf, root): a partial
// for a new quorum is supplementary, an exact repeat is idempotent, another block for a stored quorum is a conflict.
func TestSupplementaryPartials(t *testing.T) {
	c := newTestComponent(t, 0, 0)
	s := c.slot(core.NewAttesterDuty(20))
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
// is in the value: round-1 shares on a COMMIT for the prepared value's entries, and the selections for the decided
// value's entries that the node validated itself. The DV missing from the decided value gets nothing released.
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
		require.NoError(t, submitErr(c, ctx, entryFor(testVal, slot, shares[i], r1)))
		require.NoError(t, submitErr(c, ctx, entryFor(testVal+1, slot, shares[i], r1)))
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

	// The decided value is the one without the second DV, decided in round 1 by nodes 0, 1 and 2. Node 0's COMMIT
	// view even carries shares of the second DV: they are ignored.
	commits := map[int64][]*pbv1.QBFTPQRound1{
		0: {{Pubkey: []byte(testPubkey), Shares: shares[0]}, {Pubkey: []byte(testOther), Shares: shares[0]}},
		1: {{Pubkey: []byte(testPubkey), Shares: shares[1]}},
		2: {{Pubkey: []byte(testPubkey), Shares: shares[2]}},
	}

	for _, c := range nodes {
		c.Decided(ctx, duty, hash, onlyFirst, 1, commits)
	}

	// The selection gate serves the first DV only.
	sels, err := nodes[0].Selections(ctx, core.NewAttesterDuty(slot))
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.Equal(t, testPubkey, sels[0].PubKey)
	require.NotNil(t, sels[0].Rho)

	// A post for the missing DV after the decision does not open a selection.
	err = submitErr(nodes[0], ctx, entryFor(testVal+1, slot, shares[0], r1))
	require.ErrorContains(t, err, codeUnknownDuty)

	nodes[0].mu.Lock()
	_, ok := nodes[0].slots[instKey{typ: core.DutyAttester, slot: slot}].selections[testOther]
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
// COMMITs carry no shares, and a decision expires without a selection; a selection without rho is never listed. At the deadline partials are refused, and a signature combined late is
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

		require.NoError(t, submitErr(c, ctx, entry(slot, shares[0], make([]byte, 3*ShareSize))))

		resp, err := c.CommitShares(ctx, duty, 1, value)
		require.NoError(t, err)
		require.Len(t, resp, 1, "before the cutoff")

		clock.Set(cutoff)

		err = submitErr(c, ctx, entry(slot+1, shares[0], make([]byte, 3*ShareSize)))
		require.ErrorContains(t, err, "some entries failed")

		var rerr RequestError
		require.ErrorAs(t, err, &rerr)
		require.Contains(t, rerr.Failures[0].Message, codeLate)

		resp, err = c.CommitShares(ctx, duty, 1, value)
		require.NoError(t, err)
		require.Empty(t, resp)

		// A decision at the cutoff expires: no selection.
		c.Decided(ctx, duty, hash, value, 1, nil)

		sels, err := c.Selections(ctx, core.NewAttesterDuty(slot))
		require.NoError(t, err)
		require.Empty(t, sels)
	})

	t.Run("no rho at the cutoff", func(t *testing.T) {
		clock := &testClock{now: cutoff.Add(-time.Second)}
		c := newNode(0, clock)
		require.NoError(t, submitErr(c, ctx, entry(slot, shares[0], make([]byte, 3*ShareSize))))

		// No COMMIT shares: rho stays missing.
		c.Decided(ctx, duty, hash, value, 5, nil)

		c.mu.Lock()
		_, ok := c.slots[instKey{typ: core.DutyAttester, slot: slot}].selections[testPubkey]
		c.mu.Unlock()
		require.True(t, ok)

		clock.Set(cutoff)

		sels, err := c.Selections(ctx, core.NewAttesterDuty(slot))
		require.NoError(t, err)
		require.Empty(t, sels, "a selection without rho is not listed")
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

			sels, err := c.Selections(ctx, core.NewAttesterDuty(slot))
			require.NoError(t, err)
			require.Len(t, sels, 1)
			require.NotNil(t, sels[0].Rho)

			// Past the cutoff, before the deadline: a selection with rho is still listed, and partials are accepted.
			clock.Set(cutoff)

			sels, err = c.Selections(ctx, core.NewAttesterDuty(slot))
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
				_, err := c.mergePartialUnsafe(c.slots[instKey{typ: core.DutyAttester, slot: slot}], testPubkey, Partial{Operator: 0, Leaf: dvlayout.AttestationBase + 1, Chains: 1, Blocks: []QuorumBlock{{Quorum: 0b0111, Shares: make([]byte, ShareSize)}}})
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
		Rho:            rho,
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
	shares := make([]string, DefaultAttesterRounds)

	for r := range shares {
		shares[r] = "0x" + strings.Repeat("00", ShareSize*quorums)
	}

	require.Equal(t, 180, ShareSize*quorums*DefaultAttesterRounds)

	b, err = json.Marshal(SharesEntry{
		ValidatorIndex:   "1234567",
		Duty:             dutyAttestationJS,
		Slot:             "12345678",
		LeafIndex:        sel.Leaf,
		RandomnessShares: shares,
	})
	require.NoError(t, err)
	require.Len(t, b, 489)
	require.Less(t, 8192*(len(b)+1), 16<<20, "the body limit of core/validatorapi")
}

// TestSharesAfterDecision covers posts after the decision: shares are never taken then. An identical replay of a
// stored entry (a proof refetch) is a DUPLICATE with the proof; other shares, or a first post for a DV without shares,
// are LATE, still with the proof, and open no selection.
func TestSharesAfterDecision(t *testing.T) {
	ctx, slot := t.Context(), uint64(20)
	c := newTestComponentKeys(t, 0, 0, testPubkey, testOther)
	c.conf.RhoWait = 50 * time.Millisecond
	shares := testShares([ShareSize]byte{9})
	zero := make([]byte, 3*ShareSize)

	require.NoError(t, submitErr(c, ctx, entry(slot, shares[0], zero)))
	c.Decided(ctx, core.NewAttesterDuty(slot), [32]byte{1}, testValue(t, slot, testPubkey, testOther), 1, map[int64][]*pbv1.QBFTPQRound1{
		0: {{Pubkey: []byte(testPubkey), Shares: shares[0]}},
		1: {{Pubkey: []byte(testPubkey), Shares: shares[1]}},
		2: {{Pubkey: []byte(testPubkey), Shares: shares[2]}},
	})

	proofOf := func(res SharesResult) bool {
		_, has, err := res.CommitmentProof()
		require.NoError(t, err)

		return has
	}

	// The identical replay: a DUPLICATE, a 200 with the proof.
	results, err := c.SubmitShares(ctx, entry(slot, shares[0], zero))
	require.NoError(t, err)
	require.True(t, proofOf(results[0]))

	// Other shares for the same duty: LATE, with the proof.
	_, err = c.SubmitShares(ctx, entry(slot, zero, zero))

	var rerr RequestError
	require.ErrorAs(t, err, &rerr)
	require.Contains(t, rerr.Failures[0].Message, codeLate)
	require.True(t, proofOf(rerr.Data.([]SharesResult)[0]))

	// A first post for the decided DV that had no shares anywhere: LATE, and no selection.
	_, err = c.SubmitShares(ctx, entryFor(testVal+1, slot, shares[0], zero))
	require.ErrorAs(t, err, &rerr)
	require.Contains(t, rerr.Failures[0].Message, codeLate)

	sels, err := c.Selections(ctx, core.NewAttesterDuty(slot))
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.Equal(t, testPubkey, sels[0].PubKey)
}

// TestCombineWhenRhoArrives covers a quorum of partials that is complete before rho: the decision-time combine sees
// every partial and returns without rho, so rho formed from a later COMMIT must trigger the combine itself.
func TestCombineWhenRhoArrives(t *testing.T) {
	ctx, slot := t.Context(), uint64(20)
	duty := core.NewAttesterDuty(slot)
	c := newTestComponent(t, 0, 0)
	shares := testShares([ShareSize]byte{9})

	hash := [32]byte{1}

	signed := make(chan Signed, 1)
	c.Subscribe(func(_ context.Context, s Signed) { signed <- s })

	require.NoError(t, submitErr(c, ctx, entry(slot, shares[0], make([]byte, 3*ShareSize))))

	// Decided in round 1 with the COMMIT shares of nodes 0 and 1 only: no complete quorum yet.
	c.Decided(ctx, duty, hash, testValue(t, slot, testPubkey), 1, map[int64][]*pbv1.QBFTPQRound1{
		0: {{Pubkey: []byte(testPubkey), Shares: shares[0]}},
		1: {{Pubkey: []byte(testPubkey), Shares: shares[1]}},
	})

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

	// Node 2's COMMIT of the decided round and value arrives: rho forms, and the held partials combine.
	c.ObserveCommit(ctx, duty, 2, 1, hash, []*pbv1.QBFTPQRound1{{Pubkey: []byte(testPubkey), Shares: shares[2]}})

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
// submitErr posts shares and returns the error, with the first failure's code and message in it.
func submitErr(c *Component, ctx context.Context, body []byte) error {
	_, err := c.SubmitShares(ctx, body)

	var rerr RequestError
	if errors.As(err, &rerr) && len(rerr.Failures) > 0 {
		return errors.Wrap(err, rerr.Failures[0].Message)
	}

	return err
}

// TestFreshFenceGuard: a fresh participation fence (the key ceremony's, no slot) found once the cluster's first
// possible duty slot has begun may be a data directory restored to the ceremony's state, so the default mode observes
// for the rest of the current epoch, durably and once. A new cluster started before its first duties, or before genesis
// (where the wall slot reads 0), resumes at once.
func TestFreshFenceGuard(t *testing.T) {
	const (
		slotsPerEpoch = 16
		firstDuty     = 2 * slotsPerEpoch
	)

	for _, tc := range []struct {
		name          string
		now           uint64
		firstDuty     *uint64 // Overrides firstDuty.
		beforeGenesis bool
		guarded       bool
	}{
		{name: "before the first duty", now: firstDuty - 1},
		{name: "at the first duty", now: firstDuty, guarded: true},
		{name: "epochs later, mid-epoch", now: 5*slotsPerEpoch + 7, guarded: true},
		{name: "before genesis, an Izar-genesis cluster", now: 0, beforeGenesis: true, firstDuty: new(uint64(0))},
		{name: "at genesis, an Izar-genesis cluster", now: 0, firstDuty: new(uint64(0)), guarded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ParticipationFile)
			require.NoError(t, ProvisionFence(path))

			now := func() uint64 { return tc.now }

			first := uint64(firstDuty)
			if tc.firstDuty != nil {
				first = *tc.firstDuty
			}

			o, err := openFenceAs(path, FenceAuto, now, slotsPerEpoch, first, tc.beforeGenesis)
			require.NoError(t, err)

			mark, ok, exists, err := readFence(path)
			require.NoError(t, err)
			require.True(t, exists)

			if !tc.guarded {
				require.False(t, o.hasMark)
				require.Empty(t, o.recovered)
				require.False(t, ok, "the fresh file stays fresh")

				return
			}

			want := (tc.now/slotsPerEpoch+1)*slotsPerEpoch - 1

			require.True(t, o.hasMark)
			require.Equal(t, want, o.mark, "the rest of the current epoch")
			require.NotEmpty(t, o.recovered)
			require.True(t, ok)
			require.Equal(t, want, mark, "durably")

			// Once: the next start resumes from the mark.
			o, err = openFenceAs(path, FenceAuto, func() uint64 { return tc.now + 1 }, slotsPerEpoch, first, false)
			require.NoError(t, err)
			require.Equal(t, fenceOpen{mark: want, hasMark: true}, o)
		})
	}
}

// TestSetIndices records the validator indices the scheduler resolves: keys outside the cluster are ignored, and a
// later index of a DV replaces its earlier one.
func TestSetIndices(t *testing.T) {
	c := newTestComponentKeys(t, 0, 0, testPubkey)

	c.SetIndices(map[core.PubKey]eth2p0.ValidatorIndex{testOther: 41})

	_, ok := c.pubkeyOf(41)
	require.False(t, ok, "not a DV of the cluster")

	c.SetIndices(map[core.PubKey]eth2p0.ValidatorIndex{testPubkey: 50})

	_, ok = c.pubkeyOf(testVal)
	require.False(t, ok, "replaced")

	pubkey, ok := c.pubkeyOf(50)
	require.True(t, ok)
	require.Equal(t, testPubkey, pubkey)

	index, ok := c.indexOf(testPubkey)
	require.True(t, ok)
	require.Equal(t, eth2p0.ValidatorIndex(50), index)
}

// TestWallSlotFunc: before genesis the wall slot is 0 and the clock says so; a negative duration never wraps to a huge
// slot, which would raise the participation fence beyond any duty.
func TestWallSlotFunc(t *testing.T) {
	genesis := time.Unix(1_700_000_000, 0)
	slot := 12 * time.Second

	for _, tc := range []struct {
		name   string
		now    time.Time
		slot   uint64
		before bool
	}{
		{name: "an hour before genesis", now: genesis.Add(-time.Hour), slot: 0, before: true},
		{name: "a nanosecond before genesis", now: genesis.Add(-1), slot: 0, before: true},
		{name: "at genesis", now: genesis, slot: 0},
		{name: "mid slot 1", now: genesis.Add(slot + slot/2), slot: 1},
		{name: "epochs later", now: genesis.Add(100 * slot), slot: 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current, before := WallSlotFunc(genesis, slot, func() time.Time { return tc.now })
			require.Equal(t, tc.slot, current())
			require.Equal(t, tc.before, before())
		})
	}
}

// TestStaleParticipationMark restores an older, readable participation mark after the node voted later: a backup taken
// after slot 20, restored after a crash in slot 25 that followed votes in slots 21 to 25. charon resumes from the file
// (it cannot tell an old mark from a current one), so the persisted fence covers only up to 20. The clock fence covers
// every instance that may have run before boot, so with the wall clock right at boot the node votes in none of 21 to
// 25 again, however late it restarts. A clock behind by more than restartMargin at boot leaves the instances it misses
// uncovered: the node could vote a second time in them. That case rests on QBFT tolerating this operator as its one
// faulty node and on the VC's or signer's leaf record (one root per leaf), not on charon.
func TestStaleParticipationMark(t *testing.T) {
	const slotDuration = 12 * time.Second

	genesis := time.Unix(1_000_000, 0)
	slotStart := func(slot uint64) time.Time { return genesis.Add(slotDuration * time.Duration(slot)) }

	conf := newTestComponent(t, 0, 0).conf
	conf.EarliestStart = EarliestStartFunc(genesis, slotDuration, nil, func(core.Duty) time.Duration { return 3 * time.Second })
	conf.Now = func() time.Time { return slotStart(20) }

	first, err := New(conf)
	require.NoError(t, err)
	require.NoError(t, first.Participating(t.Context(), core.NewAttesterDuty(20)))

	backup, err := os.ReadFile(conf.FencePath)
	require.NoError(t, err)

	for slot := uint64(21); slot <= 25; slot++ {
		require.NoError(t, first.Participating(t.Context(), core.NewAttesterDuty(slot)))
	}

	require.NoError(t, os.WriteFile(conf.FencePath, backup, 0o600))

	for _, tc := range []struct {
		name   string
		boot   time.Time
		revote []uint64 // Slots of 21 to 25 the restarted node would vote in again.
	}{
		{name: "clock right, restart 2 s after the crash", boot: slotStart(25).Add(2 * time.Second)},
		{name: "clock right, restart 2 min later", boot: slotStart(35)},
		{name: "clock behind by less than the margin", boot: slotStart(25).Add(-500 * time.Millisecond)},
		{name: "clock 2 slots behind", boot: slotStart(23).Add(2 * time.Second), revote: []uint64{24, 25}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := conf
			c.Now = func() time.Time { return tc.boot }

			restarted, err := New(c)
			require.NoError(t, err)

			var revote []uint64

			for slot := uint64(21); slot <= 25; slot++ {
				if !restarted.Observer(core.NewAttesterDuty(slot)) {
					revote = append(revote, slot)
				}
			}

			require.Equal(t, tc.revote, revote)
		})
	}
}

// TestLogExhausted: a key's exhaustion is logged and counted at most once per epoch: again in a later epoch, never for
// an earlier one.
func TestLogExhausted(t *testing.T) {
	c := &Component{}
	pk := core.PubKey("0xabc")

	before := promtest.ToFloat64(keyExhausted)

	for _, epoch := range []uint64{5, 5, 5, 4, 6, 6, 7} {
		c.logExhausted(pk, epoch, 1<<24)
	}

	require.InDelta(t, before+3, promtest.ToFloat64(keyExhausted), 0) // Epochs 5, 6 and 7.

	c.logExhausted("0xdef", 5, 1<<24) // Another key, the same epoch.
	require.InDelta(t, before+4, promtest.ToFloat64(keyExhausted), 0)
}
