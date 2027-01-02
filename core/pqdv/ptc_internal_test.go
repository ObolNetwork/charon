// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// ptcLifetime is the lifetime of the PTC test keys: an 8-epoch window from epoch 0.
const ptcLifetime = 8

// ptcKey is a fake combining key that also holds the PTC window of an 8-epoch key.
type ptcKey struct {
	xorKey
}

func (ptcKey) Ranges() []dvlayout.Range {
	return []dvlayout.Range{
		{First: dvlayout.AttestationBase, Last: dvlayout.AttestationBase + 100},
		{First: dvlayout.PTCBase, Last: dvlayout.PTCBase + ptcLifetime - 1},
	}
}

// newPTCComponent returns a test component with testPubkey holding the PTC window and testOther without it (a key
// without a PTC range, as a mainnet-class key), at the given keys' lifetime.
func newPTCComponent(t *testing.T, lifetime uint64) *Component {
	t.Helper()

	return newPTCComponentLayout(t, dvlayout.OrbitV0, lifetime)
}

// newPTCComponentLayout is newPTCComponent with the keys' layout name (OrbitV0, or OrbitV0Minimal: no PTC window).
func newPTCComponentLayout(t *testing.T, name string, lifetime uint64) *Component {
	t.Helper()

	layout, err := dvlayout.New(name, dvlayout.RoleCore, 0)
	require.NoError(t, err)

	c, err := New(Config{
		Operators:     testN,
		Threshold:     testT,
		Layout:        layout,
		SlotsPerEpoch: 16,
		Rounds:        map[core.DutyType]int{core.DutyAttester: testK},
		Keys: map[core.PubKey]ValidatorKey{
			testPubkey: {Key: ptcKey{xorKey{rho: [ShareSize]byte{9}}}},
			testOther:  {Key: xorKey{rho: [ShareSize]byte{9}}},
		},
		Indices:        testIndices,
		SigningRoot:    func(context.Context, eth2p0.AttestationData) ([32]byte, error) { return [32]byte{}, nil },
		PTCSigningRoot: func(context.Context, gloas.PayloadAttestationData) ([32]byte, error) { return [32]byte{6}, nil },
		StartEpoch:     0,
		LifetimeEpochs: lifetime,
		Verify:         func([PublicKeySize]byte, [RootSize]byte, []byte) bool { return true },
		CurrentSlot:    func() uint64 { return 0 },
		RhoWait:        time.Second,
		Deadline:       func(core.Duty) time.Time { return testDeadline },
		FencePath:      filepath.Join(t.TempDir(), "pq-fence.json"),
		FenceMode:      FenceProvision,
	})
	require.NoError(t, err)

	return c
}

// ptcEntry returns a PTC selections entry of a validator at a slot and leaf, with the default K rounds of shares.
func ptcEntry(vIdx eth2p0.ValidatorIndex, slot uint64, leaf uint32) SharesEntry {
	shares := make([]string, DefaultPayloadAttestationRounds)
	for i := range shares {
		shares[i] = "0x" + hex.EncodeToString(make([]byte, 3*ShareSize))
	}

	return SharesEntry{
		ValidatorIndex:   strconv.FormatUint(uint64(vIdx), 10),
		Duty:             dutyPTCJS,
		Slot:             strconv.FormatUint(slot, 10),
		LeafIndex:        strconv.FormatUint(uint64(leaf), 10),
		RandomnessShares: shares,
	}
}

// ptcValue returns the QBFT value of the PTC duty of a slot with entries for the given DVs.
func ptcValue(t *testing.T, slot uint64, pubkeys ...core.PubKey) proto.Message {
	t.Helper()

	set := make(core.UnsignedDataSet)

	for _, pubkey := range pubkeys {
		data, err := core.NewVersionedPayloadAttestationData(&eth2spec.VersionedPayloadAttestationData{
			Version: eth2spec.DataVersionIzar, // charon carries it as Gloas data.
			Gloas:   &gloas.PayloadAttestationData{Slot: eth2p0.Slot(slot), PayloadPresent: true},
		})
		require.NoError(t, err)

		set[pubkey] = data
	}

	pb, err := core.UnsignedDataSetToProto(set)
	require.NoError(t, err)

	return pb
}

// TestPTCLeaves: a PTC duty signs at its key's PTC window leaf of the epoch, never at the attestation leaf; a second
// PTC seat of a validator in one epoch finds the leaf bound to the first and is refused; a key without a PTC range
// gets NO_PTC_RANGE, and so does a cluster of minimal keys, which have no PTC window.
func TestPTCLeaves(t *testing.T) {
	c := newPTCComponent(t, ptcLifetime)

	leaf, err := c.leaf(core.NewPayloadAttestationDuty(20))
	require.NoError(t, err)
	require.Equal(t, dvlayout.PTCBase+1, leaf) // Slot 20 is in epoch 1 at 16 slots per epoch.

	code, msg := c.submitShares(ptcEntry(testVal, 20, leaf))
	require.Empty(t, code, msg)

	// The attestation leaf of the epoch is not the PTC duty's.
	code, _ = c.submitShares(ptcEntry(testVal, 20, dvlayout.AttestationBase+1))
	require.Equal(t, codeLeafMismatch, code)

	// A second PTC seat in the epoch: the leaf is bound to slot 20.
	code, _ = c.submitShares(ptcEntry(testVal, 21, leaf))
	require.Equal(t, codeLeafBound, code)

	// testOther has no PTC range.
	code, msg = c.submitShares(ptcEntry(testVal+1, 20, leaf))
	require.Equal(t, codeNoPTCRange, code, msg)

	// A cluster of minimal keys, which have no PTC window.
	minimal := newPTCComponentLayout(t, dvlayout.OrbitV0Minimal, ptcLifetime)
	code, msg = minimal.submitShares(ptcEntry(testVal, 20, leaf))
	require.Equal(t, codeNoPTCRange, code, msg)

	// A long key keeps its PTC window (the PTC region from 2^31).
	long := newPTCComponent(t, dvlayout.MainnetLifetimeEpochs)
	longLeaf, err := long.leaf(core.NewPayloadAttestationDuty(20))
	require.NoError(t, err)
	require.Equal(t, dvlayout.PTCBase+1, longLeaf)

	// The attester duty of the same slot keeps its own instance and leaf.
	b := entryFor(testVal, 20, make([]byte, 3*ShareSize), make([]byte, 3*ShareSize))

	var es []SharesEntry
	require.NoError(t, json.Unmarshal(b, &es))

	code, msg = c.submitShares(es[0])
	require.Empty(t, code, msg)
}

// TestPTCDecided: a decided PTC value releases a selection only for the DVs with a PTC range, at the PTC leaf, in an
// instance separate from the attester duty of the same slot; a key without the range is skipped cleanly, with nothing
// released for it.
func TestPTCDecided(t *testing.T) {
	c := newPTCComponent(t, ptcLifetime)
	ctx := t.Context()
	duty := core.NewPayloadAttestationDuty(20)

	leaf, err := c.leaf(duty)
	require.NoError(t, err)

	code, msg := c.submitShares(ptcEntry(testVal, 20, leaf))
	require.Empty(t, code, msg)

	members := c.memberKeys(ctx, duty, ptcValue(t, 20, testPubkey, testOther))
	require.Equal(t, map[core.PubKey]bool{testPubkey: true}, members)

	c.Decided(ctx, duty, [32]byte{1}, ptcValue(t, 20, testPubkey, testOther), 1, nil)

	c.mu.Lock()
	s := c.slots[instKey{typ: core.DutyPayloadAttestation, slot: 20}]
	att := c.slots[instKey{typ: core.DutyAttester, slot: 20}]
	c.mu.Unlock()

	require.NotNil(t, s)
	require.True(t, s.decided)
	require.Contains(t, s.selections, testPubkey)
	require.NotContains(t, s.selections, testOther)
	require.Equal(t, leaf, s.selections[testPubkey].Leaf)
	require.Equal(t, [32]byte{6}, s.roots[testPubkey])
	require.Nil(t, att, "the attester duty of the slot is another instance")

	// A value without a block (no payload data) releases nothing.
	data, err := core.NewNoPayloadAttestationData(eth2spec.DataVersionIzar, 22)
	require.NoError(t, err)

	pb, err := core.UnsignedDataSetToProto(core.UnsignedDataSet{testPubkey: data})
	require.NoError(t, err)
	require.Empty(t, c.ptcMembers(ctx, core.NewPayloadAttestationDuty(22), pb))
}
