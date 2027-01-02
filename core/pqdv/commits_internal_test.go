// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"bytes"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
)

// commitEntries returns the round-1 COMMIT entries of testPubkey with blob.
func commitEntries(blob []byte) []*pbv1.QBFTPQRound1 {
	return []*pbv1.QBFTPQRound1{{Pubkey: []byte(testPubkey), Shares: bytes.Clone(blob)}}
}

// corrupt returns blob with byte at of every quorum's share flipped.
func corrupt(blob []byte, at int) []byte {
	resp := bytes.Clone(blob)
	for i := 0; i < len(resp); i += ShareSize {
		resp[i+at] ^= 0xff
	}

	return resp
}

// testPeerNames are the test components' peer names, by operator index.
var testPeerNames = []string{"peer-0", "peer-1", "peer-2", "peer-3"}

// rejectedCount returns the rejected-share count of an operator (0-based index), labelled by its peer name.
func rejectedCount(op int) float64 {
	return promtestutil.ToFloat64(round1Rejected.WithLabelValues(testPeerNames[op]))
}

// TestRhoFromCommitsOutsideCertificate covers an operator whose COMMIT shares fail their commitment. The decision
// certificate holds exactly t = 3 COMMITs, the bad one among them, so it has only one complete quorum and no rho. The
// fourth COMMIT of the decided round and value, seen after the decision, completes a quorum without the bad operator:
// rho forms before RhoWait ends, and the bad operator is reported once.
func TestRhoFromCommitsOutsideCertificate(t *testing.T) {
	ctx := t.Context()
	slot := uint64(20)
	rho := [ShareSize]byte{9}
	shares := testShares(rho)
	hash := [32]byte{1}
	duty := core.NewAttesterDuty(slot)
	value := testValue(t, slot, testPubkey)

	const bad = 0

	c := newTestComponent(t, 1, 0)
	require.NoError(t, submitErr(c, ctx, entry(slot, shares[1], shares[1])))

	before := rejectedCount(0)
	honestBefore := rejectedCount(1) + rejectedCount(2) + rejectedCount(3)

	certificate := map[int64][]*pbv1.QBFTPQRound1{
		bad: commitEntries(corrupt(shares[bad], 0)),
		1:   commitEntries(shares[1]),
		2:   commitEntries(shares[2]),
	}
	c.Decided(ctx, duty, hash, value, 1, certificate)

	c.mu.Lock()
	require.Nil(t, c.slots[instKey{typ: core.DutyAttester, slot: slot}].selections[testPubkey].Rho, "the certificate's only complete quorum holds the bad operator")
	c.mu.Unlock()

	// COMMITs of another value or round, and a second COMMIT of operator 3 in round 1, don't count.
	c.ObserveCommit(ctx, duty, 3, 1, [32]byte{2}, commitEntries(shares[3]))
	c.ObserveCommit(ctx, duty, 3, 1, hash, commitEntries(shares[3]))
	c.mu.Lock()
	require.Nil(t, c.slots[instKey{typ: core.DutyAttester, slot: slot}].selections[testPubkey].Rho, "operator 3's first round-1 COMMIT was for another value")
	c.mu.Unlock()

	c.ObserveCommit(ctx, duty, 3, 2, hash, commitEntries(shares[3]))
	c.mu.Lock()
	require.Nil(t, c.slots[instKey{typ: core.DutyAttester, slot: slot}].selections[testPubkey].Rho, "a COMMIT of another round")
	c.mu.Unlock()

	// A fresh node sees operator 3's COMMIT of the decided round and value after its decision.
	c = newTestComponent(t, 1, 0)
	require.NoError(t, submitErr(c, ctx, entry(slot, shares[1], shares[1])))
	c.Decided(ctx, duty, hash, value, 1, certificate)
	c.ObserveCommit(ctx, duty, 3, 1, hash, commitEntries(shares[3]))

	sels, err := c.Selections(ctx, core.NewAttesterDuty(slot))
	require.NoError(t, err)
	require.Len(t, sels, 1)
	require.NotNil(t, sels[0].Rho)
	require.Equal(t, rho, *sels[0].Rho)
	require.Equal(t, uint16(0b1110), sels[0].Decided)
	require.InDelta(t, before+1, rejectedCount(0), 0, "the bad operator is reported once")
	require.InDelta(t, honestBefore, rejectedCount(1)+rejectedCount(2)+rejectedCount(3), 0, "no honest operator is reported")

	// Seen before the decision, the same COMMIT is merged into the certificate.
	c = newTestComponent(t, 1, 0)
	require.NoError(t, submitErr(c, ctx, entry(slot, shares[1], shares[1])))
	c.ObserveCommit(ctx, duty, 3, 1, hash, commitEntries(shares[3]))
	c.Decided(ctx, duty, hash, value, 1, certificate)

	c.mu.Lock()
	sel := c.slots[instKey{typ: core.DutyAttester, slot: slot}].selections[testPubkey]
	c.mu.Unlock()
	require.NotNil(t, sel.Rho)
	require.Equal(t, rho, *sel.Rho)
	require.Equal(t, uint16(0b1110), sel.Decided)
}

// TestRhoNoValidQuorum covers two operators with bad shares: no complete quorum combines, so the DV gets no selection
// and misses the duty, and nobody is reported, since no quorum combined to tell the bad shares apart. (Shares combine by XOR, so
// two operators flipping the same bit would cancel and give the right rho: the test flips different bytes.)
func TestRhoNoValidQuorum(t *testing.T) {
	ctx := t.Context()
	slot := uint64(20)
	shares := testShares([ShareSize]byte{9})
	hash := [32]byte{1}
	duty := core.NewAttesterDuty(slot)

	before := rejectedCount(0) + rejectedCount(3)

	c := newTestComponent(t, 1, 0)
	c.conf.RhoWait = 50 * time.Millisecond
	require.NoError(t, submitErr(c, ctx, entry(slot, shares[1], shares[1])))
	c.Decided(ctx, duty, hash, testValue(t, slot, testPubkey), 1, map[int64][]*pbv1.QBFTPQRound1{
		0: commitEntries(corrupt(shares[0], 0)),
		1: commitEntries(shares[1]),
		2: commitEntries(shares[2]),
	})
	c.ObserveCommit(ctx, duty, 3, 1, hash, commitEntries(corrupt(shares[3], 1)))

	c.mu.Lock()
	sel := c.slots[instKey{typ: core.DutyAttester, slot: slot}].selections[testPubkey]
	c.mu.Unlock()
	require.Nil(t, sel.Rho, "no complete quorum combines")
	require.InDelta(t, before, rejectedCount(0)+rejectedCount(3), 0)

	sels, err := c.Selections(ctx, core.NewAttesterDuty(slot))
	require.NoError(t, err)
	require.Empty(t, sels, "no selection after RhoWait: the duty is missed")
}

// TestPeerName names an operator by its peer name, or by its index without one.
func TestPeerName(t *testing.T) {
	c := &Component{conf: Config{PeerNames: []string{"peer-0", ""}}}

	require.Equal(t, "peer-0", c.peerName(0))
	require.Equal(t, "1", c.peerName(1), "an empty name")
	require.Equal(t, "2", c.peerName(2), "no name")
}
