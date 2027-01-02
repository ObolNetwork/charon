// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package leanxmss

import (
	"bytes"
	"math/rand"
	"sync"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

// TestCheckIzarAnchor: the beacon node's Izar fork epoch must equal the keys' anchor, a known network's Izar epoch or 0
// (Izar at genesis) on a custom network; a beacon node without Izar is refused.
func TestCheckIzarAnchor(t *testing.T) {
	for _, tc := range []struct {
		name      string
		known     bool
		anchor    uint64
		bnIzar    uint64
		scheduled bool
		err       string
	}{
		{name: "no Izar at the beacon node", known: true, anchor: 5, scheduled: false, err: "schedules no Izar"},
		{name: "known network, same epoch", known: true, anchor: 5, bnIzar: 5, scheduled: true},
		{name: "known network, beacon node earlier", known: true, anchor: 5, bnIzar: 4, scheduled: true, err: "differs"},
		{name: "known network, beacon node later", known: true, anchor: 5, bnIzar: 6, scheduled: true, err: "differs"},
		{name: "custom network, Izar at genesis", anchor: 0, bnIzar: 0, scheduled: true},
		{name: "custom network, Izar later", anchor: 0, bnIzar: 3, scheduled: true, err: "assume Izar at genesis"},
		{name: "custom network, anchor not genesis", anchor: 7, bnIzar: 0, scheduled: true, err: "differs from the keys' anchor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkIzarAnchor(tc.known, tc.anchor, tc.bnIzar, tc.scheduled)
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.err)
			}
		})
	}
}

// TestWarnProposerClass: charon run warns, once, when a key's expected proposer leaves over its remaining lifetime
// (balance-weighted, from the beacon node's total active stake) exceed half its proposer class, and stays quiet
// otherwise.
func TestWarnProposerClass(t *testing.T) {
	const lifetime = 4 // A devnet-profile key of 4 epochs has a proposer class of 2 leaves.

	lock, _, _ := cluster.NewForT(t, 1, 3, 4, 0, rand.New(rand.NewSource(0)))
	def := pq.V2DefinitionForT(t, lock.Definition, lifetime, true)

	layout, ranges, err := pq.KeyPlan(def)
	require.NoError(t, err)

	classLeaves, start, ok := proposerPlan(layout, ranges)
	require.True(t, ok)
	require.EqualValues(t, dvlayout.OrbitClassLeaves(lifetime, dvlayout.ProposerPaceLeaves), classLeaves)

	key := func(b byte) izar.XMSSPubKey { return izar.XMSSPubKey(bytes.Repeat([]byte{b}, izar.PublicKeyLength)) }

	for _, tc := range []struct {
		name string
		ours eth2p0.Gwei // Our validator's effective balance, against 1,000 others of 32 ETH.
		warn bool
	}{
		{name: "a small share: no warning", ours: 32e9},
		{name: "half the stake: warning", ours: 32_000e9, warn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vals := []beaconmock.IzarValidator{{Index: 0, PubKey: key(1), EffectiveBalance: tc.ours}}
			for i := range 1000 {
				vals = append(vals, beaconmock.IzarValidator{Index: eth2p0.ValidatorIndex(1 + i), PubKey: key(byte(2 + i%200))})
			}

			bmock, err := beaconmock.New(t.Context(), beaconmock.WithIzarHTTP(beaconmock.IzarHTTPConfig{Validators: vals}))
			require.NoError(t, err)

			buf := &syncBuffer{}
			log.InitLogfmtForT(t, zapcore.AddSync(buf))

			warnProposerClass(t.Context(), bmock, def, []izar.XMSSPubKey{key(1)}, start)
			require.Equal(t, tc.warn, bytes.Contains(buf.Bytes(), []byte("proposer leaves look small")), buf.String())
		})
	}

	require.InDelta(t, 0.128, expectedProposerLeaves(2, 1, 1000), 1e-9)
	require.Zero(t, expectedProposerLeaves(2, 1, 0))
}

// syncBuffer is a bytes.Buffer safe for the logger's writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p) //nolint:wrapcheck // A bytes.Buffer write never fails.
}

func (b *syncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()

	return bytes.Clone(b.buf.Bytes())
}

func (b *syncBuffer) String() string { return string(b.Bytes()) }
