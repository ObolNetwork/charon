// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/relay"
)

const (
	// fakeFrames is the number of frames that a fake ceremony sends to each peer.
	fakeFrames = 50
	// testLeaves is the number of leaves of the ceremonies of the tests.
	testLeaves = 64
)

// fakeAbortTag is the tag of the frame that a fake ceremony sends to each peer as it closes, as tlxmss does for the
// channels it drops.
const fakeAbortTag = 1 << 32

// fakeEngine creates ceremonies that send frames to each peer and end once they sent them and got as many from each.
type fakeEngine struct {
	shapeErr error
}

func (e fakeEngine) CheckShape(int, int) error {
	return e.shapeErr
}

func (fakeEngine) NewCeremony(params ceremonyParams, send sendFunc) (ceremony, error) {
	c := &fakeCeremony{
		params: params, send: send, got: make(map[int]uint64), sentAll: make(chan struct{}), done: make(chan struct{}),
	}

	go func() {
		defer close(c.sentAll)

		for peer := range params.Operators {
			if peer == params.OperatorIdx {
				continue
			}

			for i := range uint64(fakeFrames) {
				if !send(peer, i, []uint64{i, uint64(params.OperatorIdx)}) {
					c.fail(errors.New("send failed"))
					return
				}

				c.addSent(16)
			}
		}
	}()

	return c, nil
}

func (fakeEngine) CleanupStaging(string) error {
	return nil
}

type fakeCeremony struct {
	params ceremonyParams
	send   sendFunc

	mu     sync.Mutex
	got    map[int]uint64
	sent   uint64
	err    error
	closed bool
	// sentAll is closed once the frames to all peers are sent, done once those of all peers arrived.
	sentAll chan struct{}
	done    chan struct{}
}

func (c *fakeCeremony) addSent(n uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.sent += n
}

func (c *fakeCeremony) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.err == nil {
		c.err = err
	}
}

func (c *fakeCeremony) Deliver(peer int, tag uint64, words []uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return errors.New("ceremony closed")
	}

	if tag == fakeAbortTag {
		return nil
	}

	// The frames of a peer arrive in the order it sent them, with its words.
	if tag != c.got[peer] || len(words) != 2 || words[0] != tag || words[1] != uint64(peer) {
		return errors.New("unexpected frame")
	}

	c.got[peer]++

	if len(c.got) == c.params.Operators-1 {
		for _, n := range c.got {
			if n != fakeFrames {
				return nil
			}
		}

		close(c.done)
	}

	return nil
}

func (c *fakeCeremony) PeerGone(int) error {
	c.fail(errors.New("peer gone"))

	return nil
}

func (c *fakeCeremony) Wait(timeout time.Duration) (bool, error) {
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()

	if err != nil {
		return false, err
	}

	after := time.After(timeout)

	for _, ch := range []chan struct{}{c.sentAll, c.done} {
		select {
		case <-ch:
		case <-after:
			return false, nil
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.err == nil, c.err
}

func (c *fakeCeremony) Stats() (ceremonyStats, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return ceremonyStats{BytesSent: c.sent}, nil
}

func (c *fakeCeremony) Close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()

	for peer := range c.params.Operators {
		if peer != c.params.OperatorIdx {
			c.send(peer, fakeAbortTag, nil)
		}
	}
}

// testConfigs returns the configuration of each operator of a new cluster, with direct addresses, a relay and fake
// ceremonies.
func testConfigs(t *testing.T, ctx context.Context, operators, threshold int) []TestConfig {
	t.Helper()

	lock, keys, _ := cluster.NewForT(t, 1, threshold, operators, 1, rand.New(rand.NewSource(1)))
	relayAddr := relay.StartRelay(ctx, t)

	var confs []TestConfig

	for _, key := range keys {
		confs = append(confs, TestConfig{
			Definition:    lock.Definition,
			Key:           key,
			P2P:           p2p.Config{Relays: []string{relayAddr}, TCPAddrs: []string{testutil.AvailableAddr(t).String()}},
			Leaves:        testLeaves,
			DirectTimeout: time.Minute,
			Timeout:       10 * time.Minute,
			testEngine:    fakeEngine{},
		})
	}

	return confs
}

// runTests runs the test ceremony of all operators together, and returns the result and the error of each.
func runTests(ctx context.Context, confs []TestConfig) ([]TestResult, []error) {
	var (
		results = make([]TestResult, len(confs))
		errs    = make([]error, len(confs))
		wg      sync.WaitGroup
	)

	for i, conf := range confs {
		wg.Go(func() {
			results[i], errs[i] = RunTest(ctx, conf)
		})
	}

	wg.Wait()

	return results, errs
}

// requireNoErrors fails the test if an operator returned an error.
func requireNoErrors(t *testing.T, errs []error) {
	t.Helper()

	for _, err := range errs {
		require.NoError(t, err)
	}
}

func TestRunTest(t *testing.T) {
	const operators = 4

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	results, errs := runTests(ctx, testConfigs(t, ctx, operators, 3))
	requireNoErrors(t, errs)

	for _, res := range results {
		require.Equal(t, operators, res.Operators)
		require.Equal(t, 3, res.Threshold)
		require.Equal(t, testLeaves, res.Leaves)
		require.Positive(t, res.Duration)
		require.Positive(t, res.LeavesPerSecond())
		require.EqualValues(t, 16*fakeFrames*(operators-1), res.BytesSent)
		require.Len(t, res.Peers, operators-1)

		for _, link := range res.Peers {
			require.NotEmpty(t, link.Name)
			require.Positive(t, link.Latency)
			require.Zero(t, link.HeldBack)
		}
	}
}

func TestRunTestRelayed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	// Two operators without listen addresses only reach each other through the relay.
	confs := testConfigs(t, ctx, 3, 2)
	for i := range confs {
		confs[i].DirectTimeout = 2 * time.Second
		confs[i].Timeout = 15 * time.Second
	}

	confs[0].P2P.TCPAddrs = nil
	confs[1].P2P.TCPAddrs = nil

	_, errs := runTests(ctx, confs)

	require.ErrorContains(t, errs[0], "no direct connection to peers")
	require.ErrorContains(t, errs[1], "no direct connection to peers")
	// The third operator reaches both directly, and waits for them until its timeout.
	require.ErrorContains(t, errs[2], "wait for peers to listen")
}

func TestRunTestLeavesMismatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	confs := testConfigs(t, ctx, 3, 2)
	confs[0].Leaves = 128

	// An operator that the refused one did not reach before it left waits for it until the timeout.
	for i := range confs {
		confs[i].Timeout = 20 * time.Second
	}

	_, errs := runTests(ctx, confs)

	var mismatches int

	for _, err := range errs {
		require.Error(t, err)

		if strings.Contains(err.Error(), "the definition and the leaves must match") {
			mismatches++
		}
	}

	require.Positive(t, mismatches)
}

func TestRunTestErrors(t *testing.T) {
	ctx := t.Context()
	confs := testConfigs(t, ctx, 3, 2)

	conf := confs[0]
	conf.Leaves = 0
	_, err := RunTest(ctx, conf)
	require.ErrorContains(t, err, "the leaves must be positive")

	conf = confs[0]
	conf.testEngine = fakeEngine{shapeErr: errors.New("no such shape")}
	_, err = RunTest(ctx, conf)
	require.ErrorContains(t, err, "unsupported cluster")

	conf = confs[0]
	other, err := k1.GeneratePrivateKey()
	require.NoError(t, err)

	conf.Key = other
	_, err = RunTest(ctx, conf)
	require.ErrorContains(t, err, "private key not matching the cluster")
}

func TestOutboxHeldBack(t *testing.T) {
	o := newOutbox()
	require.Zero(t, o.heldBackTime())

	// A queue below its bound holds nothing back.
	require.True(t, o.push(make([]byte, 1)))
	time.Sleep(2 * time.Millisecond)
	require.Zero(t, o.heldBackTime())

	// A full queue counts until it is taken.
	require.True(t, o.push(make([]byte, maxQueuedBytes)))
	time.Sleep(2 * time.Millisecond)
	require.Positive(t, o.heldBackTime())

	_, ok := o.pop()
	require.True(t, ok)

	heldBack := o.heldBackTime()

	time.Sleep(2 * time.Millisecond)
	require.Equal(t, heldBack, o.heldBackTime())
}

func TestFrameWords(t *testing.T) {
	words := []uint64{0, 1, 1 << 63, ^uint64(0)}
	require.Equal(t, words, decodeWords(encodeWords(words)))
	require.Empty(t, decodeWords(encodeWords(nil)))
}

func TestSession(t *testing.T) {
	session := newSession(testPurpose, []byte("definition"), 64)
	require.Len(t, session, 32)
	require.Equal(t, session, newSession(testPurpose, []byte("definition"), 64))
	require.NotEqual(t, session, newSession(testPurpose, []byte("definition"), 128))
	require.NotEqual(t, session, newSession(testPurpose, []byte("other"), 64))
	require.NotEqual(t, session, newSession("other", []byte("definition"), 64))
}
