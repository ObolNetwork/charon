// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"math/rand"
	"slices"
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
const fakeAbortTag = abortTag | 1<<32

// fakeEngine creates ceremonies that send frames to each peer and end once they sent them and got as many from each.
type fakeEngine struct {
	shapeErr error
	// waitErr makes the ceremonies fail with it, from failAt on.
	waitErr error
	failAt  time.Time
	// newErr makes the start of a ceremony fail with it.
	newErr error
	// hang makes the ceremonies never end.
	hang bool
}

func (e fakeEngine) CheckShape(int, int) error {
	return e.shapeErr
}

func (e fakeEngine) NewCeremony(params ceremonyParams, send sendFunc) (ceremony, error) {
	if e.newErr != nil {
		return nil, e.newErr
	}

	c := &fakeCeremony{
		params: params, send: send, got: make(map[int]uint64), sentAll: make(chan struct{}), done: make(chan struct{}),
		failErr: e.waitErr, failAt: e.failAt,
	}

	go func() {
		defer close(c.sentAll)

		// A ceremony that fails or hangs sends nothing, so that its peers cannot end theirs.
		if e.waitErr != nil || e.hang {
			return
		}

		for peer := range params.Operators {
			if peer == params.OperatorIdx {
				continue
			}

			for i := range uint64(fakeFrames) {
				if !send(peer, i, []uint64{i, uint64(params.OperatorIdx)}) {
					c.fail(errors.New("send failed"))
					return
				}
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
	// failErr is the error that the ceremony fails with from failAt on.
	failErr error
	failAt  time.Time

	mu     sync.Mutex
	got    map[int]uint64
	err    error
	closed bool
	// sentAll is closed once the frames to all peers are sent, done once those of all peers arrived.
	sentAll chan struct{}
	done    chan struct{}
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
	if c.failErr != nil && time.Now().After(c.failAt) {
		return false, c.failErr
	}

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

	return ceremonyStats{}, nil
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
func testConfigs(ctx context.Context, t *testing.T, operators, threshold int) []TestConfig {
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
	return runTestsCtx(slices.Repeat([]context.Context{ctx}, len(confs)), confs)
}

// runTestsCtx is runTests with a context for each operator.
func runTestsCtx(ctxs []context.Context, confs []TestConfig) ([]TestResult, []error) {
	var (
		results = make([]TestResult, len(confs))
		errs    = make([]error, len(confs))
		wg      sync.WaitGroup
	)

	for i, conf := range confs {
		wg.Go(func() {
			results[i], errs[i] = RunTest(ctxs[i], conf)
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

	results, errs := runTests(ctx, testConfigs(ctx, t, operators, 3))
	requireNoErrors(t, errs)

	for _, res := range results {
		require.Equal(t, testLeaves, res.Leaves)
		require.Positive(t, res.Duration)
		require.Positive(t, res.LeavesPerSecond())
		require.Len(t, res.Peers, operators-1)

		for _, link := range res.Peers {
			require.NotEmpty(t, link.Name)
			require.EqualValues(t, fakeFrames, link.Response.Count)
			require.GreaterOrEqual(t, link.Response.Longest, link.Response.Average)
			require.GreaterOrEqual(t, link.Response.Longest, link.Response.Median)
		}
	}
}

func TestRunTestRelayed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	// Two operators without listen addresses only reach each other through the relay.
	confs := testConfigs(ctx, t, 3, 2)
	for i := range confs {
		confs[i].DirectTimeout = 2 * time.Second
	}

	confs[0].P2P.TCPAddrs = nil
	confs[1].P2P.TCPAddrs = nil

	_, errs := runTests(ctx, confs)

	// Each of the two fails for its missing connection, or as the other told it so first.
	require.ErrorContains(t, errs[0], "no direct connection to peers")
	require.ErrorContains(t, errs[1], "no direct connection to peers")
	// The third operator reaches both directly, and they tell it why they left.
	require.ErrorContains(t, errs[2], "left the key ceremony: no direct connection to peers")
}

func TestRunTestCeremonyFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	confs := testConfigs(ctx, t, 3, 2)
	confs[0].testEngine = fakeEngine{waitErr: errors.New("boom")}

	_, errs := runTests(ctx, confs)

	// The operator whose ceremony fails reports it, and tells the others why it left.
	require.ErrorContains(t, errs[0], "key ceremony: boom")
	require.NotContains(t, errs[0].Error(), "left the key ceremony")
	require.ErrorContains(t, errs[1], "left the key ceremony: key ceremony: boom")
	require.ErrorContains(t, errs[2], "left the key ceremony: key ceremony: boom")
}

func TestRunTestTwoCeremoniesFail(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	// Both ceremonies fail at the same time, once all run.
	failAt := time.Now().Add(15 * time.Second)

	confs := testConfigs(ctx, t, 3, 2)
	confs[0].testEngine = fakeEngine{waitErr: errors.New("boom0"), failAt: failAt}
	confs[1].testEngine = fakeEngine{waitErr: errors.New("boom1"), failAt: failAt}
	confs[2].testEngine = fakeEngine{hang: true}

	_, errs := runTests(ctx, confs)

	// Each operator reports a failure of a ceremony: its own, or that of the peer if it learned of it first.
	for _, err := range errs {
		require.ErrorContains(t, err, "key ceremony: boom")
	}
}

func TestRunTestCeremonyStartFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	confs := testConfigs(ctx, t, 3, 2)
	confs[0].testEngine = fakeEngine{newErr: errors.New("no start")}

	for i := 1; i < len(confs); i++ {
		confs[i].testEngine = fakeEngine{hang: true}
	}

	_, errs := runTests(ctx, confs)

	require.ErrorContains(t, errs[0], "no start")
	require.NotContains(t, errs[0].Error(), "left the key ceremony")
	require.ErrorContains(t, errs[1], "left the key ceremony: no start")
	require.ErrorContains(t, errs[2], "left the key ceremony: no start")
}

func TestRunTestInterrupted(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	confs := testConfigs(ctx, t, 3, 2)
	for i := range confs {
		confs[i].testEngine = fakeEngine{hang: true}
	}

	// The first operator is interrupted while the ceremonies run.
	interrupted, interrupt := context.WithCancel(ctx)
	time.AfterFunc(15*time.Second, interrupt)

	_, errs := runTestsCtx([]context.Context{interrupted, ctx, ctx}, confs)

	require.ErrorContains(t, errs[0], "key ceremony interrupted: context canceled")
	require.NotContains(t, errs[0].Error(), "left the key ceremony")
	require.ErrorContains(t, errs[1], "left the key ceremony: key ceremony interrupted: context canceled")
	require.ErrorContains(t, errs[2], "left the key ceremony: key ceremony interrupted: context canceled")
}

func TestRunTestLeavesMismatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	confs := testConfigs(ctx, t, 3, 2)
	confs[0].Leaves = 128

	for i := range confs {
		confs[i].Timeout = 20 * time.Second
	}

	_, errs := runTests(ctx, confs)

	// An operator is refused, or a refused one tells it why it left. One that the refused ones did not reach before they
	// left waits for them until its timeout.
	var mismatches int

	for _, err := range errs {
		require.Error(t, err)

		if strings.Contains(err.Error(), "the definition and the leaves must match") {
			mismatches++
		}
	}

	require.GreaterOrEqual(t, mismatches, 2)
}

func TestRunTestErrors(t *testing.T) {
	other, err := k1.GeneratePrivateKey()
	require.NoError(t, err)

	tests := []struct {
		name   string
		modify func(*TestConfig)
		err    string
	}{
		{"leaves", func(c *TestConfig) { c.Leaves = 0 }, "non-positive leaves"},
		{"many leaves", func(c *TestConfig) { c.Leaves = MaxLeaves + 1 }, "too many leaves"},
		{"shape", func(c *TestConfig) { c.testEngine = fakeEngine{shapeErr: errors.New("no such shape")} }, "unsupported cluster"},
		{"key", func(c *TestConfig) { c.Key = other }, "private key not matching the cluster"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conf := testConfigs(t.Context(), t, 3, 2)[0]
			test.modify(&conf)

			_, err := RunTest(t.Context(), conf)
			require.ErrorContains(t, err, test.err)
		})
	}
}

func TestProgress(t *testing.T) {
	percent, leaves := progress(ceremonyStats{}, 1024)
	require.Zero(t, percent)
	require.Zero(t, leaves)

	percent, leaves = progress(ceremonyStats{BatchesDone: 583, BatchesTotal: 648}, 1024)
	require.Equal(t, 89, percent)
	require.Equal(t, 921, leaves)

	percent, leaves = progress(ceremonyStats{BatchesDone: 648, BatchesTotal: 648}, 1024)
	require.Equal(t, 100, percent)
	require.Equal(t, 1024, leaves)
}
