// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// BytesPerLeaf returns the bytes one operator sends per leaf in a tlxmss ceremony of the shape, at leanVM
// bindings-v0.24.0-beta.1 (1.42 MB at 3-of-4, measured by the tlxmss bench), and false for a shape without a model.
func BytesPerLeaf(operators, threshold int) (uint64, bool) {
	b, ok := bytesPerLeaf[[2]int{operators, threshold}]
	return b, ok
}

// CheckShape returns an error unless the DKG supports a t-of-n key.
func CheckShape(operators, threshold int) error {
	return checkShape(operators, threshold)
}

// LocalBenchConfig is a CPU-only bench of the key ceremony: all operators of one key in this process, the frames
// passed in memory, nothing exported.
type LocalBenchConfig struct {
	Operators int
	Threshold int
	// Leaves are the leaves of the bench key, the first Leaves leaves.
	Leaves uint32
	// StagingDir is the base of the bench's staging dir, which holds unencrypted (throw-away) shares; empty uses
	// /dev/shm if present, else the system temp dir.
	StagingDir string
	// Threads per operator; 0 lets tlxmss use all CPUs (the operators then share them).
	Threads int
	Timeout time.Duration

	// engine overrides the tlxmss engine in tests.
	engine engine
}

// LocalBenchResult is the outcome of a local bench.
type LocalBenchResult struct {
	Operators int           `json:"operators"`
	Threshold int           `json:"threshold"`
	Leaves    uint32        `json:"leaves"`
	Elapsed   time.Duration `json:"elapsed"`
	// BytesSent are the bytes each operator sent to all peers together, as tlxmss counts them.
	BytesSent []uint64 `json:"bytes_sent"`
}

// RunLocalBench runs one key ceremony of all operators in this process and discards the key.
// TODO(pqdv): a bench among the real cluster peers over charon's p2p stack (charon alpha pq test measures the links).
func RunLocalBench(ctx context.Context, conf LocalBenchConfig) (LocalBenchResult, error) {
	eng := conf.engine
	if eng == nil {
		eng = defaultEngine()
	}

	if eng == nil {
		return LocalBenchResult{}, pqdv.ErrUnsupported
	}

	if err := checkShape(conf.Operators, conf.Threshold); err != nil {
		return LocalBenchResult{}, err
	}

	if conf.Leaves == 0 {
		return LocalBenchResult{}, errors.New("bench needs at least one leaf")
	}

	if conf.Timeout == 0 {
		conf.Timeout = 30 * time.Minute
	}

	staging, err := os.MkdirTemp(stagingBase(conf.StagingDir), "charon-pq-bench-")
	if err != nil {
		return LocalBenchResult{}, errors.Wrap(err, "create bench staging dir")
	}
	defer os.RemoveAll(staging)

	n := conf.Operators
	inboxes := make([]*benchInbox, n)

	for i := range inboxes {
		inboxes[i] = newBenchInbox()
	}

	ceremonies := make([]ceremony, n)

	var (
		cleanups []string
		wg       sync.WaitGroup
	)

	// Free the ceremonies first (the send callback never runs after), then stop the deliveries and wipe the staging.
	defer func() {
		for _, c := range ceremonies {
			if c != nil {
				c.Close()
			}
		}

		for _, inbox := range inboxes {
			inbox.close()
		}

		wg.Wait()

		for _, dir := range cleanups {
			_ = eng.CleanupStaging(dir)
		}
	}()

	start := time.Now()

	for i := range n {
		shareDir := filepath.Join(staging, "share", strconv.Itoa(i))
		outDir := filepath.Join(staging, "out", strconv.Itoa(i))

		for _, dir := range []string{shareDir, outDir} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return LocalBenchResult{}, errors.Wrap(err, "create bench dir")
			}
		}

		cleanups = append(cleanups, shareDir)

		from := i

		c, err := eng.NewCeremony(ceremonyParams{
			OperatorIdx: i,
			Operators:   n,
			Threshold:   conf.Threshold,
			Ranges:      []dvlayout.Range{{First: 0, Last: conf.Leaves - 1}},
			Session:     1,
			StagingDir:  shareDir,
			OutputDir:   outDir,
			Threads:     conf.Threads,
			Timeout:     conf.Timeout,
		}, func(peer int, tag uint64, words []uint64) bool {
			if peer < 0 || peer >= n {
				return false
			}

			return inboxes[peer].push(benchFrame{from: from, tag: tag, words: append([]uint64(nil), words...)})
		})
		if err != nil {
			return LocalBenchResult{}, errors.Wrap(err, "start bench ceremony")
		}

		ceremonies[i] = c
	}

	// One delivery goroutine per operator, in the order each peer sent its frames.
	errs := make(chan error, n)

	for i := range n {
		wg.Go(func() {
			for {
				f, ok := inboxes[i].pop()
				if !ok {
					return
				}

				if err := ceremonies[i].Deliver(f.from, f.tag, f.words); err != nil {
					errs <- errors.Wrap(err, "deliver bench frame", z.Int("operator", i))
					return
				}
			}
		})
	}

	deadline := time.Now().Add(conf.Timeout)
	done := make([]bool, n)

	for remaining := n; remaining > 0; {
		if ctx.Err() != nil {
			return LocalBenchResult{}, errors.Wrap(ctx.Err(), "bench interrupted")
		}

		if time.Now().After(deadline) {
			return LocalBenchResult{}, errors.New("bench timed out")
		}

		select {
		case err := <-errs:
			return LocalBenchResult{}, err
		default:
		}

		for i, c := range ceremonies {
			if done[i] {
				continue
			}

			_, ok, err := c.Wait(50 * time.Millisecond)
			if err != nil {
				return LocalBenchResult{}, errors.Wrap(err, "bench ceremony", z.Int("operator", i))
			}

			if ok {
				done[i] = true
				remaining--
			}
		}
	}

	res := LocalBenchResult{
		Operators: n,
		Threshold: conf.Threshold,
		Leaves:    conf.Leaves,
		Elapsed:   time.Since(start),
	}

	for _, c := range ceremonies {
		stats, err := c.Stats()
		if err != nil {
			return LocalBenchResult{}, err
		}

		res.BytesSent = append(res.BytesSent, stats.BytesSent)
	}

	return res, nil
}

type benchFrame struct {
	from  int
	tag   uint64
	words []uint64
}

// benchInbox is an unbounded FIFO of frames to one operator: the send callback never blocks on the receiver.
type benchInbox struct {
	mu     sync.Mutex
	cond   *sync.Cond
	frames []benchFrame
	closed bool
}

func newBenchInbox() *benchInbox {
	b := &benchInbox{}
	b.cond = sync.NewCond(&b.mu)

	return b
}

func (b *benchInbox) push(f benchFrame) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return false
	}

	b.frames = append(b.frames, f)
	b.cond.Signal()

	return true
}

func (b *benchInbox) pop() (benchFrame, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for len(b.frames) == 0 && !b.closed {
		b.cond.Wait()
	}

	if len(b.frames) == 0 {
		return benchFrame{}, false
	}

	f := b.frames[0]
	b.frames = b.frames[1:]

	return f, true
}

func (b *benchInbox) close() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closed = true
	b.cond.Broadcast()
}
