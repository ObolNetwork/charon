// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"math/bits"
	"runtime"
	"sync"
	"time"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// This file estimates the speed of one operator in a threshold leanXMSS key ceremony without the tlxmss library.
// It measures how fast this machine does stand-in work for each stage of the ceremony, and scales the CPU time
// tlxmss needs per leaf on a reference machine by it. It is a first attempt, compared with tlxmss on one machine.

// Constants of the ceremony at leanVM bindings-v0.24.0-beta.1, from tlxmss doc/dkg.md.
const (
	// pqHashesPerLeaf are the hashes the operators evaluate jointly per leaf: 80 chains of 3 steps and one commitment.
	pqHashesPerLeaf = 80*3 + 1
	pqANDsPerHash   = 36992
	// pqTrafficOverhead is the measured traffic over the traffic of the AND gates alone, at 3-of-4.
	pqTrafficOverhead = 1.022
	// pqScratchSize is the size of the buffers the stand-in work runs over.
	pqScratchSize = 1 << 20
	// pqSlice is the longest time one stage is measured for before the next one takes its turn.
	pqSlice = time.Second
)

// Stages of the work of an operator.
const (
	pqStageStreams = iota
	pqStageCircuit
	pqStageLift
	pqStageAccumulate
	pqStageFold
	pqStageOther
	pqNumStages
)

// pqShape is a t-of-n cluster.
type pqShape struct {
	n, t int
}

// validate returns an error unless the ceremony supports the shape (tlxmss doc/dkg.md, 4.1).
func (s pqShape) validate() error {
	m := s.m()
	if s.n < 2 || s.t < 1 || s.t > s.n || s.t-1 < m || s.n-s.t+1 <= m {
		return errors.New("unsupported cluster shape", z.Int("operators", s.n), z.Int("threshold", s.t))
	}

	return nil
}

// m is the size of an MPC term, the number of operators the MPC stays private against.
func (s pqShape) m() int {
	return (s.n - 1) / 2
}

// held is the number of MPC terms one operator holds.
func (s pqShape) held() float64 {
	return pqBinom(s.n-1, s.m())
}

// pairs is the number of term pairs one operator multiplies at each AND gate.
func (s pqShape) pairs() float64 {
	terms := pqBinom(s.n, s.m())

	return terms * terms / float64(s.n)
}

// bytesPerLeaf is the traffic one operator sends per leaf in collector mode. Per AND gate it sends its
// contribution to the collector, and as the collector the result to the other holders of the term.
func (s pqShape) bytesPerLeaf() float64 {
	bitsPerAND := float64(2*s.n-s.m()-2) / float64(s.n)

	return pqHashesPerLeaf * pqANDsPerHash * bitsPerAND / 8 * pqTrafficOverhead
}

// pqMeasuredCost is the CPU time one operator spends per leaf in each stage, in milliseconds, by the number of
// operators, as an instrumented tlxmss measured it on the reference machine (Intel i5-1135G7, all 8 threads busy).
var pqMeasuredCost = map[int][pqNumStages]float64{
	3: {1.00, 6.48, 4.22, 7.52, 2.23, 6.45},
	4: {1.65, 9.92, 6.51, 11.71, 2.39, 10.15},
	5: {2.82, 20.77, 12.36, 27.25, 2.49, 17.01},
	7: {7.43, 85.28, 58.60, 135.94, 2.80, 45.00},
}

// cost returns the CPU time of one operator per leaf in each stage on the reference machine, in milliseconds, and
// whether it was measured. Without a measurement it is a fit of the measured ones to the held terms, the pairs and
// the peers, which grows less certain with every operator beyond the measured 7.
func (s pqShape) cost() ([pqNumStages]float64, bool) {
	c, ok := pqMeasuredCost[s.n]
	if ok {
		return c, true
	}

	held, pairs, peers := s.held(), s.pairs(), float64(s.n-1)

	return [pqNumStages]float64{
		pqStageStreams:    0.286 * (held + peers),
		pqStageCircuit:    3.4*held + 0.041*pairs,
		pqStageLift:       2.1 * held,
		pqStageAccumulate: 3.15*held + 0.42*pairs,
		pqStageFold:       2.4,
		pqStageOther:      1.4*peers + 1.83*held,
	}, false
}

func pqBinom(n, k int) float64 {
	res := 1.0
	for i := 1; i <= k; i++ {
		res = res * float64(n-k+i) / float64(i)
	}

	return res
}

// pqRefRate is the bytes one thread of the reference machine processes per millisecond in the stand-in work of each
// stage with all its threads busy, as runPQSim measures it there.
var pqRefRate = [pqNumStages]float64{
	pqStageStreams:    2_403_000,
	pqStageCircuit:    1_503_000,
	pqStageLift:       6_483_000,
	pqStageAccumulate: 1_490_000,
	pqStageFold:       6_613_000,
	pqStageOther:      4_104_000,
}

// pqSimResult is the estimated speed of this machine as one operator of a cluster, with the other operators and
// the network not limiting it.
type pqSimResult struct {
	LeavesPerSecond float64
	// BytesPerLeaf is the traffic the operator sends to all its peers together for one leaf.
	BytesPerLeaf float64
	// Measured is false if the cost of the shape is extrapolated from smaller clusters.
	Measured bool
	// Rates are the bytes one thread processed per millisecond in the stand-in work of each stage.
	Rates [pqNumStages]float64
}

// runPQSim measures the stand-in work of each stage on all threads, in turns, for about the duration in all, and
// returns the speed the shape's ceremony would have at those rates.
func runPQSim(ctx context.Context, s pqShape, duration time.Duration) (pqSimResult, error) {
	err := s.validate()
	if err != nil {
		return pqSimResult{}, err
	}

	if duration <= 0 {
		return pqSimResult{}, errors.New("simulation needs a duration")
	}

	works := make([]*pqWork, runtime.GOMAXPROCS(0))
	for i := range works {
		works[i] = newPQWork(byte(i))
	}

	var (
		bytes, millis [pqNumStages]float64
		slice         = min(pqSlice, duration/pqNumStages)
		start         = time.Now()
	)

	for round := 0; round == 0 || time.Since(start) < duration; round++ {
		for stage := range pqNumStages {
			b, ms := measurePQStage(ctx, works, stage, slice)
			bytes[stage] += b
			millis[stage] += ms
		}

		if ctx.Err() != nil {
			return pqSimResult{}, errors.Wrap(ctx.Err(), "simulation interrupted")
		}
	}

	cost, measured := s.cost()
	res := pqSimResult{BytesPerLeaf: s.bytesPerLeaf(), Measured: measured}

	// The time of a leaf on one thread of this machine: the reference time of each stage, scaled by how much
	// slower or faster this machine does the stage's stand-in work.
	var leafMillis float64

	for stage := range pqNumStages {
		res.Rates[stage] = bytes[stage] / millis[stage]
		leafMillis += cost[stage] * pqRefRate[stage] / res.Rates[stage]
	}

	res.LeavesPerSecond = float64(len(works)) * 1000 / leafMillis

	return res, nil
}

// measurePQStage runs the stand-in work of a stage on all threads for the duration and returns the bytes they
// processed and the milliseconds they took together. Each thread does at least one pass.
func measurePQStage(ctx context.Context, works []*pqWork, stage int, duration time.Duration) (bytes, millis float64) {
	var (
		wg         sync.WaitGroup
		passes     = make([]float64, len(works))
		workMillis = make([]float64, len(works))
	)

	for i, w := range works {
		wg.Go(func() {
			start := time.Now()

			for pass := 0; pass == 0 || (time.Since(start) < duration && ctx.Err() == nil); pass++ {
				w.do(stage)

				passes[i]++
			}

			workMillis[i] = float64(time.Since(start)) / float64(time.Millisecond)
		})
	}

	wg.Wait()

	for i := range works {
		bytes += passes[i] * pqScratchSize
		millis += workMillis[i]
	}

	return bytes, millis
}

// pqWork is the stand-in work of the stages of one thread, over buffers of its own.
type pqWork struct {
	stream     cipher.Stream
	mac        cipher.AEAD
	a, b, c    []byte
	wa, wb, wc []uint64
}

func newPQWork(id byte) *pqWork {
	key := make([]byte, 16)
	key[0] = id

	// A 16-byte key is a valid AES key, so neither call fails.
	block, _ := aes.NewCipher(key)
	mac, _ := cipher.NewGCM(block)

	w := &pqWork{
		stream: cipher.NewCTR(block, make([]byte, aes.BlockSize)), //nolint:gosec // Stand-in work, not encryption.
		mac:    mac,
		a:      make([]byte, pqScratchSize),
		b:      make([]byte, pqScratchSize),
		c:      make([]byte, pqScratchSize),
		wa:     make([]uint64, pqScratchSize/8),
		wb:     make([]uint64, pqScratchSize/8),
		wc:     make([]uint64, pqScratchSize/8),
	}

	// Fill the buffers, so the work reads real memory and not the untouched pages of a fresh allocation.
	w.stream.XORKeyStream(w.a, w.a)
	w.stream.XORKeyStream(w.b, w.b)

	for i := range w.wa {
		w.wa[i] = uint64(i) * 0x9e3779b97f4a7c15
		w.wb[i] = bits.RotateLeft64(w.wa[i], 17)
	}

	return w
}

// do runs the stand-in work of a stage once over the buffers.
func (w *pqWork) do(stage int) {
	switch stage {
	case pqStageStreams:
		// AES in counter mode, as the pseudorandom streams of tlxmss.
		w.stream.XORKeyStream(w.c, w.a)
	case pqStageCircuit:
		// Plain word operations, as the linear steps of the hash and the recording of the AND tuples.
		for i := range w.wc {
			w.wc[i] ^= bits.RotateLeft64(w.wa[i]^w.wb[i], 1)
		}
	case pqStageLift, pqStageFold:
		// GHASH, for the carry-less multiplications of the binary field.
		var (
			nonce [12]byte
			tag   [16]byte
		)

		w.c[0] ^= w.mac.Seal(tag[:0], nonce[:], nil, w.a)[0]
	case pqStageAccumulate:
		// Vectorised bitwise operations.
		subtle.XORBytes(w.c, w.a, w.b)
	default:
		// Copies, for the handling of the messages.
		copy(w.c, w.a)
	}
}
