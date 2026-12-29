// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"math"
	"sync"
	"time"
)

// Times are the count, the average, the median and the longest of some measured times. The median is within a few
// percent of the true one.
type Times struct {
	Count   uint64
	Average time.Duration
	Median  time.Duration
	Longest time.Duration
}

// abortTag is the bit of the tag of the frame that ends a channel of tlxmss.
const abortTag = 1 << 63

const (
	// timeBuckets is the number of buckets of the times, which grow by timeBucketStep from a nanosecond to over an hour.
	timeBuckets    = 640
	timeBucketStep = 1.05
)

// timeStats collects times in buckets of growing width, in constant memory: a ceremony has millions of them.
type timeStats struct {
	count   uint64
	total   time.Duration
	longest time.Duration
	// zero counts the times that are zero or less, buckets[i] those from timeBucketStep^i nanoseconds.
	zero    uint64
	buckets [timeBuckets]uint64
}

func (s *timeStats) add(d time.Duration) {
	s.count++

	if d <= 0 {
		s.zero++
		return
	}

	s.total += d
	s.longest = max(s.longest, d)
	s.buckets[min(int(math.Log(float64(d))/math.Log(timeBucketStep)), timeBuckets-1)]++
}

func (s *timeStats) times() Times {
	if s.count == 0 {
		return Times{}
	}

	resp := Times{Count: s.count, Average: s.total / time.Duration(s.count), Longest: s.longest}

	// The median is the middle of the bucket of the time in the middle.
	seen := s.zero
	for i := 0; seen <= s.count/2 && i < timeBuckets; i++ {
		seen += s.buckets[i]
		if seen > s.count/2 {
			resp.Median = min(time.Duration(math.Pow(timeBucketStep, float64(i)+0.5)), s.longest)
		}
	}

	return resp
}

// roundTimer times the rounds of the ceremony, from its frames.
//
// The ceremony runs in rounds on channels, each with a tag: in a round an operator sends one frame to each member of
// the channel and waits for one frame of each. So the nth frame of a peer on a channel answers the nth frame to it.
//   - The response time of a peer in a round is the time from the frame to it to its answer: the network both ways
//     and the work of the peer. A peer that is ahead answers before the frame to it is sent, which counts as no wait.
//   - The local work time of a round is the time from the last answer of the round before, or from the last frame of
//     that round if the answers came before it, to the first frame of the round: the work of this operator.
type roundTimer struct {
	mu        sync.Mutex
	channels  map[uint64]*roundChannel
	responses []timeStats // by peer
	work      timeStats
}

// roundChannel is the state of one channel.
type roundChannel struct {
	peers []roundPeer
	// round is the round that this operator sends the frames of, 0 before the first. members are the peers that it
	// sent a frame of the round to, and lastSent is the time of the last of them.
	round    int
	members  []bool
	lastSent time.Time
}

// roundPeer is the state of one peer of a channel.
type roundPeer struct {
	sent, received int
	// unanswered are the times of the frames to the peer that it has not answered yet.
	unanswered []time.Time
	// arrived are the times of the last two frames of the peer, by the parity of their number: a peer is at most one
	// round ahead.
	arrived [2]time.Time
}

func newRoundTimer(peers int) *roundTimer {
	return &roundTimer{channels: make(map[uint64]*roundChannel), responses: make([]timeStats, peers)}
}

// channel returns the state of the channel of the tag.
func (r *roundTimer) channel(tag uint64) *roundChannel {
	c, ok := r.channels[tag]
	if !ok {
		c = &roundChannel{peers: make([]roundPeer, len(r.responses)), members: make([]bool, len(r.responses))}
		r.channels[tag] = c
	}

	return c
}

// sent notes a frame to the peer.
func (r *roundTimer) sent(peer int, tag uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// The frame that ends the channel.
	if tag&abortTag != 0 {
		delete(r.channels, tag&^abortTag)
		return
	}

	var (
		c   = r.channel(tag)
		p   = &c.peers[peer]
		now = time.Now()
	)

	p.sent++

	// The first frame of a round ends the local work for it.
	if p.sent > c.round {
		start, ok := c.roundEnd()
		if ok {
			r.work.add(now.Sub(start))
		}

		c.round = p.sent
		clear(c.members)
	}

	c.members[peer] = true
	c.lastSent = now

	if p.received >= p.sent {
		r.responses[peer].add(0)
		return
	}

	p.unanswered = append(p.unanswered, now)
}

// roundEnd returns the time that the round of the channel ended: its last answer, or its last frame if the answers
// came before it. It returns false before the first round, and for a round that not all its members answered.
func (c *roundChannel) roundEnd() (time.Time, bool) {
	if c.round == 0 {
		return time.Time{}, false
	}

	end := c.lastSent

	for peer, member := range c.members {
		if !member {
			continue
		}

		p := &c.peers[peer]
		if p.received < c.round {
			return time.Time{}, false
		}

		arrived := p.arrived[c.round%2]
		if arrived.After(end) {
			end = arrived
		}
	}

	return end, true
}

// received notes a frame of the peer.
func (r *roundTimer) received(peer int, tag uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// The channel ends here with the frame that ends it to the peers, not with the one of a peer.
	if tag&abortTag != 0 {
		return
	}

	var (
		p   = &r.channel(tag).peers[peer]
		now = time.Now()
	)

	p.received++
	p.arrived[p.received%2] = now

	if len(p.unanswered) == 0 {
		return
	}

	r.responses[peer].add(now.Sub(p.unanswered[0]))
	p.unanswered = p.unanswered[1:]
}

// responseTimes returns the response times of the peer so far.
func (r *roundTimer) responseTimes(peer int) Times {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.responses[peer].times()
}

// workTimes returns the local work times so far.
func (r *roundTimer) workTimes() Times {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.work.times()
}
