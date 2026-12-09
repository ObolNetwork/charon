// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/expbackoff"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/p2p"
)

// ProtocolID is the libp2p protocol of the PQ DKG frames.
//
// Each operator opens one outbound stream to each peer and writes only to it, so each direction of a peer link is one
// ordered byte stream. A stream starts with a hello, then carries frames:
//
//	hello: "CPQDKG01" || definition hash (32 B) || parameters digest (32 B)
//	frame: kind u32 || validator u32 || tag u64 || word count u64 || words (8 B each), all little endian
//
// Kinds: 1 a tlxmss frame of the ceremony of a validator, 2 the lock hash of the operator (4 words), 3 bye.
const ProtocolID protocol.ID = "/charon/pq/dkg/0.1.0"

const (
	helloMagic     = "CPQDKG01"
	helloLen       = len(helloMagic) + 64
	frameHeaderLen = 24

	kindTlxmss uint32 = 1
	kindLock   uint32 = 2
	kindBye    uint32 = 3

	// maxFrameWords caps a frame at 256 MiB.
	maxFrameWords = 1 << 25
	// maxQueuedBytes bounds the outbound queue of a peer; a full queue blocks the ceremony (backpressure).
	maxQueuedBytes = 64 << 20
	// maxPendingBytes bounds the frames of a peer held for a ceremony that has not started here yet.
	maxPendingBytes = 256 << 20
	// rttSamples caps the RTT samples kept per peer.
	rttSamples = 1000
)

type frame struct {
	kind      uint32
	validator uint32
	tag       uint64
	words     []uint64
}

// newHello returns the hello of a run: the definition hash and a digest of the parameters that all operators must share.
func newHello(defHash []byte, params [32]byte) []byte {
	var hash [32]byte

	copy(hash[:], defHash)

	resp := make([]byte, 0, helloLen)
	resp = append(resp, helloMagic...)
	resp = append(resp, hash[:]...)

	return append(resp, params[:]...)
}

func encodeFrame(kind, validator uint32, tag uint64, words []uint64) []byte {
	b := make([]byte, frameHeaderLen, frameHeaderLen+8*len(words))
	binary.LittleEndian.PutUint32(b[0:], kind)
	binary.LittleEndian.PutUint32(b[4:], validator)
	binary.LittleEndian.PutUint64(b[8:], tag)
	binary.LittleEndian.PutUint64(b[16:], uint64(len(words)))

	for _, w := range words {
		b = binary.LittleEndian.AppendUint64(b, w)
	}

	return b
}

// readFrame reads one frame and returns it with its size on the wire.
func readFrame(r io.Reader) (frame, int, error) {
	var header [frameHeaderLen]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return frame{}, 0, err //nolint:wrapcheck // io.EOF is checked by the caller.
	}

	count := binary.LittleEndian.Uint64(header[16:])
	if count > maxFrameWords {
		return frame{}, 0, errors.New("frame too large", z.U64("words", count))
	}

	buf := make([]byte, 8*count)
	if _, err := io.ReadFull(r, buf); err != nil {
		return frame{}, 0, errors.Wrap(err, "read frame words")
	}

	words := make([]uint64, count)
	for i := range words {
		words[i] = binary.LittleEndian.Uint64(buf[8*i:])
	}

	return frame{
		kind:      binary.LittleEndian.Uint32(header[0:]),
		validator: binary.LittleEndian.Uint32(header[4:]),
		tag:       binary.LittleEndian.Uint64(header[8:]),
		words:     words,
	}, frameHeaderLen + len(buf), nil
}

// outbox is the bounded queue of encoded frames to one peer.
type outbox struct {
	mu        sync.Mutex
	cond      *sync.Cond
	frames    [][]byte
	bytes     int
	closed    bool // no more frames, flush the queue
	failed    bool // the stream broke, drop the queue
	connected bool
}

func newOutbox() *outbox {
	o := new(outbox)
	o.cond = sync.NewCond(&o.mu)

	return o
}

// push queues a frame, blocking while the queue is full. It returns false once the stream is closed or broken.
func (o *outbox) push(b []byte) bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	for !o.closed && !o.failed && o.bytes >= maxQueuedBytes {
		o.cond.Wait()
	}

	if o.closed || o.failed {
		return false
	}

	o.frames = append(o.frames, b)
	o.bytes += len(b)
	o.cond.Broadcast()

	return true
}

// pop takes all queued frames, blocking while there are none. It returns false once closed and empty, or broken.
func (o *outbox) pop() ([][]byte, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()

	for len(o.frames) == 0 && !o.closed && !o.failed {
		o.cond.Wait()
	}

	if o.failed || len(o.frames) == 0 {
		return nil, false
	}

	frames := o.frames
	o.frames, o.bytes = nil, 0
	o.cond.Broadcast()

	return frames, true
}

func (o *outbox) close() {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.closed = true
	o.cond.Broadcast()
}

func (o *outbox) fail() {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.failed = true
	o.frames, o.bytes = nil, 0
	o.cond.Broadcast()
}

func (o *outbox) setConnected() {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.connected = true
}

func (o *outbox) isConnected() bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.connected
}

// inbound routes the frames of one peer to the ceremony of their validator.
type inbound struct {
	mu sync.Mutex
	// cur is the validator whose ceremony runs or runs next; frames of earlier validators are dropped.
	cur          int
	c            ceremony
	pending      map[int][]frame
	pendingBytes int
	connected    bool
	final        bool // the lock hash arrived; a closed stream is then no failure
	gone         bool
	lockHash     []byte
	bye          bool
}

// transport carries the frames of the ceremonies between the operators over libp2p.
type transport struct {
	host  host.Host
	self  int
	peers []peer.ID
	hello []byte

	out  []*outbox
	in   []*inbound
	sent []atomic.Uint64
	recv []atomic.Uint64

	mu    sync.Mutex
	fatal error
	rtts  [][]float64
	links [][2]string // the last seen connection type and remote address of each peer
}

func newTransport(h host.Host, self int, peers []peer.ID, hello []byte) *transport {
	t := &transport{
		host:  h,
		self:  self,
		peers: peers,
		hello: hello,
		out:   make([]*outbox, len(peers)),
		in:    make([]*inbound, len(peers)),
		sent:  make([]atomic.Uint64, len(peers)),
		recv:  make([]atomic.Uint64, len(peers)),
		rtts:  make([][]float64, len(peers)),
		links: make([][2]string, len(peers)),
	}

	for i := range peers {
		t.out[i] = newOutbox()
		t.in[i] = &inbound{pending: make(map[int][]frame)}
	}

	return t
}

// start registers the stream handler and opens the outbound streams.
func (t *transport) start(ctx context.Context) {
	t.host.SetStreamHandler(ProtocolID, func(s network.Stream) {
		t.handle(ctx, s)
	})

	for i := range t.peers {
		if i == t.self {
			continue
		}

		go t.runWriter(ctx, i)
	}

	go func() {
		<-ctx.Done()

		for _, o := range t.out {
			o.fail()
		}
	}()
}

func (t *transport) stop() {
	t.host.RemoveStreamHandler(ProtocolID)

	for _, o := range t.out {
		o.fail()
	}
}

func (t *transport) setFatal(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.fatal == nil {
		t.fatal = err
	}
}

// err returns the first fatal transport error.
func (t *transport) err() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.fatal
}

func (t *transport) name(idx int) string {
	return p2p.PeerName(t.peers[idx])
}

func (t *transport) index(id peer.ID) int {
	for i, p := range t.peers {
		if p == id && i != t.self {
			return i
		}
	}

	return -1
}

func (t *transport) runWriter(ctx context.Context, idx int) {
	o := t.out[idx]
	backoff := expbackoff.New(ctx, expbackoff.WithFastConfig(), expbackoff.WithMaxDelay(time.Second))

	var (
		s   network.Stream
		err error
	)

	for {
		s, err = t.host.NewStream(network.WithAllowLimitedConn(ctx, "pqdkg"), t.peers[idx], ProtocolID)
		if ctx.Err() != nil {
			return
		} else if err == nil {
			break
		}

		log.Debug(ctx, "Open PQ DKG stream", z.Str("peer", t.name(idx)), z.Err(err))
		backoff()
	}

	w := bufio.NewWriterSize(s, 1<<16)

	if _, err := w.Write(t.hello); err != nil || w.Flush() != nil {
		_ = s.Reset()

		t.setFatal(errors.New("send hello to peer", z.Str("peer", t.name(idx))))
		o.fail()

		return
	}

	o.setConnected()

	label := t.name(idx)

	for {
		frames, ok := o.pop()
		if !ok {
			break
		}

		for _, b := range frames {
			if _, err := w.Write(b); err != nil {
				t.writeFailed(ctx, idx, s, err)
				return
			}

			sentBytes.WithLabelValues(label).Add(float64(len(b)))
			t.sent[idx].Add(uint64(len(b)))
		}

		if err := w.Flush(); err != nil {
			t.writeFailed(ctx, idx, s, err)
			return
		}
	}

	_ = s.CloseWrite()
}

func (t *transport) writeFailed(ctx context.Context, idx int, s network.Stream, err error) {
	_ = s.Reset()

	t.out[idx].fail()

	if ctx.Err() == nil && !t.isFinal(idx) {
		t.setFatal(errors.Wrap(err, "send to peer", z.Str("peer", t.name(idx))))
	}
}

func (t *transport) isFinal(idx int) bool {
	in := t.in[idx]

	in.mu.Lock()
	defer in.mu.Unlock()

	return in.final
}

func (t *transport) handle(ctx context.Context, s network.Stream) {
	idx := t.index(s.Conn().RemotePeer())
	if idx < 0 {
		_ = s.Reset()
		return
	}

	in := t.in[idx]
	r := bufio.NewReaderSize(s, 1<<16)

	hello := make([]byte, helloLen)
	if _, err := io.ReadFull(r, hello); err != nil {
		_ = s.Reset()
		return
	}

	if !bytes.Equal(hello, t.hello) {
		_ = s.Reset()

		failuresCounter.WithLabelValues(reasonConfig).Inc()
		t.setFatal(errors.New("peer runs another PQ DKG: the definition and the --pq-* flags must match at all operators", z.Str("peer", t.name(idx))))

		return
	}

	in.mu.Lock()
	if in.connected {
		in.mu.Unlock()

		_ = s.Reset()

		t.peerGone(idx, errors.New("peer opened a second stream, it restarted"))

		return
	}

	in.connected = true
	in.mu.Unlock()

	label := t.name(idx)

	for {
		f, n, err := readFrame(r)
		if err != nil {
			if in.isFinal() {
				_ = s.Close()
				return
			}

			_ = s.Reset()

			if ctx.Err() == nil {
				t.peerGone(idx, err)
			}

			return
		}

		receivedBytes.WithLabelValues(label).Add(float64(n))
		t.recv[idx].Add(uint64(n))

		if err := t.dispatch(idx, f); err != nil {
			_ = s.Reset()

			t.setFatal(err)

			return
		}
	}
}

func (in *inbound) isFinal() bool {
	in.mu.Lock()
	defer in.mu.Unlock()

	return in.final
}

func (t *transport) dispatch(idx int, f frame) error {
	in := t.in[idx]

	in.mu.Lock()
	defer in.mu.Unlock()

	switch f.kind {
	case kindTlxmss:
		v := int(f.validator)

		switch {
		case v < in.cur:
			return nil // A late frame of a finished ceremony, as an abort frame of a dropped channel.
		case v == in.cur && in.c != nil:
			if err := in.c.Deliver(idx, f.tag, f.words); err != nil {
				return errors.Wrap(err, "deliver frame", z.Str("peer", t.name(idx)))
			}

			return nil
		default:
			in.pendingBytes += 8 * len(f.words)
			if in.pendingBytes > maxPendingBytes {
				return errors.New("peer runs too far ahead", z.Str("peer", t.name(idx)), z.Int("validator", v))
			}

			in.pending[v] = append(in.pending[v], f)

			return nil
		}
	case kindLock:
		if len(f.words) != 4 {
			return errors.New("malformed lock hash frame", z.Str("peer", t.name(idx)))
		}

		in.lockHash = encodeWords(f.words)
		in.final = true

		return nil
	case kindBye:
		in.bye = true
		return nil
	default:
		return errors.New("unknown frame kind", z.Str("peer", t.name(idx)), z.U64("kind", uint64(f.kind)))
	}
}

func (t *transport) peerGone(idx int, err error) {
	in := t.in[idx]

	in.mu.Lock()
	in.gone = true

	if in.c != nil {
		_ = in.c.PeerGone(idx)
	}
	in.mu.Unlock()

	failuresCounter.WithLabelValues(reasonPeerGone).Inc()
	t.setFatal(errors.Wrap(err, "peer disconnected from the PQ DKG", z.Str("peer", t.name(idx))))
}

// setCeremony routes the frames of validator v to c, first those that arrived before it started.
func (t *transport) setCeremony(v int, c ceremony) error {
	for idx, in := range t.in {
		if idx == t.self {
			continue
		}

		if err := in.set(idx, v, c); err != nil {
			return errors.Wrap(err, "deliver pending frame", z.Str("peer", t.name(idx)))
		}
	}

	return nil
}

func (in *inbound) set(idx, v int, c ceremony) error {
	in.mu.Lock()
	defer in.mu.Unlock()

	in.cur, in.c = v, c

	for _, f := range in.pending[v] {
		if err := c.Deliver(idx, f.tag, f.words); err != nil {
			return err
		}
	}

	for k, frames := range in.pending {
		if k <= v {
			for _, f := range frames {
				in.pendingBytes -= 8 * len(f.words)
			}

			delete(in.pending, k)
		}
	}

	if in.gone {
		return c.PeerGone(idx)
	}

	return nil
}

// clearCeremony stops routing frames to the ceremony of validator v; later frames of v are dropped.
func (t *transport) clearCeremony(v int) {
	for _, in := range t.in {
		in.mu.Lock()
		in.cur, in.c = v+1, nil
		in.mu.Unlock()
	}
}

// sender returns the send function of the ceremony of validator v.
func (t *transport) sender(v int) sendFunc {
	return func(peer int, tag uint64, words []uint64) bool {
		if peer < 0 || peer >= len(t.out) || peer == t.self {
			return false
		}

		return t.out[peer].push(encodeFrame(kindTlxmss, uint32(v), tag, words))
	}
}

// broadcast sends a control frame to all peers.
func (t *transport) broadcast(kind uint32, words []uint64) {
	for i, o := range t.out {
		if i != t.self {
			o.push(encodeFrame(kind, 0, 0, words))
		}
	}
}

// waitFor polls cond until it holds, the context ends or a fatal error occurs, and logs the missing peers.
func (t *transport) waitFor(ctx context.Context, timeout time.Duration, what string, missing func() []string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	lastLog := time.Now()

	for {
		m := missing()
		if len(m) == 0 {
			return nil
		}

		if err := t.err(); err != nil {
			return err
		}

		if time.Since(lastLog) > 10*time.Second {
			log.Info(ctx, "Waiting for peers", z.Str("step", what), z.Any("missing", m))

			lastLog = time.Now()
		}

		select {
		case <-ctx.Done():
			return errors.New("timeout waiting for peers", z.Str("step", what), z.Any("missing", m))
		case <-ticker.C:
		}
	}
}

// awaitConnected waits until the streams to and from all peers are open.
func (t *transport) awaitConnected(ctx context.Context, timeout time.Duration) error {
	return t.waitFor(ctx, timeout, "connect", func() []string {
		var resp []string

		for i, in := range t.in {
			if i == t.self {
				continue
			}

			in.mu.Lock()
			ok := in.connected
			in.mu.Unlock()

			if !ok || !t.out[i].isConnected() {
				resp = append(resp, t.name(i))
			}
		}

		return resp
	})
}

// exchangeLockHash sends the lock hash and returns the peers with another lock hash.
func (t *transport) exchangeLockHash(ctx context.Context, hash [32]byte, timeout time.Duration) ([]int, error) {
	t.broadcast(kindLock, decodeWords(hash[:]))

	err := t.waitFor(ctx, timeout, "lock", func() []string {
		var resp []string

		for i, in := range t.in {
			if i == t.self {
				continue
			}

			in.mu.Lock()
			ok := in.lockHash != nil
			in.mu.Unlock()

			if !ok {
				resp = append(resp, t.name(i))
			}
		}

		return resp
	})
	if err != nil {
		return nil, err
	}

	var mismatch []int

	for i, in := range t.in {
		if i == t.self {
			continue
		}

		in.mu.Lock()
		if !bytes.Equal(in.lockHash, hash[:]) {
			mismatch = append(mismatch, i)
		}
		in.mu.Unlock()
	}

	return mismatch, nil
}

// finish says bye, flushes the streams and waits briefly for the byes of the peers.
func (t *transport) finish(ctx context.Context) {
	t.broadcast(kindBye, nil)

	for _, o := range t.out {
		o.close()
	}

	_ = t.waitFor(ctx, 10*time.Second, "bye", func() []string {
		var resp []string

		for i, in := range t.in {
			if i == t.self {
				continue
			}

			in.mu.Lock()
			ok := in.bye || in.gone
			in.mu.Unlock()

			if !ok {
				resp = append(resp, t.name(i))
			}
		}

		return resp
	})
}

// startRTT samples the round-trip time to each peer, once connected.
func (t *transport) startRTT(ctx context.Context) {
	for i := range t.peers {
		if i != t.self {
			go t.sampleRTT(ctx, i)
		}
	}
}

// sampleRTT pings a peer at once and then every 10 seconds, and keeps the round-trip times.
func (t *transport) sampleRTT(ctx context.Context, idx int) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}

		pingCtx, cancel := context.WithTimeout(network.WithAllowLimitedConn(ctx, "pqdkg"), 5*time.Second)

		res := <-ping.Ping(pingCtx, t.host, t.peers[idx])

		cancel()

		if res.Error != nil {
			continue
		}

		t.mu.Lock()
		if len(t.rtts[idx]) < rttSamples {
			t.rtts[idx] = append(t.rtts[idx], float64(res.RTT.Microseconds())/1000)
		}
		t.mu.Unlock()
	}
}

// peerReports returns the link numbers of the peers.
func (t *transport) peerReports() []ReportPeer {
	var resp []ReportPeer

	for i, p := range t.peers {
		if i == t.self {
			continue
		}

		rp := ReportPeer{
			Index:         i,
			PeerID:        p.String(),
			Name:          t.name(i),
			SentBytes:     t.sent[i].Load(),
			ReceivedBytes: t.recv[i].Load(),
			Connection:    "none",
			RTTMillis:     []float64{},
		}

		t.mu.Lock()
		rp.Connection, rp.RemoteAddr = t.links[i][0], t.links[i][1]
		t.mu.Unlock()

		if rp.Connection == "" {
			rp.Connection = "none"
		}

		t.mu.Lock()
		rp.RTTMillis = append(rp.RTTMillis, t.rtts[i]...)
		t.mu.Unlock()

		resp = append(resp, rp)
	}

	return resp
}

// noteLinks records the connection type (direct or relay) and remote address of each connected peer.
func (t *transport) noteLinks() {
	for i, p := range t.peers {
		if i == t.self {
			continue
		}

		var link [2]string

		for _, conn := range t.host.Network().ConnsToPeer(p) {
			link = [2]string{"relay", conn.RemoteMultiaddr().String()}
			if !conn.Stat().Limited {
				link[0] = "direct"
				break
			}
		}

		if link[0] == "" {
			continue
		}

		t.mu.Lock()
		t.links[i] = link
		t.mu.Unlock()
	}
}

// counters returns the wire bytes sent to and received from each peer so far.
func (t *transport) counters() (sent []uint64, recv []uint64) {
	sent = make([]uint64, len(t.peers))
	recv = make([]uint64, len(t.peers))

	for i := range t.peers {
		sent[i] = t.sent[i].Load()
		recv[i] = t.recv[i].Load()
	}

	return sent, recv
}

func decodeWords(b []byte) []uint64 {
	words := make([]uint64, len(b)/8)
	for i := range words {
		words[i] = binary.LittleEndian.Uint64(b[8*i:])
	}

	return words
}

func encodeWords(words []uint64) []byte {
	b := make([]byte, 0, 8*len(words))
	for _, w := range words {
		b = binary.LittleEndian.AppendUint64(b, w)
	}

	return b
}
