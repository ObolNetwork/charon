// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bufio"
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
	"github.com/libp2p/go-msgio/pbio"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/expbackoff"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	pb "github.com/obolnetwork/charon/dkg/dkgpb/v1"
	"github.com/obolnetwork/charon/p2p"
)

// ProtocolID is the libp2p protocol of the PQ DKG frames.
//
// Before any frame, the operators agree via charon's dkg/sync protocol on the definition hash and the PQ parameters
// (see newSession). Each operator then opens one long-lived outbound stream to each peer and writes only to it, so
// each direction of a peer link is one ordered stream; per-message streams would not scale to the millions of frames
// of a ceremony. The stream carries varint length-delimited dkgpb.v1.TlxmssFrame messages, as charon's pbio-based
// protocols do: the frames of the ceremony of a validator, and finally one frame with done set, after which the
// sender closes the stream. A stream that ends without done means the peer is gone.
const ProtocolID protocol.ID = "/charon/dkg/tlxmss/0.1.0"

const (
	// maxFrameWords caps the payload of a frame at 256 MiB.
	maxFrameWords = 1 << 25
	// maxFrameSize caps a frame message on the wire: the payload and its few header fields.
	maxFrameSize = 8*maxFrameWords + 64
	// maxQueuedBytes bounds the outbound queue of a peer; a full queue blocks the ceremony (backpressure).
	maxQueuedBytes = 64 << 20
	// maxPendingBytes bounds the frames of a peer held for a ceremony that has not started here yet.
	maxPendingBytes = 256 << 20
	// rttSamples caps the RTT samples kept per peer.
	rttSamples = 1000
)

type frame struct {
	validator uint32
	tag       uint64
	words     []uint64
	done      bool
}

// encodeFrame returns the varint length-delimited TlxmssFrame of the words.
func encodeFrame(validator uint32, tag uint64, words []uint64, done bool) []byte {
	msg := &pb.TlxmssFrame{
		Validator: validator,
		Tag:       tag,
		Payload:   encodeWords(words),
		Done:      done,
	}

	size := proto.Size(msg)
	b := protowire.AppendVarint(make([]byte, 0, protowire.SizeVarint(uint64(size))+size), uint64(size))

	b, err := proto.MarshalOptions{}.MarshalAppend(b, msg)
	if err != nil {
		panic(err) // A TlxmssFrame of scalars and bytes always marshals.
	}

	return b
}

// newFrameReader returns a reader of length-delimited TlxmssFrame messages.
func newFrameReader(r io.Reader) pbio.Reader {
	return pbio.NewDelimitedReader(r, maxFrameSize)
}

// readFrame reads one frame and returns it with its size on the wire.
func readFrame(r pbio.Reader) (frame, int, error) {
	msg := new(pb.TlxmssFrame)
	if err := r.ReadMsg(msg); err != nil {
		return frame{}, 0, err
	}

	payload := msg.GetPayload()
	if len(payload)%8 != 0 {
		return frame{}, 0, errors.New("malformed frame payload", z.Int("len", len(payload)))
	}

	size := proto.Size(msg)

	return frame{
		validator: msg.GetValidator(),
		tag:       msg.GetTag(),
		words:     decodeWords(payload),
		done:      msg.GetDone(),
	}, protowire.SizeVarint(uint64(size)) + size, nil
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

func (o *outbox) isFailed() bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.failed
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
	final        bool // the done frame arrived; a closed stream is then no failure
	gone         bool
}

// transport carries the frames of the ceremonies between the operators over libp2p.
type transport struct {
	host  host.Host
	proto protocol.ID
	self  int
	peers []peer.ID

	out     []*outbox
	writers sync.WaitGroup
	in      []*inbound
	sent    []atomic.Uint64
	recv    []atomic.Uint64

	mu    sync.Mutex
	fatal error
	rtts  [][]float64
	links [][2]string // the last seen connection type and remote address of each peer
	// security is the security protocol of the frame streams of each peer, and hybrid whether p2p.RequireHybrid
	// accepted them.
	security []string
	hybrid   []bool
}

func newTransport(h host.Host, protoID protocol.ID, self int, peers []peer.ID) *transport {
	t := &transport{
		host:  h,
		proto: protoID,
		self:  self,
		peers: peers,
		out:   make([]*outbox, len(peers)),
		in:    make([]*inbound, len(peers)),
		sent:  make([]atomic.Uint64, len(peers)),
		recv:  make([]atomic.Uint64, len(peers)),
		rtts:  make([][]float64, len(peers)),
		links: make([][2]string, len(peers)),

		security: make([]string, len(peers)),
		hybrid:   make([]bool, len(peers)),
	}

	for i := range peers {
		t.out[i] = newOutbox()
		t.in[i] = &inbound{pending: make(map[int][]frame)}
	}

	return t
}

// listen registers the stream handler.
func (t *transport) listen(ctx context.Context) {
	t.host.SetStreamHandler(t.proto, func(s network.Stream) {
		t.handle(ctx, s)
	})
}

// open opens the outbound streams. Call it once all peers listen: libp2p negotiates the protocol of a stream lazily,
// with its first frame, so an open stream does not show that the peer accepts it.
func (t *transport) open(ctx context.Context) {
	for i := range t.peers {
		if i == t.self {
			continue
		}

		t.writers.Go(func() { t.runWriter(ctx, i) })
	}

	go func() {
		<-ctx.Done()

		for _, o := range t.out {
			o.fail()
		}
	}()
}

func (t *transport) stop() {
	t.host.RemoveStreamHandler(t.proto)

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
		s, err = t.host.NewStream(network.WithAllowLimitedConn(ctx, "pqdkg"), t.peers[idx], t.proto)
		if ctx.Err() != nil {
			return
		} else if err == nil {
			break
		}

		log.Debug(ctx, "Open PQ DKG stream", z.Str("peer", t.name(idx)), z.Err(err))
		backoff()
	}

	if err := t.checkHybrid(idx, s); err != nil {
		_ = s.Reset()

		o.fail()
		t.setFatal(err)

		return
	}

	w := bufio.NewWriterSize(s, 1<<16)

	o.setConnected()

	label := t.name(idx)

	onWrite := func(n int) {
		sentBytes.WithLabelValues(label).Add(float64(n))
		t.sent[idx].Add(uint64(n))
	}

	if err := drain(o, w, onWrite); err != nil {
		t.writeFailed(ctx, idx, s, err)
		return
	}

	if o.isFailed() {
		// The run failed or ended early: the peer must not take the stream end for a finished run.
		_ = s.Reset()
		return
	}

	_ = s.CloseWrite()
}

// drain writes the queued frames of o to w, flushing after each batch, until o is closed and empty or broken. It
// calls onWrite with the size of each written frame.
func drain(o *outbox, w *bufio.Writer, onWrite func(int)) error {
	for {
		frames, ok := o.pop()
		if !ok {
			return nil
		}

		for _, b := range frames {
			if _, err := w.Write(b); err != nil {
				return errors.Wrap(err, "write frame")
			}

			onWrite(len(b))
		}

		if err := w.Flush(); err != nil {
			return errors.Wrap(err, "flush frames")
		}
	}
}

func (t *transport) writeFailed(ctx context.Context, idx int, s network.Stream, err error) {
	_ = s.Reset()

	t.out[idx].fail()

	if ctx.Err() == nil && !t.isFinal(idx) {
		t.setFatal(errors.Wrap(err, "send to peer", z.Str("peer", t.name(idx))))
	}
}

// checkHybrid records the security protocol of a frame stream of a peer and returns an error unless it is the hybrid
// transport: no ceremony frame is written to or read from such a stream.
func (t *transport) checkHybrid(idx int, s network.Stream) error {
	err := p2p.RequireHybrid(t.host, s)

	t.mu.Lock()
	if t.security[idx] == "" || err != nil {
		t.security[idx], t.hybrid[idx] = p2p.ConnSecurity(s.Conn()), err == nil
	}
	t.mu.Unlock()

	if err != nil {
		hybridRefusedCounter.WithLabelValues(t.name(idx)).Inc()
		return errors.Wrap(err, "PQ DKG stream", z.Str("peer", t.name(idx)))
	}

	return nil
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

	if err := t.checkHybrid(idx, s); err != nil {
		_ = s.Reset()

		t.setFatal(err)

		return
	}

	in := t.in[idx]
	r := newFrameReader(s)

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

	if in.final {
		return errors.New("frame after done", z.Str("peer", t.name(idx)))
	}

	if f.done {
		in.final = true
		return nil
	}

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

		return t.out[peer].push(encodeFrame(uint32(v), tag, words, false))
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

// awaitConnected waits until the streams to all peers are open.
func (t *transport) awaitConnected(ctx context.Context, timeout time.Duration) error {
	return t.waitFor(ctx, timeout, "connect", func() []string {
		var resp []string

		for i := range t.peers {
			if i == t.self {
				continue
			}

			if !t.out[i].isConnected() {
				resp = append(resp, t.name(i))
			}
		}

		return resp
	})
}

// finish sends the done frame, flushes and closes the streams, and waits briefly for the done frames of the peers.
func (t *transport) finish(ctx context.Context) {
	for i, o := range t.out {
		if i != t.self {
			o.push(encodeFrame(0, 0, nil, true))
			o.close()
		}
	}

	flushed := make(chan struct{})

	go func() {
		t.writers.Wait()
		close(flushed)
	}()

	select {
	case <-flushed:
	case <-ctx.Done():
	case <-time.After(time.Minute):
		log.Warn(ctx, "Timeout flushing the PQ DKG streams", nil)
	}

	_ = t.waitFor(ctx, 10*time.Second, "done", func() []string {
		var resp []string

		for i, in := range t.in {
			if i == t.self {
				continue
			}

			in.mu.Lock()
			ok := in.final || in.gone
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
			Connection:    connNone,
			RTTMillis:     []float64{},
		}

		t.mu.Lock()
		rp.Connection, rp.RemoteAddr = t.links[i][0], t.links[i][1]
		rp.Security, rp.Hybrid = t.security[i], t.hybrid[i]
		t.mu.Unlock()

		if rp.Connection == "" {
			rp.Connection = connNone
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

		conn, addr := linkType(t.host, p)
		if conn == connNone {
			continue
		}

		t.mu.Lock()
		t.links[i] = [2]string{conn, addr}
		t.mu.Unlock()
	}
}

// Connection types of a peer link.
const (
	connDirect = "direct"
	connRelay  = "relay"
	connNone   = "none"
)

// linkType returns direct if a direct connection to the peer is open, else relay (or none), with the remote address.
func linkType(h host.Host, pID peer.ID) (conn string, addr string) {
	conn = connNone

	for _, c := range h.Network().ConnsToPeer(pID) {
		conn, addr = connRelay, c.RemoteMultiaddr().String()
		if !c.Stat().Limited {
			return connDirect, addr
		}
	}

	return conn, addr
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
