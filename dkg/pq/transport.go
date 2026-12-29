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

// protocolID is the libp2p protocol of the frames of the key ceremony. Each operator opens one long-lived stream to
// each peer and only writes to it: a hello, the frames of the ceremony in order, and a last message with done set. A
// stream that ends without done means the peer is gone.
const protocolID protocol.ID = "/charon/dkg/tlxmss/0.1.0"

const (
	// maxFrameSize caps a frame message on the wire: a payload of 256 MiB and its few header fields.
	maxFrameSize = 256<<20 + 64
	// maxQueuedBytes bounds the outbound queue of a peer; a full queue blocks the ceremony (backpressure).
	maxQueuedBytes = 64 << 20
	// maxPendingBytes bounds the frames of a peer held until the ceremony starts here.
	maxPendingBytes = 256 << 20
)

// firstError keeps the first error that is set.
type firstError struct {
	first atomic.Pointer[error]
}

// set keeps the error and returns true if it is the first.
func (e *firstError) set(err error) bool {
	return e.first.CompareAndSwap(nil, &err)
}

func (e *firstError) get() error {
	p := e.first.Load()
	if p == nil {
		return nil
	}

	return *p
}

type frame struct {
	tag   uint64
	words []uint64
	hello bool
	done  bool
}

// encodeFrame returns the varint length-delimited TlxmssFrame of the words.
func encodeFrame(tag uint64, words []uint64) []byte {
	return encodeMsg(&pb.TlxmssFrame{Tag: tag, Payload: encodeWords(words)})
}

// encodeDone returns the last message of a stream.
func encodeDone() []byte {
	return encodeMsg(&pb.TlxmssFrame{Done: true})
}

// encodeHello returns the first message of a stream.
func encodeHello() []byte {
	return encodeMsg(&pb.TlxmssFrame{Hello: true})
}

func encodeMsg(msg *pb.TlxmssFrame) []byte {
	size := proto.Size(msg)
	b := protowire.AppendVarint(make([]byte, 0, protowire.SizeVarint(uint64(size))+size), uint64(size))

	b, err := proto.MarshalOptions{}.MarshalAppend(b, msg)
	if err != nil {
		panic(err) // A TlxmssFrame of scalars and bytes always marshals.
	}

	return b
}

// readFrame reads one frame.
func readFrame(r pbio.Reader) (frame, error) {
	msg := new(pb.TlxmssFrame)

	err := r.ReadMsg(msg)
	if err != nil {
		return frame{}, errors.Wrap(err, "read frame")
	}

	payload := msg.GetPayload()
	if len(payload)%8 != 0 {
		return frame{}, errors.New("malformed frame payload", z.Int("len", len(payload)))
	}

	return frame{tag: msg.GetTag(), words: decodeWords(payload), hello: msg.GetHello(), done: msg.GetDone()}, nil
}

// outbox is the bounded queue of encoded frames to one peer.
type outbox struct {
	mu        sync.Mutex
	cond      *sync.Cond
	frames    [][]byte
	bytes     int
	closed    bool // no more frames, flush the queue
	failed    bool // the stream broke, drop the queue
	connected atomic.Bool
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

// inbound passes the frames of one peer to the ceremony.
type inbound struct {
	mu           sync.Mutex
	c            ceremony
	pending      []frame // frames that arrived before the ceremony started here
	pendingBytes int
	connected    bool
	hello        bool // the first message of the stream of the peer arrived
	ended        bool // the ceremony ended here: later frames, such as abort frames, are dropped
	final        bool // the done frame arrived; a closed stream is then no failure
	gone         bool
}

func (in *inbound) saidHello() bool {
	in.mu.Lock()
	defer in.mu.Unlock()

	return in.hello
}

func (in *inbound) isFinal() bool {
	in.mu.Lock()
	defer in.mu.Unlock()

	return in.final
}

// transport carries the frames of the ceremony between the operators over libp2p.
type transport struct {
	host  host.Host
	self  int
	peers []peer.ID

	out     []*outbox
	writers sync.WaitGroup
	in      []*inbound

	fatal firstError

	// rounds times the rounds of the ceremony.
	rounds *roundTimer
}

func newTransport(h host.Host, self int, peers []peer.ID) *transport {
	t := &transport{
		host:   h,
		self:   self,
		peers:  peers,
		out:    make([]*outbox, len(peers)),
		in:     make([]*inbound, len(peers)),
		rounds: newRoundTimer(len(peers)),
	}

	for i := range peers {
		t.out[i] = newOutbox()
		t.in[i] = new(inbound)
	}

	return t
}

// listen registers the stream handler.
func (t *transport) listen(ctx context.Context) {
	t.host.SetStreamHandler(protocolID, func(s network.Stream) {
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

	context.AfterFunc(ctx, t.abort)
}

func (t *transport) stop() {
	t.host.RemoveStreamHandler(protocolID)
	t.abort()
}

// setFatal keeps the first fatal error of the transport. A peer caused it: a connection to it broke, or it sent what
// it must not.
func (t *transport) setFatal(err error) {
	t.fatal.set(peerFault(err))
}

// err returns the first fatal transport error.
func (t *transport) err() error {
	return t.fatal.get()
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
		// Only over a direct connection: a relay limits the data of a connection to far less than a ceremony sends.
		s, err = t.host.NewStream(ctx, t.peers[idx], protocolID)
		if ctx.Err() != nil {
			return
		} else if err == nil {
			break
		}

		log.Debug(ctx, "Failed to open key ceremony stream", z.Str("peer", t.name(idx)), z.Err(err))
		backoff()
	}

	// The first message shows the peer that the stream is open. Without it libp2p sends nothing until the first frame
	// of the ceremony, and the peer resets a stream that stays silent for some seconds.
	w := bufio.NewWriterSize(s, 1<<16)

	_, err = w.Write(encodeHello())
	if err == nil {
		err = w.Flush()
	}

	if err != nil {
		_ = s.Reset()

		o.fail()

		if ctx.Err() == nil {
			t.setFatal(errors.Wrap(err, "open stream to peer "+t.name(idx)))
		}

		return
	}

	o.connected.Store(true)

	err = drain(o, w)
	if err != nil {
		_ = s.Reset()

		o.fail()

		if ctx.Err() == nil && !t.in[idx].isFinal() {
			t.setFatal(errors.Wrap(err, "send to peer "+t.name(idx)))
		}

		return
	}

	if o.isFailed() {
		// The run failed or ended early: the peer must not take the stream end for a finished run.
		_ = s.Reset()
		return
	}

	_ = s.CloseWrite()
}

// drain writes the queued frames of o to w, flushing after each batch, until o is closed and empty or broken.
func drain(o *outbox, w *bufio.Writer) error {
	for {
		frames, ok := o.pop()
		if !ok {
			return nil
		}

		for _, b := range frames {
			_, err := w.Write(b)
			if err != nil {
				return errors.Wrap(err, "write frame")
			}
		}

		err := w.Flush()
		if err != nil {
			return errors.Wrap(err, "flush frames")
		}
	}
}

func (t *transport) handle(ctx context.Context, s network.Stream) {
	idx := t.index(s.Conn().RemotePeer())
	if idx < 0 || s.Conn().Stat().Limited {
		_ = s.Reset()
		return
	}

	in := t.in[idx]

	in.mu.Lock()
	if in.connected {
		in.mu.Unlock()

		_ = s.Reset()

		t.peerGone(idx, errors.New("peer restarted, it opened a second stream"))

		return
	}

	in.connected = true
	in.mu.Unlock()

	r := pbio.NewDelimitedReader(s, maxFrameSize)

	for {
		f, err := readFrame(r)
		if err != nil {
			if in.isFinal() && errors.Is(err, io.EOF) {
				_ = s.Close()
				return
			}

			_ = s.Reset()

			if ctx.Err() == nil && !in.isFinal() {
				t.peerGone(idx, err)
			}

			return
		}

		err = t.dispatch(idx, f)
		if err != nil {
			_ = s.Reset()

			t.setFatal(err)

			return
		}
	}
}

func (t *transport) dispatch(idx int, f frame) error {
	in := t.in[idx]

	// The lock is held while the ceremony takes the frame: clearCeremony then waits for the frames in delivery.
	in.mu.Lock()
	defer in.mu.Unlock()

	if in.final {
		return errors.New("frame after done of peer " + t.name(idx))
	}

	if f.done {
		in.final = true
		return nil
	}

	if f.hello {
		in.hello = true
		return nil
	}

	if in.ended {
		return nil
	}

	// A frame that arrives before the ceremony starts here answers a frame that is sent later.
	t.rounds.received(idx, f.tag)

	if in.c == nil {
		in.pendingBytes += 8 * len(f.words)
		if in.pendingBytes > maxPendingBytes {
			return errors.New("peer " + t.name(idx) + " runs too far ahead")
		}

		in.pending = append(in.pending, f)

		return nil
	}

	err := in.c.Deliver(idx, f.tag, f.words)
	if err != nil {
		return errors.Wrap(err, "deliver frame of peer "+t.name(idx))
	}

	return nil
}

func (t *transport) peerGone(idx int, err error) {
	in := t.in[idx]

	in.mu.Lock()
	in.gone = true

	if in.c != nil {
		_ = in.c.PeerGone(idx)
	}
	in.mu.Unlock()

	// The peer is in the message, which the test results and the leaves show without its fields.
	t.setFatal(errors.Wrap(err, "peer "+t.name(idx)+" disconnected from the key ceremony"))
}

// setCeremony passes the frames of the peers to c, first those that arrived before it started.
func (t *transport) setCeremony(c ceremony) error {
	for idx, in := range t.in {
		if idx == t.self {
			continue
		}

		err := in.set(idx, c)
		if err != nil {
			return errors.Wrap(err, "deliver pending frame of peer "+t.name(idx))
		}
	}

	return nil
}

func (in *inbound) set(idx int, c ceremony) error {
	in.mu.Lock()
	defer in.mu.Unlock()

	in.c = c

	for _, f := range in.pending {
		err := c.Deliver(idx, f.tag, f.words)
		if err != nil {
			return err
		}
	}

	in.pending, in.pendingBytes = nil, 0

	if in.gone {
		return c.PeerGone(idx)
	}

	return nil
}

// clearCeremony stops passing frames to the ceremony, before it is closed. Later frames of the peers are dropped.
func (t *transport) clearCeremony() {
	for _, in := range t.in {
		in.mu.Lock()
		in.c, in.ended = nil, true
		in.mu.Unlock()
	}
}

// abort drops the queued frames and refuses new ones, so that no sender waits for a peer that stopped reading.
func (t *transport) abort() {
	for _, o := range t.out {
		o.fail()
	}
}

// send queues a frame of the ceremony to a peer.
func (t *transport) send(idx int, tag uint64, words []uint64) bool {
	if idx < 0 || idx >= len(t.out) || idx == t.self {
		return false
	}

	t.rounds.sent(idx, tag)

	return t.out[idx].push(encodeFrame(tag, words))
}

// waitFor polls missing until it is empty, the context ends or a fatal error occurs, and logs the missing peers.
func (t *transport) waitFor(ctx context.Context, what string, missing func() []string) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	lastLog := time.Now()

	for {
		m := missing()
		if len(m) == 0 {
			return nil
		}

		err := t.err()
		if err != nil {
			return err
		}

		if time.Since(lastLog) >= 10*time.Second {
			log.Info(ctx, "Waiting for peers", z.Str("step", what), z.Any("missing", m))

			lastLog = time.Now()
		}

		select {
		case <-ctx.Done():
			return errors.Wrap(ctx.Err(), "wait for peers", z.Str("step", what), z.Any("missing", m))
		case <-ticker.C:
		}
	}
}

// awaitConnected waits until the streams to and of all peers are open.
func (t *transport) awaitConnected(ctx context.Context) error {
	return t.waitFor(ctx, "connect", func() []string {
		var resp []string

		for i := range t.peers {
			if i != t.self && (!t.out[i].connected.Load() || !t.in[i].saidHello()) {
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
			o.push(encodeDone())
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
		log.Warn(ctx, "Timeout flushing the key ceremony streams", nil)
	}

	doneCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	_ = t.waitFor(doneCtx, "done", func() []string {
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

// peerLinks returns the response times of each peer.
func (t *transport) peerLinks() []PeerLink {
	var resp []PeerLink

	for idx := range t.peers {
		if idx == t.self {
			continue
		}

		resp = append(resp, PeerLink{Name: t.name(idx), Response: t.rounds.responseTimes(idx)})
	}

	return resp
}

// isDirect returns true if a direct connection to the peer is open, not only one through a relay.
func isDirect(h host.Host, pID peer.ID) bool {
	for _, c := range h.Network().ConnsToPeer(pID) {
		if !c.Stat().Limited {
			return true
		}
	}

	return false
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
