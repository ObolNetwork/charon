// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"slices"
	"sync"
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

// protocolID is the libp2p protocol of the frames of the key ceremony.
//
// Each operator opens one long-lived outbound stream to each peer and writes only to it, so each direction of a peer
// link is one ordered stream; a stream for each message would not scale to the millions of frames of a ceremony. The
// stream carries varint length-delimited dkgpb.v1.TlxmssFrame messages: the frames of the ceremony, and finally one
// frame with done set, after which the sender closes the stream. A stream that ends without done means the peer is gone.
const protocolID protocol.ID = "/charon/dkg/tlxmss/0.1.0"

const (
	// maxFrameWords caps the payload of a frame at 256 MiB.
	maxFrameWords = 1 << 25
	// maxFrameSize caps a frame message on the wire: the payload and its few header fields.
	maxFrameSize = 8*maxFrameWords + 64
	// maxQueuedBytes bounds the outbound queue of a peer; a full queue blocks the ceremony (backpressure).
	maxQueuedBytes = 64 << 20
	// maxPendingBytes bounds the frames of a peer held until the ceremony starts here.
	maxPendingBytes = 256 << 20
	// pingTimeout is the longest wait for the answer to a ping of a peer.
	pingTimeout = 5 * time.Second
)

type frame struct {
	tag   uint64
	words []uint64
	done  bool
}

// encodeFrame returns the varint length-delimited TlxmssFrame of the words.
func encodeFrame(tag uint64, words []uint64, done bool) []byte {
	msg := &pb.TlxmssFrame{
		Tag:     tag,
		Payload: encodeWords(words),
		Done:    done,
	}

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

	return frame{tag: msg.GetTag(), words: decodeWords(payload), done: msg.GetDone()}, nil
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
	// fullSince is when the queue became full, zero while it is not; heldBack is the time it was full so far.
	fullSince time.Time
	heldBack  time.Duration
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

	if o.bytes >= maxQueuedBytes && o.fullSince.IsZero() {
		o.fullSince = time.Now()
	}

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
	o.endFull()
	o.cond.Broadcast()

	return frames, true
}

// endFull adds the time that the queue was full to the held back time. The caller holds the lock.
func (o *outbox) endFull() {
	if o.fullSince.IsZero() {
		return
	}

	o.heldBack += time.Since(o.fullSince)
	o.fullSince = time.Time{}
}

// heldBackTime returns the time that the queue was full: the ceremony had frames for the peer and had to wait, as the
// peer or the link to it did not take them fast enough.
func (o *outbox) heldBackTime() time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.fullSince.IsZero() {
		return o.heldBack
	}

	return o.heldBack + time.Since(o.fullSince)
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
	o.endFull()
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

// inbound passes the frames of one peer to the ceremony.
type inbound struct {
	mu           sync.Mutex
	c            ceremony
	pending      []frame // frames that arrived before the ceremony started here
	pendingBytes int
	connected    bool
	ended        bool // the ceremony ended here; later frames, as the abort frames of dropped channels, are dropped
	final        bool // the done frame arrived; a closed stream is then no failure
	gone         bool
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

	mu    sync.Mutex
	fatal error
	rtts  [][]time.Duration // the round-trip times to each peer, sampled while the ceremony runs
}

func newTransport(h host.Host, self int, peers []peer.ID) *transport {
	t := &transport{
		host:  h,
		self:  self,
		peers: peers,
		out:   make([]*outbox, len(peers)),
		in:    make([]*inbound, len(peers)),
		rtts:  make([][]time.Duration, len(peers)),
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

	go func() {
		<-ctx.Done()

		for _, o := range t.out {
			o.fail()
		}
	}()
}

func (t *transport) stop() {
	t.host.RemoveStreamHandler(protocolID)
	t.abort()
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
		// Only over a direct connection: a relay limits the data of a connection to far less than a ceremony sends.
		s, err = t.host.NewStream(ctx, t.peers[idx], protocolID)
		if ctx.Err() != nil {
			return
		} else if err == nil {
			break
		}

		log.Debug(ctx, "Open key ceremony stream", z.Str("peer", t.name(idx)), z.Err(err))
		backoff()
	}

	o.setConnected()

	err = drain(o, bufio.NewWriterSize(s, 1<<16))
	if err != nil {
		_ = s.Reset()

		o.fail()

		if ctx.Err() == nil && !t.in[idx].isFinal() {
			t.setFatal(errors.Wrap(err, "send to peer", z.Str("peer", t.name(idx))))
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

		t.peerGone(idx, errors.New("peer opened a second stream, it restarted"))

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

	in.mu.Lock()
	defer in.mu.Unlock()

	if in.final {
		return errors.New("frame after done", z.Str("peer", t.name(idx)))
	}

	if f.done {
		in.final = true
		return nil
	}

	if in.ended {
		return nil
	}

	if in.c == nil {
		in.pendingBytes += 8 * len(f.words)
		if in.pendingBytes > maxPendingBytes {
			return errors.New("peer runs too far ahead", z.Str("peer", t.name(idx)))
		}

		in.pending = append(in.pending, f)

		return nil
	}

	err := in.c.Deliver(idx, f.tag, f.words)
	if err != nil {
		return errors.Wrap(err, "deliver frame", z.Str("peer", t.name(idx)))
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

	t.setFatal(errors.Wrap(err, "peer disconnected from the key ceremony", z.Str("peer", t.name(idx))))
}

// setCeremony passes the frames of the peers to c, first those that arrived before it started.
func (t *transport) setCeremony(c ceremony) error {
	for idx, in := range t.in {
		if idx == t.self {
			continue
		}

		err := in.set(idx, c)
		if err != nil {
			return errors.Wrap(err, "deliver pending frame", z.Str("peer", t.name(idx)))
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
func (t *transport) send(peer int, tag uint64, words []uint64) bool {
	if peer < 0 || peer >= len(t.out) || peer == t.self {
		return false
	}

	return t.out[peer].push(encodeFrame(tag, words, false))
}

// waitFor polls missing until it is empty, the timeout passes or a fatal error occurs, and logs the missing peers.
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

		err := t.err()
		if err != nil {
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
			if i != t.self && !t.out[i].isConnected() {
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
			o.push(encodeFrame(0, nil, true))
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

// sampleRTT pings each peer at once and then every interval, and keeps the round-trip times. The returned function
// stops it, after the pings in flight: each peer is pinged at least once.
func (t *transport) sampleRTT(ctx context.Context, interval time.Duration) func() {
	var (
		wg   sync.WaitGroup
		stop = make(chan struct{})
	)

	for idx := range t.peers {
		if idx == t.self {
			continue
		}

		wg.Go(func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()

			for {
				pingCtx, cancel := context.WithTimeout(ctx, pingTimeout)
				res := <-ping.Ping(pingCtx, t.host, t.peers[idx])

				cancel()

				if res.Error == nil {
					t.mu.Lock()
					t.rtts[idx] = append(t.rtts[idx], res.RTT)
					t.mu.Unlock()
				}

				select {
				case <-ctx.Done():
					return
				case <-stop:
					return
				case <-ticker.C:
				}
			}
		})
	}

	return func() {
		close(stop)
		wg.Wait()
	}
}

// peerLinks returns the link numbers of each peer: the median round-trip time, and the time that the frames to the
// peer were held back.
func (t *transport) peerLinks() []PeerLink {
	var resp []PeerLink

	for idx := range t.peers {
		if idx == t.self {
			continue
		}

		t.mu.Lock()
		rtts := slices.Clone(t.rtts[idx])
		t.mu.Unlock()

		link := PeerLink{Name: t.name(idx), HeldBack: t.out[idx].heldBackTime()}

		if len(rtts) > 0 {
			slices.Sort(rtts)
			link.Latency = rtts[len(rtts)/2]
		}

		resp = append(resp, link)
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
