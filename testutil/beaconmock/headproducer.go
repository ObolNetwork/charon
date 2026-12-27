// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package beaconmock

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/gorilla/mux"
	"github.com/r3labs/sse/v2"

	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
)

const (
	topicHead                      = "head"
	topicBlock                     = "block"
	topicExecutionPayloadAvailable = "execution_payload_available"
)

func newHeadProducer() *headProducer {
	return &headProducer{
		server:         sse.New(),
		streamsByTopic: make(map[string][]string),
		quit:           make(chan struct{}),
	}
}

// headProducer is a stateful struct for providing deterministic block roots based on slot events.
type headProducer struct {
	// Immutable state
	server *sse.Server
	quit   chan struct{}
	// izar serves Izar head events (WithIzarHTTP): stable dependent roots, the execution_payload_available topic,
	// headDelay into the slot. Set before Start.
	izar          bool
	headDelay     time.Duration
	slotsPerEpoch uint64

	// Mutable state
	mu             sync.Mutex
	currentHead    *eth2v1.HeadEvent
	streamsByTopic map[string][]string
	izarStreams    map[chan izarFrame]map[string]bool // Izar subscribers and their topics.
}

// izarFrame is an event as Silver frames it: "event: <topic>\ndata: <json>\n\n".
type izarFrame struct {
	topic string
	data  []byte
}

// Start starts the internal slot ticker that updates head.
func (p *headProducer) Start(httpMock HTTPMock) error {
	ctx := context.Background()

	genesisTime, err := eth2wrap.FetchGenesisTime(ctx, httpMock)
	if err != nil {
		return err
	}

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, httpMock)
	if err != nil {
		return err
	}

	if p.izar {
		p.slotsPerEpoch = slotsPerEpoch
		startSlotTicker(p.quit, p.updateHead, genesisTime.Add(p.headDelay), slotDuration)

		return nil
	}

	startSlotTicker(p.quit, p.updateHead, genesisTime, slotDuration)

	return nil
}

func (p *headProducer) Close() {
	close(p.quit)
}

func (p *headProducer) Handlers() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"/eth/v1/events":                        p.handleEvents,
		"/eth/v1/beacon/blocks/{block_id}/root": p.handleGetBlockRoot,
	}
}

func (p *headProducer) getCurrentHead() *eth2v1.HeadEvent {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.currentHead
}

func (p *headProducer) setCurrentHead(currentHead *eth2v1.HeadEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.currentHead = currentHead
}

func (p *headProducer) getStreamIDs(topic string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.streamsByTopic[topic]
}

func (p *headProducer) setStreamIDs(topic string, streamID string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.streamsByTopic[topic] = append(p.streamsByTopic[topic], streamID)
}

// updateHead updates current head based on provided slot.
func (p *headProducer) updateHead(slot eth2p0.Slot) {
	currentHead := pseudoRandomHeadEvent(slot)
	p.setCurrentHead(currentHead)

	currentBlock := &eth2v1.BlockEvent{
		Slot:                slot,
		Block:               currentHead.Block,
		ExecutionOptimistic: false,
	}

	headJSON := headEventJSON{
		Slot:                      fmt.Sprintf("%d", currentHead.Slot),
		Block:                     fmt.Sprintf("%#x", currentHead.Block),
		State:                     fmt.Sprintf("%#x", currentHead.State),
		EpochTransition:           currentHead.EpochTransition,
		CurrentDutyDependentRoot:  fmt.Sprintf("%#x", currentHead.CurrentDutyDependentRoot),
		PreviousDutyDependentRoot: fmt.Sprintf("%#x", currentHead.CurrentDutyDependentRoot),
		ExecutionOptmistic:        false,
	}

	if p.izar {
		p.publishIzar(uint64(slot))
		return
	}

	headData, err := json.Marshal(headJSON)
	if err != nil {
		panic(err) // This should never happen and this is test code sorry ;)
	}

	blockData, err := json.Marshal(currentBlock)
	if err != nil {
		panic(err) // This should never happen and this is test code sorry ;)
	}

	// Publish head events.
	for _, streamID := range p.getStreamIDs(topicHead) {
		p.server.Publish(streamID, &sse.Event{
			Event: []byte(topicHead),
			Data:  headData,
		})
	}

	// Publish block events.
	for _, streamID := range p.getStreamIDs(topicBlock) {
		p.server.Publish(streamID, &sse.Event{
			Event: []byte(topicBlock),
			Data:  blockData,
		})
	}
}

// publishIzar sends a slot's block and head events, then its execution_payload_available event (the payload of a
// self-built block is available with it), to the Izar subscribers of each topic.
func (p *headProducer) publishIzar(slot uint64) {
	head := izarHead(slot, p.slotsPerEpoch)

	headData, err := json.Marshal(head)
	if err != nil {
		panic(err) // This should never happen and this is test code sorry ;)
	}

	blockData, err := json.Marshal(struct {
		Slot                string `json:"slot"`
		Block               string `json:"block"`
		ExecutionOptimistic bool   `json:"execution_optimistic"`
	}{head.Slot, head.Block, false})
	if err != nil {
		panic(err) // This should never happen and this is test code sorry ;)
	}

	available, err := json.Marshal(izarPayloadAvailableJSON{Slot: head.Slot, BlockRoot: head.Block})
	if err != nil {
		panic(err) // This should never happen and this is test code sorry ;)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	for _, frame := range []izarFrame{{topicBlock, blockData}, {topicHead, headData}, {topicExecutionPayloadAvailable, available}} {
		for ch, topics := range p.izarStreams {
			if !topics[frame.topic] {
				continue
			}

			select {
			case ch <- frame:
			default: // A subscriber that doesn't keep up loses events, as from a beacon node.
			}
		}
	}
}

type getBlockRootResponseJSON struct {
	ExecutionOptimistic bool                    `json:"execution_optimistic"`
	Data                beaconBlockRootDataJSON `json:"data"`
}

type beaconBlockRootDataJSON struct {
	Root string `json:"root"`
}

type errorMsgJSON struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type headEventJSON struct {
	Slot                      string `json:"slot"`
	Block                     string `json:"block"`
	State                     string `json:"state"`
	EpochTransition           bool   `json:"epoch_transition"`
	CurrentDutyDependentRoot  string `json:"current_duty_dependent_root,omitempty"`
	PreviousDutyDependentRoot string `json:"previous_duty_dependent_root,omitempty"`
	ExecutionOptmistic        bool   `json:"execution_optimistic"`
}

// handleGetBlockRoot is an http handler to handle "/eth/v1/beacon/blocks/{block_id}/root" endpoint.
func (p *headProducer) handleGetBlockRoot(w http.ResponseWriter, r *http.Request) {
	head := p.getCurrentHead()

	if head == nil {
		w.WriteHeader(http.StatusInternalServerError)

		resp, err := json.Marshal(errorMsgJSON{
			Code:    500,
			Message: "Head producer not ready",
		})
		if err != nil {
			panic(err) // This should never happen and this is test code sorry ;)
		}

		_, _ = w.Write(resp)

		return
	}

	blockID := mux.Vars(r)["block_id"]
	if blockID != "head" && blockID != fmt.Sprint(head.Slot) {
		w.WriteHeader(http.StatusBadRequest)

		resp, err := json.Marshal(errorMsgJSON{
			Code:    500,
			Message: "Invalid block ID: " + blockID,
		})
		if err != nil {
			panic(err) // This should never happen and this is test code sorry ;)
		}

		_, _ = w.Write(resp)

		return
	}

	resp, err := json.Marshal(getBlockRootResponseJSON{
		ExecutionOptimistic: false,
		Data: beaconBlockRootDataJSON{
			Root: fmt.Sprintf("%#x", head.Block),
		},
	})
	if err != nil {
		panic(err) // This should never happen and this is test code sorry ;)
	}

	_, _ = w.Write(resp)
}

// handleEvents is a http handler to handle "/eth/v1/events".
func (p *headProducer) handleEvents(w http.ResponseWriter, r *http.Request) {
	if p.izar {
		p.handleIzarEvents(w, r, r.URL.Query()["topics"])
		return
	}

	//nolint:gosec
	streamID := strconv.Itoa(rand.Int())
	p.server.CreateStream(streamID)

	query := r.URL.Query()
	query.Set("stream", streamID) // Add sseStreamID for sse server to serve events on.
	r.URL.RawQuery = query.Encode()

	for _, topic := range query["topics"] {
		if topic != topicHead && topic != topicBlock {
			log.Warn(context.Background(), "Unsupported topic requested", nil, z.Str("topic", topic))
			w.WriteHeader(http.StatusInternalServerError)

			resp, err := json.Marshal(errorMsgJSON{
				Code:    500,
				Message: "unknown topic",
			})
			if err != nil {
				panic(err) // This should never happen and this is test code sorry ;)
			}

			_, _ = w.Write(resp)

			return
		}

		p.setStreamIDs(topic, streamID)
	}

	p.server.ServeHTTP(w, r)
}

// handleIzarEvents subscribes the stream to the topics as Silver does: comma-separated or repeated, and one unsupported
// topic refuses the whole subscription with 400.
func (p *headProducer) handleIzarEvents(w http.ResponseWriter, r *http.Request, params []string) {
	var topics []string

	for _, param := range params {
		for topic := range strings.SplitSeq(param, ",") {
			if topic != topicHead && topic != topicBlock && topic != topicExecutionPayloadAvailable {
				izarError(w, http.StatusBadRequest, fmt.Sprintf("unknown topic %q", topic))
				return
			}

			topics = append(topics, topic)
		}
	}

	if len(topics) == 0 {
		izarError(w, http.StatusBadRequest, "no topics")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		izarError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	subscribed := make(map[string]bool)
	for _, topic := range topics {
		subscribed[topic] = true
	}

	ch := make(chan izarFrame, 16)

	p.mu.Lock()
	if p.izarStreams == nil {
		p.izarStreams = make(map[chan izarFrame]map[string]bool)
	}

	p.izarStreams[ch] = subscribed
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		delete(p.izarStreams, ch)
		p.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-p.quit:
			return
		case frame := <-ch:
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", frame.topic, frame.data); err != nil {
				return
			}

			flusher.Flush()
		}
	}
}

func (p *headProducer) BeaconBlockRoot(_ context.Context, _ string) (*eth2p0.Root, error) {
	blockRoot := p.getCurrentHead().Block

	return &blockRoot, nil
}

// startSlotTicker returns a blocking channel that will be populated with new slots in real time.
// It is also populated with the current slot immediately.
func startSlotTicker(quit chan struct{}, callback func(eth2p0.Slot), genesisTime time.Time, slotDuration time.Duration) {
	chainAge := time.Since(genesisTime)
	height := int64(chainAge / slotDuration)
	startTime := genesisTime.Add(time.Duration(height) * slotDuration)

	go func() {
		for {
			callback(eth2p0.Slot(height))

			height++
			startTime = startTime.Add(slotDuration)
			delay := time.Until(startTime)

			select {
			case <-quit:
				return
			case <-time.After(delay):
			}
		}
	}()
}

func pseudoRandomHeadEvent(slot eth2p0.Slot) *eth2v1.HeadEvent {
	r := rand.New(rand.NewSource(int64(slot))) //nolint:gosec

	root := func() eth2p0.Root {
		var root eth2p0.Root

		_, _ = r.Read(root[:])

		return root
	}

	return &eth2v1.HeadEvent{
		Slot:                      slot,
		Block:                     root(),
		State:                     root(),
		EpochTransition:           false,
		CurrentDutyDependentRoot:  root(),
		PreviousDutyDependentRoot: root(),
	}
}
