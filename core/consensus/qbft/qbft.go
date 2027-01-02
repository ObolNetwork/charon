// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/featureset"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/instance"
	"github.com/obolnetwork/charon/core/consensus/metrics"
	"github.com/obolnetwork/charon/core/consensus/protocols"
	"github.com/obolnetwork/charon/core/consensus/timer"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/core/qbft"
	"github.com/obolnetwork/charon/p2p"
)

type subscriber func(ctx context.Context, duty core.Duty, value proto.Message) error

// maxConsensusMsgSize caps the wire size of an incoming QBFTConsensusMsg, well below
// the 128MB default p2p frame limit. A legitimate message carries at most a handful of
// small justification sub-messages (bounded in handle) plus its values, the largest of
// which is a single block proposal (a few MB on mainnet); 32MB leaves ample margin while
// bounding the receive/decode/allocation cost a malicious peer can inflict per message.
const maxConsensusMsgSize = 32 * 1024 * 1024 // 32 MB.

var supportedCompareDuties = []core.DutyType{core.DutyAttester}

// newDefinition returns a qbft definition (this is constant across all consensus instances).
func newDefinition(nodes int, subs func() []subscriber, roundTimer timer.RoundTimer,
	decideCallback func(round int64), compareAttestations bool, attachment CommitAttachment,
) qbft.Definition[core.Duty, [32]byte, proto.Message] {
	quorum := qbft.Definition[core.Duty, [32]byte, proto.Message]{Nodes: nodes}.Quorum()

	return qbft.Definition[core.Duty, [32]byte, proto.Message]{
		// IsLeader is a deterministic leader election function.
		IsLeader: func(duty core.Duty, round, process int64) bool {
			return leader(duty, round, nodes) == process
		},

		// Decide sends consensus output to subscribers.
		Decide: func(ctx context.Context, duty core.Duty, valueHash [32]byte, round int64, qcommit []qbft.Msg[core.Duty, [32]byte, proto.Message]) {
			msg, ok := qcommit[0].(Msg)
			if !ok {
				log.Error(ctx, "Internal error: Invalid message type in qcommit. This indicates a consensus protocol bug that should be reported", nil, z.Str("got_type", fmt.Sprintf("%T", qcommit[0])))
				return
			}

			anyValue, ok := msg.Values()[valueHash]
			if !ok {
				log.Error(ctx, "Internal error: Consensus value hash not found in values map. This indicates state inconsistency in the QBFT protocol and should be reported", nil)
				return
			}

			value, err := anyValue.UnmarshalNew()
			if err != nil {
				log.Error(ctx, "Internal error: Failed to unmarshal consensus value. This indicates a serialization issue in the QBFT protocol and should be reported", err)
				return
			}

			decideCallback(round)

			// The commit attachment combines the signing randomness before dutydb serves the value to the VC.
			if attachment != nil {
				attachment.Decided(ctx, duty, valueHash, value, round, decidedPQRound1(valueHash, round, qcommit))
			}

			for _, sub := range subs() {
				if err := sub(ctx, duty, value); err != nil {
					log.Warn(ctx, "Subscriber error", err)
				}
			}
		},

		Compare: func(ctx context.Context, msg qbft.Msg[core.Duty, [32]byte, proto.Message], inputValueSourceCh <-chan proto.Message, inputValueSource proto.Message, returnErrCh chan error, returnProtoCh chan proto.Message) {
			if !compareAttestations {
				returnErrCh <- nil
				return
			}

			if !slices.Contains(supportedCompareDuties, msg.Instance().Type) {
				returnErrCh <- nil
				return
			}

			attLeaderAnyPbProto, err := msg.ValueSource()
			if err != nil {
				returnErrCh <- errors.Wrap(err, "msg has no value source", z.Any("msg", msg))
				return
			}

			attLeaderAnyPb, ok := attLeaderAnyPbProto.(*anypb.Any)
			if !ok {
				returnErrCh <- errors.New("protoMessage interface to *anypb.Any struct", z.Any("attLeaderAnyPbProto", attLeaderAnyPbProto))
				return
			}

			attLeaderSetProto, err := attLeaderAnyPb.UnmarshalNew()
			if err != nil {
				returnErrCh <- errors.Wrap(err, "unmarshal *anypb.Any", z.Any("attLeaderAnyPb", attLeaderAnyPb))
				return
			}

			attLeaderSet, ok := attLeaderSetProto.(*pbv1.UnsignedDataSet)
			if !ok {
				returnErrCh <- errors.New("protoMessage interface to *pbv1.UnsignedDataSet struct", z.Any("attLeaderSetProto", attLeaderSetProto))
				return
			}

			switch msg.Instance().Type {
			case core.DutyAttester:
				if inputValueSource == nil {
					select {
					case <-ctx.Done():
						returnErrCh <- errors.New("timeout on waiting for local value")
						return
					case inputValueSource = <-inputValueSourceCh:
						returnProtoCh <- inputValueSource
					}
				}

				attLocalSet, ok := inputValueSource.(*pbv1.UnsignedDataSet)
				if !ok {
					returnErrCh <- errors.New("inputValueSource to pbv1.UnsignedDataSet")
					return
				}

				err = attestationChecker(attLeaderSet, attLocalSet)
				if err != nil {
					returnErrCh <- errors.Wrap(err, "attestation checker failed")
					return
				}
			default:
				returnErrCh <- errors.New("bug: checking not supported duty", z.Any("duty", msg.Instance().Type))
				return
			}

			returnErrCh <- nil
		},

		NewTimer: roundTimer.Timer,

		// LogUponRule logs upon rules at debug level.
		LogUponRule: func(ctx context.Context, _ core.Duty, _, round int64,
			_ qbft.Msg[core.Duty, [32]byte, proto.Message], uponRule qbft.UponRule,
		) {
			log.Debug(ctx, "QBFT upon rule triggered", z.Any("rule", uponRule), z.I64("round", round))
		},

		// LogRoundChange logs round changes at debug level.
		LogRoundChange: func(ctx context.Context, duty core.Duty, process, round, newRound int64, //nolint:revive // keep process variable name for clarity
			uponRule qbft.UponRule, msgs []qbft.Msg[core.Duty, [32]byte, proto.Message],
		) {
			fields := []z.Field{
				z.Any("rule", uponRule),
				z.I64("round", round),
				z.I64("new_round", newRound),
			}

			steps := groupRoundMessages(msgs, nodes, round, int(leader(duty, round, nodes)))
			for _, step := range steps {
				fields = append(fields, z.Str(step.Type.String(), fmtStepPeers(step)))
			}

			if uponRule == qbft.UponRoundTimeout {
				fields = append(fields, z.Str("timeout_reason", timeoutReason(steps, round, quorum)))
			}

			log.Debug(ctx, "QBFT round changed", fields...)
		},

		LogUnjust: func(ctx context.Context, _ core.Duty, _ int64, msg qbft.Msg[core.Duty, [32]byte, proto.Message]) {
			log.Warn(ctx, "Unjustified consensus message from peer", nil,
				z.Any("type", msg.Type()),
				z.I64("peer", msg.Source()),
			)
		},

		// Nodes is the number of nodes.
		Nodes: nodes,

		// FIFOLimit caps the max buffered messages per peer.
		FIFOLimit: instance.RecvBufferSize,
	}
}

// attestationChecker returns an error if the leader's attestation set conflicts with the local one:
// a validator without a local duty, a different duty assignment, or different source/target checkpoints.
// A leader set covering only a subset of the local validators is accepted.
func attestationChecker(attLeaderSet, attLocalSet *pbv1.UnsignedDataSet) error {
	attLocalSetCore, err := core.UnsignedDataSetFromProto(core.DutyAttester, attLocalSet)
	if err != nil {
		return errors.Wrap(err, "attLocal to unsigned data set duty attester")
	}

	attLeaderSetCore, err := core.UnsignedDataSetFromProto(core.DutyAttester, attLeaderSet)
	if err != nil {
		return errors.Wrap(err, "attLeader to unsigned data set duty attester")
	}

	for attLeaderKey, attLeaderData := range attLeaderSetCore {
		attLocalData, ok := attLocalSetCore[attLeaderKey]
		if !ok {
			// The leader's duties differ from ours (e.g. stale shuffling), agreeing would leave our scheduled validators unsigned.
			return errors.New("leader attestation for validator without local duty", z.Any("public_key", attLeaderKey))
		}

		attLeaderAttestationData, ok := attLeaderData.(core.AttestationData)
		if !ok {
			return errors.New("unable to parse leader unsigned data to core attestation data", z.Any("data", attLeaderData))
		}

		attLocalAttestationData, ok := attLocalData.(core.AttestationData)
		if !ok {
			return errors.New("unable to parse local unsigned data to core attestation data", z.Any("data", attLocalData))
		}

		mismatch := attestationMismatch(attLeaderAttestationData, attLocalAttestationData)
		if mismatch != "" {
			return errors.New(mismatch, z.Any("public_key", attLeaderKey),
				z.Any("leader", attLeaderAttestationData.Data), z.Any("local", attLocalAttestationData.Data),
				z.Any("leader_duty", attLeaderAttestationData.Duty), z.Any("local_duty", attLocalAttestationData.Duty))
		}
	}

	return nil
}

// attestationMismatch describes how the leader's attestation differs from the local one, or returns empty if they match.
func attestationMismatch(leader, local core.AttestationData) string {
	var mismatch string
	if leader.Data.Source.Epoch != local.Data.Source.Epoch {
		mismatch += "leader attestation source epoch differs from local source epoch;"
	}

	if leader.Data.Source.Root != local.Data.Source.Root {
		mismatch += "leader attestation source root differs from local source root;"
	}

	if leader.Data.Target.Epoch != local.Data.Target.Epoch {
		mismatch += "leader attestation target epoch differs from local target epoch;"
	}

	if leader.Data.Target.Root != local.Data.Target.Root {
		mismatch += "leader attestation target root differs from local target root;"
	}

	if leader.Duty != local.Duty {
		mismatch += "leader attester duty differs from local duty;"
	}

	return mismatch
}

// NewConsensus returns a new consensus QBFT component.
func NewConsensus(ctx context.Context, eth2Cl eth2wrap.Client, forkSchedule func() eth2wrap.ForkForkSchedule, p2pNode host.Host,
	sender *p2p.Sender, peers []p2p.Peer, p2pKey *k1.PrivateKey, deadliner core.Deadliner, gaterFunc core.DutyGaterFunc,
	snifferFunc func(*pbv1.SniffedConsensusInstance), compareAttestations bool,
) (*Consensus, error) {
	// Extract peer pubkeys.
	keys := make(map[int64]*k1.PublicKey)

	var labels []string
	for i, p := range peers {
		labels = append(labels, fmt.Sprintf("%d:%s", p.Index, p.Name))

		pk, err := p.PublicKey()
		if err != nil {
			return nil, err
		}

		keys[int64(i)] = pk
	}

	genesisTime, err := eth2wrap.FetchGenesisTime(ctx, eth2Cl)
	if err != nil {
		return nil, errors.Wrap(err, "fetch genesis time")
	}

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, eth2Cl)
	if err != nil {
		return nil, errors.Wrap(err, "fetch slots config")
	}

	slotOffsetFunc, err := core.NewSlotOffsetFunc(ctx, eth2Cl, forkSchedule)
	if err != nil {
		return nil, errors.Wrap(err, "new slot offset func")
	}

	dutyStartFunc, err := core.NewDutyStartFunc(ctx, eth2Cl, forkSchedule)
	if err != nil {
		return nil, errors.Wrap(err, "new duty start func")
	}

	c := &Consensus{
		p2pNode:             p2pNode,
		sender:              sender,
		peers:               peers,
		peerLabels:          labels,
		privkey:             p2pKey,
		pubkeys:             keys,
		deadliner:           deadliner,
		snifferFunc:         snifferFunc,
		gaterFunc:           gaterFunc,
		dropFilter:          log.Filter(),
		proposerTimerFunc:   noProposerTimer,
		metrics:             metrics.NewConsensusMetrics(protocols.QBFTv2ProtocolID),
		compareAttestations: compareAttestations,
		dutyStartFunc:       dutyStartFunc,
	}
	c.timerFunc = timer.GetRoundTimerFunc(genesisTime, slotDuration, slotsPerEpoch, slotOffsetFunc, forkSchedule, c.proposerTimer)
	c.mutable.instances = make(map[core.Duty]*instance.IO[Msg])

	return c, nil
}

// noProposerTimer never returns an agreed proposer timer, so the default applies, used until the
// cluster agreement on it is registered.
func noProposerTimer(uint64) string {
	return ""
}

// RegisterProposerTimer registers a function returning the proposer timer the cluster agreed on as of
// a slot, applied from gloas, or empty if none.
// Note: This is not thread safe and should only be called *before* Start.
func (c *Consensus) RegisterProposerTimer(fn func(slot uint64) string) {
	c.proposerTimerFunc = fn
}

// proposerTimer returns the proposer timer agreed on as of the slot. The timer function calls it
// rather than proposerTimerFunc directly, so a function registered after NewConsensus takes effect.
func (c *Consensus) proposerTimer(slot uint64) string {
	return c.proposerTimerFunc(slot)
}

// Consensus implements core.Consensus & priority.coreConsensus.
type Consensus struct {
	// Immutable state
	p2pNode             host.Host
	sender              *p2p.Sender
	sendFunc            func(context.Context, peer.ID, *pbv1.QBFTConsensusMsg) error // Tests only: models links; nil sends via sender.
	peerLabels          []string
	peers               []p2p.Peer
	pubkeys             map[int64]*k1.PublicKey
	privkey             *k1.PrivateKey
	subs                []subscriber
	decidedSubs         []func(context.Context, core.Duty, int64, int64)
	deadliner           core.Deadliner
	snifferFunc         func(*pbv1.SniffedConsensusInstance)
	gaterFunc           core.DutyGaterFunc
	dropFilter          z.Field // Filter buffer overflow errors (possible DDoS)
	timerFunc           timer.RoundTimerFunc
	proposerTimerFunc   func(slot uint64) string
	metrics             metrics.ConsensusMetrics
	compareAttestations bool
	dutyStartFunc       func(core.Duty) time.Time
	attachment          CommitAttachment

	// Mutable state
	mutable struct {
		sync.Mutex

		instances map[core.Duty]*instance.IO[Msg]
	}
}

// ProtocolID returns the protocol ID.
func (*Consensus) ProtocolID() protocol.ID {
	return protocols.QBFTv2ProtocolID
}

// Subscribe registers a callback for unsigned duty data proposals from leaders.
// Note this function is not thread safe, it should be called *before* Start and Propose.
func (c *Consensus) Subscribe(fn func(ctx context.Context, duty core.Duty, set core.UnsignedDataSet) error) {
	c.subs = append(c.subs, func(ctx context.Context, duty core.Duty, value proto.Message) error {
		unsignedPB, ok := value.(*pbv1.UnsignedDataSet)
		if !ok {
			return nil
		}

		unsigned, err := core.UnsignedDataSetFromProto(duty.Type, unsignedPB)
		if err != nil {
			return err
		}

		return fn(ctx, duty, unsigned)
	})
}

// SubscribeDecided registers a callback for the decided round and the round 1 leader's peer index
// of each decided duty.
// Note this function is not thread safe, it should be called *before* Start and Propose.
func (c *Consensus) SubscribeDecided(fn func(ctx context.Context, duty core.Duty, round int64, firstLeader int64)) {
	c.decidedSubs = append(c.decidedSubs, fn)
}

// subscribers returns the subscribers.
func (c *Consensus) subscribers() []subscriber {
	return c.subs
}

// SubscribePriority registers a callback for priority protocol message proposals from leaders.
// Note this function is not thread safe, it should be called *before* Start and Propose.
func (c *Consensus) SubscribePriority(fn func(ctx context.Context, duty core.Duty, msg *pbv1.PriorityResult) error) {
	c.subs = append(c.subs, func(ctx context.Context, duty core.Duty, value proto.Message) error {
		msg, ok := value.(*pbv1.PriorityResult)
		if !ok {
			return nil
		}

		return fn(ctx, duty, msg)
	})
}

// Start registers libp2p handler and runs internal routines until the context is cancelled.
func (c *Consensus) Start(ctx context.Context) {
	p2p.RegisterHandler("qbft", c.p2pNode, protocols.QBFTv2ProtocolID,
		func() proto.Message { return new(pbv1.QBFTConsensusMsg) },
		c.handle, p2p.WithReadLimit(maxConsensusMsgSize))

	go func() {
		for {
			select {
			case <-ctx.Done():
				// No need to unregister QBFT handler.
				return
			case duty := <-c.deadliner.C():
				c.deleteInstanceIO(duty)
			}
		}
	}()
}

// Propose enqueues the proposed value to a consensus instance input channels.
// It either runs the consensus instance if it is not already running or
// waits until it completes, in both cases it returns the resulting error.
// Note this errors if called multiple times for the same duty.
func (c *Consensus) Propose(ctx context.Context, duty core.Duty, data core.UnsignedDataSet) error {
	// Hash the proposed data, since qbft only supports simple comparable values.
	value, err := core.UnsignedDataSetToProto(data)
	if err != nil {
		return err
	}

	return c.propose(ctx, duty, value)
}

// ProposePriority enqueues the proposed value to a consensus instance input channels.
// It either runs the consensus instance if it is not already running or
// waits until it completes, in both cases it returns the resulting error.
// Note this errors if called multiple times for the same duty.
func (c *Consensus) ProposePriority(ctx context.Context, duty core.Duty, msg *pbv1.PriorityResult) error {
	return c.propose(ctx, duty, msg)
}

// propose enqueues the proposed value to a consensus instance input channels.
// It either runs the consensus instance if it is not already running or
// waits until it completes, in both cases it returns the resulting error.
// Note this errors if called multiple times for the same duty.
func (c *Consensus) propose(ctx context.Context, duty core.Duty, value proto.Message) error {
	hash, err := hashProto(value)
	if err != nil {
		return err
	}

	inst := c.getInstanceIO(duty)

	if err := inst.MarkProposed(); err != nil {
		return errors.Wrap(err, "propose consensus", z.Any("duty", duty))
	}

	// Provide proposal inputs to the instance.
	select {
	case inst.ValueCh <- instance.ValueWithHash{Hash: hash, Value: value}:
	default:
		return errors.New("input channel full")
	}

	select {
	case inst.HashCh <- hash:
	default:
		return errors.New("input channel full")
	}

	if c.compareAttestations {
		select {
		case inst.VerifyCh <- value:
		default:
			return errors.New("input channel full")
		}
	}

	// Instrument consensus duration using decidedAt output.
	proposedAt := time.Now()

	defer func() {
		select {
		case decidedAt := <-inst.DecidedAtCh:
			duration := decidedAt.Sub(proposedAt)
			c.metrics.ObserveConsensusDuration(duty.Type.String(), inst.TimerType, duration.Seconds())
		default:
		}
	}()

	if !inst.MaybeStart() { // Participate was already called, instance is running.
		return <-inst.ErrCh
	}

	return c.runInstance(ctx, duty)
}

// Participate runs a new a consensus instance to participate while still waiting for
// unsigned data from beacon node and Propose not already called.
// Note Propose must still be called for this peer to propose a value when leading a round.
// Note this errors if called multiple times for the same duty.
func (c *Consensus) Participate(ctx context.Context, duty core.Duty) error {
	if duty.Type == core.DutyAggregator || duty.Type == core.DutySyncContribution {
		return nil // No consensus participate for potential no-op aggregation duties.
	}

	if !featureset.Enabled(featureset.ConsensusParticipate) {
		return nil // Wait for Propose to start.
	}

	inst := c.getInstanceIO(duty)

	if err := inst.MarkParticipated(); err != nil {
		return errors.Wrap(err, "participate consensus", z.Any("duty", duty))
	}

	if !inst.MaybeStart() {
		return nil // Instance already running.
	}

	return c.runInstance(ctx, duty)
}

// Broadcast implements Broadcaster interface.
func (c *Consensus) Broadcast(ctx context.Context, msg *pbv1.QBFTConsensusMsg) error {
	topic := p2p.WithSendMetricTopic("qbft_" + qbft.MsgType(msg.GetMsg().GetType()).String())

	for _, peer := range c.peers {
		if peer.ID == c.p2pNode.ID() {
			// Do not broadcast to self
			continue
		}

		if c.sendFunc != nil {
			if err := c.sendFunc(ctx, peer.ID, msg); err != nil {
				return err
			}

			continue
		}

		if err := c.sender.SendAsync(ctx, c.p2pNode, protocols.QBFTv2ProtocolID, peer.ID, msg, topic); err != nil {
			return err
		}
	}

	return nil
}

// runInstance blocks and runs a consensus instance for the given duty.
// It returns an error or nil when the context is cancelled.
// Note each instance may only be run once.
func (c *Consensus) runInstance(parent context.Context, duty core.Duty) (err error) {
	roundTimer := c.timerFunc(duty)
	ctx := log.WithTopic(parent, "qbft")
	ctx = log.WithCtx(ctx, z.Any("duty", duty))

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	fields := []z.Field{
		z.Any("peer", p2p.PeerName(c.p2pNode.ID())),
		z.Any("peers", c.peerLabels),
		z.Any("timer", string(roundTimer.Type())),
		z.Any("timer_extensions", roundTimer.Extensions()),
	}

	if duty.Type == core.DutyProposer {
		// The proposer timer the cluster agreed on, applied from gloas: the timer in use shows whether
		// this node honoured it or fell back to the default, not supporting it.
		fields = append(fields, z.Str("agreed_proposer_timer", c.proposerTimerFunc(duty.Slot)))
	}

	log.Debug(ctx, "QBFT consensus instance starting", fields...)

	inst := c.getInstanceIO(duty)
	inst.TimerType = string(roundTimer.Type())

	defer func() {
		inst.ErrCh <- err // Send resulting error to errCh.
	}()

	var span trace.Span

	ctx, span = core.StartDutyTrace(ctx, duty, "core/qbft.runInstance")

	if status := c.deadliner.Add(duty); status == core.DeadlineExpired || status == core.DeadlineExempt {
		span.AddEvent("Expired/exempt duty skipped")
		log.Warn(ctx, "Skipping consensus for expired/exempt duty", nil, z.Any("duty", duty))

		return nil
	}

	peerIdx, err := c.getPeerIdx()
	if err != nil {
		return err
	}

	// An instance this node may have voted in before a restart: observe it, never vote (PQ duties only, see
	// CommitAttachment.Observer).
	observer := c.attachment != nil && c.attachment.Observer(duty)
	if observer {
		span.AddEvent("Restart barrier: observing only")
		restartObserved.WithLabelValues(duty.Type.String()).Inc()
		log.Info(ctx, "Not voting in a consensus instance that may have started before this node restarted, observing only")
	}

	var (
		decided      bool
		decidedRound int64
		decidedAt    time.Time
		nodes        = len(c.peers)
		timerType    = string(roundTimer.Type())
		instMetrics  = newInstanceMetrics(c.dutyStartFunc(duty))
	)

	defer func() {
		if err != nil && !isContextErr(err) {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		} else {
			span.SetStatus(codes.Ok, "")
		}

		span.End()
	}()

	// Record the PQ participation fence before the instance runs, in round 1's slack, not on the message path: when the
	// round-1 leader is down, a node's first message is its round-2 ROUND-CHANGE at the round-1 timeout, and a slow
	// fsync there outlasts round 2's absolute deadline. Participating still guards every message, then at once.
	if c.attachment != nil && !observer {
		if err = c.attachment.Starting(ctx, duty); err != nil {
			return errors.Wrap(err, "pq participation fence")
		}
	}

	decideCallback := func(round int64) {
		decided = true
		decidedRound = round
		decidedAt = time.Now()

		inst.DecidedAtCh <- decidedAt

		leaderIndex := leader(duty, round, nodes)
		leaderName := c.peers[leaderIndex].Name
		log.Debug(ctx, "QBFT consensus decided",
			z.Str("duty", duty.Type.String()),
			z.U64("slot", duty.Slot),
			z.I64("round", round),
			z.I64("leader_index", leaderIndex),
			z.Str("leader_name", leaderName))

		c.metrics.SetDecidedLeaderIndex(duty.Type.String(), leaderIndex)
		c.metrics.SetDecidedRounds(duty.Type.String(), string(roundTimer.Type()), round)

		span.SetAttributes(attribute.Int64("round", round))
		span.SetAttributes(attribute.Int64("leader_index", leaderIndex))
		span.SetAttributes(attribute.String("leader_name", leaderName))
		span.AddEvent("qbft.Decided")

		// qbft.Run() is stopped by cancelling the context, or if an error occurred.
		cancel()
	}

	// Create a new qbft definition for this instance.
	def := newDefinition(len(c.peers), c.subscribers, roundTimer, decideCallback, c.compareAttestations, c.attachment)
	origLogRoundChange := def.LogRoundChange
	origLogUponRule := def.LogUponRule

	def.LogUponRule = func(ctx context.Context, instance core.Duty, process, round int64, msg qbft.Msg[core.Duty, [32]byte, proto.Message], uponRule qbft.UponRule) {
		origLogUponRule(ctx, instance, process, round, msg, uponRule)
		// Note the message's round may be ahead of the instance's round.
		instMetrics.uponRule(uponRule, msg.Round(), time.Now())
	}

	var hadInsufficientRoundChanges bool

	def.LogRoundChange = func(ctx context.Context, instance core.Duty, process, round, newRound int64, uponRule qbft.UponRule, msgs []qbft.Msg[core.Duty, [32]byte, proto.Message]) {
		if origLogRoundChange != nil {
			origLogRoundChange(ctx, instance, process, round, newRound, uponRule, msgs)
		}

		span.AddEvent("Round Changed")
		span.SetAttributes(attribute.Int64("new_round", newRound))

		reached := instMetrics.roundChanged(newRound, uponRule, time.Now())

		if uponRule == qbft.UponRoundTimeout {
			roundLeader := strconv.FormatInt(leader(duty, round, nodes), 10)
			c.metrics.IncRoundTimeout(duty.Type.String(), timerType, metrics.RoundLabel(round), roundLeader, reached)

			quorum := qbft.Definition[core.Duty, [32]byte, proto.Message]{Nodes: nodes}.Quorum()

			steps := groupRoundMessages(msgs, nodes, round, int(leader(duty, round, nodes)))
			if isInsufficientRoundChanges(steps, round, quorum) {
				hadInsufficientRoundChanges = true
			}
		}

		if uponRule == qbft.UponJustifiedDecided {
			quorum := qbft.Definition[core.Duty, [32]byte, proto.Message]{Nodes: nodes}.Quorum()

			steps := groupRoundMessages(msgs, nodes, round, int(leader(duty, round, nodes)))
			if hadInsufficientRoundChanges || isInsufficientRoundChanges(steps, round, quorum) {
				c.metrics.IncInsufficientRoundChanges(duty.Type.String(), string(roundTimer.Type()), metrics.OutcomeDecided)
			}
		}
	}

	// Create a new transport that handles sending and receiving for this instance.
	t := newTransport(c, c.privkey, inst.ValueCh, make(chan qbft.Msg[core.Duty, [32]byte, proto.Message]), newSniffer(int64(def.Nodes), peerIdx))
	t.attachment = c.attachment
	t.observer = observer

	// Provide sniffed buffer to snifferFunc at the end, if any.
	defer func() {
		if c.snifferFunc != nil {
			c.snifferFunc(t.SnifferInstance())
		}
	}()

	// Start a receiving goroutine.
	go t.ProcessReceives(ctx, c.getRecvBuffer(duty))

	// Create a qbft transport from the transport
	qt := qbft.Transport[core.Duty, [32]byte, proto.Message]{
		Broadcast: t.Broadcast,
		Receive:   t.RecvBuffer(),
	}

	// Run the algo, blocking until the context is cancelled.
	err = qbft.Run(ctx, def, qt, duty, peerIdx, inst.HashCh, inst.VerifyCh)
	if err != nil && !isContextErr(err) {
		span.AddEvent("qbft.Error")
		c.metrics.IncConsensusError()

		return err // Only return non-context errors.
	}

	if !decided {
		span.AddEvent("qbft.Timeout")
		c.metrics.IncConsensusTimeout(duty.Type.String(), string(roundTimer.Type()))

		if hadInsufficientRoundChanges {
			c.metrics.IncInsufficientRoundChanges(duty.Type.String(), string(roundTimer.Type()), metrics.OutcomeTimeout)
		}

		return errors.New("consensus timeout", z.Str("duty", duty.String()))
	}

	// Instrument and report the decision once the instance is done, not to delay it.
	c.observeDecided(duty, timerType, decidedRound, instMetrics, decidedAt)

	for _, sub := range c.decidedSubs {
		sub(ctx, duty, decidedRound, leader(duty, 1, nodes))
	}

	return nil
}

// handle processes an incoming consensus wire message.
func (c *Consensus) handle(ctx context.Context, _ peer.ID, req proto.Message) (proto.Message, bool, error) {
	t0 := time.Now()

	pbMsg, ok := req.(*pbv1.QBFTConsensusMsg)
	if !ok || pbMsg == nil {
		return nil, false, errors.New("invalid consensus message")
	}

	if err := verifyMsg(pbMsg.GetMsg(), c.pubkeys); err != nil {
		return nil, false, err
	}

	duty := core.DutyFromProto(pbMsg.GetMsg().GetDuty())
	ctx = log.WithCtx(ctx, z.Any("duty", duty))

	if !c.gaterFunc(duty) {
		return nil, false, errors.New("invalid duty", z.Any("duty", duty))
	}

	if err := verifyMsgLimits(pbMsg, len(c.pubkeys)); err != nil {
		return nil, false, err
	}

	for _, justification := range pbMsg.GetJustification() {
		// Bail out as soon as the receive deadline fires rather than burning the full
		// CPU budget on signature recovery for every justification in a large message.
		if ctx.Err() != nil {
			return nil, false, errors.Wrap(ctx.Err(), "receive cancelled during justification verification",
				z.Any("duty", duty), z.Any("after", time.Since(t0)))
		}

		if err := verifyMsg(justification, c.pubkeys); err != nil {
			return nil, false, errors.Wrap(err, "invalid justification")
		}

		justDuty := core.DutyFromProto(justification.GetDuty())
		if justDuty != duty {
			return nil, false, errors.New(
				"qbft justification duty differs from message duty",
				z.Str("expected", duty.String()),
				z.Str("found", justDuty.String()),
			)
		}
	}

	values, err := valuesByHash(pbMsg.GetValues())
	if err != nil {
		return nil, false, err
	}

	msg, err := newMsg(pbMsg.GetMsg(), pbMsg.GetJustification(), values)
	if err != nil {
		return nil, false, err
	}

	if ctx.Err() != nil {
		return nil, false, errors.Wrap(ctx.Err(), "receive cancelled during verification",
			z.Any("duty", duty),
			z.Any("after", time.Since(t0)),
		)
	}

	if status := c.deadliner.Add(duty); status == core.DeadlineExpired || status == core.DeadlineExempt {
		return nil, false, errors.New("duty expired or exempt", z.Any("duty", duty), c.dropFilter)
	}

	if entries := pbMsg.GetMsg().GetPqRound1(); c.attachment != nil && len(entries) > 0 {
		// verifyMsg checked the signature and that only a COMMIT carries round-1 shares.
		c.attachment.ObserveCommit(ctx, duty, msg.Source(), msg.Round(), msg.Value(), entries)
	}

	select {
	case c.getRecvBuffer(duty) <- msg:
		return nil, false, nil
	case <-ctx.Done():
		return nil, false, errors.Wrap(ctx.Err(), "timeout enqueuing receive buffer",
			z.Any("duty", duty), z.Any("after", time.Since(t0)))
	}
}

// getRecvBuffer returns a receive buffer for the duty.
func (c *Consensus) getRecvBuffer(duty core.Duty) chan Msg {
	c.mutable.Lock()
	defer c.mutable.Unlock()

	inst, ok := c.mutable.instances[duty]
	if !ok {
		inst = instance.NewIO[Msg]()
		c.mutable.instances[duty] = inst
	}

	return inst.RecvBuffer
}

// getInstanceIO returns the duty's instance if it were previously created.
func (c *Consensus) getInstanceIO(duty core.Duty) *instance.IO[Msg] {
	c.mutable.Lock()
	defer c.mutable.Unlock()

	inst, ok := c.mutable.instances[duty]
	if !ok { // Create new instanceIO.
		inst = instance.NewIO[Msg]()
		c.mutable.instances[duty] = inst
	}

	return inst
}

// deleteInstanceIO deletes the instanceIO for the duty.
func (c *Consensus) deleteInstanceIO(duty core.Duty) {
	c.mutable.Lock()
	defer c.mutable.Unlock()

	delete(c.mutable.instances, duty)
}

// getPeerIdx returns the local peer index.
func (c *Consensus) getPeerIdx() (int64, error) {
	peerIdx := int64(-1)

	for i, p := range c.peers {
		if c.p2pNode.ID() == p.ID {
			peerIdx = int64(i)
		}
	}

	if peerIdx == -1 {
		return 0, errors.New("local libp2p host not in peer list")
	}

	return peerIdx, nil
}

// verifyMsgLimits bounds the justification and value counts of a consensus message
// before any expensive per-element work (each justification requires an ECDSA
// signature recovery, each value a proto unmarshal + hash). Without it a single
// authenticated peer could pack one large message with many sub-messages to exhaust
// CPU/memory on every peer (amplification DoS).
func verifyMsgLimits(pbMsg *pbv1.QBFTConsensusMsg, nodes int) error {
	// A legitimate justification set contains at most a quorum of ROUND-CHANGE plus a
	// quorum of PREPARE messages (see qbft.getJustifiedQrc), bounded above by 2*nodes.
	maxJust := 2 * nodes
	if n := len(pbMsg.GetJustification()); n > maxJust {
		return errors.New("too many justifications", z.Int("count", n), z.Int("max", maxJust))
	}

	// Each message (the main message plus each justification) references at most two
	// values (value and prepared value), so the values are bounded by 2*(justifications+1).
	maxValues := 2 * (len(pbMsg.GetJustification()) + 1)
	if n := len(pbMsg.GetValues()); n > maxValues {
		return errors.New("too many values", z.Int("count", n), z.Int("max", maxValues))
	}

	return nil
}

func verifyMsg(msg *pbv1.QBFTMsg, pubkeys map[int64]*k1.PublicKey) error {
	if msg == nil || msg.GetDuty() == nil {
		return errors.New("invalid consensus message")
	}

	if typ := qbft.MsgType(msg.GetType()); !typ.Valid() {
		return errors.New("invalid consensus message type", z.Int("type", int(typ)))
	}

	if typ := core.DutyType(msg.GetDuty().GetType()); !typ.Valid() {
		return errors.New("invalid consensus message duty type", z.Int("type", int(typ)))
	}

	if msg.GetRound() <= 0 {
		return errors.New("invalid consensus message round", z.I64("round", msg.GetRound()))
	}

	if msg.GetPreparedRound() < 0 {
		return errors.New("invalid consensus message prepared round")
	}

	if err := verifyPQRound1(msg); err != nil {
		return err
	}

	msgPubkey, exists := pubkeys[msg.GetPeerIdx()]
	if !exists {
		return errors.New("invalid peer index", z.I64("index", msg.GetPeerIdx()))
	}

	if ok, err := verifyMsgSig(msg, msgPubkey); err != nil {
		return errors.Wrap(err, "verify consensus message signature")
	} else if !ok {
		return errors.New("invalid consensus message signature")
	}

	return nil
}

func isContextErr(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// roundStep groups consensus round messages by type and peer status.
type roundStep struct {
	Type    qbft.MsgType
	Present []int
	Missing []int
	Peers   int
}

// groupRoundMessages groups messages by type and returns which peers were present and missing for each type.
func groupRoundMessages(msgs []qbft.Msg[core.Duty, [32]byte, proto.Message], peers int, round int64, leader int) []roundStep {
	// checkPeers returns two slices of peer indexes, one with peers
	// present with the message type and one with messing peers.
	checkPeers := func(typ qbft.MsgType) (present []int, missing []int) {
		for i := range peers {
			var included bool

			for _, msg := range msgs {
				if msg.Type() == typ && msg.Source() == int64(i) {
					included = true
					break
				}
			}

			if included {
				present = append(present, i)
				continue
			}

			if typ == qbft.MsgPrePrepare && i != leader {
				// Only leader can be missing for pre-prepare.
				continue
			}

			if typ == qbft.MsgRoundChange && round == 1 {
				// Round changes only applicable to rounds > 1.
				continue
			}

			missing = append(missing, i)
		}

		return present, missing
	}

	var resp []roundStep

	for _, typ := range []qbft.MsgType{qbft.MsgPrePrepare, qbft.MsgPrepare, qbft.MsgCommit, qbft.MsgRoundChange} {
		present, missing := checkPeers(typ)
		resp = append(resp, roundStep{
			Type:    typ,
			Present: present,
			Missing: missing,
			Peers:   peers,
		})
	}

	return resp
}

func timeoutReason(steps []roundStep, round int64, quorum int) string {
	byType := make(map[qbft.MsgType]roundStep)
	for _, step := range steps {
		byType[step.Type] = step
	}

	if round > 1 { // Quorum round changes are required for leader to propose for rounds > 1.
		if step := byType[qbft.MsgRoundChange]; len(step.Present) < quorum {
			return "insufficient round-changes, missing peers=" + fmt.Sprint(step.Missing)
		}
	}

	if step := byType[qbft.MsgPrePrepare]; len(step.Present) == 0 {
		return "no pre-prepare, missing leader=" + fmt.Sprint(step.Missing)
	}

	if step := byType[qbft.MsgPrepare]; len(step.Present) < quorum {
		return "insufficient prepares, missing peers=" + fmt.Sprint(step.Missing)
	}

	if step := byType[qbft.MsgCommit]; len(step.Present) < quorum {
		return "insufficient commits, missing peers=" + fmt.Sprint(step.Missing)
	}

	return "unknown reason"
}

func isInsufficientRoundChanges(steps []roundStep, round int64, quorum int) bool {
	if round <= 1 {
		return false
	}

	for _, step := range steps {
		if step.Type == qbft.MsgRoundChange {
			return len(step.Present) < quorum
		}
	}

	return false
}

// fmtStepPeers returns a string representing the present and missing peers.
func fmtStepPeers(step roundStep) string {
	var resp []string
	for range step.Peers {
		resp = append(resp, "_")
	}

	for _, i := range step.Present {
		resp[i] = "*"
	}

	for _, i := range step.Missing {
		resp[i] = "?"
	}

	return strings.Join(resp, "")
}

// leader return the deterministic leader index.
func leader(duty core.Duty, round int64, nodes int) int64 {
	return (int64(duty.Slot) + int64(duty.Type) + round) % int64(nodes)
}

// valuesByHash returns a map of values by hash.
func valuesByHash(values []*anypb.Any) (map[[32]byte]*anypb.Any, error) {
	resp := make(map[[32]byte]*anypb.Any)

	for _, v := range values {
		inner, err := v.UnmarshalNew()
		if err != nil {
			return nil, errors.Wrap(err, "unmarshal any")
		}

		hash, err := hashProto(inner)
		if err != nil {
			return nil, err
		}

		resp[hash] = v
	}

	return resp, nil
}
