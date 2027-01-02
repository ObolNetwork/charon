// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package leanxmss

import (
	"context"
	"path/filepath"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	eth2api "github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/retry"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/bcast"
	"github.com/obolnetwork/charon/core/consensus/qbft"
	"github.com/obolnetwork/charon/core/consensus/timer"
	"github.com/obolnetwork/charon/core/dutydb"
	"github.com/obolnetwork/charon/core/fetcher"
	"github.com/obolnetwork/charon/core/parsigex"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/core/scheduler"
	"github.com/obolnetwork/charon/core/validatorapi"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	"github.com/obolnetwork/charon/eth2util/signing"
)

// Wire assembles the leanXMSS workflow of a node. It opens each validator's combiner from the lock and its cache. The
// scheduler resolves the validator indices from the beacon node each epoch, as for BLS validators.
func Wire(ctx context.Context, conf Config) (_ *Node, err error) {
	lock, eth2Cl, forks := conf.Lock, conf.Eth2Cl, conf.ForkSchedule
	def := lock.Definition

	if len(lock.Validators) == 0 {
		return nil, errors.New("lock without validators")
	}

	anchor := lock.Validators[0].AnchorEpoch
	_, known := pq.NetworkAnchor(def.ForkVersion)

	izarFork, scheduled := forks()[eth2wrap.Izar]
	if err := checkIzarAnchor(known, anchor, uint64(izarFork.Epoch), scheduled); err != nil {
		return nil, err
	}

	log.Info(ctx, "Izar fork epoch from the beacon node", z.U64("beacon_node_izar_epoch", uint64(izarFork.Epoch)),
		z.U64("key_anchor_epoch", anchor), z.Bool("known_network", known))

	layout, err := dvlayout.New(lock.Validators[0].Layout, dvlayout.RoleCore, anchor)
	if err != nil {
		return nil, err
	}

	startEpoch, err := keyStartEpoch(def, layout)
	if err != nil {
		return nil, err
	}

	genesis, err := eth2wrap.FetchGenesisTime(ctx, eth2Cl)
	if err != nil {
		return nil, err
	}

	slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, eth2Cl)
	if err != nil {
		return nil, err
	}

	peers, err := def.Peers()
	if err != nil {
		return nil, err
	}

	n := &Node{}

	defer func() {
		if err != nil {
			for _, c := range n.closers {
				c()
			}
		}
	}()

	keys, xmssKeys, err := openKeys(conf, n)
	if err != nil {
		return nil, err
	}

	// A warning only, in the background: the query of every validator can take a while on a large network.
	epochNow := func() uint64 {
		return uint64(max(time.Since(genesis), 0) / slotDuration / time.Duration(slotsPerEpoch))
	}
	go warnProposerClass(ctx, eth2Cl, def, xmssKeys, epochNow())

	// The keys' remaining lifetime: an info line now, a gauge each epoch, and warnings as they near expiry.
	expiry, err := newKeyExpiry(def)
	if err != nil {
		return nil, err
	}

	go expiry.run(ctx, epochNow, slotDuration*time.Duration(slotsPerEpoch))

	slotOffset, err := core.NewSlotOffsetFunc(ctx, eth2Cl, forks)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(peers))
	for _, p := range peers {
		names = append(names, p.Name)
	}

	currentSlot, beforeGenesis := pqdv.WallSlotFunc(genesis, slotDuration, time.Now)

	n.Component, err = pqdv.New(pqdv.Config{
		Operators:     len(def.Operators),
		Threshold:     def.Threshold,
		Index:         conf.PeerIdx,
		PeerNames:     names,
		Layout:        layout,
		SlotsPerEpoch: slotsPerEpoch,
		Keys:          keys,
		SigningRoot: func(ctx context.Context, data eth2p0.AttestationData) ([32]byte, error) {
			root, err := data.HashTreeRoot()
			if err != nil {
				return [32]byte{}, errors.Wrap(err, "hash attestation data")
			}

			return signing.GetDataRoot(ctx, eth2Cl, signing.DomainBeaconAttester, data.Target.Epoch, root)
		},
		PTCSigningRoot: func(ctx context.Context, data gloas.PayloadAttestationData) ([32]byte, error) {
			root, err := data.HashTreeRoot()
			if err != nil {
				return [32]byte{}, errors.Wrap(err, "hash payload attestation data")
			}

			return signing.GetDataRoot(ctx, eth2Cl, signing.DomainPTCAttester, eth2p0.Epoch(uint64(data.Slot)/slotsPerEpoch), root)
		},
		StartEpoch:     startEpoch,
		LifetimeEpochs: def.LifetimeEpochs,
		Verify:   pqdv.Verify,
		Deadline: pqdv.DeadlineFunc(genesis, slotDuration),
		EarliestStart: pqdv.EarliestStartFunc(genesis, slotDuration, slotOffset, func(d core.Duty) time.Duration {
			return timer.Lead(d, true, "")
		}),
		CurrentSlot:   currentSlot,
		BeforeGenesis: beforeGenesis,
		SlotDuration:  slotDuration,
		FencePath:     filepath.Join(conf.DataDir, pqdv.ParticipationFile),
	})
	if err != nil {
		return nil, err
	}

	// From Izar a leanXMSS attester duty expires at its publication deadline.
	deadlineFunc, err := core.NewDutyDeadlineFunc(ctx, eth2Cl, forks, core.WithLeanXMSSAttesters())
	if err != nil {
		return nil, err
	}

	gater := conf.Gater
	if gater == nil {
		if gater, err = core.NewDutyGater(ctx, eth2Cl); err != nil {
			return nil, err
		}
	}

	n.Consensus, err = qbft.NewConsensus(ctx, eth2Cl, forks, conf.Host, conf.Sender, peers, conf.P2PKey,
		core.NewDeadliner(ctx, "consensus", deadlineFunc), gater, conf.Sniffer, false)
	if err != nil {
		return nil, err
	}

	var attachment qbft.CommitAttachment = n.Component
	if conf.Attachment != nil {
		attachment = conf.Attachment(n.Component)
	}

	n.Consensus.RegisterCommitAttachment(attachment)

	// As in the BLS workflow, dutydb keeps decided data for the retention period, past the deadline.
	retentionFunc, err := core.NewDutyRetentionFunc(ctx, eth2Cl, forks)
	if err != nil {
		return nil, err
	}

	db := dutydb.NewMemDB(core.NewDeadliner(ctx, "dutydb", retentionFunc))
	n.Consensus.Subscribe(db.Store)

	peerIDs := make([]peer.ID, 0, len(peers))
	peerMap := make(map[peer.ID]cluster.NodeIdx)

	for i, p := range peers {
		peerIDs = append(peerIDs, p.ID)
		peerMap[p.ID] = cluster.NodeIdx{PeerIdx: i, ShareIdx: i + 1}
	}

	psx := parsigex.NewParSigEx(conf.Host, conf.Sender.SendAsync, conf.PeerIdx, peerIDs,
		func(_ context.Context, sender peer.ID, _ core.Duty, _ core.PubKey, data core.ParSignedData) error {
			if err := parsigex.VerifyPeerShareIdx(peerMap, sender, data); err != nil {
				return err
			}

			return pqdv.VerifyPeerPartial(data)
		}, gater)
	psx.Subscribe(n.Component.HandlePeerPartials)
	n.Component.RegisterBroadcast(psx.Broadcast)

	broadcaster, err := bcast.New(ctx, conf.SubmitEth2Cl, forks)
	if err != nil {
		return nil, err
	}

	n.Component.Subscribe(func(ctx context.Context, s pqdv.Signed) {
		set := core.SignedDataSet{s.PubKey: s.IzarAttestation()}
		if s.Duty.Type == core.DutyPayloadAttestation {
			set = core.SignedDataSet{s.PubKey: s.IzarPayloadAttestation()}
		}

		if err := broadcaster.Broadcast(ctx, s.Duty, set); err != nil {
			log.Warn(ctx, "Failed to submit leanXMSS signed duty", err, z.Any("duty", s.Duty), z.Any("pubkey", s.PubKey))
		}
	})

	// No BLS shares: the validator API serves leanXMSS duties through the selections routes only.
	vapi, err := validatorapi.NewComponent(eth2Cl, nil, conf.PeerIdx+1, func(core.PubKey) string { return "" }, false,
		func() uint64 { return 0 })
	if err != nil {
		return nil, err
	}

	vapi.RegisterAwaitAttestation(db.AwaitAttestation)
	vapi.RegisterAwaitPayloadAttestationData(db.AwaitPayloadAttestationData)

	n.Scheduler, err = scheduler.New(ctx, nil, eth2Cl, forks, false)
	if err != nil {
		return nil, err
	}

	n.Scheduler.SetLeanXMSSKeys(xmssKeys)
	n.Scheduler.SetLeanXMSSPTCKeys(ptcKeys(keys))
	n.Scheduler.SubscribeLeanXMSSIndices(n.Component.SetIndices)

	duties := validatorapi.NewPQSchedulerDuties(eth2Cl, xmssKeys, n.Scheduler.LeanXMSSAttesterDuties, n.Scheduler.LeanXMSSPTCDuties)

	n.Router, err = validatorapi.NewRouter(vapi, false, validatorapi.WithPQ(n.Component, duties))
	if err != nil {
		return nil, err
	}

	n.Fetcher, err = fetcher.New(ctx, eth2Cl, nil, false, nil, forks, slotsPerEpoch, nil, nil, false)
	if err != nil {
		return nil, err
	}

	n.Fetcher.Subscribe(n.Consensus.Propose)

	// As in the BLS workflow (core.WithAsyncRetry), a duty's fetch, and the consensus instance it proposes in, run
	// async under the duty's deadline: an instance that decides nothing ends at the leanXMSS publication deadline
	// instead of changing rounds for ever.
	n.retryer = retry.New(deadlineFunc)
	n.Scheduler.SubscribeDuties(func(ctx context.Context, duty core.Duty, set core.DutyDefinitionSet) error {
		go n.retryer.DoAsync(ctx, duty, "fetcher", "fetch", func(ctx context.Context) error {
			return n.Fetcher.Fetch(ctx, duty, set)
		})

		return nil
	})

	return n, nil
}

// keyStartEpoch returns the keys' first epoch, the same for every key of the lock: the epoch of the first leaf of the
// attestation window of the definition's key plan (pq.KeyPlan), which the PTC window counts from.
func keyStartEpoch(def cluster.Definition, layout dvlayout.Layout) (uint64, error) {
	_, ranges, err := pq.KeyPlan(def)
	if err != nil {
		return 0, err
	}

	for _, r := range ranges {
		if r.First >= dvlayout.AttestationBase && r.First < dvlayout.RareBase {
			return layout.AnchorEpoch + uint64(r.First-dvlayout.AttestationBase), nil
		}
	}

	return 0, errors.New("key plan without an attestation window")
}

// ptcKeys returns the keys that carry a PTC range: only their PTC seats become duties. A key without one (no PTC
// window in its plan) skips its seats.
func ptcKeys(keys map[core.PubKey]pqdv.ValidatorKey) []izar.XMSSPubKey {
	var resp []izar.XMSSPubKey

	for _, k := range keys {
		if dvlayout.Contains(k.Key.Ranges(), dvlayout.PTCBase) {
			resp = append(resp, izar.XMSSPubKey(k.Key.PublicKey()))
		}
	}

	return resp
}

// openKeys opens each lock validator's combiner from its public cache.
func openKeys(conf Config, n *Node) (map[core.PubKey]pqdv.ValidatorKey, []izar.XMSSPubKey, error) {
	keys := make(map[core.PubKey]pqdv.ValidatorKey, len(conf.Lock.Validators))
	xmssKeys := make([]izar.XMSSPubKey, 0, len(conf.Lock.Validators))

	for _, v := range conf.Lock.Validators {
		c, err := pq.OpenCombiner(v, pq.CacheFile(conf.LockDir, v.XMSSPubKey))
		if err != nil {
			return nil, nil, errors.Wrap(err, "open combiner", z.Str("pubkey", v.XMSSPubKey))
		}

		n.closers = append(n.closers, c.Close)

		key := izar.XMSSPubKey(c.PublicKey())
		xmssKeys = append(xmssKeys, key)
		keys[core.PubKeyFromXMSS(key)] = pqdv.ValidatorKey{Key: c, Context: key}
	}

	return keys, xmssKeys, nil
}

// warnProposerClass warns, once, if a key's proposer class looks small for its share of the beacon node's total active
// stake over the rest of its lifetime: the expected proposer leaves (block and envelope, 2 × 32 × remaining epochs ×
// effective balance / total) above half the class, a margin below the key plan's 2. Keys are made offline with a
// profile from the network's name (pq.KeyProfile), so this is the live check; a class that runs out misses proposals,
// never signs twice.
func warnProposerClass(ctx context.Context, eth2Cl eth2client.IzarValidatorsProvider, def cluster.Definition, keys []izar.XMSSPubKey, wallEpoch uint64) {
	layout, ranges, err := pq.KeyPlan(def)
	if err != nil {
		return
	}

	classLeaves, startEpoch, ok := proposerPlan(layout, ranges)
	if !ok {
		return
	}

	total, ourBals, err := activeStake(ctx, eth2Cl, keys)
	if err != nil {
		log.Warn(ctx, "Proposer class check skipped: the beacon node's validators are unavailable", err)
		return
	}

	remaining := def.LifetimeEpochs - min(def.LifetimeEpochs, wallEpoch-min(wallEpoch, startEpoch))

	var worst float64
	for _, bal := range ourBals {
		worst = max(worst, expectedProposerLeaves(remaining, bal, total))
	}

	if worst*2 <= float64(classLeaves) {
		return
	}

	log.Warn(ctx, "A key's proposer leaves look small for its share of the network's stake: it may run out and miss proposals before the key expires", nil,
		z.U64("proposer_class_leaves", classLeaves), z.F64("expected_leaves", worst),
		z.U64("remaining_epochs", remaining), z.U64("total_active_gwei", uint64(total)),
		z.Str("profile", string(layout.Profile)))
}

// stakePage is the count of validator indices per request of activeStake.
const stakePage = 10_000

// activeStake returns the total effective balance of the beacon node's active validators and the effective balances of
// the keys among them. The typed Izar client asks for validators by index or key, so it pages through the indices,
// which are contiguous from 0, until a page comes back short (at most 10M validators).
func activeStake(ctx context.Context, eth2Cl eth2client.IzarValidatorsProvider, keys []izar.XMSSPubKey) (eth2p0.Gwei, []eth2p0.Gwei, error) {
	ours := make(map[izar.XMSSPubKey]bool, len(keys))
	for _, k := range keys {
		ours[k] = true
	}

	var (
		total   eth2p0.Gwei
		ourBals []eth2p0.Gwei
	)

	for first := 0; first < 1000*stakePage; first += stakePage {
		indices := make([]eth2p0.ValidatorIndex, stakePage)
		for i := range indices {
			indices[i] = eth2p0.ValidatorIndex(first + i)
		}

		resp, err := eth2Cl.IzarValidators(ctx, &eth2api.IzarValidatorsOpts{State: "head", Indices: indices})
		if err != nil {
			return 0, nil, err
		}

		for _, v := range resp.Data {
			if v == nil || v.Validator == nil || !v.Status.IsActive() {
				continue
			}

			total += v.Validator.EffectiveBalance
			if ours[v.Validator.PublicKey] {
				ourBals = append(ourBals, v.Validator.EffectiveBalance)
			}
		}

		if len(resp.Data) < stakePage {
			break
		}
	}

	return total, ourBals, nil
}

// proposerPlan returns the proposer class's leaves and the keys' start epoch from a key plan, and false without a
// proposer class.
func proposerPlan(layout dvlayout.Layout, ranges []dvlayout.Range) (classLeaves, startEpoch uint64, ok bool) {
	var attFirst uint32

	for _, p := range dvlayout.Partitions(ranges) {
		switch {
		case p.First == dvlayout.ProposerBase:
			classLeaves = p.Count()
		case p.First >= dvlayout.AttestationBase && p.Last < dvlayout.RareBase:
			attFirst = p.First
		default:
			// The one-offs, the preferences class and the PTC window size nothing here.
		}
	}

	if classLeaves == 0 || attFirst == 0 {
		return 0, 0, false
	}

	return classLeaves, layout.AnchorEpoch + uint64(attFirst-dvlayout.AttestationBase), true
}

// expectedProposerLeaves returns the proposer leaves a validator of the effective balance expects over the epochs:
// proposers are drawn by effective balance (EIP-8558), 32 slots an epoch, 2 leaves a proposal (block and envelope).
func expectedProposerLeaves(epochs uint64, balance, total eth2p0.Gwei) float64 {
	if total == 0 {
		return 0
	}

	return 2 * 32 * float64(epochs) * float64(balance) / float64(total)
}

// checkIzarAnchor checks the beacon node's Izar fork epoch (from its spec, as the BLS path learns its fork schedule)
// against the keys' layout anchor, and refuses any difference. On a network charon knows, the anchor is the network's
// Izar epoch; on a custom network it is 0, Izar at genesis (pq.KeyPlan). The signers anchor their own layouts at the
// network's IZAR_FORK_EPOCH (DVTEE from its config.yaml, a VC from its chain spec), so a mismatch would only have them
// refuse every selection: refusing to start says why. A wrong anchor never yields a second message at a leaf.
func checkIzarAnchor(knownNetwork bool, anchor, beaconNodeIzar uint64, scheduled bool) error {
	switch {
	case !scheduled:
		return errors.New("the beacon node schedules no Izar fork")
	case knownNetwork && beaconNodeIzar != anchor:
		return errors.New("the beacon node's Izar fork epoch differs from the lock network's",
			z.U64("network_izar_epoch", anchor), z.U64("beacon_node_izar_epoch", beaconNodeIzar))
	case !knownNetwork && beaconNodeIzar != anchor:
		return errors.New("the beacon node's Izar fork epoch differs from the keys' anchor: a custom network's keys assume Izar at genesis",
			z.U64("key_anchor_epoch", anchor), z.U64("beacon_node_izar_epoch", beaconNodeIzar))
	}

	return nil
}
