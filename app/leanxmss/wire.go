// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package leanxmss

import (
	"context"
	"path/filepath"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/izar"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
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

// Wire assembles the leanXMSS workflow of a node. It opens each validator's combiner from the lock and its cache, and
// resolves the validator indices from the beacon node.
func Wire(ctx context.Context, conf Config) (_ *Node, err error) {
	lock, eth2Cl, forks := conf.Lock, conf.Eth2Cl, conf.ForkSchedule
	def := lock.Definition

	if lock.Definition.IsDealer() {
		log.Warn(ctx, "The lock's keys were made by a trusted dealer, who saw every secret: use them only for disposable validators", nil)
	}

	anchor, ok := pq.NetworkAnchor(def.ForkVersion)
	if !ok {
		return nil, errors.New("the lock's network has no Izar fork epoch scheduled")
	}

	// The leaf layout counts epochs from the Izar fork epoch: the beacon node must schedule Izar at the same epoch.
	if izarFork, ok := forks()[eth2wrap.Izar]; !ok || uint64(izarFork.Epoch) != anchor {
		return nil, errors.New("the beacon node's Izar fork epoch differs from the lock network's", z.U64("network_izar_epoch", anchor),
			z.Any("beacon_node_izar_epoch", izarFork.Epoch))
	}

	if len(lock.Validators) == 0 {
		return nil, errors.New("lock without validators")
	}

	layout, err := dvlayout.New(lock.Validators[0].Layout, dvlayout.RoleCore, anchor)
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

	keys, xmssKeys, err := openKeys(ctx, conf, n)
	if err != nil {
		return nil, err
	}

	slotOffset, err := core.NewSlotOffsetFunc(ctx, eth2Cl, forks)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(peers))
	for _, p := range peers {
		names = append(names, p.Name)
	}

	currentSlot := func() uint64 { return uint64(time.Since(genesis) / slotDuration) }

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
		Verify:   pqdv.Verify,
		Deadline: pqdv.DeadlineFunc(genesis, slotDuration),
		EarliestStart: pqdv.EarliestStartFunc(genesis, slotDuration, slotOffset, func(d core.Duty) time.Duration {
			return timer.Lead(d, true, "")
		}),
		CurrentSlot:  currentSlot,
		SlotDuration: slotDuration,
		FencePath:    filepath.Join(conf.DataDir, pqdv.ParticipationFile),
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
		if err := broadcaster.Broadcast(ctx, s.Duty, set); err != nil {
			log.Warn(ctx, "Failed to submit leanXMSS attestation", err, z.Any("duty", s.Duty), z.Any("pubkey", s.PubKey))
		}
	})

	// No BLS shares: the validator API serves leanXMSS duties through the selections routes only.
	vapi, err := validatorapi.NewComponent(eth2Cl, nil, conf.PeerIdx+1, func(core.PubKey) string { return "" }, false,
		func() uint64 { return 0 })
	if err != nil {
		return nil, err
	}

	vapi.RegisterAwaitAttestation(db.AwaitAttestation)

	n.Scheduler, err = scheduler.New(ctx, nil, eth2Cl, forks, false)
	if err != nil {
		return nil, err
	}

	n.Scheduler.SetLeanXMSSKeys(xmssKeys)

	duties := validatorapi.NewPQSchedulerDuties(eth2Cl, xmssKeys, n.Scheduler.LeanXMSSAttesterDuties)

	n.Router, err = validatorapi.NewRouter(vapi, false, validatorapi.WithPQ(n.Component, duties))
	if err != nil {
		return nil, err
	}

	n.Fetcher, err = fetcher.New(ctx, eth2Cl, nil, false, nil, forks, slotsPerEpoch, nil, nil, false)
	if err != nil {
		return nil, err
	}

	n.Fetcher.Subscribe(n.Consensus.Propose)
	n.Scheduler.SubscribeDuties(n.Fetcher.Fetch)

	return n, nil
}

// openKeys opens each lock validator's combiner from its public cache and resolves its validator index.
func openKeys(ctx context.Context, conf Config, n *Node) (map[core.PubKey]pqdv.ValidatorKey, []izar.XMSSPubKey, error) {
	xmssKeys := make([]izar.XMSSPubKey, 0, len(conf.Lock.Validators))
	combiners := make(map[izar.XMSSPubKey]*pqdv.Combiner)

	for _, v := range conf.Lock.Validators {
		c, err := pq.OpenCombiner(v, pq.CacheFile(conf.LockDir, v.XMSSPubKey))
		if err != nil {
			return nil, nil, errors.Wrap(err, "open combiner", z.Str("pubkey", v.XMSSPubKey))
		}

		n.closers = append(n.closers, c.Close)

		key := izar.XMSSPubKey(c.PublicKey())
		xmssKeys = append(xmssKeys, key)
		combiners[key] = c
	}

	resp, err := conf.Eth2Cl.IzarValidators(ctx, &eth2api.IzarValidatorsOpts{State: "head", PubKeys: xmssKeys})
	if err != nil {
		return nil, nil, errors.Wrap(err, "resolve validator indices")
	}

	keys := make(map[core.PubKey]pqdv.ValidatorKey)

	for _, v := range resp.Data {
		if v == nil || v.Validator == nil {
			continue
		}

		c, ok := combiners[v.Validator.PublicKey]
		if !ok {
			continue
		}

		keys[core.PubKeyFromXMSS(v.Validator.PublicKey)] = pqdv.ValidatorKey{Key: c, Index: v.Index, Context: v.Validator.PublicKey}
	}

	if len(keys) == 0 {
		return nil, nil, errors.New("the beacon node knows no validator of the lock")
	}

	if len(keys) < len(xmssKeys) {
		log.Warn(ctx, "Some validators of the lock are not known to the beacon node: they do not attest until charon restarts", nil,
			z.Int("known", len(keys)), z.Int("validators", len(xmssKeys)))
	}

	return keys, xmssKeys, nil
}
