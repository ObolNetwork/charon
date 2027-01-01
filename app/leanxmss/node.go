// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package leanxmss wires the workflow of a leanXMSS (v2 lock) cluster node: the scheduler, fetcher, QBFT consensus with
// the leanXMSS commit attachment, dutydb, the validator API with the selections routes, parsigex, the leanXMSS
// component that collects partials and combines them from the lock's public caches, and bcast. charon run and the
// readiness harness both assemble a node with Wire.
package leanxmss

import (
	"context"
	"net/http"
	"time"

	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/retry"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/core/consensus/qbft"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/core/fetcher"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/core/scheduler"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/p2p"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/host"
)

// Config is what the leanXMSS workflow of one node takes from charon run.
type Config struct {
	// Lock is the verified v2 lock with its key plans.
	Lock pq.Lock
	// LockDir holds the lock's public caches (caches/<0xkey>.ssz).
	LockDir string
	// DataDir holds the node's participation mark (pqdv.ParticipationFile).
	DataDir string
	// PeerIdx is this node's 0-based operator index.
	PeerIdx int
	Host    host.Host
	Sender  *p2p.Sender
	P2PKey  *k1.PrivateKey
	// Eth2Cl serves duties and data; SubmitEth2Cl takes the signed attestations.
	Eth2Cl       eth2wrap.Client
	SubmitEth2Cl eth2wrap.Client
	ForkSchedule func() eth2wrap.ForkForkSchedule
	// Sniffer receives every finished consensus instance: charon run passes the consensus debugger's AddInstance
	// (/debug/consensus), as for BLS clusters. Nil discards them.
	Sniffer func(*pbv1.SniffedConsensusInstance)

	// Test hooks, nil in charon run.
	// Gater replaces the duty gater.
	Gater core.DutyGaterFunc
	// Attachment wraps the component as the consensus commit attachment.
	Attachment func(*pqdv.Component) qbft.CommitAttachment
}

// Node is a wired leanXMSS node. Subscribe to its components before Start.
type Node struct {
	Component *pqdv.Component
	Consensus *qbft.Consensus
	Scheduler *scheduler.Scheduler
	Fetcher   *fetcher.Fetcher
	// Router serves the validator API, with the leanXMSS selections routes.
	Router http.Handler

	// closers close the combiners.
	closers []func()
	// retryer runs each duty's fetch and consensus under the duty's deadline.
	retryer *retry.Retryer[core.Duty]
}

// Start starts the consensus and runs the scheduler until Stop.
func (n *Node) Start(ctx context.Context) {
	n.Consensus.Start(ctx)

	go func() {
		if err := n.Scheduler.Run(); err != nil {
			log.Error(ctx, "Scheduler stopped", err)
		}
	}()
}

// Stop stops the scheduler, the duties in flight, the component's combines and the combiners. Cancel the context of
// Wire and Start first.
func (n *Node) Stop() {
	n.Scheduler.Stop()

	if n.retryer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		n.retryer.Shutdown(ctx)
		cancel()
	}
	n.Component.Close()

	for _, c := range n.closers {
		c()
	}
}
