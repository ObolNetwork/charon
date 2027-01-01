// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package qbft

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/promauto"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/core/qbft"
)

const (
	// maxPQRound1Entries bounds the DVs of the round-1 shares of one COMMIT.
	maxPQRound1Entries = 1 << 14
	// pqShareSize is the size of one round-1 share (core/pqdv ShareSize).
	pqShareSize = 20
	// maxPQRound1Shares bounds the round-1 share bytes of one DV: 20 bytes for each of at most 128 quorums.
	maxPQRound1Shares = pqShareSize * 128
)

// CommitAttachment is a signature scheme's per-duty data carried on COMMITs: for threshold leanXMSS, the PRAWNS round-1
// shares that open the signing randomness of a leaf. A share is released only inside this node's COMMIT, which the
// node broadcasts only once it holds a prepared certificate for the value in that round, and the COMMIT's signature
// covers it. On the decision the attachment gets the shares of the decided COMMITs, before the subscribers (dutydb)
// see the value. No attachment (BLS clusters) changes nothing.
type CommitAttachment interface {
	// CommitShares returns the round-1 shares to attach to this node's COMMIT of the round of the duty, or nil. value
	// is the prepared value the COMMIT is for: the hook attaches shares only for the validators whose entries it holds.
	CommitShares(ctx context.Context, duty core.Duty, round int64, value proto.Message) ([]*pbv1.QBFTPQRound1, error)
	// Decided is called with the decided value and its hash and round and the round-1 shares of the decided COMMITs
	// (of that round and value) by peer index. It is called only with a decision certificate (a quorum of COMMITs), so
	// the hook may release decision-bound material (rho) for exactly this value, and only for its entries. It runs
	// before the subscribers (dutydb) see the value.
	Decided(ctx context.Context, duty core.Duty, valueHash [32]byte, value proto.Message, round int64, commits map[int64][]*pbv1.QBFTPQRound1)
	// ObserveCommit is called with the round-1 shares of every signature-verified COMMIT of the duty, this node's own
	// and the peers', in or outside a decision certificate, before or after the decision. A certificate holds exactly
	// a quorum of COMMITs, which is t at charon's thresholds, so it has only one complete signing quorum: the other
	// COMMITs of the decided round and value let the hook form rho from a quorum without an operator whose shares
	// fail their commitment. It grants nothing on its own: the hook uses the shares only for the decided round and
	// value, and checks rho against the commitment.
	ObserveCommit(ctx context.Context, duty core.Duty, source int64, round int64, valueHash [32]byte, entries []*pbv1.QBFTPQRound1)
	// Observer returns true if this node must not vote in the duty's instance: the instance may have started before
	// this process did, so a previous process may have voted in it before a crash (the hook's restart fence). The
	// consensus then runs the instance as an observer: it sends none of its messages, not even to itself, and decides
	// only from the peers' (a quorum of their COMMITs, or a DECIDED), so Decided still gets a real certificate.
	Observer(duty core.Duty) bool
	// Participating is called before every message this node sends in a duty's instance (any type, also to itself),
	// after the Observer check. For a PQ duty it durably records (fsync) that this process takes part in the duty's
	// slot before the first such message, so a later process observes the instance (the persisted participation
	// fence). An error drops the message and ends the instance: no vote without the record.
	Participating(ctx context.Context, duty core.Duty) error
	// Starting is called once when an instance this node votes in starts (not an observer), before it runs. For a PQ
	// duty it records the participation fence as Participating does, ahead of the first message, so that durable
	// write is not on the path of a message at a round deadline. An error ends the instance before it runs.
	Starting(ctx context.Context, duty core.Duty) error
}

// restartObserved counts the instances this node observed without voting, since it may have voted in them before a
// restart (CommitAttachment.Observer).
var restartObserved = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "core",
	Subsystem: "consensus",
	Name:      "restart_skipped_total",
	Help:      "Total count of consensus instances by duty in which this node did not vote, only observed, since they may have started before it (re)started",
}, []string{"duty"})

// RegisterCommitAttachment registers the commit attachment: a signature scheme's per-duty data riding on COMMITs (leanXMSS round-1 shares).
// Note: This is not thread safe and should only be called *before* Start.
func (c *Consensus) RegisterCommitAttachment(h CommitAttachment) {
	c.attachment = h
}

// verifyPQRound1 returns an error if a message carries round-1 shares but is not a COMMIT, or carries too many.
func verifyPQRound1(msg *pbv1.QBFTMsg) error {
	entries := msg.GetPqRound1()
	if len(entries) == 0 {
		return nil
	}

	if qbft.MsgType(msg.GetType()) != qbft.MsgCommit {
		return errors.New("pq round-1 shares on a non-commit message", z.Int("type", int(msg.GetType())))
	}

	if len(entries) > maxPQRound1Entries {
		return errors.New("too many pq round-1 entries", z.Int("count", len(entries)))
	}

	for _, e := range entries {
		if n := len(e.GetShares()); n == 0 || n > maxPQRound1Shares || n%pqShareSize != 0 {
			return errors.New("invalid pq round-1 shares length", z.Int("length", n))
		}
	}

	return nil
}

// decidedPQRound1 returns the round-1 shares of the COMMITs of the decided round and value, by peer index.
func decidedPQRound1(valueHash [32]byte, round int64, qcommit []qbft.Msg[core.Duty, [32]byte, proto.Message]) map[int64][]*pbv1.QBFTPQRound1 {
	resp := make(map[int64][]*pbv1.QBFTPQRound1)

	for _, q := range qcommit {
		m, ok := q.(Msg)
		if !ok || m.Type() != qbft.MsgCommit || m.Round() != round || m.Value() != valueHash {
			continue
		}

		if entries := m.Msg().GetPqRound1(); len(entries) > 0 {
			resp[m.Source()] = entries
		}
	}

	return resp
}
