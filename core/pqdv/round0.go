// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv

import (
	"context"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"

	"github.com/obolnetwork/charon/app/errors"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/p2p"
)

// Round0Protocol is the request/response protocol of the post-decision (round-0) randomness shares.
//
// Why a protocol of its own and not the DECIDED message: round 0 is a fallback, needed only when rho does not form from
// the decided COMMITs (a decision above K, a missing or bad COMMIT share). A pull keeps the common path free of extra
// bytes, keeps the signed QBFT messages and core/qbft unchanged, and lets the responder check its own decision
// certificate for the requested value hash before it releases anything.
const Round0Protocol = "/charon/pqdv/round0/1.0.0"

// round0Timeout bounds one round-0 request; the duty's cutoff bounds it too (the caller's context). The component
// does not wait for a slow request once it holds a quorum.
const round0Timeout = 2 * time.Second

// RegisterRound0P2P serves round-0 requests of the peers on the host and registers the matching fetch function with
// the component. peers are the cluster's peer IDs in operator order.
func RegisterRound0P2P(h host.Host, peers []peer.ID, c *Component) {
	index := make(map[peer.ID]int)
	for i, id := range peers {
		index[id] = i
	}

	p2p.RegisterHandler("pqdv", h, Round0Protocol,
		func() proto.Message { return new(pbv1.QBFTPQRound0Request) },
		func(ctx context.Context, from peer.ID, msg proto.Message) (proto.Message, bool, error) {
			req, ok := msg.(*pbv1.QBFTPQRound0Request)
			if !ok {
				return nil, false, errors.New("invalid round-0 request")
			}

			idx, ok := index[from]
			if !ok {
				return nil, false, errors.New("round-0 request from an unknown peer")
			}

			return c.HandleRound0(ctx, idx, req), true, nil
		})

	c.RegisterRound0(func(ctx context.Context, idx int, req *pbv1.QBFTPQRound0Request) (*pbv1.QBFTPQRound0Response, error) {
		if idx < 0 || idx >= len(peers) {
			return nil, errors.New("unknown peer index")
		}

		ctx, cancel := context.WithTimeout(ctx, round0Timeout)
		defer cancel()

		resp := new(pbv1.QBFTPQRound0Response)
		if err := p2p.SendReceive(ctx, h, peers[idx], req, resp, Round0Protocol); err != nil {
			return nil, err
		}

		return resp, nil
	})
}
