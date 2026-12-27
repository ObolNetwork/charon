// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package beaconmock

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"time"

	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/z"
)

// PQOrbitSet is the attesting set of Izar (EIP-8558, consensus-specs v1.7.3), reduced to what a beacon node's attester
// duties show: a core that attests every epoch, and an orbit of OrbitSize validators drawn from the candidates for each
// epoch. The attesting set of epoch E + 1 is in the state from the start of epoch E (get_attesting_set), so a beacon
// node serves duties up to the next epoch only.
type PQOrbitSet struct {
	Core       []eth2p0.ValidatorIndex
	Candidates []eth2p0.ValidatorIndex
	OrbitSize  int
}

// Orbit returns the orbit of an epoch: OrbitSize candidates in a deterministic per-epoch order, a stand-in for the
// spec's shuffle with DOMAIN_ORBIT.
func (s PQOrbitSet) Orbit(epoch eth2p0.Epoch) []eth2p0.ValidatorIndex {
	ranked := slices.Clone(s.Candidates)
	slices.SortFunc(ranked, func(a, b eth2p0.ValidatorIndex) int {
		ha, hb := pqOrbitHash(epoch, a, 0), pqOrbitHash(epoch, b, 0)
		if ha < hb {
			return -1
		} else if ha > hb {
			return 1
		}

		return int(a) - int(b)
	})

	orbit := ranked[:min(s.OrbitSize, len(ranked))]
	slices.Sort(orbit)

	return orbit
}

// Attesting returns the attesting set of an epoch: the core and the epoch's orbit.
func (s PQOrbitSet) Attesting(epoch eth2p0.Epoch) []eth2p0.ValidatorIndex {
	resp := append(slices.Clone(s.Core), s.Orbit(epoch)...)
	slices.Sort(resp)

	return resp
}

// Duties returns the attester duties of an epoch of the requested indices in its attesting set: one slot each, spread
// over the epoch by a per-epoch hash. Each slot has one committee, 0, of its attesters in index order: a simplification
// of the spec's get_beacon_committee over the attesting set, enough since attestation data doesn't depend on the
// committee from gloas. PubKey is empty: the beacon API duty has no field for a 40-byte leanXMSS key.
func (s PQOrbitSet) Duties(epoch eth2p0.Epoch, slotsPerEpoch uint64, indices []eth2p0.ValidatorIndex) []*eth2v1.AttesterDuty {
	attesting := s.Attesting(epoch)
	slotOf := func(idx eth2p0.ValidatorIndex) eth2p0.Slot {
		return eth2p0.Slot(uint64(epoch)*slotsPerEpoch + pqOrbitHash(epoch, idx, 1)%slotsPerEpoch)
	}

	committees := make(map[eth2p0.Slot][]eth2p0.ValidatorIndex)
	for _, idx := range attesting {
		committees[slotOf(idx)] = append(committees[slotOf(idx)], idx)
	}

	var resp []*eth2v1.AttesterDuty

	for _, idx := range attesting {
		if len(indices) > 0 && !slices.Contains(indices, idx) {
			continue
		}

		slot := slotOf(idx)
		committee := committees[slot]

		resp = append(resp, &eth2v1.AttesterDuty{
			Slot:                    slot,
			ValidatorIndex:          idx,
			CommitteeIndex:          0,
			CommitteeLength:         uint64(len(committee)),
			CommitteesAtSlot:        1,
			ValidatorCommitteeIndex: uint64(slices.Index(committee, idx)),
		})
	}

	slices.SortFunc(resp, func(a, b *eth2v1.AttesterDuty) int { return int(a.Slot) - int(b.Slot) })

	return resp
}

func pqOrbitHash(epoch eth2p0.Epoch, idx eth2p0.ValidatorIndex, domain byte) uint64 {
	var b [17]byte
	binary.LittleEndian.PutUint64(b[:8], uint64(epoch))
	binary.LittleEndian.PutUint64(b[8:16], uint64(idx))
	b[16] = domain
	h := sha256.Sum256(b[:])

	return binary.LittleEndian.Uint64(h[:8])
}

// WithPQOrbitAttesterDuties configures the mock to serve the attester duties of an Izar attesting set (see
// PQOrbitSet). A request for an epoch after the next one on the mock's clock fails, as the set is not drawn yet.
func WithPQOrbitAttesterDuties(set PQOrbitSet) Option {
	return func(mock *Mock) {
		mock.pqSet = &set
		mock.AttesterDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.AttesterDuty, error) {
			genesis, err := eth2wrap.FetchGenesisTime(ctx, mock)
			if err != nil {
				return nil, err
			}

			slotDuration, slotsPerEpoch, err := eth2wrap.FetchSlotsConfig(ctx, mock)
			if err != nil {
				return nil, err
			}

			var current eth2p0.Epoch
			if now := mock.clock.Now(); now.After(genesis) {
				current = eth2p0.Epoch(uint64(now.Sub(genesis)/slotDuration) / slotsPerEpoch)
			}

			if epoch > current+1 {
				return nil, errors.New("attesting set not drawn yet", z.U64("epoch", uint64(epoch)), z.U64("current", uint64(current)))
			}

			return set.Duties(epoch, slotsPerEpoch, indices), nil
		}
		mock.CachedAttesterDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (eth2wrap.AttesterDutyWithMeta, error) {
			d, err := mock.AttesterDutiesFunc(ctx, epoch, vidxs)
			if err != nil {
				return eth2wrap.AttesterDutyWithMeta{}, err
			}

			return eth2wrap.AttesterDutyWithMeta{Duties: d}, nil
		}
	}
}

// WithAttestationDataLatency delays every attestation data response of the mock by the latency function's result for
// the slot, as a beacon node under load. It wraps the AttestationDataFunc configured before it, so pass it after any
// option that sets that function.
func WithAttestationDataLatency(latency func(slot eth2p0.Slot) time.Duration) Option {
	return func(mock *Mock) {
		inner := mock.AttestationDataFunc
		mock.AttestationDataFunc = func(ctx context.Context, slot eth2p0.Slot, index eth2p0.CommitteeIndex) (*eth2p0.AttestationData, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-mock.clock.After(latency(slot)):
			}

			return inner(ctx, slot, index)
		}
	}
}
