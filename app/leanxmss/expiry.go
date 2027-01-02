// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package leanxmss

import (
	"context"
	"fmt"
	"time"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// expiryWarnDays are the remaining days at which charon warns, once each, that the keys are expiring; 0 is expiry.
var expiryWarnDays = []uint64{90, 30, 7, 1, 0}

// epochDuration is the length of an epoch, 32 slots of 12 s.
const epochDuration = 384 * time.Second

// keyExpiry reports the remaining lifetime of a cluster's leanXMSS keys: an info line at startup, a gauge each epoch,
// and a warning as it crosses each of expiryWarnDays (90, 30, 7 and 1 days, and expiry).
type keyExpiry struct {
	// lastEpoch is the keys' last usable epoch: their start plus their lifetime, minus one.
	lastEpoch uint64
	// warned is the count of expiryWarnDays already warned about.
	warned int
}

// newKeyExpiry returns the expiry of the keys of a v2 definition, from its key plan.
func newKeyExpiry(def cluster.Definition) (*keyExpiry, error) {
	layout, ranges, err := pq.KeyPlan(def)
	if err != nil {
		return nil, err
	}

	for _, r := range ranges {
		if r.First >= dvlayout.AttestationBase && r.Last < dvlayout.RareBase {
			start := layout.AnchorEpoch + uint64(r.First-dvlayout.AttestationBase)
			return &keyExpiry{lastEpoch: start + def.LifetimeEpochs - 1}, nil
		}
	}

	return nil, errors.New("key plan without an attestation window")
}

// remaining returns the epochs the keys can still sign for in the epoch: 0 once past their last usable epoch.
func (k *keyExpiry) remaining(epoch uint64) uint64 {
	if epoch > k.lastEpoch {
		return 0
	}

	return k.lastEpoch - epoch + 1
}

// check updates the gauge for the epoch and warns at each threshold crossed since the last check. At startup it also
// logs the keys' remaining lifetime, and warns once for the smallest threshold already inside.
func (k *keyExpiry) check(ctx context.Context, epoch uint64, startup bool) {
	rem := k.remaining(epoch)
	pqdv.SetKeyRemainingEpochs(rem)

	if startup {
		log.Info(ctx, "leanXMSS keys can sign for "+humanEpochs(rem), z.U64("remaining_epochs", rem),
			z.U64("last_usable_epoch", k.lastEpoch))
	}

	crossed := k.warned
	for crossed < len(expiryWarnDays) && rem*uint64(epochDuration/time.Second) <= expiryWarnDays[crossed]*86400 {
		crossed++
	}

	if crossed == k.warned {
		return
	}

	k.warned = crossed

	msg := "leanXMSS keys expire in " + humanEpochs(rem) + ": make a new cluster and consolidate into it, or rotate the keys once the spec supports rotation"
	if rem == 0 {
		msg = "leanXMSS keys have expired: they sign nothing more. Make a new cluster and consolidate into it, or rotate the keys once the spec supports rotation"
	}

	log.Warn(ctx, msg, nil, z.U64("remaining_epochs", rem), z.U64("last_usable_epoch", k.lastEpoch))
}

// run checks the expiry at startup and then every epoch (tick) until the context ends.
func (k *keyExpiry) run(ctx context.Context, epochNow func() uint64, tick time.Duration) {
	k.check(ctx, epochNow(), true)

	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			k.check(ctx, epochNow(), false)
		}
	}
}

// humanEpochs returns the duration of the epochs in years (365 days), days or hours.
func humanEpochs(epochs uint64) string {
	d := time.Duration(epochs) * epochDuration

	switch {
	case d >= 365*24*time.Hour:
		return fmt.Sprintf("%.1f years", d.Hours()/24/365)
	case d >= 2*24*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	default:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
}
