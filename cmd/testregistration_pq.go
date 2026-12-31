// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package cmd

import (
	"math"
	"os"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core/pqdv"
)

// signOneOff signs msg at leaf with the first threshold of the given key shares of one key, all in this process (the
// flow spec's mode A, for a cold machine or a test cluster). Each share opens its own leaf records, whose leaf guard
// refuses a different message at a leaf that already signed one: RESUME when its records dir holds records. A share without records is refused unless provision is set, for a key that has never signed: fresh records do not
// know an earlier message at leaf 0. Each keystore must be for chainID, the chain the message signs for. The signature
// is verified before it is returned.
func signOneOff(shares []regKeystore, chainID uint64, leaf uint32, msg [pqdv.RootSize]byte, provision bool) ([]byte, error) {
	if len(shares) == 0 {
		return nil, errors.New("no key shares")
	}

	t := shares[0].Threshold
	if len(shares) < t {
		return nil, errors.New("fewer key shares than the threshold", z.Int("shares", len(shares)), z.Int("threshold", t))
	}

	signers := make(map[int]*pqdv.Signer)

	defer func() {
		for _, s := range signers {
			s.Close()
		}
	}()

	var quorum []int

	for _, ks := range shares {
		if len(quorum) == t {
			break
		}

		if _, ok := signers[ks.Index]; ok {
			continue
		}

		mode := pqdv.OpenResume

		if entries, err := os.ReadDir(ks.Records); err != nil || len(entries) == 0 {
			if !provision {
				return nil, errors.New("no leaf records for the key share: give its records dir, or --provision-records for a key that has never signed",
					z.Str("records", ks.Records))
			}

			mode = pqdv.OpenProvision
		}

		pin := ks.Pin
		if pin.ChainID == 0 { // A keystore without a lock: the chain the message signs for.
			if chainID == 0 || chainID > math.MaxInt32 {
				return nil, errors.New("chain id outside the keystore range 1 to 2^31-1", z.U64("chain_id", chainID))
			}

			pin.ChainID = uint32(chainID)
		} else if uint64(pin.ChainID) != chainID {
			return nil, errors.New("the lock's chain differs from the chain the message signs for",
				z.U64("lock_chain_id", uint64(pin.ChainID)), z.U64("chain_id", chainID))
		}

		s, err := pqdv.OpenSigner(ks.Path, ks.Password, ks.Cache, ks.Records, mode, pin)
		if err != nil {
			return nil, errors.Wrap(err, "open key share", z.Str("keystore", ks.Path))
		}

		signers[ks.Index] = s
		quorum = append(quorum, ks.Index)
	}

	if len(quorum) < t {
		return nil, errors.New("fewer distinct key shares than the threshold", z.Int("shares", len(quorum)), z.Int("threshold", t))
	}

	// Quorums are in operator order.
	for i := 1; i < len(quorum); i++ {
		for j := i; j > 0 && quorum[j-1] > quorum[j]; j-- {
			quorum[j-1], quorum[j] = quorum[j], quorum[j-1]
		}
	}

	var context [32]byte // A local signing: no agreement step releases the round-1 shares.

	round1 := make([][pqdv.ShareSize]byte, len(quorum))

	for i, j := range quorum {
		share, err := signers[j].Round1Share(leaf, quorum, context)
		if err != nil {
			return nil, errors.Wrap(err, "round 1", z.Int("operator", j))
		}

		round1[i] = share
	}

	rho, err := signers[quorum[0]].CombineRound1(leaf, quorum, round1)
	if err != nil {
		return nil, errors.Wrap(err, "combine round 1")
	}

	round2 := make([][]byte, len(quorum))

	for i, j := range quorum {
		share, err := signers[j].Round2Shares(leaf, msg, quorum, rho)
		if err != nil {
			return nil, errors.Wrap(err, "round 2", z.Int("operator", j))
		}

		round2[i] = share
	}

	sig, err := signers[quorum[0]].CombineRound2(leaf, msg, quorum, rho, round2)
	if err != nil {
		return nil, errors.Wrap(err, "combine round 2")
	}

	if !pqdv.Verify(shares[0].Pin.PublicKey, msg, sig[:]) {
		return nil, errors.New("combined signature does not verify")
	}

	return sig[:], nil
}
