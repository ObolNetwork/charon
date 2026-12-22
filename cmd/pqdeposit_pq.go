// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package cmd

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// tlxmssOneOffSigner is a one-off signer over a tlxmss key share.
type tlxmssOneOffSigner struct {
	s *pqdv.Signer
}

// openOneOffSigner opens a key share pinned to its lock: with its public cache if the share has one, else signer-only
// (each leaf then needs the commitment proof of the request). provision makes fresh leaf records; otherwise every
// record must exist and belong to this share (tlxmss RESUME), and the open takes the records' single-writer lock.
func openOneOffSigner(share oneOffShare, provision bool) (oneOffSigner, error) {
	mode := pqdv.OpenResume
	if provision {
		mode = pqdv.OpenProvision
	}

	var (
		s   *pqdv.Signer
		err error
	)

	if share.Cache != "" {
		s, err = pqdv.OpenSigner(share.Path, share.Password, share.Cache, share.Records, mode, share.Pin)
	} else {
		s, err = pqdv.OpenProvedSigner(share.Path, share.Password, share.Records, mode, share.Pin)
	}

	if err != nil {
		return nil, errors.Wrap(err, "open key share", z.Str("keystore", share.Path))
	}

	if s.Index() != share.Index {
		s.Close()
		return nil, errors.New("keystore operator index differs from its clear fields", z.Str("keystore", share.Path))
	}

	return tlxmssOneOffSigner{s: s}, nil
}

func (o tlxmssOneOffSigner) Round1(leaf uint32, quorum []int, context [32]byte) ([pqdv.ShareSize]byte, error) {
	return o.s.Round1Share(leaf, quorum, context)
}

// Round2 returns the round-2 shares of the share at leaf. A signer-only share asks for the leaf's commitment with its
// first attempt (ErrNoCommitment, before any record is written), takes proof, and retries.
func (o tlxmssOneOffSigner) Round2(leaf uint32, msg [pqdv.RootSize]byte, quorum []int, rho [pqdv.ShareSize]byte, proof []byte) ([]byte, error) {
	shares, err := o.s.Round2Shares(leaf, msg, quorum, rho)
	if err == nil || !errors.Is(err, pqdv.ErrNoCommitment) {
		return shares, err
	}

	p, err := pqdv.ParseCommitmentProof(proof)
	if err != nil {
		return nil, errors.Wrap(err, "commitment proof of the request")
	}

	if err := o.s.AddProof(leaf, p); err != nil {
		return nil, errors.Wrap(err, "add commitment proof of the request")
	}

	return o.s.Round2Shares(leaf, msg, quorum, rho)
}

func (o tlxmssOneOffSigner) Close() { o.s.Close() }

// tlxmssOneOffCombiner is a one-off combiner over a key's public cache.
type tlxmssOneOffCombiner struct {
	c   *pqdv.Combiner
	dir string
}

// openOneOffCombiner opens a combiner from the lock's pin and the public cache. tlxmss reads the public part of a
// keystore, which the lock carries field for field, so it is written to a temp file from the pin.
func openOneOffCombiner(pin pqdv.Pin, cache string) (oneOffCombiner, error) {
	public, err := publicKeystoreJSON(pin, cache)
	if err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp("", "pq-one-off-")
	if err != nil {
		return nil, errors.Wrap(err, "create temp dir")
	}

	path := filepath.Join(dir, "public.json")
	if err := os.WriteFile(path, public, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, errors.Wrap(err, "write public keystore")
	}

	c, err := pqdv.OpenCombiner(path, cache, pin)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, errors.Wrap(err, "open combiner", z.Str("cache", cache))
	}

	return tlxmssOneOffCombiner{c: c, dir: dir}, nil
}

func (o tlxmssOneOffCombiner) Proof(leaf uint32) ([]byte, error) {
	p, err := o.c.CommitmentProof(leaf)
	if err != nil {
		return nil, err
	}

	return p.Bytes(), nil
}

func (o tlxmssOneOffCombiner) CheckRho(leaf uint32, rho [pqdv.ShareSize]byte) error {
	return o.c.CheckRho(leaf, rho)
}

func (o tlxmssOneOffCombiner) CombineRound1(leaf uint32, quorum []int, shares [][pqdv.ShareSize]byte) ([pqdv.ShareSize]byte, error) {
	return o.c.CombineRound1(leaf, quorum, shares)
}

func (o tlxmssOneOffCombiner) CombineRound2(leaf uint32, msg [pqdv.RootSize]byte, quorum []int, rho [pqdv.ShareSize]byte, shares [][]byte) ([]byte, error) {
	sig, err := o.c.CombineRound2(leaf, msg, quorum, rho, shares)
	if err != nil {
		return nil, err
	}

	if !pqdv.Verify(o.c.PublicKey(), msg, sig[:]) {
		return nil, errors.New("combined signature does not verify")
	}

	return sig[:], nil
}

func (o tlxmssOneOffCombiner) Close() {
	o.c.Close()
	_ = os.RemoveAll(o.dir)
}

// recordsHeld reports whether another process (a running duty signer) holds the single-writer lock of a records
// directory, tlxmss's flock on leafguard.lock. It only tests: tlxmss takes the lock itself when it opens.
func recordsHeld(dir string) (bool, error) {
	f, err := os.OpenFile(filepath.Join(dir, "leafguard.lock"), os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, errors.Wrap(err, "open records lock")
	}
	defer f.Close()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return true, nil
		}

		return false, errors.Wrap(err, "test records lock")
	}

	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	return false, nil
}

// publicKeystoreJSON returns the public part of a keystore of the pinned key, the clear fields a tlxmss combiner reads,
// from the lock's pin and the size of the cache.
func publicKeystoreJSON(pin pqdv.Pin, cache string) ([]byte, error) {
	st, err := os.Stat(cache)
	if err != nil {
		return nil, errors.Wrap(err, "stat cache")
	}

	type cacheJSON struct {
		SHA256       string `json:"sha256"`
		Size         int64  `json:"size"`
		HashTreeRoot string `json:"hash_tree_root"`
	}

	b, err := json.Marshal(struct {
		Version   int              `json:"version"`
		Scheme    string           `json:"scheme"`
		Pubkey    string           `json:"pubkey"`
		Threshold int              `json:"threshold"`
		Operators int              `json:"operators"`
		Leaves    []dvlayout.Range `json:"leaves"`
		Layout    string           `json:"layout,omitempty"`
		Cache     cacheJSON        `json:"cache"`
		// Origin is the keystore field of a dealer's key: the lock's origin, which the pin checks too.
		Origin string `json:"origin,omitempty"`
	}{
		Version:   5,
		Scheme:    "leanxmss-threshold-prawns-v0",
		Pubkey:    hex.EncodeToString(pin.PublicKey[:]),
		Threshold: pin.Threshold,
		Operators: pin.Operators,
		Leaves:    pin.Ranges,
		Layout:    pin.Layout,
		Cache: cacheJSON{
			SHA256:       hex.EncodeToString(pin.CacheSHA256[:]),
			Size:         st.Size(),
			HashTreeRoot: hex.EncodeToString(pin.CacheRoot[:]),
		},
		Origin: publicOrigin(pin.Origin),
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal public keystore")
	}

	return b, nil
}

// publicOrigin is the keystore origin field of a key of the origin: "dealer", or none for a key ceremony's.
func publicOrigin(o pqdv.Origin) string {
	if o == pqdv.OriginDealer {
		return pq.OriginDealer
	}

	return ""
}
