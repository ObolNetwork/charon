// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// dealSpec is one key of a trusted dealer (tlxmss_deal).
type dealSpec struct {
	Threshold      int
	Operators      int
	Ranges         []dvlayout.Range
	Layout         string
	Role           dvlayout.Role
	AnchorEpoch    uint64
	StartEpoch     uint64
	LifetimeEpochs uint64
	VRFSlots       uint32
	FastKDF        bool
}

// dealResult is the public outcome of one deal, the same at every operator.
type dealResult struct {
	PublicKey   [pqdv.PublicKeySize]byte
	CacheSHA256 [32]byte
	CacheRoot   [32]byte
	VRFRoot     [vrfRootSize]byte
	HasVRFRoot  bool
}

// Deal makes every validator key of def with a trusted dealer (tlxmss_deal) and writes, for each operator i, the same
// trees as charon alpha pq dkg: under nodeDirs[i]/pq the PQ lock (keys of origin "dealer", signed by every operator key
// in nodeKeys) and per validator the public keystore, the public cache and tlxmss's deal.json; under
// nodeDirs[i]/pq-validator-keys per validator the keystore, its password in keystore.txt, the provisioned one-off
// records (one_off_records/<i>, with sidecars bound to the lock) and one_off_rho.json (see publishValidatorKeys).
//
// A dealer sees every secret of every key and could sign alone for as long as it kept them; tlxmss zeroizes them once
// the keystores are written. Use it for disposable keys, or where the dealer is trusted anyway. Every import path
// takes the result only behind an explicit --dealer (ImportDealer).
func Deal(ctx context.Context, conf Config, def cluster.Definition, nodeDirs []string, nodeKeys []*k1.PrivateKey) (Lock, error) {
	if !Supported {
		return Lock{}, ErrUnsupported
	}

	n := len(def.Operators)
	if len(nodeDirs) != n || len(nodeKeys) != n {
		return Lock{}, errors.New("a dealer needs every operator's directory and key")
	}

	t := def.Threshold
	if conf.Threshold != 0 {
		t = conf.Threshold
	}

	if err := checkShape(n, t); err != nil {
		return Lock{}, err
	}

	numVals := def.NumValidators
	if conf.Validators != 0 {
		numVals = conf.Validators
	}

	if numVals <= 0 {
		return Lock{}, errors.New("no validators to deal")
	}

	conf, err := resolveAnchor(conf, def)
	if err != nil {
		return Lock{}, err
	}

	ranges, err := keyRanges(conf, def)
	if err != nil {
		return Lock{}, err
	}

	start, err := keyStart(conf, def)
	if err != nil {
		return Lock{}, err
	}

	var password []byte
	if conf.PasswordFile != "" {
		if password, err = readPassword(conf.PasswordFile); err != nil {
			return Lock{}, err
		}
		defer clear(password)
	}

	for _, dir := range nodeDirs {
		if err := checkOutputDirs(filepath.Join(dir, pqDirName)); err != nil {
			return Lock{}, err
		}
	}

	spec := dealSpec{
		Threshold:      t,
		Operators:      n,
		Ranges:         ranges,
		Layout:         conf.Layout,
		Role:           conf.Role,
		AnchorEpoch:    conf.AnchorEpoch,
		StartEpoch:     start,
		LifetimeEpochs: conf.LifetimeEpochs,
		VRFSlots:       conf.VRFSlots,
		FastKDF:        conf.TestConfig.FastKDF,
	}

	vals := make([]LockValidator, 0, numVals)

	for v := range numVals {
		val, err := dealValidator(spec, nodeDirs, v, password)
		if err != nil {
			return Lock{}, errors.Wrap(err, "deal PQ key", z.Int("validator", v))
		}

		log.Info(ctx, "Dealt PQ key", z.Int("validator", v), z.Str("xmss_pubkey", val.XMSSPubKey))

		vals = append(vals, val)
	}

	lock, err := NewDealerLock(def, vals, nodeKeys)
	if err != nil {
		return Lock{}, err
	}

	for i, dir := range nodeDirs {
		pqDir := filepath.Join(dir, pqDirName)

		if err := WriteLock(filepath.Join(pqDir, lockFileName), lock); err != nil {
			return Lock{}, err
		}

		if err := writeOneOffSidecars(lock, pqDir, i); err != nil {
			return Lock{}, err
		}

		if err := publishValidatorKeys(pqDir, lock.LockHash, len(lock.Validators)); err != nil {
			return Lock{}, err
		}
	}

	return lock, nil
}

// dealValidator deals key v to every operator's pq/validator_v and returns its lock entry.
func dealValidator(spec dealSpec, nodeDirs []string, v int, password []byte) (LockValidator, error) {
	dirs := make([]string, len(nodeDirs))
	passwords := make([][]byte, len(nodeDirs))

	defer func() {
		if password == nil {
			for _, p := range passwords {
				clear(p)
			}
		}
	}()

	for i, dir := range nodeDirs {
		dirs[i] = filepath.Join(dir, pqDirName, fmt.Sprintf("validator_%d", v))
		passwords[i] = password

		if password == nil {
			var err error
			if passwords[i], err = randomPassword(); err != nil {
				return LockValidator{}, err
			}
		}
	}

	res, err := deal(spec, dirs, passwords)
	if err != nil {
		return LockValidator{}, err
	}

	for i, dir := range dirs {
		// tlxmss deals only into empty directories: the password goes in after.
		if password == nil {
			if err := os.WriteFile(filepath.Join(dir, passwordName), passwords[i], 0o400); err != nil {
				return LockValidator{}, errors.Wrap(err, "write keystore password")
			}
		}

		if err := moveDealtRecords(dir, i); err != nil {
			return LockValidator{}, err
		}
	}

	val := LockValidator{
		Scheme:      scheme,
		Threshold:   spec.Threshold,
		Operators:   spec.Operators,
		XMSSPubKey:  "0x" + hex.EncodeToString(res.PublicKey[:]),
		VRFSlots:    spec.VRFSlots,
		Leaves:      spec.Ranges,
		Layout:      spec.Layout,
		Role:        spec.Role,
		CacheSHA256: "0x" + hex.EncodeToString(res.CacheSHA256[:]),
		CacheRoot:   "0x" + hex.EncodeToString(res.CacheRoot[:]),
		Origin:      OriginDealer,
	}

	if spec.Layout != "" {
		val.AnchorEpoch = spec.AnchorEpoch
	}

	if res.HasVRFRoot {
		val.VRFRoot = "0x" + hex.EncodeToString(res.VRFRoot[:])
	}

	return val, nil
}

// moveDealtRecords moves the records that tlxmss provisioned in dir/one_off_records to dir/one_off_records/<operator>,
// where charon keeps each share's one-off records (OneOffRecords).
func moveDealtRecords(dir string, operator int) error {
	dealt := filepath.Join(dir, OneOffRecordsDir)
	tmp := dealt + ".dealt"

	if err := os.Rename(dealt, tmp); err != nil {
		return errors.Wrap(err, "move dealt records")
	}

	if err := os.Mkdir(dealt, 0o700); err != nil {
		return errors.Wrap(err, "create one-off records dir")
	}

	if err := os.Rename(tmp, filepath.Join(dealt, strconv.Itoa(operator))); err != nil {
		return errors.Wrap(err, "move dealt records")
	}

	return nil
}
