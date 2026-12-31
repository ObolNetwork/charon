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
	ChainID        uint32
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

// Deal makes the definition's keys as a trusted dealer, who sees every secret (the definition's dkg_algorithm is
// dealer/1), and writes each operator's output to its node dir: the lock, the caches and a fresh participation mark
// for charon, and validator_keys/ for the VC. The dealer signs the lock with every operator's key.
func Deal(ctx context.Context, conf Config, def cluster.Definition, nodeDirs []string, nodeKeys []*k1.PrivateKey) (Lock, error) {
	if !Supported {
		return Lock{}, ErrUnsupported
	}

	n := len(def.Operators)
	if len(nodeDirs) != n || len(nodeKeys) != n {
		return Lock{}, errors.New("a dealer needs every operator's directory and key")
	}

	if !def.IsDealer() {
		return Lock{}, errors.New("a dealer needs a definition with dkg_algorithm " + cluster.DKGAlgoDealer)
	}

	t := def.Threshold
	if err := checkShape(n, t); err != nil {
		return Lock{}, err
	}

	numVals := def.NumValidators
	if numVals <= 0 {
		return Lock{}, errors.New("no validators to deal")
	}

	layout, ranges, err := KeyPlan(def)
	if err != nil {
		return Lock{}, err
	}

	defEpoch, err := definitionEpoch(def)
	if err != nil {
		return Lock{}, err
	}

	vrfSlots, err := VRFSlots(def)
	if err != nil {
		return Lock{}, err
	}

	chainID, err := KeyChainID(def)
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
		if err := checkOutputDirs(dir); err != nil {
			return Lock{}, err
		}
	}

	spec := dealSpec{
		Threshold:      t,
		Operators:      n,
		Ranges:         ranges,
		Layout:         layout.Name,
		Role:           dvlayout.RoleCore,
		AnchorEpoch:    layout.AnchorEpoch,
		StartEpoch:     max(layout.AnchorEpoch, defEpoch),
		LifetimeEpochs: def.LifetimeEpochs,
		VRFSlots:       vrfSlots,
		ChainID:        chainID,
		FastKDF:        conf.TestConfig.FastKDF,
	}

	vals := make([]LockValidator, 0, numVals)

	for v := range numVals {
		val, err := dealValidator(spec, nodeDirs, v, password)
		if err != nil {
			return Lock{}, errors.Wrap(err, "deal leanXMSS key", z.Int("validator", v))
		}

		log.Info(ctx, "Dealt leanXMSS key", z.Int("validator", v), z.Str("public_key", val.XMSSPubKey))

		vals = append(vals, val)
	}

	lock, err := NewDealerLock(def, vals, nodeKeys)
	if err != nil {
		return Lock{}, err
	}

	for i, dir := range nodeDirs {
		if err := writeOneOffSidecars(lock, filepath.Join(dir, workDirName), i); err != nil {
			return Lock{}, err
		}

		if err := publishOutput(dir, lock); err != nil {
			return Lock{}, err
		}
	}

	return lock, nil
}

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
		dirs[i] = filepath.Join(dir, workDirName, fmt.Sprintf("validator_%d", v))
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
		if err := os.WriteFile(filepath.Join(dir, passwordName), passwords[i], 0o400); err != nil {
			return LockValidator{}, errors.Wrap(err, "write keystore password")
		}

		if err := moveDealtRecords(dir, i); err != nil {
			return LockValidator{}, err
		}
	}

	info, err := os.Stat(filepath.Join(dirs[0], cacheName))
	if err != nil {
		return LockValidator{}, errors.Wrap(err, "stat cache")
	}

	if !res.HasVRFRoot {
		return LockValidator{}, errors.New("the dealer reported no VRF root")
	}

	return LockValidator{
		Scheme:      scheme,
		Threshold:   spec.Threshold,
		Operators:   spec.Operators,
		XMSSPubKey:  "0x" + hex.EncodeToString(res.PublicKey[:]),
		VRFRoot:     "0x" + hex.EncodeToString(res.VRFRoot[:]),
		VRFSlots:    spec.VRFSlots,
		ChainID:     spec.ChainID,
		Leaves:      spec.Ranges,
		Layout:      spec.Layout,
		CacheSHA256: "0x" + hex.EncodeToString(res.CacheSHA256[:]),
		CacheRoot:   "0x" + hex.EncodeToString(res.CacheRoot[:]),
		CacheSize:   uint64(info.Size()),
		Origin:      OriginDealer,
	}, nil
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
