// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// scheme is the scheme of the tlxmss keystores and caches (format v0, leanXMSS at leanVM bindings-v0.26.0, the
// lean-xmss format: key P || root, big-endian leaf index, context leanXMSS:160-v1, cache parameter set
// leanXMSS:160-v1:h32w4T160).
const scheme = "leanxmss-threshold-prawns-v0"

// Lock is a verified v2 cluster lock (cluster.Lock) with each validator's key plan: its ranges and layout come from
// the definition and its network (KeyPlan), not from the file.
type Lock struct {
	// Cluster is the v2 lock as written to cluster-lock.json.
	Cluster cluster.Lock
	// Definition is the lock's definition.
	Definition cluster.Definition
	// Validators are the lock's validators with their key plans, in lock order.
	Validators []LockValidator
	// LockHash is the 0x-prefixed lock hash.
	LockHash string
}

// LockValidator is a validator of a v2 lock with its key plan: what a signer or combiner pins.
type LockValidator struct {
	Scheme     string
	Threshold  int
	Operators  int
	XMSSPubKey string
	VRFRoot    string
	VRFSlots   uint32
	// ChainID is the keystores' chain_id: the lock network's chain id (KeyChainID).
	ChainID     uint32
	Leaves      []LeafRange
	Layout      string
	Role        dvlayout.Role
	AnchorEpoch uint64
	CacheSHA256 string
	CacheRoot   string
	CacheSize   uint64
	// Origin is who made the key: empty for a key ceremony, OriginDealer for a trusted dealer (the definition's
	// dkg_algorithm). Every open pins it: tlxmss refuses a dealer's keystore under a ceremony's pin and the other way.
	Origin string
}

// OriginDealer is the origin of a trusted dealer's key.
const OriginDealer = "dealer"

// LeafRange is an inclusive range of leaves.
type LeafRange = dvlayout.Range

// newLock returns the v2 lock of the validators with its lock hash and no node signatures.
func newLock(def cluster.Definition, vals []LockValidator) (Lock, error) {
	cl := cluster.Lock{Definition: def}

	for _, v := range vals {
		pubkey, err := decodeHex(v.XMSSPubKey, pqdv.PublicKeySize, "xmss_pubkey")
		if err != nil {
			return Lock{}, err
		}

		vrfRoot, err := decodeHex(v.VRFRoot, vrfRootSize, "vrf_root")
		if err != nil {
			return Lock{}, err
		}

		root, err := decodeHex(v.CacheRoot, 32, "cache_root")
		if err != nil {
			return Lock{}, err
		}

		sum, err := decodeHex(v.CacheSHA256, 32, "cache_sha256")
		if err != nil {
			return Lock{}, err
		}

		cl.Validators = append(cl.Validators, cluster.DistValidator{PubKey: pubkey, VRFRoot: vrfRoot, CacheRoot: root, CacheSHA256: sum, CacheSize: v.CacheSize})
	}

	cl, err := cl.SetLockHash()
	if err != nil {
		return Lock{}, err
	}

	return lockView(cl)
}

// lockView returns the lock with each validator's key plan.
func lockView(cl cluster.Lock) (Lock, error) {
	def := cl.Definition

	layout, ranges, err := KeyPlan(def)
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

	var origin string
	if def.IsDealer() {
		origin = OriginDealer
	}

	lock := Lock{Cluster: cl, Definition: def, LockHash: "0x" + hex.EncodeToString(cl.LockHash)}

	for _, v := range cl.Validators {
		lock.Validators = append(lock.Validators, LockValidator{
			Scheme:      scheme,
			Threshold:   def.Threshold,
			Operators:   len(def.Operators),
			XMSSPubKey:  "0x" + hex.EncodeToString(v.PubKey),
			VRFRoot:     "0x" + hex.EncodeToString(v.VRFRoot),
			VRFSlots:    vrfSlots,
			ChainID:     chainID,
			Leaves:      slices.Clone(ranges),
			Layout:      layout.Name,
			Role:        dvlayout.RoleCore,
			AnchorEpoch: layout.AnchorEpoch,
			CacheSHA256: "0x" + hex.EncodeToString(v.CacheSHA256),
			CacheRoot:   "0x" + hex.EncodeToString(v.CacheRoot),
			CacheSize:   v.CacheSize,
			Origin:      origin,
		})
	}

	return lock, nil
}

// hashLock returns the lock hash.
func hashLock(lock Lock) ([32]byte, error) {
	if len(lock.Cluster.LockHash) != 32 {
		return [32]byte{}, errors.New("lock without a lock hash")
	}

	return [32]byte(lock.Cluster.LockHash), nil
}

// setNodeSigs returns the lock with the operator signatures over its lock hash, in operator order.
func setNodeSigs(lock Lock, sigs [][]byte) Lock {
	lock.Cluster.NodeSignatures = slices.Clone(sigs)

	return lock
}

// verifyLock checks the lock's hashes and its node signatures: every operator's, with its ENR key.
func verifyLock(lock Lock) error {
	if err := lock.Cluster.VerifyHashes(); err != nil {
		return errors.Wrap(err, "verify lock hashes")
	}

	if err := lock.Cluster.VerifySignatures(nil); err != nil {
		return errors.Wrap(err, "verify lock signatures")
	}

	return nil
}

func writeLock(path string, lock Lock) error {
	b, err := json.MarshalIndent(lock.Cluster, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal lock")
	}

	//nolint:gosec // The lock is public.
	if err := os.WriteFile(path, b, 0o444); err != nil {
		return errors.Wrap(err, "write lock", z.Str("path", path))
	}

	return nil
}

func readLock(path string) (Lock, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Lock{}, errors.Wrap(err, "read lock", z.Str("path", path))
	}

	var cl cluster.Lock
	if err := json.Unmarshal(b, &cl); err != nil {
		return Lock{}, errors.Wrap(err, "unmarshal lock", z.Str("path", path))
	}

	if !cluster.IsV2(cl.Version) {
		return Lock{}, errors.New("not a v2 (leanXMSS) cluster lock", z.Str("version", cl.Version), z.Str("path", path))
	}

	lock, err := lockView(cl)
	if err != nil {
		return Lock{}, err
	}

	return lock, verifyLock(lock)
}

// RunLock returns the view of a v2 lock that charon run loaded, with each validator's key plan. charon run's loader
// has verified its hashes and signatures already, with the execution client for contract signatures. The run takes
// either origin: the operators signed it in the lock, every pin carries it, and the run warns for a dealer's keys.
func RunLock(cl cluster.Lock) (Lock, error) {
	if !cluster.IsV2(cl.Version) {
		return Lock{}, errors.New("not a v2 (leanXMSS) cluster lock", z.Str("version", cl.Version))
	}

	return lockView(cl)
}

// ImportMode is how the importer expects a cluster lock's keys to have been made. There is no inference from the lock
// itself: a dealer's lock never passes for a ceremony's.
type ImportMode int

const (
	// ImportDKG expects a lock of a completed key ceremony (dkg_algorithm leanxmss-dkg/1), signed by every operator.
	ImportDKG ImportMode = iota + 1
	// ImportDealer expects a trusted dealer's lock (dkg_algorithm dealer/1). The dealer made the operators' keys too, so
	// the signatures show the lock is the dealer's, not that the operators agreed: callers take it only behind an
	// explicit --dealer.
	ImportDealer
)

// ReadLock reads a v2 cluster lock made as mode expects and verifies its hashes and every operator's node signature,
// so a failed ceremony's unsigned lock, or a signed lock with its signatures removed, is refused. Import a key only
// with the pin of a lock read this way (LockValidator.Pin), which carries its origin to tlxmss.
func ReadLock(path string, mode ImportMode) (Lock, error) {
	lock, err := readLock(path)
	if err != nil {
		return Lock{}, err
	}

	switch {
	case mode == ImportDKG && lock.Definition.IsDealer():
		return Lock{}, errors.New("the lock's keys were made by a trusted dealer, who saw every secret: give --dealer to accept them")
	case mode == ImportDealer && !lock.Definition.IsDealer():
		return Lock{}, errors.New("the lock's keys were made by a key ceremony, not a dealer: drop --dealer")
	case mode != ImportDKG && mode != ImportDealer:
		return Lock{}, errors.New("lock import needs an explicit mode", z.Int("mode", int(mode)))
	}

	return lock, nil
}

// ImportModeOf returns the import mode of the --dealer flag of an import or run path.
func ImportModeOf(dealer bool) ImportMode {
	if dealer {
		return ImportDealer
	}

	return ImportDKG
}

// NewDealerLock returns the lock of a trusted dealer's keys (the definition's dkg_algorithm is dealer/1), signed by
// every operator key (the dealer made them all), in operator order.
func NewDealerLock(def cluster.Definition, vals []LockValidator, keys []*k1.PrivateKey) (Lock, error) {
	if len(keys) != len(def.Operators) {
		return Lock{}, errors.New("a dealer lock needs every operator's key")
	}

	if !def.IsDealer() {
		return Lock{}, errors.New("a dealer lock needs a definition with dkg_algorithm " + cluster.DKGAlgoDealer)
	}

	lock, err := newLock(def, vals)
	if err != nil {
		return Lock{}, err
	}

	hash, err := hashLock(lock)
	if err != nil {
		return Lock{}, err
	}

	sigs := make([][]byte, 0, len(keys))

	for _, key := range keys {
		sig, err := k1util.Sign(key, hash[:])
		if err != nil {
			return Lock{}, errors.Wrap(err, "sign dealer lock")
		}

		sigs = append(sigs, sig)
	}

	lock = setNodeSigs(lock, sigs)

	return lock, verifyLock(lock)
}

// mismatchReport is the diagnostic file of a ceremony whose lock differs from a peer's. It holds the unsigned lock
// under a field, so it never parses as a lock and cannot be imported.
type mismatchReport struct {
	Note     string       `json:"note"`
	Peers    []string     `json:"mismatched_peers"`
	Unsigned cluster.Lock `json:"unsigned_lock"`
}

// writeMismatch writes the diagnostic file of a lock mismatch.
func writeMismatch(path string, lock Lock, peers []string) error {
	b, err := json.MarshalIndent(mismatchReport{
		Note:     "diagnostic only: the ceremony failed and this lock is unsigned; it cannot be imported",
		Peers:    peers,
		Unsigned: lock.Cluster,
	}, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal mismatch report")
	}

	//nolint:gosec // The report is public.
	if err := os.WriteFile(path, b, 0o444); err != nil {
		return errors.Wrap(err, "write mismatch report", z.Str("path", path))
	}

	return nil
}

// Pin returns the fields of the validator's key that the lock commits to, for pqdv.OpenCombiner and pqdv.OpenSigner.
func (v LockValidator) Pin() (pqdv.Pin, error) {
	if v.Scheme != scheme {
		return pqdv.Pin{}, errors.New("not a leanxmss-threshold-prawns-v0 key", z.Str("scheme", v.Scheme))
	}

	pubkey, err := decodeHex(v.XMSSPubKey, pqdv.PublicKeySize, "xmss_pubkey")
	if err != nil {
		return pqdv.Pin{}, err
	}

	sum, err := decodeHex(v.CacheSHA256, 32, "cache_sha256")
	if err != nil {
		return pqdv.Pin{}, err
	}

	root, err := decodeHex(v.CacheRoot, 32, "cache_root")
	if err != nil {
		return pqdv.Pin{}, err
	}

	if len(v.Leaves) == 0 {
		return pqdv.Pin{}, errors.New("lock validator without leaves")
	}

	var origin pqdv.Origin

	switch v.Origin {
	case "":
		origin = pqdv.OriginDKG
	case OriginDealer:
		origin = pqdv.OriginDealer
	default:
		return pqdv.Pin{}, errors.New("unknown key origin in lock", z.Str("origin", v.Origin))
	}

	return pqdv.Pin{
		PublicKey:   [pqdv.PublicKeySize]byte(pubkey),
		CacheSHA256: [32]byte(sum),
		CacheRoot:   [32]byte(root),
		ChainID:     v.ChainID,
		Threshold:   v.Threshold,
		Operators:   v.Operators,
		Ranges:      slices.Clone(v.Leaves),
		Layout:      v.Layout,
		Role:        v.Role,
		AnchorEpoch: v.AnchorEpoch,
		Origin:      origin,
	}, nil
}

// decodeHex decodes 0x-prefixed hex of n bytes.
func decodeHex(s string, n int, field string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != n {
		return nil, errors.New("invalid hex in lock", z.Str("field", field))
	}

	return b, nil
}
