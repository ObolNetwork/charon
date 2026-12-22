// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bytes"
	"crypto/sha256"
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

const (
	// lockVersion is the experimental major version of a PQ cluster lock. It is deliberately not a version that the
	// cluster package accepts, so charon run and the normal lock loading paths refuse a PQ lock.
	lockVersion = "v2.0.0"
	// scheme is the PQ signature scheme id: the scheme of the tlxmss keystores and caches (format v0, leanXMSS at
	// leanVM bindings-v0.26.0, the lean-xmss format: key P || root, big-endian leaf index, context leanXMSS:160-v1,
	// cache parameter set leanXMSS:160-v1:h32w4T160).
	scheme = "leanxmss-threshold-prawns-v0"
)

// Lock is the experimental v2.0.0 cluster lock of a PQ key ceremony. It reuses the v1.11 shape: the definition the
// ceremony ran from is embedded, the distributed validators carry the PQ fields, and node_signatures holds the k1 (ENR
// key) signature of each operator over the lock hash, in operator order, as in v1.x locks. signature_aggregate stays
// empty. It is identical at all operators.
//
// In JSON, cluster_definition.version is v2.0.0, so the normal lock loading paths (which pick their parser from it)
// refuse the file; the version the definition was created with, which its hashes cover, is in definition_version.
type Lock struct {
	Version     string             `json:"version"`
	Definition  cluster.Definition `json:"cluster_definition"`
	Validators  []LockValidator    `json:"distributed_validators"`
	LockHash    string             `json:"lock_hash"`
	SigAgg      string             `json:"signature_aggregate,omitempty"`
	NodeSigs    []string           `json:"node_signatures,omitempty"`
	Description string             `json:"pq_note"`
}

// LockValidator is one PQ distributed validator.
type LockValidator struct {
	Scheme     string `json:"scheme"`
	Threshold  int    `json:"t"`
	Operators  int    `json:"n"`
	XMSSPubKey string `json:"xmss_pubkey"`
	VRFRoot    string `json:"vrf_root,omitempty"`
	VRFSlots   uint32 `json:"vrf_slots"`
	// Leaves are the inclusive ranges of leaves (one-time keys) of the key.
	Leaves []LeafRange `json:"leaves"`
	// Layout is the leaf layout of the key (gasper-v0 or orbit-v0), with its role under orbit-v0 (core or orbit) and
	// its anchor epoch; empty for a key of the first leaves.
	Layout      string        `json:"layout,omitempty"`
	Role        dvlayout.Role `json:"role,omitempty"`
	AnchorEpoch uint64        `json:"anchor_epoch,omitempty"`
	CacheSHA256 string        `json:"cache_sha256"`
	// CacheRoot is the SSZ hash_tree_root of the cache (the threshold keystore ERC's proposed cache.hash_tree_root),
	// derived by each node from its own fully verified cache and signed by every node in the lock hash. A VC that
	// never opens the cache verifies each leaf's commitment by proof against it.
	CacheRoot string `json:"cache_root"`
	// Origin is who made the key: empty for a key ceremony, "dealer" for a trusted dealer (charon create cluster --pq
	// --dealer). It is covered by the lock hash and the node signatures, and every open pins it: tlxmss refuses a
	// dealer's keystore under a ceremony's pin and the other way round.
	Origin string `json:"origin,omitempty"`
}

// OriginDealer is LockValidator.Origin of a key of a trusted dealer.
const OriginDealer = "dealer"

// LeafRange is an inclusive range of leaves (one-time keys) of a validator key.
type LeafRange = dvlayout.Range

// lockJSON is the JSON form of a Lock.
type lockJSON struct {
	Version           string          `json:"version"`
	DefinitionVersion string          `json:"definition_version"`
	Definition        json.RawMessage `json:"cluster_definition"`
	Validators        []LockValidator `json:"distributed_validators"`
	LockHash          string          `json:"lock_hash"`
	SigAgg            string          `json:"signature_aggregate,omitempty"`
	NodeSigs          []string        `json:"node_signatures,omitempty"`
	Description       string          `json:"pq_note"`
}

// MarshalJSON writes the definition with version v2.0.0 and its own version in definition_version.
func (l Lock) MarshalJSON() ([]byte, error) {
	def, err := setDefinitionVersion(l.Definition, lockVersion)
	if err != nil {
		return nil, err
	}

	resp, err := json.Marshal(lockJSON{
		Version:           l.Version,
		DefinitionVersion: l.Definition.Version,
		Definition:        def,
		Validators:        l.Validators,
		LockHash:          l.LockHash,
		SigAgg:            l.SigAgg,
		NodeSigs:          l.NodeSigs,
		Description:       l.Description,
	})
	if err != nil {
		return nil, errors.Wrap(err, "marshal lock")
	}

	return resp, nil
}

// UnmarshalJSON restores the definition version from definition_version.
func (l *Lock) UnmarshalJSON(data []byte) error {
	var raw lockJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return errors.Wrap(err, "unmarshal lock")
	}

	fields := make(map[string]json.RawMessage)
	if err := json.Unmarshal(raw.Definition, &fields); err != nil {
		return errors.Wrap(err, "unmarshal definition fields")
	}

	version, err := json.Marshal(raw.DefinitionVersion)
	if err != nil {
		return errors.Wrap(err, "marshal version")
	}

	fields["version"] = version

	b, err := json.Marshal(fields)
	if err != nil {
		return errors.Wrap(err, "marshal definition fields")
	}

	var def cluster.Definition
	if err := json.Unmarshal(b, &def); err != nil {
		return errors.Wrap(err, "unmarshal definition")
	}

	*l = Lock{
		Version:     raw.Version,
		Definition:  def,
		Validators:  raw.Validators,
		LockHash:    raw.LockHash,
		SigAgg:      raw.SigAgg,
		NodeSigs:    raw.NodeSigs,
		Description: raw.Description,
	}

	return nil
}

// setDefinitionVersion returns the JSON of the definition with another version field.
func setDefinitionVersion(def cluster.Definition, version string) (json.RawMessage, error) {
	b, err := json.Marshal(def)
	if err != nil {
		return nil, errors.Wrap(err, "marshal definition")
	}

	fields := make(map[string]json.RawMessage)
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, errors.Wrap(err, "unmarshal definition fields")
	}

	v, err := json.Marshal(version)
	if err != nil {
		return nil, errors.Wrap(err, "marshal version")
	}

	fields["version"] = v

	resp, err := json.Marshal(fields)
	if err != nil {
		return nil, errors.Wrap(err, "marshal definition fields")
	}

	return resp, nil
}

const lockNote = "experimental post-quantum (threshold leanXMSS) lock of charon alpha pq dkg; not accepted by charon run"

// newLock returns the lock of the validators with its lock hash.
func newLock(def cluster.Definition, vals []LockValidator) (Lock, error) {
	lock := Lock{
		Version:     lockVersion,
		Definition:  def,
		Validators:  vals,
		Description: lockNote,
	}

	hash, err := hashLock(lock)
	if err != nil {
		return Lock{}, err
	}

	lock.LockHash = "0x" + hex.EncodeToString(hash[:])

	return lock, nil
}

// hashLock returns the sha256 of the JSON of the lock without its hash and signatures.
func hashLock(lock Lock) ([32]byte, error) {
	lock.LockHash = ""
	lock.SigAgg = ""
	lock.NodeSigs = nil

	b, err := json.Marshal(lock)
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "marshal lock")
	}

	return sha256.Sum256(b), nil
}

// setNodeSigs returns the lock with the operator signatures over its lock hash, in operator order.
func setNodeSigs(lock Lock, sigs [][]byte) Lock {
	lock.NodeSigs = nil
	for _, sig := range sigs {
		lock.NodeSigs = append(lock.NodeSigs, "0x"+hex.EncodeToString(sig))
	}

	return lock
}

// verifyLock checks the lock hash and the operator signatures of a lock read back from JSON.
func verifyLock(lock Lock) error {
	if lock.Version != lockVersion {
		return errors.New("unsupported PQ lock version", z.Str("version", lock.Version))
	}

	hash, err := hashLock(lock)
	if err != nil {
		return err
	}

	if lock.LockHash != "0x"+hex.EncodeToString(hash[:]) {
		return errors.New("PQ lock hash mismatch")
	}

	peers, err := lock.Definition.Peers()
	if err != nil {
		return errors.Wrap(err, "lock operators")
	}

	if len(lock.NodeSigs) != len(peers) {
		return errors.New("PQ lock needs a node signature of each operator", z.Int("signatures", len(lock.NodeSigs)), z.Int("operators", len(peers)))
	}

	for i, s := range lock.NodeSigs {
		sig, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil {
			return errors.Wrap(err, "decode node signature", z.Int("operator", i))
		}

		if err := verifyLockSig(peers[i], hash, sig); err != nil {
			return errors.Wrap(err, "PQ lock node signature", z.Int("operator", i))
		}
	}

	return nil
}

func writeLock(path string, lock Lock) error {
	b, err := json.MarshalIndent(lock, "", " ")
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

	var lock Lock

	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&lock); err != nil {
		return Lock{}, errors.Wrap(err, "unmarshal lock", z.Str("path", path))
	}

	return lock, verifyLock(lock)
}

// ImportMode is how the importer expects a PQ cluster lock to have been made. There is no inference from the lock
// itself: a lock stripped of its signatures must not pass for one made another way, and a dealer's lock never passes
// for a ceremony's.
type ImportMode int

const (
	// ImportDKG expects a lock of a completed DKG, signed by every operator over its lock hash, whose keys are all of
	// the ceremony (no origin). It is the default of every caller.
	ImportDKG ImportMode = iota + 1
	// ImportDealer expects a lock of a trusted dealer (charon create cluster --pq --dealer): every key's origin is
	// "dealer", inside the lock hash and the operator signatures. The dealer made the operators' keys too, so the
	// signatures show the lock is the dealer's, not that the operators agreed: callers take it only behind an explicit
	// --dealer.
	ImportDealer
)

// ReadLock reads a PQ cluster lock made as mode expects and verifies it. It needs the lock hash and a valid signature
// of every operator over it, so a failed ceremony's unsigned lock, or a signed lock with its signatures removed, is
// refused. Under ImportDKG a lock with a dealer's key is refused, under ImportDealer a lock with any other key. Import
// a key only with the pin of a lock read this way (LockValidator.Pin), which carries its origin to tlxmss.
func ReadLock(path string, mode ImportMode) (Lock, error) {
	var want string

	switch mode {
	case ImportDKG:
	case ImportDealer:
		want = OriginDealer
	default:
		return Lock{}, errors.New("PQ lock import needs an explicit mode", z.Int("mode", int(mode)))
	}

	lock, err := readLock(path)
	if err != nil {
		return Lock{}, err
	}

	for _, val := range lock.Validators {
		switch {
		case val.Origin == want:
		case val.Origin == OriginDealer:
			return Lock{}, errors.New("the PQ lock's keys were made by a trusted dealer, who saw every secret: give --dealer to accept them",
				z.Str("xmss_pubkey", val.XMSSPubKey))
		case mode == ImportDealer:
			return Lock{}, errors.New("the PQ lock's keys were made by a key ceremony, not a dealer: drop --dealer",
				z.Str("xmss_pubkey", val.XMSSPubKey), z.Str("origin", val.Origin))
		default:
			return Lock{}, errors.New("unknown key origin in PQ lock", z.Str("origin", val.Origin))
		}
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

// NewDealerLock returns the lock of a trusted dealer's keys, each of origin "dealer", signed by every operator key
// (the dealer made them all), in operator order.
func NewDealerLock(def cluster.Definition, vals []LockValidator, keys []*k1.PrivateKey) (Lock, error) {
	if len(keys) != len(def.Operators) {
		return Lock{}, errors.New("a dealer lock needs every operator's key")
	}

	vals = slices.Clone(vals)
	for i := range vals {
		vals[i].Origin = OriginDealer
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

// WriteLock writes a PQ lock, read-only, to a new file.
func WriteLock(path string, lock Lock) error {
	return writeLock(path, lock)
}

// mismatchReport is the diagnostic file of a ceremony whose lock differs from a peer's. It holds the unsigned lock
// under a field, so it never parses as a lock and cannot be imported.
type mismatchReport struct {
	Note     string   `json:"note"`
	Peers    []string `json:"mismatched_peers"`
	Unsigned Lock     `json:"unsigned_lock"`
}

// writeMismatch writes the diagnostic file of a lock mismatch.
func writeMismatch(path string, lock Lock, peers []string) error {
	b, err := json.MarshalIndent(mismatchReport{
		Note:     "diagnostic only: the ceremony failed and this lock is unsigned; it cannot be imported",
		Peers:    peers,
		Unsigned: lock,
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

	pubkey, err := hex.DecodeString(strings.TrimPrefix(v.XMSSPubKey, "0x"))
	if err != nil || len(pubkey) != pqdv.PublicKeySize {
		return pqdv.Pin{}, errors.New("invalid xmss_pubkey in lock")
	}

	sum, err := hex.DecodeString(strings.TrimPrefix(v.CacheSHA256, "0x"))
	if err != nil || len(sum) != 32 {
		return pqdv.Pin{}, errors.New("invalid cache_sha256 in lock")
	}

	root, err := hex.DecodeString(strings.TrimPrefix(v.CacheRoot, "0x"))
	if err != nil || len(root) != 32 {
		return pqdv.Pin{}, errors.New("invalid cache_root in lock")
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
		Threshold:   v.Threshold,
		Operators:   v.Operators,
		Ranges:      slices.Clone(v.Leaves),
		Layout:      v.Layout,
		Role:        v.Role,
		AnchorEpoch: v.AnchorEpoch,
		Origin:      origin,
	}, nil
}
