// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pqdv is the experimental post-quantum (threshold leanXMSS, PRAWNS) signing path of a distributed validator,
// for the attester duty only. The validator client holds the key share; charon gates the release of its round-1
// randomness shares and combines.
//
//   - The VC posts its PRAWNS round-1 shares for upcoming attestations (per leaf, per QBFT round 1..K, per quorum
//     containing it) to POST /eth/v1/validator/distributed_validator_selections. charon keeps them in memory.
//   - charon attaches the round-r shares (1 <= r <= K) only to its QBFT COMMIT of round r (core/consensus/qbft
//     CommitAttachment), under the COMMIT's signature. On the decision it combines rho from the COMMITs of the decided round and
//     value (the certificate's and any other seen) of one quorum, and checks it against the commitment c_e of the
//     public cache.
//   - If rho does not form (a round above K, missing or bad shares), charon waits for later COMMITs of the decided
//     round and value until RhoWait; a DV still without rho gets no selection and misses the duty. There is no
//     post-decision exchange (design log 27); it can come back as an extra round.
//   - The attestation_data response gets the Eth-DV-Selections header: per validator of the slot, its leaf, rho and
//     quorums.
//   - The VC submits its round-2 outputs through the normal attestation submit endpoint, in the signature field,
//     encoded as PQ_PARTIAL_V1 (an 8-byte marker, see core.IsPQPartial) in the 2,264 bytes of a leanXMSS signature.
//     charon exchanges them via parsigex, combines the first complete quorum with the public cache, verifies the
//     leanXMSS signature and hands it to its subscribers (a PQ beacon node does not exist yet).
//
// Leaves follow the orbit-v0 layout, of either role (eth2util/dvlayout): the attestation of epoch e signs at
// 2^24 + (e - anchor_epoch). The signed message is the 32-byte signing root padded to 40 bytes (PadRoot).
package pqdv

import (
	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// The sizes of leanXMSS at leanVM bindings-v0.26.0 (N = 20, V = 80), as tlxmss.h defines them (TLXMSS_*_SIZE; a
// tagged test checks them). The format is the one of ethereum/lean-xmss: the key is P || root, the leaf index is
// big-endian in the signature's first 4 bytes, and the signed context is leanXMSS:160-v1.
const (
	// PublicKeySize is the size of a group public key, P || root.
	PublicKeySize = 40
	// RootSize is the size of the message that leanXMSS signs: a 32-byte consensus signing root padded with 8 zero
	// bytes, as the Izar specs' (consensus-specs v1.7.3) compute_signing_root returns it (see PadRoot).
	RootSize = 40
	// SignatureSize is the size of a leanXMSS signature.
	SignatureSize = 2264
)

// PadRoot returns the 40-byte message of a 32-byte signing root: the root and 8 zero bytes, as the Izar specs'
// compute_signing_root pads it. charon keeps 32-byte roots in its consensus and parsigex and pads them only at the
// tlxmss boundary.
func PadRoot(root [32]byte) [RootSize]byte {
	var resp [RootSize]byte
	copy(resp[:], root[:])

	return resp
}

// HeaderSelections is the response header of attestation_data with the selections of the slot.
const HeaderSelections = "Eth-DV-Selections"

// ErrUnsupported is returned when charon is built without the `pq` build tag.
var ErrUnsupported = errors.NewSentinel("charon built without PQ support: rebuild with -tags pq and the tlxmss static library (see dkg/pq/README.md)")

// ErrRefused is wrapped by tlxmss errors of requests that the signer refuses: a leaf with no key or with another root,
// or a quorum without this operator.
var ErrRefused = errors.NewSentinel("tlxmss refused")

// ErrNoCommitment is wrapped by the error of a round 2 on a signer without the cache that holds no verified commitment
// for the leaf yet: supply the leaf's proof (Signer.AddProof), then retry.
var ErrNoCommitment = errors.NewSentinel("tlxmss no verified commitment")

// OpenMode is how OpenSigner opens the leaf records of a key share. There is no default.
type OpenMode int

const (
	// OpenProvision is the first open after the ceremony: it makes a fresh record for every guard partition (the key's
	// ranges split at the layout regions) and refuses a records directory that holds any record.
	OpenProvision OpenMode = iota + 1
	// OpenResume is every later open: it needs the record of every partition, bound to this share and to the cache it
	// was kept under, and makes nothing. A partition still pending its recovery fence refuses its own leaves; the
	// others sign.
	OpenResume
	// OpenRecover is the open after lost or possibly stale records (a wipe, a restore, a new host): every partition
	// that is not exhausted refuses both rounds until Signer.RaiseFloor installs its fence (for attestations, the leaf
	// of BootFenceEpoch).
	OpenRecover
)

// LookaheadK is LOOKAHEAD_K of the flow spec: a signer binds and computes round-1 shares for target epochs up to
// its current trusted epoch plus K, never further.
const LookaheadK = 1

// BootFenceEpoch returns the first attestation target epoch a signer may open after a fenced start (recovery levels
// 1 and 2, every OpenRecover), from the epoch C of the first trusted upper bound of the time at boot. It is the boot
// fence of the flow spec (§6.4): F = C + K + 1, and a target is allowed only if F < target (and target ≤ the current
// trusted epoch + K, with source ≥ F - 1, both the caller's checks), so the first permitted target is F + 1 = C + 3
// at K = 1. The earlier run released nothing above its own horizon, at most C + K. The attestation partition's floor
// is the leaf of this epoch (Signer.RaiseFloor), or the record's base if that is higher.
func BootFenceEpoch(bootEpoch uint64) uint64 {
	return bootEpoch + LookaheadK + 2
}

// Key is the public combining handle of a DV key: rho from round-1 shares and the signature from round-2 outputs,
// both checked against the public cache.
type Key interface {
	PublicKey() [PublicKeySize]byte
	// Ranges are the leaf ranges of the key.
	Ranges() []dvlayout.Range
	CombineRound1(leaf uint32, quorum []int, shares [][ShareSize]byte) ([ShareSize]byte, error)
	CombineRound2(leaf uint32, root [RootSize]byte, quorum []int, rho [ShareSize]byte, shares [][]byte) ([SignatureSize]byte, error)
	// CommitmentProof returns the commitment c_e of the leaf with its SSZ proof against the cache root that every node
	// signed in the lock.
	CommitmentProof(leaf uint32) (CommitmentProof, error)
}

// Failure is a failed entry of a request, by request index.
type Failure struct {
	Index   int    `json:"index"`
	Message string `json:"message"`
}

// RequestError is a 400 answer with per-entry failures (the beacon-API IndexedErrorMessage); the entries not listed
// were processed.
type RequestError struct {
	Message  string
	Failures []Failure
	// Data is the per-entry results of the request, if it has any (the selections results).
	Data any
}

func (e RequestError) Error() string {
	return e.Message
}

// Failure codes, the first token of a failure message.
const (
	codeWrongEpoch    = "WRONG_EPOCH"
	codeLate          = "LATE"
	codeUnknownDuty   = "UNKNOWN_DUTY"
	codeLeafMismatch  = "LEAF_MISMATCH"
	codeLeafRange     = "LEAF_OUT_OF_RANGE"
	codeNoPTCRange    = "NO_PTC_RANGE"
	codeLeafBound     = "LEAF_BOUND_ELSEWHERE"
	codeBadShares     = "BAD_SHARES"
	codeDuplicate     = "DUPLICATE"
	codeConflict      = "CONFLICT"
	codeBadPartial    = "BAD_PARTIAL"
	codeNoSelection   = "NO_SELECTION"
	codeRootMismatch  = "ROOT_MISMATCH"
	dutyAttestationJS = "ATTESTATION"
	dutyPTCJS         = "PAYLOAD_ATTESTATION"
)

// dutyFromJS returns the duty type of a selections entry's duty name.
func dutyFromJS(name string) (core.DutyType, bool) {
	switch name {
	case dutyAttestationJS:
		return core.DutyAttester, true
	case dutyPTCJS:
		return core.DutyPayloadAttestation, true
	default:
		return core.DutyUnknown, false
	}
}

// K per duty: the VC posts round-1 shares for QBFT rounds 1..K, which ride on COMMITs. A COMMIT of a round above K
// carries no shares, so a decision above K has no rho and the duty is missed. K trades share bytes against the rounds
// that can still sign; it is not the duty's usefulness deadline, which charon enforces on its own (an attestation
// signed after the slot's last aggregation cutoff, 6.6 s at 12 s slots, has no late path in the PQ validator guide).
// The defaults follow charon's round timers (core/consensus/timer) and leave time inside that deadline for round 2,
// the combine and gossip:
//
//   - Attester: the Gloas eager_ahead_split timer (timer.eagerAheadSplitTimer: 3 s intervals, 3 attempts, anchored
//     one interval before the duty) ends rounds 1, 2, 3 at 4, 5 and 6 s after the slot start; round 4 ends at 8 s,
//     past the 6.6 s deadline. K = 3 covers every round that can still decide in time.
//     It costs 3 × C(n−1, t−1) × 20 B per attestation: 180 B at 3-of-4.
//   - Payload attestation (PTC): the same eager_ahead_split timer anchors its rounds at the duty's slot offset, the
//     PTC vote due time (9 s, core/slotoffset.go), one interval ahead: round 1 ends at 10 s, after the 9 s PTC
//     deadline, so no round after the first can decide in time and K = 1. A PTC vote whose round-1 leader is down
//     is missed, as on the BLS path, which uses the same timer. K = 3 signs nothing more (design log 50); only a
//     PTC round timer ending round 1 well before 9 s would let round 2 sign.
//   - Proposer: the Gloas proposer timer (eager double linear, timer.gloasProposerRound = 1.5 s rounds from the slot
//     start) ends rounds at 1.5, 3.0, 4.5 s. Round r starts at (r−1) × 1.5 s, and only rounds that start before the
//     4 s block deadline can decide in time: (r−1) × 1.5 < 4 gives r ≤ 3, so K = 3.
//   - Other duties: K = 1.
//
// v1 signs the attester duty only; the other values are the planned defaults. Config.Rounds overrides any of them.
const (
	DefaultAttesterRounds           = 3
	DefaultPayloadAttestationRounds = 1
	DefaultProposerRounds           = 3
	defaultOtherRounds              = 1
	// maxRounds bounds a configured K: 10 rounds of 128 quorums of 20 B are 25,600 B per DV, under the QBFT share
	// limit.
	maxRounds = 10
)

// DefaultRounds returns K for a duty type.
func DefaultRounds(typ core.DutyType) int {
	switch typ {
	case core.DutyAttester:
		return DefaultAttesterRounds
	case core.DutyPayloadAttestation:
		return DefaultPayloadAttestationRounds
	case core.DutyProposer:
		return DefaultProposerRounds
	default:
		return defaultOtherRounds
	}
}

// Pin holds the fields of a DV key that the operator-signed PQ cluster lock (dkg/pq Lock) commits to. The combiner
// (charon) and the signer (a VC) open a key only with the pin of its lock, so a cache or keystore that differs from what
// the operators agreed at the ceremony is refused at import, not at signing time.
type Pin struct {
	PublicKey   [PublicKeySize]byte
	CacheSHA256 [32]byte
	// CacheRoot is the SSZ hash_tree_root of the cache, which every node signed in the lock.
	CacheRoot [32]byte
	// ChainID is the chain the lock is for: an open refuses a keystore whose chain_id differs, or whose role is not 0 (a
	// validator), before it decrypts anything (ERC-8519, loading step 2).
	ChainID   uint32
	Threshold int
	Operators int
	Ranges    []dvlayout.Range
	// Layout, Role and AnchorEpoch are the leaf layout of the key; tlxmss does not know layouts, charon checks them.
	Layout      string
	Role        dvlayout.Role
	AnchorEpoch uint64
	// Origin is who made the key, as the signed lock records it: OriginDKG (a key ceremony) or OriginDealer (a trusted
	// dealer). tlxmss opens a dealer's keystore only under a dealer pin, and a ceremony's only under a DKG pin.
	Origin Origin
}

// Origin is who made a PQ key: a key ceremony or a trusted dealer.
type Origin int

const (
	// OriginDKG is a key of a key ceremony (TLXMSS_ORIGIN_DKG), the zero value.
	OriginDKG Origin = 0
	// OriginDealer is a key of a trusted dealer (TLXMSS_ORIGIN_DEALER): the dealer saw every secret and could sign
	// alone for as long as it kept them.
	OriginDealer Origin = 1
)

// String returns the origin as the lock and the keystores name it: "dkg" or "dealer".
func (o Origin) String() string {
	if o == OriginDealer {
		return "dealer"
	}

	return "dkg"
}

// CheckLayout returns an error unless the pin's layout is l (its name, role and anchor epoch), and the pinned ranges fit
// its regions (Layout.CheckRanges): partitioned by region, as the tlxmss leaf guard partitions them, each lies in the
// one-off leaves, the attestation region or one class of l. Adjacent full classes that the canonical form merges into
// one range are two partitions.
func (p Pin) CheckLayout(l dvlayout.Layout) error {
	if p.Layout != l.Name || p.Role != l.Role {
		return errors.New("pinned key layout differs", z.Str("pinned", p.Layout), z.Str("pinned_role", string(p.Role)),
			z.Str("expected", l.Name), z.Str("expected_role", string(l.Role)))
	}

	if p.AnchorEpoch != l.AnchorEpoch {
		return errors.New("pinned key anchor epoch differs", z.U64("pinned", p.AnchorEpoch), z.U64("expected", l.AnchorEpoch))
	}

	if err := l.CheckRanges(p.Ranges); err != nil {
		return errors.Wrap(err, "pinned key ranges do not fit the layout", z.Str("layout", l.Name))
	}

	return nil
}
