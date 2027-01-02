// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pq runs the experimental post-quantum (threshold leanXMSS) key ceremony of a cluster over charon's p2p
// stack: `charon dkg`. The ceremony itself is the dealerless DKG of the tlxmss library, linked through cgo
// behind the `pq` build tag; untagged builds only report that PQ support is missing. See README.md.
package pq

import (
	"fmt"
	"math"
	"strconv"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/host"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	"github.com/obolnetwork/charon/p2p"
)

// ErrUnsupported is returned by Run when charon is built without the `pq` build tag.
var ErrUnsupported = errors.NewSentinel("charon built without PQ support: rebuild with -tags pq and the tlxmss static library (see dkg/pq/README.md)")

// Config is the configuration of the leanXMSS key ceremony of `charon dkg` for a v2 definition.
type Config struct {
	// DefFile is the cluster definition file or URL; LockFile, if set, takes precedence.
	DefFile string
	// LockFile is an existing cluster-lock.json whose embedded definition gives the operators, threshold and validators.
	LockFile            string
	NoVerify            bool
	DataDir             string
	P2P                 p2p.Config
	Log                 log.Config
	ExecutionEngineAddr string
	MonitoringAddr      string
	ReportFile          string

	// BatchesInFlight bounds the tlxmss batches in flight of a ceremony.
	BatchesInFlight int
	// PasswordFile holds the keystore password; empty generates a random password per keystore.
	PasswordFile string
	// StagingDir is the base of the private directory where the ceremonies stage the unencrypted key shares until
	// their export: RAM-backed (tmpfs) or encrypted storage outside DataDir. Empty uses /dev/shm if present.
	StagingDir string
	// CeremonyTimeout bounds each key ceremony.
	CeremonyTimeout time.Duration
	// Threads bounds the worker threads of a ceremony, 0 for the available parallelism.
	Threads int
	// ProgressInterval is the period of progress logs.
	ProgressInterval time.Duration

	TestConfig TestConfig

	// layout and ranges are the leaf layout name and the leaf ranges of the keys, from the definition and its network
	// (KeyPlan).
	layout string
	ranges []dvlayout.Range
	// vrfSlots is the size of the keys' VRF trees, from slot 0 (VRFSlots).
	vrfSlots uint32
	// chainID is the keystores' chain_id, from the definition's network (KeyChainID).
	chainID uint32
}

// TestConfig holds test-only overrides.
type TestConfig struct {
	// Def provides the cluster definition explicitly, skips loading from disk.
	Def *cluster.Definition
	// P2PKey provides the p2p private key explicitly, skips loading from disk.
	P2PKey *k1.PrivateKey
	// P2PNodeCallback is called with the started p2p node.
	P2PNodeCallback func(host.Host)
	// FastKDF uses a cheap keystore key derivation.
	FastKDF bool
	// BatchSize overrides the tlxmss batch size.
	BatchSize int
	// engine overrides the tlxmss engine.
	engine engine
}

// KeyChainID returns the chain_id of the definition's keystores: its network's chain id, which every keystore names and
// every load checks against the lock (ERC-8519).
func KeyChainID(def cluster.Definition) (uint32, error) {
	id, err := eth2util.ForkVersionToChainID(def.ForkVersion)
	if err != nil {
		return 0, err
	}

	if id < 1 || id > maxChainID {
		return 0, errors.New("the network's chain id is outside the keystore range 1 to 2^31-1", z.U64("chain_id", id))
	}

	return uint32(id), nil
}

// maxChainID is the largest keystore chain_id of ERC-8519, 2^31-1.
const maxChainID = 1<<31 - 1

// KeyPlan returns the leaf layout and the leaf ranges of a v2 definition's keys on its network. The attestation window
// covers the definition's lifetime from the key's start, max(Izar fork epoch, epoch of the definition timestamp), and
// the layout maps epoch e to leaf A + (e − anchor).
//
// The anchor is the network's Izar fork epoch. Keys can be made before a pre-defined network schedules Izar (a
// migration at Heze): then the start is the anchor itself, so the window begins at leaf A whatever the epoch turns out
// to be, and the ranges are fixed without knowing it. The layout's anchor then stands in as the definition epoch;
// anything that maps an epoch to a leaf (signing, charon's duties) needs the real anchor (NetworkAnchor). Once Izar is
// scheduled after the definition, the same ranges follow; a network whose Izar fork precedes the definition gives a
// later window, and charon refuses a key whose cache disagrees with its plan.
//
// A custom network (the --testnet-* flags) has Izar at genesis, as devnets do: the anchor is 0 and the start is the
// definition epoch, so a cluster made after genesis skips the leaves of the epochs before it, and its epoch-to-leaf
// mapping matches the signers', which anchor at the network's IZAR_FORK_EPOCH. charon run refuses a beacon node that
// schedules Izar at any other epoch.
//
// The counted classes (proposer, preferences) follow the network's profile (KeyProfile): mainnet-class for a
// pre-defined network, devnet-class for a custom one. The PTC window is in the keys unless the definition's layout is
// orbit-v0-minimal (charon create --minimal).
//
// The definition hash covers the timestamp and the layout, so every operator, charon at load and each signer derive the
// same ranges.
func KeyPlan(def cluster.Definition) (dvlayout.Layout, []dvlayout.Range, error) {
	if !cluster.IsV2(def.Version) {
		return dvlayout.Layout{}, nil, errors.New("not a v2 (leanXMSS) cluster definition", z.Str("version", def.Version))
	}

	defEpoch, err := definitionEpoch(def)
	if err != nil {
		return dvlayout.Layout{}, nil, err
	}

	anchor, ok := NetworkAnchor(def.ForkVersion)
	if !ok {
		anchor = defEpoch // A pre-defined network without Izar yet: the definition epoch stands in.
		if !eth2util.IsBuiltinNetwork(def.ForkVersion) {
			anchor = 0 // A custom network: Izar at genesis.
		}
	}

	layout, err := dvlayout.New(def.Layout, dvlayout.RoleCore, anchor)
	if err != nil {
		return dvlayout.Layout{}, nil, err
	}

	layout = layout.WithProfile(KeyProfile(def.ForkVersion))

	ranges, err := layout.KeyRanges(max(anchor, defEpoch), def.LifetimeEpochs)
	if err != nil {
		return dvlayout.Layout{}, nil, err
	}

	// Refuse ranges that do not fit the layout's regions before any key is generated, with the check that the signer's
	// leaf guard and the pinned combiner apply.
	if err := layout.CheckRanges(ranges); err != nil {
		return dvlayout.Layout{}, nil, err
	}

	return layout, ranges, nil
}

// KeyProfile returns the profile that sizes the counted classes of keys made for the network of the fork version:
// mainnet-class for a pre-defined network (mainnet and the public testnets, whose stake is large), devnet-class for a
// custom one, where rare duties are far more frequent. Keys are made offline, so the profile comes from the network's
// name, not a beacon node; charon run warns if the live stake makes a key's proposer class look small.
func KeyProfile(forkVersion []byte) dvlayout.Profile {
	if eth2util.IsBuiltinNetwork(forkVersion) {
		return dvlayout.ProfileMainnet
	}

	return dvlayout.ProfileDevnet
}

// NetworkAnchor returns the Izar fork epoch of the network of the fork version, the anchor epoch of its leaf layouts,
// and false when the network hasn't scheduled Izar (or is unknown).
func NetworkAnchor(forkVersion []byte) (uint64, bool) {
	return eth2util.ForkVersionToPQForkEpoch(forkVersion)
}

// vrfEpochsPerLifetime sets the end of a key's VRF tree: VRF reveals cover twice the key's lifetime from the
// definition epoch, so a key made before Izar keeps reveals through its whole attestation window as long as Izar starts
// within one lifetime of the definition. The range depends on the definition alone, so every operator builds the same
// tree whether or not its charon knows the Izar epoch.
const vrfEpochsPerLifetime = 2

// VRFSlots returns the number of slots, from slot 0, that a v2 definition's keys' VRF trees cover: up to the end of
// epoch defEpoch + 2·lifetime − 1. The beacon chain indexes VRF leaves by absolute slot, and the tlxmss key ceremony
// builds the tree from slot 0, so the earlier slots cost hashing time only (about 0.6 µs a slot) and nothing on disk
// beyond a cache of the tree's top nodes.
func VRFSlots(def cluster.Definition) (uint32, error) {
	defEpoch, err := definitionEpoch(def)
	if err != nil {
		return 0, err
	}

	const slotsPerEpoch = 32

	end := (defEpoch + vrfEpochsPerLifetime*def.LifetimeEpochs) * slotsPerEpoch
	if end == 0 || end > math.MaxUint32 {
		return 0, errors.New("VRF slot range out of bounds", z.U64("end_slot", end))
	}

	return uint32(end), nil
}

// definitionEpoch returns the epoch of the definition timestamp on its network, 0 before genesis.
// standardSlotDuration is the slot duration, in seconds, of a custom test network: charon supports custom networks at
// standard timing only (12 s slots, 32 slots per epoch).
const standardSlotDuration = 12

func definitionEpoch(def cluster.Definition) (uint64, error) {
	genesis, err := eth2util.ForkVersionToGenesisTime(def.ForkVersion)
	if err != nil {
		return 0, errors.Wrap(err, "the network's genesis time is unknown")
	}

	network, err := eth2util.ForkVersionToNetwork(def.ForkVersion)
	if err != nil {
		return 0, err
	}

	slotDuration, err := eth2util.NetworkToSlotDuration(network)
	if err != nil {
		return 0, err
	} else if slotDuration == 0 {
		slotDuration = standardSlotDuration // A custom test network: standard timing.
	}

	ts, err := time.Parse(time.RFC3339, def.Timestamp)
	if err != nil {
		return 0, errors.Wrap(err, "parse definition timestamp")
	}

	if ts.Before(genesis) {
		return 0, nil
	}

	const slotsPerEpoch = 32

	return uint64(ts.Sub(genesis)/time.Second) / slotDuration / slotsPerEpoch, nil
}

// supportedShapes are the cluster shapes charon offers for leanXMSS keys, n to t: 2-of-3 for tests, 3-of-4 and 4-of-6
// (one Byzantine operator), and 5-of-7 (two, with signing quorums that overlap in three operators, and a key-generation
// caveat at three colluders). It's a product list, narrower than what the tlxmss library accepts: the library stays the
// authority on whether a shape can run at all. See pqdv docs/dv-architecture.md, "Cluster shapes and security".
var supportedShapes = map[int]int{3: 2, 4: 3, 6: 4, 7: 5}

// shapeSupported reports whether t-of-n is one of supportedShapes.
func shapeSupported(n, t int) bool {
	st, ok := supportedShapes[n]

	return ok && st == t
}

// checkShape returns an error if the tlxmss DKG does not support a t-of-n key.
func checkShape(n, t int) error {
	if n < 1 || n > 31 || t < 1 || t > n {
		return errors.New("unsupported PQ cluster shape", z.Int("threshold", t), z.Int("operators", n))
	}

	if !shapeSupported(n, t) {
		shape := fmt.Sprintf("%d-of-%d", t, n)

		return errors.New("charon does not support "+shape+"; supported thresholds for "+strconv.Itoa(n)+
			" operators: "+supportedThresholds(n)+" (the definition's threshold)", z.Str("shape", shape))
	}

	return nil
}

func supportedThresholds(n int) string {
	var resp string

	for t := 1; t <= n; t++ {
		if !shapeSupported(n, t) {
			continue
		}

		if resp != "" {
			resp += ", "
		}

		resp += strconv.Itoa(t)
	}

	if resp == "" {
		return "none"
	}

	return resp
}

// validateFlags checks the flags that need no definition.
func validateFlags(conf Config) error {
	if conf.Threads < 0 || conf.BatchesInFlight < 0 {
		return errors.New("the ceremony threads and batches in flight must not be negative")
	}

	if conf.CeremonyTimeout <= 0 {
		return errors.New("--timeout must be positive")
	}

	return nil
}
