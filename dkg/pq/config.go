// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pq runs the experimental post-quantum (threshold leanXMSS) key ceremony of a cluster over charon's p2p
// stack: `charon alpha pq dkg`. The ceremony itself is the dealerless DKG of the tlxmss library, linked through cgo
// behind the `pq` build tag; untagged builds only report that PQ support is missing. See README.md.
package pq

import (
	"fmt"
	"math/bits"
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

// Config is the configuration of `charon alpha pq dkg`.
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

	// Leaves is the number of one-time keys of each validator key, a power of two: the leaves 0..Leaves-1. It is
	// ignored with a Layout.
	Leaves uint32
	// Layout is the leaf layout of the keys: empty for the first Leaves leaves, or dvlayout.GasperV0 or
	// dvlayout.OrbitV0, whose key covers the one-off leaves, the attestation leaves of LifetimeEpochs epochs from
	// StartEpoch (both orbit-v0 roles) and the leaves of each class of the layout.
	Layout string
	// Role is the attesting role of the validators under orbit-v0: dvlayout.RoleCore or dvlayout.RoleOrbit.
	Role dvlayout.Role
	// AnchorEpoch is the anchor epoch of the layout: the network's PQ fork epoch (resolveAnchor).
	AnchorEpoch uint64
	// AnchorEpochSet is whether AnchorEpoch was given (--pq-fork-epoch). Zero is a valid epoch (a PQ fork at genesis).
	AnchorEpochSet bool
	// StartEpoch is the first epoch of the key's attestation window. Unless StartEpochSet, 0 derives it from the
	// definition timestamp.
	StartEpoch uint64
	// StartEpochSet is whether StartEpoch was given (--pq-start-epoch): epoch 0 is a valid start where the PQ fork is
	// at genesis.
	StartEpochSet bool
	// LifetimeEpochs is the number of epochs of the key's attestation window: dvlayout.MainnetLifetimeEpochs (about 3
	// years) or dvlayout.DevnetLifetimeEpochs (about 8 weeks) are the usual ones.
	LifetimeEpochs uint64
	// ClassLeaves is the number of leaves of every class of the key, the counted orbit attestations too, a power of
	// two; 0 keeps the defaults of the lifetime (dvlayout.DefaultClassLeaves: 16,384 for 3 years, 1,024 for the devnet
	// lifetime; dvlayout.DefaultPTCLeaves for the PTC class of orbit-v0).
	ClassLeaves uint32
	// PTCLeaves overrides the leaves of the PTC class after ClassLeaves when non-zero, 1 to 2^16.
	PTCLeaves uint32
	// BatchesInFlight bounds the tlxmss batches in flight of a ceremony.
	BatchesInFlight int
	// VRFSlots is the number of VRF slots of each key, 0 for none.
	VRFSlots uint32
	// Threshold overrides the definition threshold when non-zero.
	Threshold int
	// Validators overrides the definition validator count when non-zero.
	Validators int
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

	// ranges are the leaf ranges of the keys, from Leaves or the Layout.
	ranges []dvlayout.Range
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

// resolveAnchor returns conf with the anchor epoch of its layout: the PQ fork epoch of the definition's network. A
// VC derives a key's leaves from its own chain's PQ fork epoch, so a key made with another anchor can never sign: the
// anchor is never defaulted. It comes from charon's network table when the network has scheduled its PQ fork, and
// must otherwise be given (--pq-fork-epoch). A given value that differs from the table is refused.
func resolveAnchor(conf Config, def cluster.Definition) (Config, error) {
	if conf.Layout == "" {
		return conf, nil
	}

	known, ok := eth2util.ForkVersionToPQForkEpoch(def.ForkVersion)

	switch {
	case ok && conf.AnchorEpochSet && conf.AnchorEpoch != known:
		return Config{}, errors.New("--pq-fork-epoch differs from the network's post-quantum fork epoch",
			z.U64("given", conf.AnchorEpoch), z.U64("network", known))
	case ok:
		conf.AnchorEpoch = known
	case !conf.AnchorEpochSet:
		return Config{}, errors.New("give --pq-fork-epoch, the network's post-quantum (Izar) fork epoch: charon doesn't " +
			"know it for this network, and keys made with another anchor epoch than the validator clients' can't sign")
	default:
		// The given anchor, for a network whose PQ fork epoch charon doesn't know.
	}

	return conf, nil
}

// keyRanges returns the leaf ranges of the keys of the ceremony: the first Leaves leaves, or the layout's ranges of the
// key's attestation window. The window starts at StartEpoch, or else at the epoch of the definition timestamp, which
// the definition hash covers, so every operator derives the same ranges.
func keyRanges(conf Config, def cluster.Definition) ([]dvlayout.Range, error) {
	if conf.Layout == "" {
		return []dvlayout.Range{{First: 0, Last: conf.Leaves - 1}}, nil
	}

	layout, err := newLayout(conf)
	if err != nil {
		return nil, err
	}

	start, err := keyStart(conf, def)
	if err != nil {
		return nil, err
	}

	ranges, err := layout.KeyRanges(start, conf.LifetimeEpochs)
	if err != nil {
		return nil, err
	}

	// Refuse ranges that do not fit the layout's regions before any key is generated, with the check that the
	// signer's leaf guard and the pinned component apply.
	if err := layout.CheckRanges(ranges); err != nil {
		return nil, err
	}

	return ranges, nil
}

// keyStart returns the first epoch of the key's attestation window: --pq-start-epoch, or the epoch of the definition
// timestamp (at least the anchor epoch).
func keyStart(conf Config, def cluster.Definition) (uint64, error) {
	if conf.StartEpochSet || conf.StartEpoch != 0 {
		return conf.StartEpoch, nil
	}

	start, err := definitionEpoch(def)
	if err != nil {
		return 0, err
	}

	return max(start, conf.AnchorEpoch), nil
}

// newLayout returns the layout of the flags: its name, role and anchor epoch, and its class leaves (by default those
// of the lifetime).
func newLayout(conf Config) (dvlayout.Layout, error) {
	layout, err := dvlayout.New(conf.Layout, conf.Role, conf.AnchorEpoch, conf.LifetimeEpochs)
	if err != nil {
		return dvlayout.Layout{}, err
	}

	layout, err = layout.WithClassLeaves(conf.ClassLeaves)
	if err != nil {
		return dvlayout.Layout{}, errors.Wrap(err, "--pq-class-leaves")
	}

	if conf.PTCLeaves != 0 {
		layout, err = layout.WithClassSize(dvlayout.ClassPTC, conf.PTCLeaves)
		if err != nil {
			return dvlayout.Layout{}, errors.Wrap(err, "--pq-ptc-leaves")
		}
	}

	return layout, nil
}

// definitionEpoch returns the epoch of the definition timestamp on its network.
func definitionEpoch(def cluster.Definition) (uint64, error) {
	network, err := eth2util.ForkVersionToNetwork(def.ForkVersion)
	if err != nil {
		return 0, errors.Wrap(err, "unknown network, set --pq-start-epoch")
	}

	genesis, err := eth2util.NetworkToGenesisTime(network)
	if err != nil {
		return 0, err
	}

	slotDuration, err := eth2util.NetworkToSlotDuration(network)
	if err != nil || slotDuration == 0 {
		return 0, errors.New("unknown slot duration, set --pq-start-epoch", z.Str("network", network))
	}

	ts, err := time.Parse(time.RFC3339, def.Timestamp)
	if err != nil {
		return 0, errors.Wrap(err, "parse definition timestamp, set --pq-start-epoch")
	}

	if ts.Before(genesis) {
		return 0, nil
	}

	const slotsPerEpoch = 32

	return uint64(ts.Sub(genesis)/time.Second) / slotDuration / slotsPerEpoch, nil
}

// checkShape returns an error if the tlxmss DKG does not support a t-of-n key. It mirrors the rules of the library
// (which stays the authority): an honest-majority MPC with terms of m = (n-1)/2 operators needs m < t <= n-m, and the
// default agreement quorum Q = (n+t-1)/2+1 must stop one equivocating operator (2Q-n-1 >= 1).
func checkShape(n, t int) error {
	if n < 1 || n > 31 || t < 1 || t > n {
		return errors.New("unsupported PQ cluster shape", z.Int("threshold", t), z.Int("operators", n))
	}

	m := (n - 1) / 2
	minT, maxT := m+1, n-m

	q := (n+t-1)/2 + 1
	if t < minT || t > maxT || 2*q < n+2 {
		shape := fmt.Sprintf("%d-of-%d", t, n)

		return errors.New("the tlxmss DKG does not support "+shape+"; supported thresholds for "+strconv.Itoa(n)+
			" operators: "+supportedThresholds(n)+" (set --pq-threshold)", z.Str("shape", shape))
	}

	return nil
}

func supportedThresholds(n int) string {
	var resp string

	for t := 1; t <= n; t++ {
		m := (n - 1) / 2
		q := (n+t-1)/2 + 1

		if t < m+1 || t > n-m || 2*q < n+2 {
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
	if conf.Layout == "" {
		if conf.Role != "" {
			return errors.New("--pq-role needs --pq-layout orbit-v0")
		}

		if conf.Leaves == 0 || bits.OnesCount32(conf.Leaves) != 1 {
			return errors.New("--pq-leaves must be a power of two", z.U64("leaves", uint64(conf.Leaves)))
		}
	} else {
		if conf.LifetimeEpochs == 0 {
			return errors.New("--pq-lifetime-epochs must be positive with --pq-layout")
		}

		if _, err := newLayout(conf); err != nil {
			return err
		}
	}

	if conf.Threshold < 0 || conf.Validators < 0 || conf.Threads < 0 || conf.BatchesInFlight < 0 {
		return errors.New("--pq-threshold, --pq-validators, --pq-threads and --pq-batches-in-flight must not be negative")
	}

	if conf.CeremonyTimeout <= 0 {
		return errors.New("--timeout must be positive")
	}

	return nil
}
