// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package pq runs the experimental post-quantum (threshold leanXMSS) key ceremony of a cluster over charon's p2p
// stack: `charon dkg`. The ceremony itself is the dealerless DKG of the tlxmss library, linked through cgo
// behind the `pq` build tag; untagged builds only report that PQ support is missing. See README.md.
package pq

import (
	"fmt"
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

// KeyPlan returns the leaf layout and the leaf ranges of a v2 definition's keys on its network: the definition's
// layout anchored at the network's Izar fork epoch, and an attestation window of the definition's lifetime from the
// key's start, max(anchor epoch, epoch of the definition timestamp). The definition hash covers the timestamp, so every
// operator, charon at load and each signer derive the same ranges. v2.0 keys hold the one-off leaves and the attestation
// window only: the rare-duty classes come with proposals and PTC.
func KeyPlan(def cluster.Definition) (dvlayout.Layout, []dvlayout.Range, error) {
	if !cluster.IsV2(def.Version) {
		return dvlayout.Layout{}, nil, errors.New("not a v2 (leanXMSS) cluster definition", z.Str("version", def.Version))
	}

	anchor, err := networkAnchor(def.ForkVersion)
	if err != nil {
		return dvlayout.Layout{}, nil, err
	}

	layout, err := dvlayout.New(def.Layout, dvlayout.RoleCore, anchor, def.LifetimeEpochs)
	if err != nil {
		return dvlayout.Layout{}, nil, err
	}

	if layout, err = layout.WithClasses(dvlayout.MinClassLeaves); err != nil {
		return dvlayout.Layout{}, nil, err
	}

	defEpoch, err := definitionEpoch(def)
	if err != nil {
		return dvlayout.Layout{}, nil, err
	}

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

// networkAnchor returns the Izar fork epoch of the network of the fork version, the anchor epoch of its leaf layouts.
func networkAnchor(forkVersion []byte) (uint64, error) {
	anchor, ok := eth2util.ForkVersionToPQForkEpoch(forkVersion)
	if !ok {
		return 0, errors.New("the network's Izar fork epoch is unknown: keys anchor their leaves at it; for a test "+
			"network give --testnet-izar-fork-epoch", z.Str("fork_version", fmt.Sprintf("%#x", forkVersion)))
	}

	return anchor, nil
}

// definitionEpoch returns the epoch of the definition timestamp on its network, 0 before genesis.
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
	if err != nil || slotDuration == 0 {
		return 0, errors.New("the network's slot duration is unknown; for a test network give --testnet-slot-duration", z.Str("network", network))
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

// acceptedGapShapes are the (n, t) shapes the tlxmss DKG supports although they fail its integrity rule n-t >= m
// (tlxmss ACCEPTED_GAP_SHAPES): 5-of-7, the two-Byzantine shape. Only exactly m colluders during key generation, already
// beyond its tolerance, can exploit the gap, and only to make chosen leaves fail.
var acceptedGapShapes = map[[2]int]bool{{7, 5}: true}

// shapeSupported mirrors tlxmss Group::shape (the library stays the authority): an honest-majority MPC with terms of
// m = (n-1)/2 operators needs m < t <= n-m, or an accepted-gap shape; and the default agreement quorum
// Q = (n+t-1)/2+1 must stop one equivocating operator (2Q-n-1 >= 1).
func shapeSupported(n, t int) bool {
	if n < 1 || n > 31 || t < 1 || t > n {
		return false
	}

	m := (n - 1) / 2

	q := (n+t-1)/2 + 1
	if 2*q < n+2 {
		return false
	}

	return acceptedGapShapes[[2]int{n, t}] || (t >= m+1 && t <= n-m)
}

// checkShape returns an error if the tlxmss DKG does not support a t-of-n key.
func checkShape(n, t int) error {
	if n < 1 || n > 31 || t < 1 || t > n {
		return errors.New("unsupported PQ cluster shape", z.Int("threshold", t), z.Int("operators", n))
	}

	if !shapeSupported(n, t) {
		shape := fmt.Sprintf("%d-of-%d", t, n)

		return errors.New("the tlxmss DKG does not support "+shape+"; supported thresholds for "+strconv.Itoa(n)+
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
