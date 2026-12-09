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

	// Leaves is the number of one-time keys of each validator key, a power of two.
	Leaves uint32
	// VRFSlots is the number of VRF slots of each key, 0 for none.
	VRFSlots uint32
	// Threshold overrides the definition threshold when non-zero.
	Threshold int
	// Validators overrides the definition validator count when non-zero.
	Validators int
	// PasswordFile holds the keystore password; empty generates a random password per keystore.
	PasswordFile string
	// CeremonyTimeout bounds each key ceremony.
	CeremonyTimeout time.Duration
	// Threads bounds the worker threads of a ceremony, 0 for the available parallelism.
	Threads int
	// ProgressInterval is the period of progress logs.
	ProgressInterval time.Duration

	TestConfig TestConfig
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
	if conf.Leaves == 0 || bits.OnesCount32(conf.Leaves) != 1 {
		return errors.New("--pq-leaves must be a power of two", z.U64("leaves", uint64(conf.Leaves)))
	}

	if conf.Threshold < 0 || conf.Validators < 0 || conf.Threads < 0 {
		return errors.New("--pq-threshold, --pq-validators and --pq-threads must not be negative")
	}

	if conf.CeremonyTimeout <= 0 {
		return errors.New("--timeout must be positive")
	}

	return nil
}
