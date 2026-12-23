// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/peerinfo"
	"github.com/obolnetwork/charon/app/version"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/p2p"
)

const (
	// testPurpose separates the session of a test ceremony from that of any other ceremony of the cluster.
	testPurpose = "charon/pq/test-ceremony/0.1.0"
	// ramDir is the RAM-backed directory of Linux, the preferred place of the staging dir.
	ramDir = "/dev/shm"
	// progressInterval is the time between two progress logs of a running ceremony.
	progressInterval = 30 * time.Second
	// rttInterval is the time between two pings of a peer while the ceremony runs.
	rttInterval = 10 * time.Second
	// shutdownTimeout is the longest wait for the peers at the end of the test.
	shutdownTimeout = 30 * time.Second
)

// TestConfig is the configuration of a test ceremony.
type TestConfig struct {
	// Definition is the cluster whose operators run the ceremony together.
	Definition cluster.Definition
	// Key is the charon ENR private key of this operator.
	Key *k1.PrivateKey
	P2P p2p.Config
	// Leaves is the number of leaves of the key that the ceremony creates. All operators must pass the same.
	Leaves int
	// BatchesInFlight bounds the batches that run at the same time, 0 for the default of tlxmss.
	BatchesInFlight int
	// DirectTimeout is the longest wait for direct connections to all peers.
	DirectTimeout time.Duration
	// Timeout is the longest time of the test: the wait for the other operators and the ceremony.
	Timeout time.Duration

	// testEngine replaces tlxmss in tests.
	testEngine engine
}

// TestResult is the outcome of a test ceremony.
type TestResult struct {
	Operators int
	Threshold int
	Leaves    int
	// Duration is the time of the ceremony, from its start once all operators are ready, to its end.
	Duration time.Duration
	// BytesSent are the bytes of ceremony frames this operator sent to its peers.
	BytesSent uint64
	// Peers are the links of this operator to each of its peers during the ceremony.
	Peers []PeerLink
}

// PeerLink is the link of this operator to a peer during the ceremony.
type PeerLink struct {
	Name string
	// Latency is the median round-trip time of a ping to the peer, zero if no ping came back.
	Latency time.Duration
	// HeldBack is the time that the ceremony had frames for the peer and had to wait, as the peer or the link to it did
	// not take them fast enough.
	HeldBack time.Duration
}

// LeavesPerSecond returns the leaves that the cluster created per second.
func (r TestResult) LeavesPerSecond() float64 {
	if r.Duration <= 0 {
		return 0
	}

	return float64(r.Leaves) / r.Duration.Seconds()
}

// RunTest runs a tlxmss key ceremony with all the other operators of the cluster over libp2p, and throws the key away.
// It returns how long the ceremony took. All operators must run it at about the same time, and each must reach all
// the others directly: a relay limits the data of a connection to far less than the frames of a ceremony.
func RunTest(ctx context.Context, conf TestConfig) (TestResult, error) {
	eng := conf.testEngine
	if eng == nil {
		eng = defaultEngine()
	}

	if eng == nil {
		return TestResult{}, errors.New("charon is built without post-quantum support")
	}

	if conf.Leaves <= 0 {
		return TestResult{}, errors.New("the leaves must be positive", z.Int("leaves", conf.Leaves))
	}

	def := conf.Definition
	operators, threshold := len(def.Operators), def.Threshold

	err := eng.CheckShape(operators, threshold)
	if err != nil {
		return TestResult{}, errors.Wrap(err, "unsupported cluster", z.Int("operators", operators), z.Int("threshold", threshold))
	}

	peers, err := def.Peers()
	if err != nil {
		return TestResult{}, err
	}

	peerIDs := make([]peer.ID, 0, len(peers))
	for _, p := range peers {
		peerIDs = append(peerIDs, p.ID)
	}

	selfID, err := p2p.PeerIDFromKey(conf.Key.PubKey())
	if err != nil {
		return TestResult{}, err
	}

	nodeIdx, err := def.NodeIdx(selfID)
	if err != nil {
		return TestResult{}, errors.Wrap(err, "private key not matching the cluster")
	}

	self := nodeIdx.PeerIdx

	stagingDir, outputDir, cleanupDirs, err := testDirs()
	if err != nil {
		return TestResult{}, err
	}
	defer cleanupDirs()

	// The node and all that runs on it stop when the test returns, at the latest at the timeout.
	ctx, cancel := context.WithTimeout(ctx, conf.Timeout)
	defer cancel()

	p2pNode, err := setupP2P(ctx, conf, peers, peerIDs)
	if err != nil {
		return TestResult{}, err
	}
	defer p2pNode.Close()

	tr := newTransport(p2pNode, self, peerIDs)

	log.Info(ctx, "Waiting for all operators to connect...", z.Int("operators", operators), z.Int("leaves", conf.Leaves))

	session := newSession(testPurpose, def.DefinitionHash, conf.Leaves)

	syncer, err := startSync(ctx, conf.Timeout, p2pNode, conf.Key, session, peerIDs, func(err error) {
		tr.setFatal(errors.Wrap(err, "peer disconnected from the key ceremony"))
	})
	if err != nil {
		return TestResult{}, err
	}

	// Sync step 2: all operators have direct connections and listen for the frame streams.
	relayed := awaitDirect(ctx, p2pNode, self, peerIDs, conf.DirectTimeout)
	if len(relayed) > 0 {
		return TestResult{}, errors.New("no direct connection to peers " + strings.Join(relayed, ", ") +
			", the key ceremony cannot run through a relay: open the p2p port (--p2p-tcp-address) of this operator or of these peers")
	}

	tr.listen(ctx)
	defer tr.stop()

	err = syncer.nextStep(ctx)
	if err != nil {
		return TestResult{}, errors.Wrap(err, "wait for peers to listen")
	}

	tr.open(ctx)

	err = tr.awaitConnected(ctx, conf.Timeout)
	if err != nil {
		return TestResult{}, err
	}

	// Sync step 3: all operators opened their streams, the ceremony starts.
	err = syncer.nextStep(ctx)
	if err != nil {
		return TestResult{}, errors.Wrap(err, "wait for peers to open streams")
	}

	log.Info(ctx, "All operators ready, starting the key ceremony")

	res := TestResult{Operators: operators, Threshold: threshold, Leaves: conf.Leaves}

	stopRTT := tr.sampleRTT(ctx, rttInterval)

	res.Duration, res.BytesSent, err = runCeremony(ctx, eng, tr, ceremonyParams{
		OperatorIdx:     self,
		Operators:       operators,
		Threshold:       threshold,
		Leaves:          conf.Leaves,
		StagingDir:      stagingDir,
		OutputDir:       outputDir,
		BatchesInFlight: conf.BatchesInFlight,
		Timeout:         conf.Timeout,
	})

	stopRTT()

	if err != nil {
		return TestResult{}, err
	}

	res.Peers = tr.peerLinks()

	log.Info(ctx, "Key ceremony done", z.Str("duration", res.Duration.Round(time.Millisecond).String()))

	tr.finish(ctx)

	err = syncer.shutdown(ctx, shutdownTimeout)
	if err != nil {
		// The ceremony is done and measured: a peer that left early does not change the result.
		log.Warn(ctx, "Shutdown of the key ceremony test", err)
	}

	return res, nil
}

// runCeremony runs the ceremony of this operator to its end, and returns how long it took and the bytes it sent.
func runCeremony(ctx context.Context, eng engine, tr *transport, params ceremonyParams) (time.Duration, uint64, error) {
	start := time.Now()

	c, err := eng.NewCeremony(params, tr.send)
	if err != nil {
		return 0, 0, err
	}

	done := false

	defer func() {
		// Closing waits for the senders of the ceremony. After a failure the peers may have stopped reading, so the
		// frames are dropped first, and no frame goes to a ceremony that is being closed.
		if !done {
			tr.abort()
		}

		tr.clearCeremony()
		c.Close()

		err := eng.CleanupStaging(params.StagingDir)
		if err != nil {
			log.Warn(ctx, "Wipe the staging dir of the key ceremony", err, z.Str("staging_dir", params.StagingDir))
		}
	}()

	err = tr.setCeremony(c)
	if err != nil {
		return 0, 0, err
	}

	lastLog := time.Now()

	for {
		ended, err := c.Wait(200 * time.Millisecond)
		if err != nil {
			terr := tr.err()
			if terr != nil {
				return 0, 0, errors.Wrap(terr, "transport", z.Str("ceremony", err.Error()))
			}

			return 0, 0, errors.Wrap(err, "key ceremony")
		}

		if ended {
			break
		}

		terr := tr.err()
		if terr != nil {
			return 0, 0, terr
		}

		if ctx.Err() != nil {
			return 0, 0, errors.Wrap(ctx.Err(), "key ceremony interrupted")
		}

		if time.Since(lastLog) >= progressInterval {
			stats, err := c.Stats()
			if err == nil {
				log.Info(ctx, "Key ceremony running", z.U64("batches_done", stats.BatchesDone),
					z.U64("batches_total", stats.BatchesTotal), z.Str("elapsed", time.Since(start).Round(time.Second).String()))
			}

			lastLog = time.Now()
		}
	}

	duration := time.Since(start)

	stats, err := c.Stats()
	if err != nil {
		return 0, 0, err
	}

	done = true

	return duration, stats.BytesSent, nil
}

// awaitDirect dials the peers directly until a direct connection to each is open or the timeout passes. It returns
// the names of the peers that are then still reached only through a relay.
func awaitDirect(ctx context.Context, p2pNode host.Host, self int, peerIDs []peer.ID, timeout time.Duration) []string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	lastLog := time.Now()

	for {
		var relayed []string

		for i, pID := range peerIDs {
			if i == self || isDirect(p2pNode, pID) {
				continue
			}

			dialCtx, cancelDial := context.WithTimeout(network.WithForceDirectDial(ctx, "relay_to_direct"), 5*time.Second)
			_ = p2pNode.Connect(dialCtx, peer.AddrInfo{ID: pID})

			cancelDial()

			if !isDirect(p2pNode, pID) {
				relayed = append(relayed, p2p.PeerName(pID))
			}
		}

		if len(relayed) == 0 {
			return nil
		}

		if time.Since(lastLog) >= 10*time.Second {
			log.Info(ctx, "Waiting for direct connections to peers", z.Any("missing", relayed))

			lastLog = time.Now()
		}

		select {
		case <-ctx.Done():
			return relayed
		case <-ticker.C:
		}
	}
}

// setupP2P returns a started libp2p node that connects to the peers of the cluster through the relays, as the DKG does.
func setupP2P(ctx context.Context, conf TestConfig, peers []p2p.Peer, peerIDs []peer.ID) (host.Host, error) {
	err := p2p.VerifyP2PKey(peers, conf.Key)
	if err != nil {
		return nil, err
	}

	defHash := conf.Definition.DefinitionHash

	relays, err := p2p.NewRelays(ctx, conf.P2P.Relays, hex.EncodeToString(defHash), conf.Definition.UUID)
	if err != nil {
		return nil, err
	}

	connGater, err := p2p.NewConnGater(peerIDs, relays)
	if err != nil {
		return nil, err
	}

	p2pNode, err := p2p.NewNode(ctx, conf.P2P, conf.Key, connGater, false, p2p.NodeTypeTCP, nil)
	if err != nil {
		return nil, err
	}

	p2p.RegisterConnectionLogger(ctx, p2pNode, peerIDs)

	for _, relay := range relays {
		go p2p.NewRelayReserver(p2pNode, relay)(ctx)
	}

	go p2p.NewRelayRouter(p2pNode, peerIDs, relays)(ctx)

	// Register the peerinfo server handler for identification to relays (but do not run the peerinfo client).
	gitHash, _ := version.GitCommit()
	noProposerConfigHash := func() []byte { return nil }
	_ = peerinfo.New(p2pNode, peerIDs, version.Version, defHash, gitHash, nil, false, "", noProposerConfigHash)

	return p2pNode, nil
}

// testDirs creates the staging and the output dir of a test ceremony, in RAM if the machine has such a directory, and
// returns them with a function that removes them.
func testDirs() (staging string, output string, cleanup func(), err error) {
	parent := os.TempDir()

	info, statErr := os.Stat(ramDir)
	if statErr == nil && info.IsDir() {
		parent = ramDir
	}

	dir, err := os.MkdirTemp(parent, "charon-pq-test-")
	if err != nil {
		return "", "", nil, errors.Wrap(err, "create test dir")
	}

	staging, output = filepath.Join(dir, "staging"), filepath.Join(dir, "output")

	for _, d := range []string{staging, output} {
		err := os.Mkdir(d, 0o700)
		if err != nil {
			_ = os.RemoveAll(dir)

			return "", "", nil, errors.Wrap(err, "create test dir")
		}
	}

	return staging, output, func() { _ = os.RemoveAll(dir) }, nil
}
