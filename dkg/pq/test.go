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
	Leaves int
	// Duration is the time of the ceremony, from its start once all operators are ready, to its end.
	Duration time.Duration
	// LocalWork are the times that this operator worked in the rounds of the ceremony: from the answers of a round to
	// its frames of the next. With more batches in flight than threads, it includes the wait for a free thread.
	LocalWork Times
	// Peers are the links of this operator to each of its peers during the ceremony.
	Peers []PeerLink
}

// PeerLink is the link of this operator to a peer during the ceremony.
type PeerLink struct {
	Name string
	// Response are the times that this operator waited for the answer of the peer in the rounds of the ceremony: the
	// network both ways and the work of the peer.
	Response Times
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
	ctx = log.WithTopic(ctx, "dkg")

	eng := conf.testEngine
	if eng == nil {
		eng = defaultEngine()
	}

	if eng == nil {
		return TestResult{}, errors.New("charon is built without post-quantum support")
	}

	if conf.Leaves <= 0 {
		return TestResult{}, errors.New("non-positive leaves", z.Int("leaves", conf.Leaves))
	}

	if conf.Leaves > MaxLeaves {
		return TestResult{}, errors.New("too many leaves", z.Int("leaves", conf.Leaves), z.Int("max", MaxLeaves))
	}

	def := conf.Definition
	operators, threshold := len(def.Operators), def.Threshold

	err := eng.CheckShape(operators, threshold)
	if err != nil {
		return TestResult{}, errors.Wrap(err, "unsupported cluster", z.Int("operators", operators), z.Int("threshold", threshold))
	}

	peerIDs, err := def.PeerIDs()
	if err != nil {
		return TestResult{}, err
	}

	selfID, err := p2p.PeerIDFromKey(conf.Key.PubKey())
	if err != nil {
		return TestResult{}, err
	}

	nodeIdx, err := def.NodeIdx(selfID)
	if err != nil {
		return TestResult{}, errors.Wrap(err, "private key not matching the cluster definition")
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

	p2pNode, err := setupP2P(ctx, conf, peerIDs)
	if err != nil {
		return TestResult{}, err
	}
	defer p2pNode.Close()

	// A peer that leaves ends the test of this operator, with the reason of the peer.
	left := listenLeaves(p2pNode, peerIDs, cancel)

	res, err := runWithPeers(ctx, conf, eng, p2pNode, self, peerIDs, stagingDir, outputDir, left)
	if err != nil {
		return TestResult{}, left.settle(p2pNode, self, peerIDs, err)
	}

	return res, nil
}

// runWithPeers runs the test on the libp2p node: it waits for the other operators and for direct connections to them,
// and runs the ceremony.
func runWithPeers(ctx context.Context, conf TestConfig, eng engine, p2pNode host.Host, self int, peerIDs []peer.ID,
	stagingDir, outputDir string, left *peerLeave,
) (TestResult, error) {
	def := conf.Definition
	operators, threshold := len(def.Operators), def.Threshold

	tr := newTransport(p2pNode, self, peerIDs)

	log.Info(ctx, "Waiting for all operators to connect...", z.Int("operators", operators), z.Int("leaves", conf.Leaves))

	session := newSession(testPurpose, def.DefinitionHash, conf.Leaves)

	syncer, err := startSync(ctx, p2pNode, conf.Key, session, peerIDs, tr.setFatal)
	if err != nil {
		return TestResult{}, err
	}

	// Sync step 2: all operators have direct connections and listen for the frame streams.
	relayed := awaitDirect(ctx, p2pNode, self, peerIDs, conf.DirectTimeout)
	if ctx.Err() != nil {
		return TestResult{}, errors.Wrap(ctx.Err(), "wait for direct connections interrupted")
	}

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

	err = tr.awaitConnected(ctx)
	if err != nil {
		return TestResult{}, err
	}

	// Sync step 3: all operators opened their streams, the ceremony starts.
	err = syncer.nextStep(ctx)
	if err != nil {
		return TestResult{}, errors.Wrap(err, "wait for peers to open streams")
	}

	log.Info(ctx, "All operators ready, starting the key ceremony")

	res := TestResult{Leaves: conf.Leaves}

	res.Duration, err = runCeremony(ctx, eng, tr, ceremonyParams{
		OperatorIdx:     self,
		Operators:       operators,
		Threshold:       threshold,
		Leaves:          conf.Leaves,
		StagingDir:      stagingDir,
		OutputDir:       outputDir,
		BatchesInFlight: conf.BatchesInFlight,
		Timeout:         conf.Timeout,
	})
	if err != nil {
		return TestResult{}, err
	}

	// The ceremony is done and measured: a peer that leaves now does not end the test.
	left.settled.Store(true)

	res.Peers = tr.peerLinks()
	res.LocalWork = tr.rounds.workTimes()

	log.Info(ctx, "Key ceremony done", z.Any("duration", res.Duration.Round(time.Millisecond)))

	tr.finish(ctx)

	err = syncer.shutdown(ctx, shutdownTimeout)
	if err != nil {
		// The ceremony is done and measured: a peer that left early does not change the result.
		log.Warn(ctx, "Failed to shut down the key ceremony test", err)
	}

	return res, nil
}

// runCeremony runs the ceremony of this operator to its end, and returns how long it took.
func runCeremony(ctx context.Context, eng engine, tr *transport, params ceremonyParams) (time.Duration, error) {
	start := time.Now()

	c, err := eng.NewCeremony(params, tr.send)
	if err != nil {
		return 0, err
	}

	err = tr.setCeremony(c)
	if err == nil {
		err = awaitCeremony(ctx, c, tr, start, params.Leaves)
	}

	duration := time.Since(start)

	// Closing waits for the senders of the ceremony. After a failure the peers may have stopped reading, so the frames
	// are dropped first. No frame goes to a ceremony that is being closed.
	if err != nil {
		tr.abort()
	}

	tr.clearCeremony()
	c.Close()

	cerr := eng.CleanupStaging(params.StagingDir)
	if cerr != nil {
		log.Warn(ctx, "Failed to wipe the staging dir of the key ceremony", cerr, z.Str("staging_dir", params.StagingDir))
	}

	return duration, err
}

// awaitCeremony waits for the end of the ceremony, and logs its progress. It returns the error of a ceremony that
// fails, of the transport, or of the context.
func awaitCeremony(ctx context.Context, c ceremony, tr *transport, start time.Time, leaves int) error {
	lastLog := time.Now()

	for {
		ended, err := c.Wait(200 * time.Millisecond)
		if err != nil {
			terr := tr.err()
			if terr != nil {
				return errors.Wrap(terr, "transport", z.Str("ceremony", err.Error()))
			}

			return errors.Wrap(err, "key ceremony")
		}

		if ended {
			return nil
		}

		terr := tr.err()
		if terr != nil {
			return terr
		}

		if ctx.Err() != nil {
			return errors.Wrap(ctx.Err(), "key ceremony interrupted")
		}

		if time.Since(lastLog) >= progressInterval {
			stats, err := c.Stats()
			if err == nil {
				percent, done := progress(stats, leaves)
				log.Info(ctx, "Key ceremony running", z.Int("percent", percent), z.Int("leaves_done", done),
					z.Int("leaves", leaves), z.Any("elapsed", time.Since(start).Round(time.Second)))
			}

			lastLog = time.Now()
		}
	}
}

// progress returns the progress of a ceremony in percent, and its estimate of the leaves done. tlxmss counts batches
// of work, not leaves: the leaves done are the share of the batches done. The total is unknown until the ceremony
// passed its first round, and the progress is zero until then.
func progress(stats ceremonyStats, leaves int) (percent int, leavesDone int) {
	if stats.BatchesTotal == 0 {
		return 0, 0
	}

	done := min(stats.BatchesDone, stats.BatchesTotal)

	return int(100 * done / stats.BatchesTotal), int(uint64(leaves) * done / stats.BatchesTotal)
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
func setupP2P(ctx context.Context, conf TestConfig, peerIDs []peer.ID) (host.Host, error) {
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
