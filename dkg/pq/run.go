// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth1wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/peerinfo"
	"github.com/obolnetwork/charon/app/privkeylock"
	"github.com/obolnetwork/charon/app/promauto"
	"github.com/obolnetwork/charon/app/version"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/bcast"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	"github.com/obolnetwork/charon/p2p"
)

const (
	// workDirName is the ceremony's working dir in the data dir: the keystores, passwords and caches of finished key
	// ceremonies, until the lock is agreed and publishOutput moves them to their places.
	workDirName  = ".keygen"
	lockFileName = "cluster-lock.json"
	// mismatchFileName is the diagnostic file of a ceremony whose lock differs from a peer's: never a lock.
	mismatchFileName = "cluster-lock-mismatch-report.json"
	keystoreName     = "keystore.json"
	passwordName     = "keystore.txt" //nolint:gosec // A file name, not a credential.
	cacheName        = "cache.ssz"
	connectWait      = 24 * time.Hour
	lockWait         = 10 * time.Minute
	statsInterval    = time.Second
)

// Run runs the PQ key ceremonies of all validators of a cluster definition (or lock) with the other operators.
func Run(ctx context.Context, conf Config) (err error) {
	eng := conf.TestConfig.engine
	if eng == nil {
		eng = defaultEngine()
	}

	if eng == nil {
		return ErrUnsupported
	}

	if err := validateFlags(conf); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(log.WithTopic(ctx, "pqdkg"))
	defer cancel()

	def, err := loadDefinition(ctx, conf)
	if err != nil {
		return err
	}

	layout, ranges, err := KeyPlan(def)
	if err != nil {
		return err
	}

	vrfSlots, err := VRFSlots(def)
	if err != nil {
		return err
	}

	chainID, err := KeyChainID(def)
	if err != nil {
		failuresCounter.WithLabelValues(reasonConfig).Inc()
		return err
	}

	conf.layout, conf.ranges, conf.vrfSlots, conf.chainID = layout.Name, ranges, vrfSlots, chainID

	n := len(def.Operators)
	t := def.Threshold

	if err := checkShape(n, t); err != nil {
		failuresCounter.WithLabelValues(reasonConfig).Inc()
		return err
	}

	numVals := def.NumValidators
	if numVals <= 0 {
		return errors.New("no validators to generate")
	}

	if def.IsDealer() {
		return errors.New("the definition's keys come from a trusted dealer (charon create cluster --dealer), not a key ceremony")
	}

	peers, err := def.Peers()
	if err != nil {
		return err
	}

	key, pID, self, unlock, err := loadKey(ctx, conf.DataDir, conf.TestConfig.P2PKey, def, "charon dkg")
	if err != nil {
		return err
	}
	defer unlock()

	pqDir := filepath.Join(conf.DataDir, workDirName)
	if err := checkOutputDirs(conf.DataDir); err != nil {
		return err
	}

	password, err := readPassword(conf.PasswordFile)
	if err != nil {
		return err
	}
	defer clear(password)

	defHash := "0x" + hex.EncodeToString(def.DefinitionHash)

	report := Report{
		DefinitionHash: defHash,
		OperatorIndex:  self,
		PeerName:       p2p.PeerName(pID),
		CharonVersion:  version.Version.String(),
		Threshold:      t,
		Operators:      n,
		Leaves:         uint32(dvlayout.Count(conf.ranges)),
		StartedAt:      time.Now().UTC(),
		Host:           newReportHost(),
		Validators:     []ReportValidator{},
		Peers:          []ReportPeer{},
	}

	defer func() {
		if conf.ReportFile == "" {
			return
		}

		report.FinishedAt = time.Now().UTC()
		report.DurationSecs = report.FinishedAt.Sub(report.StartedAt).Seconds()
		report.Success = err == nil

		if err != nil {
			report.Error = err.Error()
		}

		if werr := writeReport(conf.ReportFile, report); werr != nil {
			log.Warn(ctx, "Failed to write PQ DKG report", werr)
		}
	}()

	fail := func(reason string, err error) error {
		failuresCounter.WithLabelValues(reason).Inc()

		report.FailureReason = reason

		return err
	}

	network, err := eth2util.ForkVersionToNetwork(def.ForkVersion)
	if err != nil {
		network = "unknown"
	}

	// The unencrypted key shares live only in the staging dir, which is wiped when Run returns, on success, failure or
	// interrupt, after the ceremonies are closed and before the report is written. The output tree under pqDir only
	// receives encrypted keystores, public caches, passwords (as keystore.txt) and the lock; once the lock is agreed,
	// the keystores, passwords and one-off files move to the VC's tree in one rename (publishValidatorKeys).
	staging, err := newStaging(ctx, conf.StagingDir, conf.DataDir)
	if err != nil {
		return fail(reasonConfig, err)
	}

	report.Staging = &staging
	defer finishStaging(ctx, &staging)

	// Before any ceremony, and so before any MPC: the staged tree and the outputs must fit.
	sizes, err := eng.Sizes(conf.ranges, conf.TestConfig.BatchSize)
	if err != nil {
		return fail(reasonConfig, err)
	}

	if err := os.MkdirAll(pqDir, 0o700); err != nil {
		return fail(reasonConfig, errors.Wrap(err, "create pq dir"))
	}

	if err := preflightSpace(ctx, staging.Dir, pqDir, sizes, numVals); err != nil {
		return fail(reasonConfig, err)
	}
	defer func() {
		if err != nil {
			log.Warn(ctx, "Key ceremony failed: nothing was published for the validator client; the working dir holds only "+
				"encrypted keystores, public caches and keystore passwords of finished ceremonies, and no agreed lock; move it "+
				"away before running again", nil, z.Str("working_dir", pqDir))
		}
	}()

	stopMonitoring := startMonitoring(ctx, conf.MonitoringAddr, map[string]string{
		"cluster_hash":    defHash,
		"cluster_name":    def.Name,
		"cluster_network": network,
		"cluster_peer":    p2p.PeerName(pID),
	})
	defer stopMonitoring()

	validatorsTotalGauge.Set(float64(numVals))
	validatorsDoneGauge.Set(0)

	log.Info(ctx, "Starting PQ DKG (experimental, threshold leanXMSS)",
		z.Str("definition_hash", defHash),
		z.Int("operator_index", self),
		z.Int("threshold", t),
		z.Int("operators", n),
		z.Int("validators", numVals),
		z.U64("leaves", dvlayout.Count(conf.ranges)),
		z.Str("leaf_ranges", dvlayout.String(conf.ranges)),
	)

	p2pNode, shutdown, err := setupP2P(ctx, key, conf, peers, def.DefinitionHash, def.UUID)
	if err != nil {
		return fail(reasonConnect, err)
	}
	defer shutdown()

	peerIDs := make([]peer.ID, 0, len(peers))
	for _, p := range peers {
		peerIDs = append(peerIDs, p.ID)
	}

	// All operators agree via dkg/sync on the session: the definition hash and the PQ parameters.
	session := newSession(string(ProtocolID), def.DefinitionHash, paramsDigest(conf, t, n, numVals))

	tr := newTransport(p2pNode, ProtocolID, self, peerIDs)
	bcastComp := bcast.New(p2pNode, peerIDs, key, session)
	lockSigCaster := newLockSigs(peers, self, bcastComp)
	oneOffCaster := newOneOffRound1s(peers, self, bcastComp)

	// Snapshot the links before the p2p node shuts down.
	defer func() { report.Peers = tr.peerReports() }()

	log.Info(ctx, "Waiting to connect to all peers...")

	syncer, reason, err := startSync(ctx, connectWait, p2pNode, key, session, peerIDs, func(err error) {
		tr.setFatal(errors.Wrap(err, "peer disconnected from the PQ DKG"))
	})
	if err != nil {
		return fail(reason, err)
	}

	// Open the frame streams once all peers listen: sync step 2.
	tr.listen(ctx)
	defer tr.stop()

	listenCtx, cancelListen := context.WithTimeout(ctx, connectWait)
	defer cancelListen()

	if err := syncer.nextStep(listenCtx); err != nil {
		return fail(reasonConnect, errors.Wrap(err, "wait for peers to listen"))
	}

	tr.open(ctx)

	if err := tr.awaitConnected(ctx, connectWait); err != nil {
		return fail(reasonConnect, err)
	}

	tr.noteLinks()
	tr.startRTT(ctx)

	connectedAt := time.Now().UTC()
	report.ConnectedAt = &connectedAt

	log.Info(ctx, "All peers connected, starting PQ key ceremonies")

	if err := os.MkdirAll(pqDir, 0o700); err != nil {
		return errors.Wrap(err, "create pq dir")
	}

	var vals []LockValidator

	for v := range numVals {
		val, rv, reason, err := runValidator(ctx, conf, eng, tr, v, self, t, n, pqDir, staging.Dir, staging.RAMBacked, password)

		report.Validators = append(report.Validators, rv)

		if err != nil {
			return fail(reason, errors.Wrap(err, "PQ key ceremony", z.Int("validator", v)))
		}

		vals = append(vals, val)

		tr.noteLinks()

		validatorsDoneGauge.Set(float64(v + 1))
	}

	lock, err := newLock(def, vals)
	if err != nil {
		return err
	}

	report.LockHash = lock.LockHash

	lockHash, err := hashLock(lock)
	if err != nil {
		return err
	}

	// The ceremonies are over: flush the frame streams, then sign and exchange the lock once all peers are done.
	tr.finish(ctx)

	stepCtx, cancelStep := context.WithTimeout(ctx, lockWait)
	defer cancelStep()

	if err := syncer.nextStep(stepCtx); err != nil {
		return fail(reasonConnect, errors.Wrap(err, "wait for peers to finish"))
	}

	// The one-off records and the precomputed round 1 of the one-off region (the EIP-8483 proof of possession at leaf 0).
	if err := writeOneOffs(ctx, eng, oneOffCaster, def.DefinitionHash, vals, pqDir, password, self, t, lockWait); err != nil {
		return fail(reasonOneOffs, err)
	}

	sigs, mismatch, err := lockSigCaster.exchange(ctx, key, lockHash, lockWait)
	if err != nil {
		return fail(reasonLock, errors.Wrap(err, "exchange lock signatures"))
	}

	lockPath := filepath.Join(conf.DataDir, lockFileName)

	if len(mismatch) > 0 {
		var names []string
		for _, i := range mismatch {
			names = append(names, tr.name(i))
		}

		_ = writeMismatch(filepath.Join(pqDir, mismatchFileName), lock, names)

		return fail(reasonLock, errors.New("PQ cluster lock differs from peers", z.Any("peers", names)))
	}

	lock = setNodeSigs(lock, sigs)

	if err := verifyLock(lock); err != nil {
		return fail(reasonLock, err)
	}

	if err := writeOneOffSidecars(lock, pqDir, self); err != nil {
		return fail(reasonOneOffs, err)
	}

	if err := publishOutput(conf.DataDir, lock); err != nil {
		return fail(reasonExport, err)
	}

	if err := syncer.shutdown(ctx, lockWait); err != nil {
		log.Warn(ctx, "Peers did not confirm the end of the PQ DKG; the lock is complete", err)
	}

	log.Info(ctx, "PQ DKG completed, all operators produced the same cluster lock",
		z.Str("lock_hash", lock.LockHash),
		z.Str("lock_file", lockPath),
	)

	return nil
}

// runValidator runs the key ceremony of validator v and exports its keystore.
func runValidator(ctx context.Context, conf Config, eng engine, tr *transport, v, self, t, n int, pqDir, stagingDir string,
	stagingRAMBacked bool, password []byte,
) (_ LockValidator, rv ReportValidator, _ string, _ error) { // rv is named: the deferred staging cleanup fills it in.
	ctx = log.WithCtx(ctx, z.Int("validator", v))
	rv = ReportValidator{Index: v}

	name := fmt.Sprintf("validator_%d", v)
	dir := filepath.Join(pqDir, name)
	shareDir := filepath.Join(stagingDir, name, "share")

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return LockValidator{}, rv, reasonExport, errors.Wrap(err, "create validator dir")
	}

	if err := os.MkdirAll(shareDir, 0o700); err != nil {
		return LockValidator{}, rv, reasonExport, errors.Wrap(err, "create staging share dir")
	}

	sent0, recv0 := tr.counters()
	start := time.Now()

	c, err := eng.NewCeremony(ceremonyParams{
		OperatorIdx:     self,
		Operators:       n,
		Threshold:       t,
		Ranges:          conf.ranges,
		VRFSlots:        conf.vrfSlots,
		Session:         uint32(v + 1),
		StagingDir:      shareDir,
		OutputDir:       dir,
		BatchSize:       conf.TestConfig.BatchSize,
		BatchesInFlight: conf.BatchesInFlight,
		Threads:         conf.Threads,
		Timeout:         conf.CeremonyTimeout,
	}, tr.sender(v))
	if err != nil {
		return LockValidator{}, rv, reasonConfig, err
	}

	closed, cleaned := false, false

	closeCeremony := func() {
		if closed {
			return
		}

		closed = true

		tr.clearCeremony(v)
		c.Close()
	}

	// cleanupStaging wipes the ceremony's staging dir through tlxmss once the handle is freed: the only step that
	// removes its plaintext. A failure is loud here; the run's staging wipe (finishStaging) tries again.
	cleanupStaging := func() error {
		closeCeremony()

		if cleaned {
			return nil
		}

		cleaned = true

		if err := eng.CleanupStaging(shareDir); err != nil {
			rv.StagingError = err.Error()
			log.Error(ctx, "Failed to wipe the staging dir of a PQ key ceremony: it may hold unencrypted key material", err,
				z.Str("staging_dir", shareDir))

			return errors.Wrap(err, "wipe ceremony staging dir")
		}

		rv.StagingWiped = true

		return nil
	}
	defer func() { _ = cleanupStaging() }()

	if err := tr.setCeremony(v, c); err != nil {
		return LockValidator{}, rv, reasonCeremony, err
	}

	var (
		res        ceremonyResult
		stats      ceremonyStats
		lastStats  time.Time
		lastLog    = time.Now()
		reasonFail = reasonCeremony
	)

	fillReport := func() {
		rv.DurationSecs = time.Since(start).Seconds()
		rv.Rounds, rv.BatchesDone, rv.BatchesTotal, rv.WordBytesSent = stats.Rounds, stats.BatchesDone, stats.BatchesTotal, stats.BytesSent

		sent, recv := tr.counters()
		rv.SentBytes, rv.ReceivedBytes = make(map[int]uint64), make(map[int]uint64)

		for i := range sent {
			if i != self {
				rv.SentBytes[i] = sent[i] - sent0[i]
				rv.ReceivedBytes[i] = recv[i] - recv0[i]
			}
		}
	}

	for {
		r, done, err := c.Wait(200 * time.Millisecond)

		if time.Since(lastStats) >= statsInterval || done || err != nil {
			if s, serr := c.Stats(); serr == nil {
				stats = s
				roundsGauge.Set(float64(s.Rounds))
				batchesDoneGauge.Set(float64(s.BatchesDone))
				batchesTotalGauge.Set(float64(s.BatchesTotal))
			}

			lastStats = time.Now()
		}

		if err != nil {
			if terr := tr.err(); terr != nil {
				err = errors.Wrap(terr, "transport", z.Str("ceremony", err.Error()))
				reasonFail = reasonPeerGone
			}

			fillReport()

			rv.Error = err.Error()

			return LockValidator{}, rv, reasonFail, err
		}

		if done {
			res = r
			break
		}

		if terr := tr.err(); terr != nil {
			fillReport()

			rv.Error = terr.Error()

			return LockValidator{}, rv, reasonPeerGone, terr
		}

		if ctx.Err() != nil {
			fillReport()
			return LockValidator{}, rv, reasonCeremony, errors.Wrap(ctx.Err(), "ceremony interrupted")
		}

		if time.Since(lastLog) >= conf.ProgressInterval {
			logProgress(ctx, stats, time.Since(start))

			lastLog = time.Now()
		}
	}

	closeCeremony()
	fillReport()
	ceremonyDuration.Observe(time.Since(start).Seconds())

	if res.ErasureFailed {
		rv.ErasureFailed = true

		// The key is complete, but MPC keys may survive in the staging dir. Export it only from RAM-backed staging, which
		// is destroyed with the run; otherwise abandon the key rather than leave them on disk.
		if !stagingRAMBacked {
			_ = cleanupStaging()

			return LockValidator{}, rv, reasonErasure, errors.New("tlxmss could not erase the ceremony's MPC keys and the " +
				"staging dir is not RAM-backed: the key is abandoned; use a tmpfs --staging-dir")
		}

		log.Warn(ctx, "tlxmss could not erase the ceremony's MPC keys; exporting from RAM-backed staging, which is wiped "+
			"and removed with the run", nil, z.Str("staging_dir", shareDir))
	}

	log.Info(ctx, "PQ key ceremony done",
		z.Str("xmss_pubkey", hex.EncodeToString(res.PublicKey[:])),
		z.Str("duration", time.Since(start).Round(time.Millisecond).String()),
		z.U64("batches", stats.BatchesTotal),
		z.U64("rounds", stats.Rounds),
	)

	val, err := exportValidator(eng, conf, res, dir, shareDir, password, t, n)
	if err != nil {
		return LockValidator{}, rv, reasonExport, err
	}

	if err := cleanupStaging(); err != nil {
		return LockValidator{}, rv, reasonErasure, err
	}

	rv.XMSSPubKey = val.XMSSPubKey

	return val, rv, "", nil
}

func logProgress(ctx context.Context, stats ceremonyStats, elapsed time.Duration) {
	if stats.BatchesTotal == 0 {
		log.Info(ctx, "PQ key ceremony: seed generation", z.Str("elapsed", elapsed.Round(time.Second).String()))
		return
	}

	eta := "unknown"

	if stats.BatchesDone > 0 {
		perBatch := elapsed / time.Duration(stats.BatchesDone)
		eta = (perBatch * time.Duration(stats.BatchesTotal-stats.BatchesDone)).Round(time.Second).String()
	}

	log.Info(ctx, "PQ key ceremony progress",
		z.U64("batches_done", stats.BatchesDone),
		z.U64("batches_total", stats.BatchesTotal),
		z.Str("percent", fmt.Sprintf("%.1f", 100*float64(stats.BatchesDone)/float64(stats.BatchesTotal))),
		z.Str("elapsed", elapsed.Round(time.Second).String()),
		z.Str("eta", eta),
	)
}

// exportValidator writes the keystore and the cache of a finished ceremony from its staged share to dir, reloads them,
// and wipes the staged share.
func exportValidator(eng engine, conf Config, res ceremonyResult, dir, shareDir string, password []byte, t, n int) (LockValidator, error) {
	if len(password) == 0 {
		var err error
		if password, err = randomPassword(); err != nil {
			return LockValidator{}, err
		}
		defer clear(password)
	}

	// The VC reads each keystore's password next to it, as for BLS: keystore-<i>.txt.
	if err := os.WriteFile(filepath.Join(dir, passwordName), password, 0o400); err != nil {
		return LockValidator{}, errors.Wrap(err, "write keystore password")
	}

	keystore, cache := filepath.Join(dir, keystoreName), filepath.Join(dir, cacheName)

	pubkey, err := eng.Export(exportParams{
		StagingDir: shareDir,
		Password:   password,
		Keystore:   keystore,
		Cache:      cache,
		Layout:     conf.layout,
		ChainID:    conf.chainID,
		FastKDF:    conf.TestConfig.FastKDF,
	})
	if err != nil {
		return LockValidator{}, err
	}

	if res.ErasureFailed && res.PublicKey == [pqdv.PublicKeySize]byte{} {
		res.PublicKey = pubkey // An aborted result may carry no public key; the reload and the lock exchange check it.
	} else if pubkey != res.PublicKey {
		return LockValidator{}, errors.New("exported public key differs from the ceremony")
	}

	// The reload runs the full cache check, so this node derives the cache root from its own verified bytes, never from
	// a peer; the lock exchange then requires every node's root to agree.
	reloaded, cacheRoot, err := eng.CheckKeystore(keystore, password, cache)
	if err != nil {
		return LockValidator{}, errors.Wrap(err, "reload keystore")
	}

	if reloaded != res.PublicKey {
		return LockValidator{}, errors.New("reloaded public key differs from the ceremony")
	}

	cacheSum, err := fileSHA256(cache)
	if err != nil {
		return LockValidator{}, err
	}

	info, err := os.Stat(cache)
	if err != nil {
		return LockValidator{}, errors.Wrap(err, "stat cache")
	}

	// The VRF root comes from the exported keystore, which tlxmss writes from the staged seed; an aborted result carries
	// none, and a complete one must agree.
	vrfRoot, err := keystoreVRFRoot(keystore)
	if err != nil {
		return LockValidator{}, err
	}

	if res.HasVRFRoot && res.VRFRoot != vrfRoot {
		return LockValidator{}, errors.New("exported VRF root differs from the ceremony")
	}

	return LockValidator{
		Scheme:      scheme,
		Threshold:   t,
		Operators:   n,
		XMSSPubKey:  "0x" + hex.EncodeToString(res.PublicKey[:]),
		VRFRoot:     "0x" + hex.EncodeToString(vrfRoot[:]),
		VRFSlots:    conf.vrfSlots,
		ChainID:     conf.chainID,
		Leaves:      conf.ranges,
		Layout:      conf.layout,
		CacheSHA256: "0x" + hex.EncodeToString(cacheSum[:]),
		CacheRoot:   "0x" + hex.EncodeToString(cacheRoot[:]),
		CacheSize:   uint64(info.Size()),
	}, nil
}

// loadKey returns the p2p key of the operator (testKey if set, else from the data dir under the same private key lock as
// charon dkg), its peer ID and operator index, and a function releasing the key lock.
func loadKey(ctx context.Context, dataDir string, testKey *k1.PrivateKey, def cluster.Definition, command string,
) (*k1.PrivateKey, peer.ID, int, func(), error) {
	key, unlock := testKey, func() {}

	if key == nil {
		var err error
		if key, err = p2p.LoadPrivKey(dataDir); err != nil {
			return nil, "", 0, nil, err
		}

		lockSvc, err := privkeylock.New(p2p.KeyPath(dataDir), filepath.Join(dataDir, lockFileName), command)
		if err != nil {
			return nil, "", 0, nil, err
		}

		unlock = lockSvc.Close

		go func() {
			if err := lockSvc.Run(); err != nil {
				log.Error(ctx, "Failed to update the private key lock file, another process may be using it", err)
			}
		}()
	}

	pID, err := p2p.PeerIDFromKey(key.PubKey())
	if err != nil {
		unlock()
		return nil, "", 0, nil, err
	}

	nodeIdx, err := def.NodeIdx(pID)
	if err != nil {
		unlock()
		return nil, "", 0, nil, errors.Wrap(err, "private key not matching definition file")
	}

	return key, pID, nodeIdx.PeerIdx, unlock, nil
}

// paramsDigest is the digest of the parameters that all operators must share.
func paramsDigest(conf Config, t, n, numVals int) [32]byte {
	return sha256.Sum256(fmt.Appendf(nil, "%s scheme=%s t=%d n=%d validators=%d leaves=%s layout=%s batch=%d",
		cluster.VersionV2, scheme, t, n, numVals, dvlayout.String(conf.ranges), conf.layout, conf.TestConfig.BatchSize))
}

// checkPQDir refuses to overwrite the output of an earlier run.
func checkPQDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return errors.Wrap(err, "read pq dir", z.Str("dir", dir))
	}

	if len(entries) > 0 {
		return errors.New("pq dir is not empty, move it away to run the PQ DKG again", z.Str("dir", dir))
	}

	return nil
}

// readPassword returns the password of the file, nil for no file. The caller zeroes it.
func readPassword(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}

	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "read password file")
	}

	password := bytes.TrimRight(b, "\r\n")
	clear(b[len(password):])

	if len(password) == 0 {
		return nil, errors.New("empty password file")
	}

	if bytes.IndexByte(password, 0) >= 0 {
		clear(b)
		return nil, errors.New("password file holds a NUL byte")
	}

	return password, nil
}

// randomPassword returns a random hex password. The caller zeroes it.
func randomPassword() ([]byte, error) {
	var b [32]byte
	defer clear(b[:])

	if _, err := rand.Read(b[:]); err != nil {
		return nil, errors.Wrap(err, "random password")
	}

	return hex.AppendEncode(nil, b[:]), nil
}

// LoadDefinition returns the definition of the config: from the lock file, or the definition file or URL.
func LoadDefinition(ctx context.Context, conf Config) (cluster.Definition, error) {
	return loadDefinition(ctx, conf)
}

// loadDefinition returns the definition of the lock file if given, else of the definition file or URL.
func loadDefinition(ctx context.Context, conf Config) (cluster.Definition, error) {
	if conf.TestConfig.Def != nil {
		return *conf.TestConfig.Def, nil
	}

	eth1Cl := eth1wrap.NewDefaultEthClientRunner(conf.ExecutionEngineAddr)
	if err := eth1wrap.RunAndWait(ctx, eth1Cl); err != nil {
		return cluster.Definition{}, err
	}

	if conf.LockFile != "" {
		lock, err := cluster.LoadClusterLock(ctx, conf.LockFile, conf.NoVerify, eth1Cl)
		if err != nil {
			return cluster.Definition{}, err
		}

		log.Info(ctx, "Cluster lock loaded, using its definition; its BLS material is not used",
			z.Str("path", conf.LockFile),
			z.Str("lock_hash", fmt.Sprintf("%#x", lock.LockHash)))

		return lock.Definition, nil
	}

	var def cluster.Definition

	if u, err := url.ParseRequestURI(conf.DefFile); err == nil && u.Host != "" {
		def, err = cluster.FetchDefinition(ctx, conf.DefFile)
		if err != nil {
			return cluster.Definition{}, errors.Wrap(err, "fetch definition")
		}
	} else {
		b, err := os.ReadFile(conf.DefFile)
		if err != nil {
			return cluster.Definition{}, errors.Wrap(err, "read definition")
		}

		if err := json.Unmarshal(b, &def); err != nil {
			return cluster.Definition{}, errors.Wrap(err, "unmarshal definition")
		}
	}

	verify := func(name string, err error) error {
		if err == nil {
			return nil
		} else if conf.NoVerify {
			log.Warn(ctx, "Ignoring failed cluster definition verification due to --no-verify flag", err, z.Str("check", name))
			return nil
		}

		return errors.Wrap(err, "verify cluster definition "+name+" (run with --no-verify to bypass at own risk)")
	}

	if err := verify("hashes", def.VerifyHashes()); err != nil {
		return cluster.Definition{}, err
	}

	if err := verify("signatures", def.VerifySignatures(eth1Cl)); err != nil {
		return cluster.Definition{}, err
	}

	if len(def.DefinitionHash) == 0 {
		var err error
		if def, err = def.SetDefinitionHashes(); err != nil {
			return cluster.Definition{}, err
		}
	}

	return def, nil
}

// startMonitoring serves the prometheus metrics on addr, if set, and returns a stop function. A busy address (as of a
// charon node on the same host) only logs a warning.
func startMonitoring(ctx context.Context, addr string, labels map[string]string) func() {
	if addr == "" {
		return func() {}
	}

	registry, err := promauto.NewRegistry(labels)
	if err != nil {
		log.Warn(ctx, "Failed to create metrics registry", err)
		return func() {}
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.InstrumentMetricHandler(registry, promhttp.HandlerFor(registry, promhttp.HandlerOpts{})))

	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: time.Second}

	go func() {
		log.Info(ctx, "Monitoring server started", z.Str("address", addr))

		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn(ctx, "Monitoring server failed, continuing without metrics", err, z.Str("address", addr))
		}
	}()

	return func() { _ = server.Close() }
}

// setupP2P returns a started libp2p tcp node connected to the relays, as the classic DKG does.
func setupP2P(ctx context.Context, key *k1.PrivateKey, conf Config, peers []p2p.Peer, defHash []byte, uuid string) (host.Host, func(), error) {
	var peerIDs []peer.ID
	for _, p := range peers {
		peerIDs = append(peerIDs, p.ID)
	}

	if err := p2p.VerifyP2PKey(peers, key); err != nil {
		return nil, nil, err
	}

	relays, err := p2p.NewRelays(ctx, conf.P2P.Relays, hex.EncodeToString(defHash), uuid)
	if err != nil {
		return nil, nil, err
	}

	connGater, err := p2p.NewConnGater(peerIDs, relays)
	if err != nil {
		return nil, nil, err
	}

	// The ceremony needs post-quantum confidentiality: its host is always hybrid, even under a test config asking for
	// mainline security, and the transport checks each frame stream with p2p.RequireHybrid.
	p2pConf := conf.P2P
	p2pConf.MainlineSecurity = false

	p2pNode, err := p2p.NewNode(ctx, p2pConf, key, connGater, false, p2p.NodeTypeTCP, nil)
	if err != nil {
		return nil, nil, err
	}

	if conf.TestConfig.P2PNodeCallback != nil {
		conf.TestConfig.P2PNodeCallback(p2pNode)
	}

	p2p.RegisterConnectionLogger(ctx, p2pNode, peerIDs)

	for _, relay := range relays {
		go p2p.NewRelayReserver(p2pNode, relay)(ctx)
	}

	go p2p.NewRelayRouter(p2pNode, peerIDs, relays)(ctx)

	gitHash, _ := version.GitCommit()
	noProposerConfigHash := func() []byte { return nil }
	_ = peerinfo.New(p2pNode, peerIDs, version.Version, defHash, gitHash, nil, false, "", noProposerConfigHash)

	return p2pNode, func() { _ = p2pNode.Close() }, nil
}

// fileSHA256 returns the SHA-256 of a file, streamed: a cache is 4,820 bytes a leaf, about 1.5 GB for a 3-year key.
func fileSHA256(path string) ([32]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "open cache", z.Str("path", path))
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [32]byte{}, errors.Wrap(err, "hash cache", z.Str("path", path))
	}

	return [32]byte(h.Sum(nil)), nil
}

// keystoreVRFRoot returns the VRF root in a keystore's clear fields.
func keystoreVRFRoot(keystore string) ([vrfRootSize]byte, error) {
	b, err := os.ReadFile(keystore)
	if err != nil {
		return [vrfRootSize]byte{}, errors.Wrap(err, "read keystore")
	}

	var ks struct {
		VRF *struct {
			Root string `json:"root"`
		} `json:"vrf"`
	}
	if err := json.Unmarshal(b, &ks); err != nil {
		return [vrfRootSize]byte{}, errors.Wrap(err, "parse keystore")
	}

	if ks.VRF == nil {
		return [vrfRootSize]byte{}, errors.New("keystore has no VRF tree")
	}

	root, err := decodeHex(ks.VRF.Root, vrfRootSize, "keystore vrf.root")
	if err != nil {
		return [vrfRootSize]byte{}, err
	}

	return [vrfRootSize]byte(root), nil
}
