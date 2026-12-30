// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package dkg

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/obolnetwork/charon/app"
	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth1wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/obolapi"
	"github.com/obolnetwork/charon/app/peerinfo"
	"github.com/obolnetwork/charon/app/privkeylock"
	"github.com/obolnetwork/charon/app/version"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/cluster/proposerconfig"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/dkg/bcast"
	"github.com/obolnetwork/charon/dkg/pedersen"
	"github.com/obolnetwork/charon/dkg/share"
	"github.com/obolnetwork/charon/dkg/sync"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/deposit"
	"github.com/obolnetwork/charon/eth2util/keymanager"
	"github.com/obolnetwork/charon/eth2util/registration"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/tbls"
	"github.com/obolnetwork/charon/tbls/tblsconv"
)

// proposerConfigCarriedMsgID is the message ID of the carried proposer config agreement before key generation.
const proposerConfigCarriedMsgID = "/charon/dkg/proposer_config_seed"

// proposerConfigCarriedHint is the remedy ending a proposer config mismatch error.
const proposerConfigCarriedHint = "Converge the current proposer config first with charon alpha proposer edit, then retry."

// shutdownSyncTimeout bounds the final shutdown synchronization between peers. All protocol
// steps are complete and artifacts are stored by then, so waiting longer serves no purpose.
const shutdownSyncTimeout = 2 * time.Minute

// syncWaitLogPeriod is the period of logging the peers that have not connected yet.
const syncWaitLogPeriod = time.Minute

type Config struct {
	DefFile       string
	NoVerify      bool
	DataDir       string
	P2P           p2p.Config
	Log           log.Config
	ShutdownDelay time.Duration
	Timeout       time.Duration

	KeymanagerAddr      string
	KeymanagerAuthToken string

	PublishAddr    string
	PublishTimeout time.Duration
	Publish        bool

	ExecutionEngineAddr string

	TestConfig TestConfig

	AppendConfig *AppendConfig

	Zipped   bool
	Nickname string

	// LeanXMSS configures the leanXMSS key ceremony of a v2 definition, which charon dkg runs instead of the BLS DKG.
	LeanXMSS LeanXMSSConfig
}

// LeanXMSSConfig configures the leanXMSS key ceremony of a v2 definition.
type LeanXMSSConfig struct {
	// StagingDir is the base of the private directory for the unencrypted shares during each ceremony: RAM-backed
	// (tmpfs) or encrypted storage outside the data dir. Empty uses /dev/shm if present.
	StagingDir string
	// Threads bounds the worker threads of a ceremony, 0 for the available parallelism.
	Threads int
	// BatchesInFlight bounds the MPC batches in flight of a ceremony.
	BatchesInFlight int
	// CeremonyTimeout bounds each validator's key ceremony.
	CeremonyTimeout time.Duration
	// PasswordFile holds the password of every keystore; empty generates a random one per keystore.
	PasswordFile string
	// ReportFile, if set, receives a JSON report of the ceremonies.
	ReportFile string
	// Testnet is the custom test network of the definition, when charon doesn't know it: its genesis, slot duration
	// and Izar fork epoch place the keys' leaves.
	Testnet eth2util.Network
}

// TestConfig defines additional test-only config for DKG.
type TestConfig struct {
	// Def provides the cluster definition explicitly, skips loading from disk.
	Def *cluster.Definition
	// P2PKey provides the p2p privkey explicitly, skips loading from disk.
	P2PKey           *k1.PrivateKey
	SyncCallback     func(connected int, id peer.ID)
	StoreKeysFunc    func(secrets []tbls.PrivateKey, dir string) error
	P2PNodeCallback  func(host.Host)
	ShutdownCallback func()
	SyncOpts         []func(*sync.Client)
}

// HasTestConfig returns true if any of the test config fields are set.
func (c Config) HasTestConfig() bool {
	return c.TestConfig.StoreKeysFunc != nil || c.TestConfig.SyncCallback != nil || c.TestConfig.Def != nil || c.TestConfig.P2PNodeCallback != nil
}

// AppendConfig is used to merge outcome of two DKG ceremonies.
type AppendConfig struct {
	// The cluster lock of the existing cluster.
	ClusterLock *cluster.Lock
	// The private key shares of the existing cluster.
	SecretShares []tbls.PrivateKey
	// The number of validators to add to the existing cluster.
	AddValidators int
	// Unverified is true when source validator keys are not available.
	Unverified bool
	// ValidatorAddresses length must match AddValidators.
	ValidatorAddresses []cluster.ValidatorAddresses
	// DepositData is the deposit data from the existing cluster.
	DepositData [][]eth2p0.DepositData
	// ProposerConfigFile is the existing cluster's proposer config file, its config is carried over.
	ProposerConfigFile string
	// OverridesFile is the builder registration overrides file feeding the initial proposer config when ProposerConfigFile is absent.
	OverridesFile string
}

// Run executes a dkg ceremony and writes secret share keystore and cluster lock files as output to disk.
//
//nolint:maintidx // Refactor into smaller steps.
func Run(ctx context.Context, conf Config) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	ctx = log.WithTopic(ctx, "dkg")

	// Setup private key locking and starting async
	lockSvc, err := privkeylock.New(p2p.KeyPath(conf.DataDir), path.Join(conf.DataDir, clusterLockFile), "charon dkg")
	if err != nil {
		return err
	}
	defer lockSvc.Close() // safe to defer Close here, because lockSvc.Run() will be called eventually

	go func() {
		if err := lockSvc.Run(); err != nil {
			log.Error(ctx, "Failed to update the private key lock file, another process may be using the file or file permissions may be incorrect.", err)
		}
	}()

	version.LogInfo(ctx, "Charon DKG starting")

	eth1Cl := eth1wrap.NewDefaultEthClientRunner(conf.ExecutionEngineAddr)
	if err := eth1wrap.RunAndWait(ctx, eth1Cl); err != nil {
		return err
	}

	var (
		def                  cluster.Definition
		totalValidators      int
		newValidators        int
		newWithdrawalAddrs   []string
		newFeeRecipientAddrs []string
	)

	if conf.AppendConfig != nil {
		def = conf.AppendConfig.ClusterLock.Definition
		newValidators = conf.AppendConfig.AddValidators
		totalValidators = def.NumValidators + newValidators

		for _, addr := range conf.AppendConfig.ValidatorAddresses {
			newWithdrawalAddrs = append(newWithdrawalAddrs, addr.WithdrawalAddress)
			newFeeRecipientAddrs = append(newFeeRecipientAddrs, addr.FeeRecipientAddress)
		}
	} else {
		if def, err = loadDefinition(ctx, conf, eth1Cl); err != nil {
			return err
		}

		totalValidators = def.NumValidators
		newValidators = def.NumValidators
		newWithdrawalAddrs = def.WithdrawalAddresses()
		newFeeRecipientAddrs = def.FeeRecipientAddresses()
	}

	// This DKG only supports a few specific config versions.
	if def.Version != "v1.6.0" && def.Version != "v1.7.0" && def.Version != "v1.8.0" && def.Version != "v1.9.0" && def.Version != "v1.10.0" && def.Version != "v1.11.0" && def.Version != "v1.12.0" {
		return errors.New("only v1.6.0 and newer cluster definition versions supported")
	}

	// Only a new cluster's threshold is checked: an existing one keeps the threshold it was created with.
	if conf.AppendConfig == nil {
		if err := checkThreshold(ctx, def.Threshold, len(def.Operators)); err != nil {
			return err
		}
	}

	if err := validateKeymanagerFlags(ctx, conf.KeymanagerAddr, conf.KeymanagerAuthToken); err != nil {
		return err
	}

	// Check if keymanager address is reachable.
	if conf.KeymanagerAddr != "" {
		cl := keymanager.New(conf.KeymanagerAddr, conf.KeymanagerAuthToken)
		if err = cl.VerifyConnection(ctx); err != nil {
			return errors.Wrap(err, "verify keymanager address")
		}
	}

	if !conf.HasTestConfig() {
		if err = checkClearDataDir(ctx, conf.DataDir); err != nil {
			return err
		}
	}

	if err = checkWrites(conf.DataDir); err != nil {
		return err
	}

	network, err := eth2util.ForkVersionToNetwork(def.ForkVersion)
	if err != nil {
		return err
	}

	if network == eth2util.Mainnet.Name && conf.HasTestConfig() {
		return errors.New("test flags not supported on mainnet")
	}

	peers, err := def.Peers()
	if err != nil {
		return err
	}

	defHash := fmt.Sprintf("%#x", def.DefinitionHash)

	key := conf.TestConfig.P2PKey
	if key == nil {
		var err error

		key, err = p2p.LoadPrivKey(conf.DataDir)
		if err != nil {
			return err
		}
	}

	pID, err := p2p.PeerIDFromKey(key.PubKey())
	if err != nil {
		return err
	}

	nodeIdx, err := def.NodeIdx(pID)
	if err != nil {
		return errors.Wrap(err, "private key not matching definition file")
	}

	// The new validators' fee recipients go into the signed proposer config after key generation.
	for i, addr := range newFeeRecipientAddrs {
		_, err := eth2util.ValidateChecksumAddress(addr)
		if err != nil {
			return errors.Wrap(err, "invalid fee recipient address", z.Int("validator", i), z.Str("address", addr))
		}
	}

	// The proposer config signed after key generation and the lock describing a mismatch of it.
	var (
		localProposerConfig proposerconfig.Config
		proposerConfigLock  = cluster.Lock{Definition: def}
	)

	if conf.AppendConfig != nil {
		proposerConfigLock = *conf.AppendConfig.ClusterLock

		localProposerConfig, err = loadCarriedProposerConfig(ctx, proposerConfigLock, nodeIdx, conf.AppendConfig.ProposerConfigFile, conf.AppendConfig.OverridesFile)
		if err != nil {
			return err
		}
	} else {
		// A new cluster's gas limit and builders come from the definition, equal on all operators.
		err = proposerconfig.ValidateBuilderURLs("definition builders", def.BuilderURLs)
		if err != nil {
			return err
		}

		seed := proposerconfig.DefinitionSeed(def)
		localProposerConfig.DefaultConfig = proposerconfig.Settings{
			GasLimit: strconv.FormatUint(seed.GasLimit, 10),
			Builder:  seed.Builder(),
		}
	}

	log.Info(ctx, "Starting local P2P networking peer")

	logPeerSummary(ctx, pID, peers, def.Operators)

	p2pNode, shutdown, err := setupP2P(ctx, key, conf, peers, def.DefinitionHash, def.UUID)
	if err != nil {
		return err
	}
	defer shutdown()

	peerIDs, err := def.PeerIDs()
	if err != nil {
		return errors.Wrap(err, "get peer IDs")
	}

	peerMap := make(map[peer.ID]cluster.NodeIdx)

	for _, p := range peers {
		idx, err := def.NodeIdx(p.ID)
		if err != nil {
			return err
		}

		peerMap[p.ID] = idx
	}

	ex, err := newExchanger(p2pNode, nodeIdx.PeerIdx, peerIDs, peerMap, []sigType{
		sigLock,
		sigDepositData,
		sigValidatorRegistration,
	}, conf.Timeout)
	if err != nil {
		return err
	}

	// Register libp2p handlers
	caster := bcast.New(p2pNode, peerIDs, key, def.DefinitionHash)

	// register bcast callbacks for frostp2p
	tp, err := newFrostP2P(p2pNode, peerMap, caster, def.Threshold, newValidators)
	if err != nil {
		return errors.Wrap(err, "frost error")
	}

	// register bcast callbacks: node signatures and public shares
	nodeSigCaster := newNodeSigBcast(peers, nodeIdx, caster, nodeSigMsgID)
	proposerConfigSigCaster := newNodeSigBcast(peers, nodeIdx, caster, proposerConfigSigMsgID)
	proposerConfigAgreement := newConfigAgreement(peers, nodeIdx, caster, proposerConfigCarriedMsgID)

	// register pedersen protocol messages
	phaseDuration := conf.Timeout / time.Duration(6) // 10 seconds per phase for default 1 minute DKG timeout
	pedersenConfig := pedersen.NewConfig(p2pNode.ID(), peerMap, def.Threshold, def.DefinitionHash, phaseDuration, nil)
	pedersenBoard := pedersen.NewBoard(ctx, p2pNode, pedersenConfig, caster)

	log.Info(ctx, "Waiting to connect to all peers...")

	// Improve UX of "context cancelled" errors when sync fails.
	ctx = errors.WithCtxErr(ctx, "p2p connection failed, please retry DKG")

	nextStepSyncRaw, stopSync, fatalErr, err := startSyncProtocol(ctx, p2pNode, key, def.DefinitionHash, peerIDs, cancel, conf.TestConfig, conf.Nickname)
	if err != nil {
		log.Error(ctx, "Failed to start sync protocol, please make sure you don't have any other long-running charon or dkg processes running", err)

		return err
	}

	// fatalOr returns the actionable fatal sync failure (e.g. a peer restarting
	// mid-ceremony) instead of the generic error the interrupted operation returned.
	fatalOr := func(err error) error {
		if fatal := fatalErr(); fatal != nil {
			return fatal
		}

		return err
	}

	nextStepSync := func(ctx context.Context) error {
		if err := nextStepSyncRaw(ctx); err != nil {
			return fatalOr(err)
		}

		return nil
	}

	log.Info(ctx, "All peers connected, starting DKG ceremony")

	// A new cluster's proposer config is derived from the definition, a carried one must be agreed on
	// before generating keys.
	agreedProposerConfig := localProposerConfig
	if conf.AppendConfig != nil {
		agreedProposerConfig, err = proposerConfigAgreement.agree(ctx, proposerConfigLock, &localProposerConfig, proposerConfigCarriedHint)
		if err != nil {
			return fatalOr(errors.Wrap(err, "agree proposer config"))
		}
	}

	var shares []share.Share

	switch def.DKGAlgorithm {
	case "default", "frost":
		shares, err = runFrostParallel(ctx, tp, uint32(newValidators), uint32(len(peerMap)), uint32(def.Threshold), uint32(nodeIdx.ShareIdx), defHash)
		if err != nil {
			return fatalOr(err)
		}
	case "pedersen":
		shares, err = pedersen.RunDKG(ctx, pedersenConfig, pedersenBoard, newValidators)
		if err != nil {
			return fatalOr(err)
		}
	default:
		return errors.New("unsupported dkg algorithm")
	}

	// DKG was step 1, advance to step 2
	if err := nextStepSync(ctx); err != nil {
		return err
	}

	var existingShares []share.Share

	// Updating definition object when appending validators.
	if conf.AppendConfig != nil {
		if !conf.AppendConfig.Unverified {
			existingShares, err = getExistingShares(conf.AppendConfig)
			if err != nil {
				return errors.Wrap(err, "get existing shares")
			}
		}

		log.Debug(ctx, "Validator keys summary", z.Int("total", totalValidators), z.Int("added", newValidators))
	}

	// Sign, exchange and aggregate Deposit Data
	depositAmounts := def.DepositAmounts
	if len(depositAmounts) == 0 {
		if cluster.SupportPartialDeposits(def.Version) {
			depositAmounts = deposit.DefaultDepositAmounts(def.Compounding)
		} else {
			depositAmounts = []eth2p0.Gwei{deposit.DefaultDepositAmount}
		}
	} else {
		depositAmounts = deposit.DedupAmounts(depositAmounts)
	}

	if conf.AppendConfig != nil && conf.AppendConfig.DepositData != nil {
		if len(conf.AppendConfig.DepositData) != len(depositAmounts) {
			return errors.New("deposit data length does not match deposit amounts length",
				z.Int("depositData", len(conf.AppendConfig.DepositData)),
				z.Int("depositAmounts", len(depositAmounts)))
		}
	}

	depositDatas, err := signAndAggDepositData(ctx, ex, shares, newWithdrawalAddrs, network, nodeIdx, depositAmounts, def.Compounding)
	if err != nil {
		return err
	}

	// Deposit data was step 2, advance to step 3
	if err := nextStepSync(ctx); err != nil {
		return err
	}

	// Sign, exchange and aggregate builder validator registration signatures.
	valRegs, err := signAndAggValidatorRegistrations(
		ctx,
		ex,
		shares,
		newFeeRecipientAddrs,
		uint64(def.TargetGasLimit),
		nodeIdx,
		def.ForkVersion,
	)
	if err != nil {
		return errors.Wrap(err, "builder validator registrations pre-generation")
	}

	// Pre-regs was step 3, advance to step 4
	if err := nextStepSync(ctx); err != nil {
		return err
	}

	// Sign, exchange and aggregate Lock Hash signatures
	lock, err := signAndAggLockHash(ctx, existingShares, shares, def, nodeIdx, ex, depositDatas, valRegs, conf.AppendConfig)
	if err != nil {
		return err
	}

	// Lock hash aggregate was step 4, advance to step 5
	if err := nextStepSync(ctx); err != nil {
		return err
	}

	// Sign, exchange K1 signatures over Lock Hash
	lock.NodeSignatures, err = nodeSigCaster.exchange(ctx, key, lock.LockHash)
	if err != nil {
		return errors.Wrap(err, "k1 lock hash signature exchange")
	}

	if !cluster.SupportNodeSignatures(lock.Version) {
		lock.NodeSignatures = nil
	}

	// Sign, exchange K1 signatures over the revision 1 proposer config of the lock
	lockProposerConfig, err := newLockProposerConfig(lock, agreedProposerConfig, proposerConfigLock, newFeeRecipientAddrs)
	if err != nil {
		return err
	}

	proposerConfig, err := exchangeProposerConfig(ctx, proposerConfigSigCaster, key, lock, lockProposerConfig)
	if err != nil {
		return err
	}

	// Node signatures was step 5, advance to step 6
	if err := nextStepSync(ctx); err != nil {
		return err
	}

	if !conf.NoVerify && (conf.AppendConfig == nil || !conf.AppendConfig.Unverified) {
		if err := lock.VerifySignatures(eth1Cl); err != nil {
			return errors.Wrap(err, "invalid lock file signatures")
		}

		// Appended locks inherit the contents of the existing lock, so only check fresh ones.
		if conf.AppendConfig == nil {
			if err := lock.VerifyContents(); err != nil {
				return errors.Wrap(err, "invalid lock file contents")
			}
		}
	}

	// Write keystores, deposit data and cluster lock files after exchange of partial signatures in order
	// to prevent partial data writes in case of peer connection lost

	if conf.KeymanagerAddr != "" { // Save to keymanager
		// KeyManager always gets the new keys shares
		if err = writeKeysToKeymanager(ctx, conf.KeymanagerAddr, conf.KeymanagerAuthToken, shares); err != nil {
			return err
		}

		log.Debug(ctx, "Imported keyshares to keymanager", z.Str("keymanager_address", conf.KeymanagerAddr), z.Int("total", len(shares)))
	} else { // Else save to disk
		// Always write all key shares to disk
		allShares := slices.Concat(existingShares, shares)
		if err = writeKeysToDisk(conf, allShares); err != nil {
			return err
		}

		log.Debug(ctx, "Saved keyshares to disk", z.Int("total", len(allShares)))
	}

	// dashboardURL is the Launchpad dashboard url for a given lock file.
	// If empty, either conf.Publish wasn't specified or there was a processing error in publishing
	// the generated lock file.
	var dashboardURL string

	if conf.Publish {
		if dashboardURL, err = writeLockToAPI(ctx, conf.PublishAddr, lock, conf.PublishTimeout); err != nil {
			log.Warn(ctx, "Couldn't publish lock file to Obol API", err)
		} else {
			// After the lock, the Obol API verifies the proposer config against it.
			publishProposerConfig(ctx, conf.PublishAddr, conf.PublishTimeout, proposerConfig)
		}
	}

	if err = writeLock(conf.DataDir, lock); err != nil {
		return err
	}

	log.Debug(ctx, "Saved lock file to disk")

	err = proposerconfig.Write(proposerconfig.FilePath(conf.DataDir), proposerConfig, lock, nodeIdx)
	if err != nil {
		return err
	}

	log.Debug(ctx, "Saved proposer config file to disk")

	if conf.AppendConfig != nil && conf.AppendConfig.DepositData != nil {
		// Merging existing deposit data files with the new ones (append mode).
		depositDatas = deposit.MergeDepositDataSets(depositDatas, conf.AppendConfig.DepositData)

		log.Debug(ctx, "Merged deposit data files", z.Int("amounts", len(depositDatas)), z.Int("validators", len(depositDatas[0])))
	}

	// The loop across partial amounts (shall be unique)
	for _, dd := range depositDatas {
		if err := deposit.WriteDepositDataFile(dd, network, conf.DataDir); err != nil {
			return err
		}

		log.Debug(ctx, "Saved deposit data file(s) to disk")
	}

	// Signature verification and disk key write was step 6, advance to step 7
	if err := nextStepSync(ctx); err != nil {
		return err
	}

	if err = stopSync(ctx); err != nil {
		return errors.Wrap(err, "sync shutdown") // Consider increasing --shutdown-delay if this occurs often.
	}

	if conf.TestConfig.ShutdownCallback != nil {
		conf.TestConfig.ShutdownCallback()
	}

	if conf.Zipped {
		if err = app.BundleOutput(conf.DataDir, "dkg.tar.gz"); err != nil {
			return err
		}
	}

	log.Debug(ctx, "Graceful shutdown delay", z.Int("seconds", int(conf.ShutdownDelay.Seconds())))
	time.Sleep(conf.ShutdownDelay)

	log.Info(ctx, "Successfully completed DKG ceremony 🎉")

	if dashboardURL != "" {
		log.Info(ctx, "You can find your newly-created cluster dashboard here: "+dashboardURL)
	}

	return nil
}

// startSyncProtocol sets up a sync protocol server and clients for each peer and returns a step sync and shutdown functions
// when all peers are connected.
func startSyncProtocol(ctx context.Context, p2pNode host.Host, key *k1.PrivateKey, defHash []byte,
	peerIDs []peer.ID, onFailure func(), testConfig TestConfig, nickname string,
) (stepSyncFunc func(context.Context) error, shutdownFunc func(context.Context) error, fatalFunc func() error, err error) {
	// Sign definition hash with charon-enr-private-key
	// Note: libp2p signing does another hash of the defHash.
	hashSig, err := (*libp2pcrypto.Secp256k1PrivateKey)(key).Sign(defHash)
	if err != nil {
		return nil, nil, nil, errors.Wrap(err, "sign definition hash")
	}

	// DKG compatibility is minor version dependent.
	minorVersion := version.Version.Minor()

	server := sync.NewServer(p2pNode, len(peerIDs)-1, defHash, minorVersion)
	server.Start(ctx)

	var (
		clients         []*sync.Client
		clientPeers     []peer.ID
		shutdownStarted atomic.Bool
		fatal           atomic.Pointer[error]
	)

	// recordFatal stores the first fatal sync failure so callers can return an
	// actionable error instead of a generic "context canceled" one.
	recordFatal := func(err error) {
		fatal.CompareAndSwap(nil, &err)
	}

	fatalFunc = func() error {
		if p := fatal.Load(); p != nil {
			return *p
		}

		return nil
	}

	for _, pID := range peerIDs {
		if p2pNode.ID() == pID {
			continue
		}

		ctx := log.WithCtx(ctx, z.Str("peer", p2p.PeerName(pID)))

		client := sync.NewClient(p2pNode, pID, hashSig, minorVersion, nickname, testConfig.SyncOpts...)
		clients = append(clients, client)
		clientPeers = append(clientPeers, pID)

		go func() {
			err := client.Run(ctx)
			// Only log and fail if this peer errored and shutdown hasn't started.
			// During shutdown, connection errors are expected and should not fail the protocol.
			if err != nil && !errors.Is(err, context.Canceled) && !shutdownStarted.Load() {
				log.Error(ctx, "Failed to sync with peer during DKG. Check network connectivity and peer availability", err)
				recordFatal(errors.Wrap(err, "sync failed with peer", z.Str("peer", p2p.PeerName(pID))))
				onFailure()
			}
		}()
	}

	// Check if all clients are connected, logging those missing every syncWaitLogPeriod.
	lastWaitLog := time.Now()

	for {
		// Return if there is a context error.
		if ctx.Err() != nil {
			if fatal := fatalFunc(); fatal != nil {
				return nil, nil, nil, fatal
			}

			return nil, nil, nil, ctx.Err()
		}

		if err := server.Err(); err != nil {
			return nil, nil, nil, errors.Wrap(err, "sync server error")
		}

		var missing []string

		for i, client := range clients {
			if !client.IsConnected() {
				missing = append(missing, p2p.PeerName(clientPeers[i]))
			}
		}

		connectedCount := len(clients) - len(missing)

		if len(missing) > 0 && time.Since(lastWaitLog) >= syncWaitLogPeriod {
			log.Info(ctx, "Waiting for peers to connect", z.Any("missing", missing))

			lastWaitLog = time.Now()
		}

		if testConfig.SyncCallback != nil {
			testConfig.SyncCallback(connectedCount, p2pNode.ID())
		}

		// Break if all clients are connected
		if len(clients) == connectedCount {
			break
		}

		// Sleep for 250ms to let clients connect with each other.
		// Must be at least two times greater than the sync messages period specified in client.go NewClient().
		time.Sleep(time.Millisecond * 250)
	}

	// Note: We no longer disable reconnect here. Reconnect is disabled in shutdownFunc
	// to allow recovery from transient connection drops during the protocol.

	err = server.AwaitAllConnected(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	// Monitor the sync server for fatal errors (e.g. a peer restarting mid-ceremony)
	// and abort the protocol promptly instead of hanging inside a protocol step.
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if shutdownStarted.Load() {
					return
				}

				if err := server.Err(); err != nil {
					log.Error(ctx, "Aborting DKG ceremony due to peer failure", err)
					recordFatal(err)
					onFailure()

					return
				}
			}
		}
	}()

	var step int

	stepSyncFunc = func(ctx context.Context) error {
		// Start next step ourselves by incrementing our step client side
		step++
		for _, client := range clients {
			client.SetStep(step)
		}

		log.Debug(ctx, "Waiting for peers to start next step", z.Int("step", step))

		if err := server.AwaitAllAtStep(ctx, step); err != nil {
			return errors.Wrap(err, "sync step", z.Int("step", step))
		}

		return nil
	}

	// All peer start on step 0, so advance to step 1.
	if err := stepSyncFunc(ctx); err != nil {
		if fatal := fatalFunc(); fatal != nil {
			return nil, nil, nil, fatal
		}

		return nil, nil, nil, err
	}

	// Shutdown function stops all clients and server
	shutdownFunc = func(ctx context.Context) error {
		// Mark shutdown as started so client errors don't trigger onFailure.
		shutdownStarted.Store(true)

		// All protocol steps have completed and artifacts are stored by now, so bound the
		// shutdown sync: a peer dying at this point must not hang the process forever,
		// especially since failure detection is disabled during shutdown.
		ctx, cancel := context.WithTimeout(ctx, shutdownSyncTimeout)
		defer cancel()

		// Sync all peers to a "shutdown ready" step before sending shutdown messages.
		// This ensures all peers have completed their work before any starts teardown.
		if err := stepSyncFunc(ctx); err != nil {
			return errors.Wrap(err, "sync shutdown ready step")
		}

		// Now disable reconnect - we're about to shut down intentionally.
		for _, client := range clients {
			client.DisableReconnect()
		}

		for _, client := range clients {
			err := client.Shutdown(ctx)
			if err != nil {
				return err
			}
		}

		return server.AwaitAllShutdown(ctx)
	}

	return stepSyncFunc, shutdownFunc, fatalFunc, nil
}

// signAndAggLockHash returns cluster lock file with aggregated signature after signing, exchange and aggregation of partial signatures.
func signAndAggLockHash(ctx context.Context, existingShares, newShares []share.Share, def cluster.Definition,
	nodeIdx cluster.NodeIdx, ex *exchanger, depositDatas [][]eth2p0.DepositData,
	valRegs []core.VersionedSignedValidatorRegistration, appendConfig *AppendConfig,
) (cluster.Lock, error) {
	vals, err := createDistValidators(newShares, depositDatas, valRegs)
	if err != nil {
		return cluster.Lock{}, err
	}

	if appendConfig != nil {
		// Join dist validators
		vals = append(appendConfig.ClusterLock.Validators, vals...)
		def.ValidatorAddresses = append(def.ValidatorAddresses, appendConfig.ValidatorAddresses...)
		def.NumValidators = len(vals)

		// We have to reset creator and operators signatures, as they are not valid anymore
		if !appendConfig.Unverified {
			def.Creator = cluster.Creator{}
			for i := range def.Operators {
				def.Operators[i] = cluster.Operator{
					ENR: def.Operators[i].ENR,
				}
			}
		}

		def, err = def.SetDefinitionHashes()
		if err != nil {
			return cluster.Lock{}, errors.Wrap(err, "set definition hashes")
		}
	}

	if !cluster.SupportPregenRegistrations(def.Version) {
		for i := range vals {
			vals[i].BuilderRegistration = cluster.BuilderRegistration{}
		}
	}

	lock := cluster.Lock{
		Definition: def,
		Validators: vals,
	}

	lock, err = lock.SetLockHash()
	if err != nil {
		return cluster.Lock{}, err
	}

	if appendConfig == nil || !appendConfig.Unverified {
		allShares := slices.Concat(existingShares, newShares)

		lockHashSig, err := signLockHash(nodeIdx.ShareIdx, allShares, lock.LockHash)
		if err != nil {
			return cluster.Lock{}, err
		}

		peerSigs, err := ex.exchange(ctx, sigLock, lockHashSig)
		if err != nil {
			return cluster.Lock{}, err
		}

		pubkeyToShares := make(map[core.PubKey]share.Share)

		for _, sh := range allShares {
			pk, err := core.PubKeyFromBytes(sh.PubKey[:])
			if err != nil {
				return cluster.Lock{}, err
			}

			pubkeyToShares[pk] = sh
		}

		aggSigLockHash, aggPkLockHash, err := aggLockHashSig(peerSigs, pubkeyToShares, lock.LockHash)
		if err != nil {
			return cluster.Lock{}, err
		}

		err = tbls.VerifyAggregate(aggPkLockHash, aggSigLockHash, lock.LockHash)
		if err != nil {
			return cluster.Lock{}, errors.Wrap(err, "verify multisignature")
		}

		lock.SignatureAggregate = aggSigLockHash[:]
	} else {
		log.Info(ctx, "The new cluster-lock file will not be signed due to --unverified flag")
	}

	return lock, nil
}

// signAndAggDepositData returns the deposit datas for each DV after signing, exchange and aggregation of partial signatures.
func signAndAggDepositData(ctx context.Context, ex *exchanger, shares []share.Share,
	withdrawalAddresses []string, network string, nodeIdx cluster.NodeIdx,
	depositAmounts []eth2p0.Gwei, compounding bool,
) ([][]eth2p0.DepositData, error) {
	var depositDataForAmounts [][]eth2p0.DepositData

	for i, amount := range depositAmounts {
		parSig, despositMsgs, err := signDepositMsgs(shares, nodeIdx.ShareIdx, withdrawalAddresses, network, amount, compounding)
		if err != nil {
			return nil, err
		}

		peerSigs, err := ex.exchange(ctx, sigType(int(sigDepositData)+i), parSig)
		if err != nil {
			return nil, err
		}

		dd, err := aggDepositData(peerSigs, shares, despositMsgs, network)
		if err != nil {
			return nil, err
		}

		depositDataForAmounts = append(depositDataForAmounts, dd)
	}

	return depositDataForAmounts, nil
}

// signAndAggValidatorRegistrations returns the pre-generated validator registrations objects after signing, exchange and aggregation of partial signatures.
func signAndAggValidatorRegistrations(
	ctx context.Context,
	ex *exchanger,
	shares []share.Share,
	feeRecipients []string,
	targetGasLimit uint64,
	nodeIdx cluster.NodeIdx,
	forkVersion []byte,
) ([]core.VersionedSignedValidatorRegistration, error) {
	if targetGasLimit == 0 {
		log.Warn(ctx, "", errors.New("custom target gas limit not supported, setting to default", z.Uint("default_gas_limit", registration.DefaultGasLimit)))
		targetGasLimit = registration.DefaultGasLimit
	}

	parSig, valRegs, err := signValidatorRegistrations(shares, nodeIdx.ShareIdx, feeRecipients, targetGasLimit, forkVersion)
	if err != nil {
		return nil, err
	}

	peerSigs, err := ex.exchange(ctx, sigValidatorRegistration, parSig)
	if err != nil {
		return nil, err
	}

	return aggValidatorRegistrations(peerSigs, shares, valRegs, forkVersion)
}

// aggLockHashSig returns the aggregated multi signature of the lock hash
// signed by all the private key shares of all the distributed validators.
func aggLockHashSig(data map[core.PubKey][]core.ParSignedData, shares map[core.PubKey]share.Share, hash []byte) (tbls.Signature, []tbls.PublicKey, error) {
	var (
		sigs    []tbls.Signature
		pubkeys []tbls.PublicKey
	)

	for pk, psigs := range data {
		for _, s := range psigs {
			sig, err := tblsconv.SignatureFromBytes(s.Signature())
			if err != nil {
				return tbls.Signature{}, nil, errors.Wrap(err, "signature from bytes")
			}

			sh, ok := shares[pk]
			if !ok {
				// peerIdx is 0-indexed while shareIdx is 1-indexed
				return tbls.Signature{}, nil, errors.New("invalid pubkey in lock hash partial signature from peer",
					z.Int("peerIdx", s.ShareIdx-1), z.Str("pubkey", pk.String()))
			}

			pubshare, ok := sh.PublicShares[s.ShareIdx]
			if !ok {
				return tbls.Signature{}, nil, errors.New("invalid pubshare")
			}

			err = tbls.Verify(pubshare, hash, sig)
			if err != nil {
				return tbls.Signature{}, nil, errors.Wrap(err, "invalid lock hash partial signature from peer",
					z.Int("peerIdx", s.ShareIdx-1), z.Str("pubkey", pk.String()))
			}

			sigs = append(sigs, sig)
			pubkeys = append(pubkeys, pubshare)
		}
	}

	// Full BLS Signature Aggregation
	aggSig, err := tbls.Aggregate(sigs)
	if err != nil {
		return tbls.Signature{}, nil, errors.Wrap(err, "bls aggregate Signatures")
	}

	return aggSig, pubkeys, nil
}

// signLockHash returns a partially signed dataset containing signatures of the lock hash.
func signLockHash(shareIdx int, shares []share.Share, hash []byte) (core.ParSignedDataSet, error) {
	set := make(core.ParSignedDataSet)

	for _, share := range shares {
		pk, err := core.PubKeyFromBytes(share.PubKey[:])
		if err != nil {
			return nil, err
		}

		sig, err := tbls.Sign(share.SecretShare, hash)
		if err != nil {
			return nil, err
		}

		set[pk] = core.NewPartialSignature(tblsconv.SigToCore(sig), shareIdx)
	}

	return set, nil
}

// signDepositMsgs returns a partially signed dataset containing signatures of the deposit message signing root.
func signDepositMsgs(shares []share.Share, shareIdx int, withdrawalAddresses []string, network string, amount eth2p0.Gwei, compounding bool) (core.ParSignedDataSet, map[core.PubKey]eth2p0.DepositMessage, error) {
	msgs := make(map[core.PubKey]eth2p0.DepositMessage)
	set := make(core.ParSignedDataSet)

	for i, share := range shares {
		withdrawalHex, err := eth2util.ChecksumAddress(withdrawalAddresses[i])
		if err != nil {
			return nil, nil, err
		}

		pubkey, err := tblsconv.PubkeyToETH2(share.PubKey)
		if err != nil {
			return nil, nil, err
		}

		pk, err := core.PubKeyFromBytes(share.PubKey[:])
		if err != nil {
			return nil, nil, err
		}

		msg, err := deposit.NewMessage(pubkey, withdrawalHex, amount, compounding)
		if err != nil {
			return nil, nil, err
		}

		sigRoot, err := deposit.GetMessageSigningRoot(msg, network)
		if err != nil {
			return nil, nil, err
		}

		sig, err := tbls.Sign(share.SecretShare, sigRoot[:])
		if err != nil {
			return nil, nil, err
		}

		set[pk] = core.NewPartialSignature(tblsconv.SigToCore(sig), shareIdx)
		msgs[pk] = eth2p0.DepositMessage{
			PublicKey:             msg.PublicKey,
			WithdrawalCredentials: msg.WithdrawalCredentials,
			Amount:                msg.Amount,
		}
	}

	return set, msgs, nil
}

// signValidatorRegistrations returns a partially signed dataset containing signatures of the validator registrations signing root.
func signValidatorRegistrations(shares []share.Share, shareIdx int, feeRecipients []string, gasLimit uint64, forkVersion []byte) (core.ParSignedDataSet, map[core.PubKey]core.VersionedSignedValidatorRegistration, error) {
	msgs := make(map[core.PubKey]core.VersionedSignedValidatorRegistration)
	set := make(core.ParSignedDataSet)

	for idx, share := range shares {
		pubkey, err := tblsconv.PubkeyToETH2(share.PubKey)
		if err != nil {
			return nil, nil, err
		}

		timestamp, err := eth2util.ForkVersionToGenesisTime(forkVersion)
		if err != nil {
			return nil, nil, err
		}

		regMsg, err := registration.NewMessage(pubkey, feeRecipients[idx], gasLimit, timestamp)
		if err != nil {
			return nil, nil, err
		}

		sigRoot, err := registration.GetMessageSigningRoot(regMsg, eth2p0.Version(forkVersion))
		if err != nil {
			return nil, nil, err
		}

		sig, err := tbls.Sign(share.SecretShare, sigRoot[:])
		if err != nil {
			return nil, nil, err
		}

		signedReg, err := core.NewVersionedSignedValidatorRegistration(&eth2api.VersionedSignedValidatorRegistration{
			Version: eth2spec.BuilderVersionV1,
			V1: &eth2v1.SignedValidatorRegistration{
				Message:   regMsg,
				Signature: tblsconv.SigToETH2(sig),
			},
		})
		if err != nil {
			return nil, nil, err
		}

		corePubkey := core.PubKeyFrom48Bytes(pubkey)

		set[corePubkey] = core.NewPartialSignature(tblsconv.SigToCore(sig), shareIdx)
		msgs[corePubkey] = signedReg
	}

	return set, msgs, nil
}

// aggDepositData returns the threshold aggregated deposit datas per DV.
func aggDepositData(data map[core.PubKey][]core.ParSignedData, shares []share.Share,
	msgs map[core.PubKey]eth2p0.DepositMessage, network string,
) ([]eth2p0.DepositData, error) {
	pubkeyToPubShares := make(map[core.PubKey]map[int]tbls.PublicKey)

	for _, sh := range shares {
		pk, err := core.PubKeyFromBytes(sh.PubKey[:])
		if err != nil {
			return nil, err
		}

		pubkeyToPubShares[pk] = sh.PublicShares
	}

	var resp []eth2p0.DepositData

	for pk, psigsData := range data {
		msg, ok := msgs[pk]
		if !ok {
			return nil, errors.New("deposit message not found")
		}

		sigRoot, err := deposit.GetMessageSigningRoot(msg, network)
		if err != nil {
			return nil, err
		}

		psigs := make(map[int]tbls.Signature)

		for _, s := range psigsData {
			sig, err := tblsconv.SignatureFromBytes(s.Signature())
			if err != nil {
				return nil, errors.Wrap(err, "signature from core")
			}

			pubshares, ok := pubkeyToPubShares[pk]
			if !ok {
				return nil, errors.New("invalid pubkey in deposit data partial signature from peer",
					z.Int("peerIdx", s.ShareIdx-1), // peerIdx is 0-indexed while shareIdx is 1-indexed
					z.Str("pubkey", pk.String()))
			}

			pubshare, ok := pubshares[s.ShareIdx]
			if !ok {
				return nil, errors.New("invalid pubshare")
			}

			err = tbls.Verify(pubshare, sigRoot[:], sig)
			if err != nil {
				return nil, errors.New("invalid deposit data partial signature from peer",
					z.Int("peerIdx", s.ShareIdx-1), z.Str("pubkey", pk.String()))
			}

			psigs[s.ShareIdx] = sig
		}

		// Aggregate signatures per DV
		asig, err := tbls.ThresholdAggregate(psigs)
		if err != nil {
			return nil, err
		}

		pubkey, err := tblsconv.PubkeyFromCore(pk)
		if err != nil {
			return nil, err
		}

		err = tbls.Verify(pubkey, sigRoot[:], asig)
		if err != nil {
			return nil, errors.Wrap(err, "invalid deposit data aggregated signature")
		}

		resp = append(resp, eth2p0.DepositData{
			PublicKey:             msg.PublicKey,
			WithdrawalCredentials: msg.WithdrawalCredentials,
			Amount:                msg.Amount,
			Signature:             tblsconv.SigToETH2(asig),
		})
	}

	return resp, nil
}

// aggValidatorRegistrations returns the threshold aggregated validator registrations per DV.
func aggValidatorRegistrations(
	data map[core.PubKey][]core.ParSignedData,
	shares []share.Share,
	msgs map[core.PubKey]core.VersionedSignedValidatorRegistration,
	forkVersion []byte,
) ([]core.VersionedSignedValidatorRegistration, error) {
	pubkeyToPubShares := make(map[core.PubKey]map[int]tbls.PublicKey)

	for _, sh := range shares {
		pk, err := core.PubKeyFromBytes(sh.PubKey[:])
		if err != nil {
			return nil, err
		}

		pubkeyToPubShares[pk] = sh.PublicShares
	}

	var resp []core.VersionedSignedValidatorRegistration

	for pk, psigsData := range data {
		msg, ok := msgs[pk]
		if !ok {
			return nil, errors.New("validator registration not found")
		}

		sigRoot, err := registration.GetMessageSigningRoot(msg.V1.Message, eth2p0.Version(forkVersion))
		if err != nil {
			return nil, err
		}

		psigs := make(map[int]tbls.Signature)

		for _, s := range psigsData {
			sig, err := tblsconv.SignatureFromBytes(s.Signature())
			if err != nil {
				return nil, errors.Wrap(err, "signature from core")
			}

			pubshares, ok := pubkeyToPubShares[pk]
			if !ok {
				return nil, errors.New("invalid pubkey in validator registrations partial signature from peer",
					z.Int("peerIdx", s.ShareIdx-1), // peerIdx is 0-indexed while shareIdx is 1-indexed
					z.Str("pubkey", pk.String()))
			}

			pubshare, ok := pubshares[s.ShareIdx]
			if !ok {
				return nil, errors.New("invalid pubshare")
			}

			err = tbls.Verify(pubshare, sigRoot[:], sig)
			if err != nil {
				return nil, errors.New("invalid validator registration partial signature from peer",
					z.Int("peerIdx", s.ShareIdx-1), z.Str("pubkey", pk.String()))
			}

			psigs[s.ShareIdx] = sig
		}

		// Aggregate signatures per DV
		asig, err := tbls.ThresholdAggregate(psigs)
		if err != nil {
			return nil, err
		}

		pubkey, err := tblsconv.PubkeyFromCore(pk)
		if err != nil {
			return nil, err
		}

		err = tbls.Verify(pubkey, sigRoot[:], asig)
		if err != nil {
			return nil, errors.Wrap(err, "invalid validator registration aggregated signature")
		}

		signedReg, err := setRegistrationSignature(msg, asig[:])
		if err != nil {
			return nil, errors.Wrap(err, "set signature")
		}

		resp = append(resp, signedReg)
	}

	return resp, nil
}

// createDistValidators returns a slice of distributed validators from the provided
// shares and deposit datas.
func createDistValidators(shares []share.Share, depositDatas [][]eth2p0.DepositData, valRegs []core.VersionedSignedValidatorRegistration) ([]cluster.DistValidator, error) {
	depositDatasMap := make(map[tbls.PublicKey][]eth2p0.DepositData)

	for amountIndex := range depositDatas {
		for ddIndex := range depositDatas[amountIndex] {
			dd := depositDatas[amountIndex][ddIndex]
			pk := tbls.PublicKey(dd.PublicKey)
			depositDatasMap[pk] = append(depositDatasMap[pk], dd)
		}
	}

	var dvs []cluster.DistValidator

	for _, s := range shares {
		msg := share.MsgFromShare(s)
		regIdx := -1

		for i, reg := range valRegs {
			pubkey, err := reg.PubKey()
			if err != nil {
				return nil, err
			}

			if !bytes.Equal(msg.PubKey, pubkey[:]) {
				continue
			}

			regIdx = i

			break
		}

		if regIdx == -1 {
			return nil, errors.New("validator registration not found")
		}

		reg, err := builderRegistrationFromETH2(valRegs[regIdx])
		if err != nil {
			return nil, err
		}

		var partialDepositData []cluster.DepositData

		depositDatasList, ok := depositDatasMap[tbls.PublicKey(msg.PubKey)]
		if !ok {
			return nil, errors.New("deposit data not found for pubkey", z.Str("pubkey", hex.EncodeToString(msg.PubKey)))
		}

		for _, dd := range depositDatasList {
			newDepositData := cluster.DepositData{
				PubKey:                dd.PublicKey[:],
				WithdrawalCredentials: dd.WithdrawalCredentials,
				Amount:                int(dd.Amount),
				Signature:             dd.Signature[:],
			}
			partialDepositData = append(partialDepositData, newDepositData)
		}

		dvs = append(dvs, cluster.DistValidator{
			PubKey:              msg.PubKey,
			PubShares:           msg.PubShares,
			PartialDepositData:  partialDepositData,
			BuilderRegistration: reg,
		})
	}

	return dvs, nil
}

// writeLockToAPI posts the lock file to obol-api and returns the Launchpad dashboard URL.
func writeLockToAPI(ctx context.Context, publishAddr string, lock cluster.Lock, timeout time.Duration) (string, error) {
	cl, err := obolapi.New(publishAddr, obolapi.WithTimeout(timeout))
	if err != nil {
		return "", err
	}

	if err := cl.PublishLock(ctx, lock); err != nil {
		return "", err
	}

	log.Debug(ctx, "Published lock file to api")

	return cl.LaunchpadURLForLock(lock), nil
}

// publishProposerConfig posts the signed proposer config revision to the Obol API, best effort as for the
// lock: a failure is logged. It returns true if it was published.
func publishProposerConfig(ctx context.Context, publishAddr string, timeout time.Duration, doc proposerconfig.Document) {
	cl, err := obolapi.New(publishAddr, obolapi.WithTimeout(timeout))
	if err == nil {
		err = cl.PublishProposerConfig(ctx, doc)
	}

	if err != nil {
		log.Warn(ctx, "Couldn't publish proposer config to Obol API", err, z.U64("revision", doc.Revision))
		return
	}

	log.Info(ctx, "Published proposer config to Obol API", z.U64("revision", doc.Revision))
}

// checkThreshold returns an error if the threshold is out of bounds and
// logs a warning if it differs from the recommended value for the number of operators.
func checkThreshold(ctx context.Context, threshold, numOperators int) error {
	err := cluster.ValidateThreshold(threshold, numOperators)
	if err != nil {
		return err
	}

	if safe := cluster.Threshold(numOperators); threshold != safe {
		log.Warn(ctx, "Cluster definition threshold differs from recommended value, this will affect cluster safety",
			nil, z.Int("threshold", threshold), z.Int("safe_threshold", safe))
	}

	return nil
}

// validateKeymanagerFlags returns an error if one keymanager flag is present but the other is not.
func validateKeymanagerFlags(ctx context.Context, addr, authToken string) error {
	if addr != "" && authToken == "" {
		return errors.New("--keymanager-address provided but --keymanager-auth-token not set, fix configuration flags")
	}

	if addr == "" && authToken != "" {
		return errors.New("--keymanager-auth-token provided but --keymanager-address not set, fix configuration flags")
	}

	keymanagerURL, err := url.Parse(addr)
	if err != nil {
		return errors.Wrap(err, "parse keymanager address", z.Str("addr", addr))
	}

	if keymanagerURL.Scheme == "http" {
		log.Warn(ctx, "Keymanager URL does not use https protocol", nil, z.Str("addr", addr))
	}

	return nil
}

// logPeerSummary logs peer summary with peer names and their ethereum addresses.
func logPeerSummary(ctx context.Context, currentPeer peer.ID, peers []p2p.Peer, operators []cluster.Operator) {
	for i, p := range peers {
		opts := []z.Field{z.Str("peer", p.Name), z.Int("index", p.Index)}
		if operators != nil && i < len(operators) && operators[i].Address != "" {
			opts = append(opts, z.Str("address", operators[i].Address))
		}

		if p.ID == currentPeer {
			opts = append(opts, z.Str("you", "⭐️"))
		}

		log.Info(ctx, "Peer summary", opts...)
	}
}

func builderRegistrationFromETH2(reg core.VersionedSignedValidatorRegistration) (cluster.BuilderRegistration, error) {
	feeRecipient, err := reg.FeeRecipient()
	if err != nil {
		return cluster.BuilderRegistration{}, errors.Wrap(err, "get fee recipient")
	}

	gasLimit, err := reg.GasLimit()
	if err != nil {
		return cluster.BuilderRegistration{}, errors.Wrap(err, "get gasLimit")
	}

	timestamp, err := reg.Timestamp()
	if err != nil {
		return cluster.BuilderRegistration{}, errors.Wrap(err, "get timestamp")
	}

	pubKey, err := reg.PubKey()
	if err != nil {
		return cluster.BuilderRegistration{}, errors.Wrap(err, "get pubKey")
	}

	return cluster.BuilderRegistration{
		Message: cluster.Registration{
			FeeRecipient: feeRecipient[:],
			GasLimit:     int(gasLimit),
			Timestamp:    timestamp,
			PubKey:       pubKey[:],
		},
		Signature: reg.Signature(),
	}, nil
}

func setRegistrationSignature(reg core.VersionedSignedValidatorRegistration, sig core.Signature) (core.VersionedSignedValidatorRegistration, error) {
	switch reg.Version {
	case eth2spec.BuilderVersionV1:
		reg.V1.Signature = sig.ToETH2()
	default:
		return core.VersionedSignedValidatorRegistration{}, errors.New("unknown type")
	}

	return reg, nil
}

// setupP2P returns a started libp2p tcp node and a shutdown function.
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

	p2pNode, err := p2p.NewNode(ctx, conf.P2P, key, connGater, false, p2p.NodeTypeTCP, nil)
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

	// Register peerinfo server handler for identification to relays (but do not run peerinfo client).
	gitHash, _ := version.GitCommit()

	// Ceremony hosts have no proposer config to report: an empty hash means nothing to compare.
	noProposerConfigHash := func() []byte { return nil }

	_ = peerinfo.New(p2pNode, peerIDs, version.Version, defHash, gitHash, nil, false, "", noProposerConfigHash)

	return p2pNode, func() {
		_ = p2pNode.Close()
	}, nil
}

func getExistingShares(conf *AppendConfig) ([]share.Share, error) {
	if conf == nil {
		return nil, nil
	}

	var shares []share.Share

	for i, secretShare := range conf.SecretShares {
		dvPubKey, err := conf.ClusterLock.Validators[i].PublicKey()
		if err != nil {
			return nil, errors.Wrap(err, "decode distributed validator public key")
		}

		publicShares := make(map[int]tbls.PublicKey)

		for idx, ps := range conf.ClusterLock.Validators[i].PubShares {
			var tblsPublicKey tbls.PublicKey
			copy(tblsPublicKey[:], ps)
			publicShares[idx+1] = tblsPublicKey
		}

		shares = append(shares, share.Share{
			PubKey:       dvPubKey,
			SecretShare:  secretShare,
			PublicShares: publicShares,
		})
	}

	return shares, nil
}
