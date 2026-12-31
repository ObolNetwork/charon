// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/version"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// blockLatest is the block tag of the EL reads.
const blockLatest = "latest"

const (
	// rpcTxData is the calldata field of a JSON-RPC transaction object.
	rpcTxData = "data"
	// msgNoExecutionEndpoint is the measurement of a skipped execution layer check.
	msgNoExecutionEndpoint = "no --execution-endpoint"
)

// The kinds of request that charon alpha test registration checks.
const (
	regKindRegistration  = "registration"
	regKindConsolidation = "consolidation"
	// regKindDeposit is the EIP-8394 deposit proof of possession of a new validator at leaf 1 (charon create deposit),
	// as ethereum/EIPs#12968 revises it and consensus-specs #6117 puts it in Izar.
	regKindDeposit = "deposit"
)

type testRegistrationConfig struct {
	testConfig

	Request string

	// Key inputs.
	BLSPubkey    string
	TargetPubkey string
	XMSSPubkey   string
	VRFRoot      string
	Keystores    []string
	PasswordFile string
	CacheFile    string
	LockFile     string
	PQLockFile   string
	// Dealer expects the PQ lock's keys to be a trusted dealer's.
	Dealer        bool
	Testnet       eth2util.Network
	ValidatorIdxs []int
	// ValidatorIdx is the validator of one request, from ValidatorIdxs.
	ValidatorIdx int
	SignPoP      bool
	// ProvisionRecords lets --sign-pop create fresh leaf records for a share without any.
	ProvisionRecords bool
	RecordsDir       string
	Signature        string
	CheckFile        string
	SweepETH         uint64
	AmountETH        uint64
	CredsPrefix      string
	WithdrawalHex    string
	Format           string

	// Chain.
	Network string
	ChainID uint64

	// Endpoints and contracts.
	ExecutionEndpoint    string
	BeaconEndpoint       string
	RegistrationContract string
	DepositContract      string
	Verifier             string

	WriteDir string
	// JSON prints one cliResult object to stdout instead of the table.
	JSON bool

	// Groups are the groups to run: registration (the requests) and keygen (the key ceremony speed).
	Groups []string

	// Keygen: the cluster (--operators, else --definition-file, else --lock-file), the ceremony work and the internet
	// tests, and the key that the key time is for.
	Operators                  int
	DefinitionFile             string
	Duration                   time.Duration
	BatchesInFlight            int
	InternetTestServersOnly    []string
	InternetTestServersExclude []string
	LifetimeEpochs             uint64

	// result collects the --json result; nil in tests that call runTestRegistration directly.
	result *cliResult
	// requests are the requests under test, one target each; built by loadRegistrationRequests.
	requests []*regRequest
	// httpClient is used for the EL and CL reads.
	httpClient *http.Client
}

// regKeystore is a tlxmss key share with what opening it takes.
type regKeystore struct {
	Path      string
	Password  []byte
	Cache     string
	Records   string
	Index     int
	Threshold int
	Pin       pqdv.Pin
}

// regRequest is one request under test.
type regRequest struct {
	Kind  string
	Label string

	BLSPubkey    [pqreg.BLSPubkeySize]byte
	TargetPubkey [pqreg.BLSPubkeySize]byte
	XMSSPubkey   [pqreg.XMSSPubkeySize]byte
	VRFRoot      [pqreg.VRFRootSize]byte
	HasBLS       bool
	HasXMSS      bool
	HasVRF       bool

	SweepThreshold uint64
	Withdrawal     [20]byte
	HasWithdrawal  bool
	Credentials    [pqreg.CredentialsSize]byte

	// AmountGwei is the amount of an Izar deposit.
	AmountGwei uint64
	// ExecutionAddress and MaxEffectiveBalance (gwei) are what an EIP-8394 deposit proof binds.
	ExecutionAddress    [20]byte
	MaxEffectiveBalance uint64

	ChainID     *big.Int
	NetworkName string
	Format      pqreg.Format
	Signature   []byte
	SigSource   string
	Message     [pqreg.MessageSize]byte
	HasMessage  bool
	Calldata    []byte
	FileEntry   *regEntry
	Keystores   []regKeystore
	// LockIdx is the validator's index in the locks; BeaconIdx its index on the beacon chain, known once the beacon
	// node returned the validator.
	LockIdx   string
	BeaconIdx string

	// loadErr is an input error, reported by the first test.
	loadErr error

	// Set by prepareRequest before the checks run.
	beaconVal   beaconValidator
	beaconFound bool
	beaconErr   error
	msgErr      error
	signErr     error
	cdErr       error

	// izarFile is the deposit file entry of an Izar deposit; izar what the beacon node knows of its key.
	izarFile *izarDepositEntry
	izar     izarState

	// Set by the checks.
	verified bool // The signature verified, locally or with the on-chain verifier.
	failed   bool // A check failed: --write leaves the request out.
}

// regEntry is an entry of ethstaker-deposit-cli's pq_registration_data-<timestamp>.json (feat/eip-8483). Charon writes
// charon_version in place of deposit_cli_version.
type regEntry struct {
	Role                  string `json:"role,omitempty"`
	BLSPubkey             string `json:"bls_pubkey,omitempty"`
	TargetPubkey          string `json:"target_pubkey,omitempty"`
	XMSSPubkey            string `json:"xmss_pubkey,omitempty"`
	WithdrawalCredentials string `json:"withdrawal_credentials,omitempty"`
	VRFRoot               string `json:"vrf_root,omitempty"`
	SweepThreshold        *int   `json:"sweep_threshold,omitempty"`
	PQData                string `json:"pq_data,omitempty"`
	Signature             string `json:"signature,omitempty"`
	Calldata              string `json:"calldata"`
	ChainID               uint64 `json:"chain_id"`
	NetworkName           string `json:"network_name"`
	DepositCLIVersion     string `json:"deposit_cli_version,omitempty"`
	CharonVersion         string `json:"charon_version,omitempty"`
}

func newTestRegistrationCmd(runFunc func(context.Context, io.Writer, testRegistrationConfig) (testCategoryResult, error)) *cobra.Command {
	var config testRegistrationConfig

	cmd := &cobra.Command{
		Use:   "registration",
		Short: "Check an experimental post-quantum key registration before it is sent, and time its key ceremony",
		Long: `Two groups of experimental post-quantum tests, chosen with --groups (default registration):

  keygen        How fast this machine makes a leanXMSS key as one operator of the cluster: it runs the key ceremony
                work of one operator against an echo for --duration (CeremonySpeed, needs the pq build tag), then
                measures the internet latency, download and upload speed against Ookla servers and the leaves per
                second each allows. It names the bottleneck and the time of a key of --layout, --role and
                --lifetime-epochs (3 years by default) at its speed (KeyTime). No peer and no key: nothing is created.
  registration  The checks below of the registration requests.

Registration: check the execution layer request that binds a post-quantum (leanXMSS) key to a validator, before anyone sends it:
the EIP-8483 migration registration of an existing validator (ethereum/sys-asm#62, with its proof of possession at
leaf 0), an EIP-8483 consolidation into an already registered validator, or the unsigned Izar deposit of a new
validator (consensus-specs v1.7.3: the key as 0x00×8 ‖ key, the VRF root in the signature field). An Izar deposit binds nothing before it lands, so the checks fail a key that the beacon node already knows,
or has pending, with another execution address (never deposit to a key you didn't fund), and warn while the key's
first deposit is not finalized; send deposits privately, not to the public mempool.
It builds the calldata from the key and the withdrawal address, verifies the signature with tlxmss (pq build tag),
simulates the call on an execution node, reads the beacon node for an existing
registration or validator. It never sends a transaction. With --sign-pop and at
least threshold key shares of one key on this machine it signs the canonical proof of possession at leaf 0, which
updates each share's leaf records.
It checks a batch in one run: every validator of the locks (or --validator-indices), or every entry of
--registration-file. A request with a failed check exits 3; --write leaves it out. An unreachable execution or
beacon node shows as failed checks (exit 3), as does a failed keygen test (an entry of its own); a keygen group on a
charon without the pq build tag exits 1. A failed --publish exits 4. --json, batches and the exit codes cover both
groups, and nothing prompts.

` + exitCodesHelp,
		Example: `  # Build, check and write the unsigned Izar deposits of every validator of a cluster, refusing keys that the beacon
  # node knows with another execution address; send them privately, a small first deposit before the rest.
  charon alpha test registration --request izar-deposit --bls-lock-file .charon/cluster-lock.json \
    --lock-file leanxmss/.charon/cluster-lock.json --amount 1 --deposit-contract 0x... \
    --execution-endpoint http://localhost:8545 --beacon-endpoint http://localhost:5052 --write out --json

  # Time a key ceremony of this machine as one operator of the cluster of the lock, as one JSON object.
  charon alpha test registration --groups keygen --lock-file .charon/cluster-lock.json --json

  # Check the registrations of validators 0 and 2 of a cluster from its locks, and write the checked ones.
  charon alpha test registration --bls-lock-file .charon/cluster-lock.json --lock-file leanxmss/.charon/cluster-lock.json \
    --validator-indices 0,2 --signature ... --write out`,
		Args: cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkRegistrationKeygenFlags(cmd, config); err != nil {
				return err
			}

			return mustOutputToFileOnQuiet(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := log.InitLogger(log.Config{Level: "info", Format: "console", Color: "auto"}); err != nil {
				return err
			}

			res := newCLIResult("charon alpha test registration")
			config.result = res

			w := cmd.OutOrStdout()
			if config.JSON {
				w = io.Discard // The one JSON object is all stdout holds.
			}

			_, err := runFunc(cmd.Context(), w, config)
			if err == nil {
				err = partialErr(res.failedEntries(), len(res.Entries))
			}

			if config.JSON {
				res.finish(err)

				if werr := res.writeJSON(cmd.OutOrStdout()); werr != nil && err == nil {
					err = werr
				}
			}

			return err
		},
	}

	bindTestFlags(cmd, &config.testConfig)
	bindTestRegistrationFlags(cmd, &config)
	bindRegistrationKeygenFlags(cmd, &config)

	return cmd
}

func bindTestRegistrationFlags(cmd *cobra.Command, c *testRegistrationConfig) {
	f := cmd.Flags()
	f.StringVar(&c.Request, "request", regKindRegistration, "Request to check: registration (EIP-8483 migration of an existing validator), consolidation (EIP-8483, into a registered target) or izar-deposit (the unsigned deposit of a new validator, consensus-specs v1.7.3).")
	f.StringVar(&c.BLSPubkey, "bls-pubkey", "", "BLS public key of the validator (registration, consolidation); taken from --bls-lock-file when empty.")
	f.StringVar(&c.TargetPubkey, "target-pubkey", "", "BLS public key of the consolidation target, which must have registered its own PQ key.")
	f.StringVar(&c.XMSSPubkey, "xmss-pubkey", "", "leanXMSS public key (40 bytes hex); taken from --keystore or --lock-file when empty.")
	f.StringVar(&c.VRFRoot, "vrf-root", "", "VRF root of the key (40 bytes hex); taken from --keystore or --lock-file when empty.")
	f.StringSliceVar(&c.Keystores, "keystore", nil, "tlxmss keystores (key shares) of the key, comma separated. One gives the public key and VRF root; threshold many on this machine can sign the proof of possession with --sign-pop.")
	f.StringVar(&c.PasswordFile, "keystore-password-file", "", "Password file of all --keystore files; empty reads keystore.txt next to each keystore.")
	f.StringVar(&c.CacheFile, "cache", "", "Public cache of the key; empty reads cache.ssz next to each keystore.")
	f.StringVar(&c.PQLockFile, "lock-file", "", "leanXMSS cluster lock (v2.0.0, charon dkg) for the leanXMSS public key and VRF root, and for the keygen group the cluster's operators and validators (there, empty reads .charon/cluster-lock.json unless --operators or --definition-file).")
	f.StringVar(&c.LockFile, "bls-lock-file", "", "Cluster lock (v1.x) of the BLS validators, for each validator's BLS public key and withdrawal address. Validators pair with --lock-file's by order.")
	bindTestnetFlags(f, &c.Testnet)
	f.BoolVar(&c.Dealer, "dealer", false, "Expect the --lock-file keys to be a trusted dealer's (charon create cluster --dealer). Without it a dealer's key is refused, and with it a key ceremony's.")
	f.IntSliceVar(&c.ValidatorIdxs, "validator-indices", nil, "Indexes of the validators in --lock-file and --bls-lock-file, comma separated, one request each; empty checks every validator of the locks (or index 0 with a single-key input such as --keystore or --signature).")
	f.BoolVar(&c.SignPoP, "sign-pop", false, "Sign the EIP-8483 proof of possession at leaf 0 with threshold many --keystore shares on this machine. Needs --records-dir. Signs only the canonical message for (chain id, BLS key, leanXMSS key).")
	f.BoolVar(&c.ProvisionRecords, "provision-records", false, "With --sign-pop, create fresh leaf records for a share whose records dir is empty. Only for a key that has never signed: fresh records do not know an earlier leaf-0 message.")
	f.StringVar(&c.RecordsDir, "records-dir", "", "Directory of the leaf records of the --keystore shares for --sign-pop, one subdirectory per operator index. Use the shares' own one-off records: they refuse a second, different message at leaf 0.")
	f.StringVar(&c.Signature, "signature", "", "The 2,264-byte leanXMSS signature in hex: the proof of possession of a registration.")
	f.StringVar(&c.CheckFile, "registration-file", "", "A pq_registration_data-<timestamp>.json (ethstaker-deposit-cli or charon), or with --request izar-deposit a charon deposit_data-<timestamp>.json, to check entry by entry. Without key inputs, each entry is a request.")
	f.Uint64Var(&c.SweepETH, "sweep-threshold", 0, "Sweep threshold in whole ETH: 0 for none, or 32 to 2048 for a registration, 32 to 8192 for an Izar deposit (bytes 1 and 2 of its withdrawal credentials).")
	f.Uint64Var(&c.AmountETH, "amount", 32, "Izar deposit: amount in whole ETH.")
	f.StringVar(&c.CredsPrefix, "withdrawal-credentials-prefix", "0x02", "Withdrawal credentials prefix of a deposit: 0x01 or 0x02 (0x00 creates no Izar validator).")
	f.StringVar(&c.Format, "leanxmss-format", string(pqreg.PinnedFormat), "leanXMSS wire format of the signature: leanxmss-160-v1, the lean-xmss format that charon's tlxmss pin signs (P ‖ root keys, big-endian leaf index). The leanVM 0.24 format is no longer supported.")
	f.StringVar(&c.WithdrawalHex, "withdrawal-address", "", "Withdrawal address that sends the request; taken from --bls-lock-file when empty.")
	f.StringVar(&c.Network, "network", "", "Network name (mainnet, hoodi, sepolia, ...) for the chain id and genesis fork version, and the network_name of a written file.")
	f.Uint64Var(&c.ChainID, "chain-id", 0, "Chain id that the proof of possession signs; overrides --network. Checked against the execution node's.")
	f.StringVar(&c.ExecutionEndpoint, "execution-endpoint", "", "Execution node JSON-RPC endpoint for the read-only simulation (eth_call, eth_estimateGas). Nothing is sent.")
	f.StringVar(&c.BeaconEndpoint, "beacon-endpoint", "", "Beacon node API endpoint to read the validator, registration and finality.")
	f.StringVar(&c.RegistrationContract, "registration-contract", "", "Address of the EIP-8483 validator registration contract (the predeploy address is not fixed yet).")
	f.StringVar(&c.DepositContract, "deposit-contract", "", "Address of the deposit contract: the network's, for an Izar deposit (simulated, never sent).")
	f.StringVar(&c.Verifier, "verifier-address", pqreg.VerifierAddress, "Address of the leanXMSS verifier that the registration contract calls (ethereum/lean-xmss, EIP-7997 CREATE2 with the placeholder salt 42).")
	f.StringVar(&c.WriteDir, "write", "", "Write the checked requests as ethstaker-compatible JSON under this directory: pq_registrations/pq_registration_data-<timestamp>.json, or deposits/deposit_data-<timestamp>.json for Izar deposits. Never sends them.")
	f.BoolVar(&c.JSON, "json", false, "Print one JSON result object to stdout (entries with their checks, written files, errors with stable codes) instead of the table; logs go to stderr.")
	f.StringSliceVar(&c.Groups, "groups", []string{registrationGroupRequests}, "Groups of tests to run, comma separated: registration (check the requests below) and keygen (time a key ceremony of this machine as one operator of the cluster: about --duration of CPU work, then internet latency and bandwidth tests against Ookla servers).")
	f.Uint64Var(&c.LifetimeEpochs, "lifetime-epochs", dvlayout.MainnetLifetimeEpochs, "Keygen: lifetime of the key to time in epochs; 246544 is about three years, 12600 the devnet lifetime.")
}

// supportedRegistrationTestCases are the checks of each request (the registration group); the keygen group's are
// supportedKeygenTestCases, on a target of its own.
func supportedRegistrationTestCases() map[testCaseName]func(context.Context, *testRegistrationConfig, *regRequest) testResult {
	return map[testCaseName]func(context.Context, *testRegistrationConfig, *regRequest) testResult{
		{name: "KeyMaterial", order: 1}:          regKeyMaterialTest,
		{name: "ChainID", order: 2}:              regChainIDTest,
		{name: "Signature", order: 3}:            regSignatureTest,
		{name: "SignatureVerify", order: 4}:      regSignatureVerifyTest,
		{name: "Calldata", order: 5}:             regCalldataTest,
		{name: "RegistrationFile", order: 6}:     regFileTest,
		{name: "ELContract", order: 7}:           regELContractTest,
		{name: "ELFee", order: 8}:                regELFeeTest,
		{name: "ELSender", order: 9}:             regELSenderTest,
		{name: "ELVerifierCall", order: 10}:      regELVerifierTest,
		{name: "ELSimulate", order: 11}:          regELSimulateTest,
		{name: "CLValidator", order: 12}:         regCLValidatorTest,
		{name: "CLRegistrationState", order: 13}: regCLStateTest,
	}
}

// registrationGroups returns which groups --groups selects.
func registrationGroups(groups []string) (requests, keygen bool, err error) {
	if len(groups) == 0 {
		return true, false, nil
	}

	for _, g := range groups {
		switch strings.TrimSpace(g) {
		case registrationGroupRequests:
			requests = true
		case registrationGroupKeygen:
			keygen = true
		default:
			return false, false, usageErr(errors.New("unknown --groups, expected registration or keygen", z.Str("group", g)))
		}
	}

	return requests, keygen, nil
}

func runTestRegistration(ctx context.Context, w io.Writer, cfg testRegistrationConfig) (res testCategoryResult, err error) {
	log.Info(ctx, "Starting post-quantum registration test (read-only: no transaction is sent)")

	if cfg.httpClient == nil {
		cfg.httpClient = &http.Client{Timeout: 2 * time.Minute}
	}

	runRequests, runKeygen, err := registrationGroups(cfg.Groups)
	if err != nil {
		return res, err
	}

	if runKeygen && cfg.Publish {
		return res, usageErr(errors.New("publishing the keygen results is not supported yet: drop --publish or the keygen group"))
	}

	testCases := supportedRegistrationTestCases()

	var queuedTests, keygenTests []testCaseName

	if runRequests {
		queuedTests = filterTests(slices.Collect(maps.Keys(testCases)), cfg.testConfig)
		sortTests(queuedTests)
	}

	if runKeygen {
		keygenTests = filterTests(slices.Collect(maps.Keys(supportedKeygenTestCases())), cfg.testConfig)
		sortTests(keygenTests)
	}

	if len(queuedTests) == 0 && len(keygenTests) == 0 {
		return res, errors.New("test case not supported")
	}

	if len(queuedTests) > 0 {
		if err := loadRegistrationRequests(ctx, &cfg); err != nil {
			return res, err
		}
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	startTime := time.Now()
	testResults := make(map[string][]testResult)

	var keygenTarget, keygenSummary string

	if len(keygenTests) > 0 {
		var keygenResults []testResult

		keygenTarget, keygenResults, keygenSummary, err = runRegistrationKeygen(timeoutCtx, &cfg, keygenTests)
		if err != nil {
			return res, err
		}

		testResults[keygenTarget] = keygenResults
	}

	for _, r := range cfg.requests {
		prepareRequest(timeoutCtx, &cfg, r)

		var results []testResult

		for _, t := range queuedTests {
			if timeoutCtx.Err() != nil {
				results = append(results, failedTestResult(testResult{Name: t.name}, errTimeoutInterrupted))
				continue
			}

			run := testCases[t]
			if r.Kind == regKindIzarDeposit {
				run = izarRegistrationTest(t.name)
			}

			results = append(results, run(timeoutCtx, &cfg, r))
		}

		for _, res := range results {
			if res.Verdict == testVerdictFail {
				r.failed = true
			}
		}

		testResults[r.Label] = results
	}

	addRegistrationEntries(cfg.result, cfg.requests, testResults, keygenTarget)

	// The keygen target has no score: the speeds of a good, an average and a poor verdict are not decided yet.
	var score categoryScore

	for target, t := range testResults {
		if target == keygenTarget {
			continue
		}

		targetScore := calculateScore(t)
		if score == "" || score > targetScore {
			score = targetScore
		}
	}

	res = testCategoryResult{
		CategoryName:  registrationCategory,
		Targets:       testResults,
		ExecutionTime: Duration{time.Since(startTime)},
		Score:         score,
	}

	if !cfg.Quiet {
		if err := writeResultToWriter(res, w); err != nil {
			return res, err
		}

		if keygenSummary != "" {
			if _, err := io.WriteString(w, keygenSummary); err != nil {
				return res, errors.Wrap(err, "write summary")
			}
		}
	}

	if cfg.OutputJSON != "" {
		if err := writeResultToFile(res, cfg.OutputJSON); err != nil {
			return res, err
		}

		cfg.result.addFile("test_result", cfg.OutputJSON)
	}

	if cfg.WriteDir != "" {
		for _, r := range cfg.requests {
			switch {
			case r.failed:
				log.Warn(ctx, "Not writing a request with a failed check", nil, z.Str("request", r.Label))
			case r.Kind == regKindIzarDeposit && cfg.BeaconEndpoint == "":
				log.Warn(ctx, "Writing an Izar deposit without the beacon checks (no --beacon-endpoint): check the key is not already taken, and wait for the finality of a first deposit, before sending it", nil, z.Str("request", r.Label))
			case r.Signature != nil && !r.verified:
				log.Warn(ctx, "Writing a request whose signature was not verified (no pq build, no execution endpoint)", nil, z.Str("request", r.Label))
			default:
			}
		}

		paths, err := writeRegistrationFiles(cfg.WriteDir, cfg.requests, time.Now())
		if err != nil {
			return res, err
		}

		for _, p := range paths {
			log.Info(ctx, "Wrote registration data, not sent", z.Str("path", p))
			cfg.result.addFile(registrationFileKind(p), p)
		}
	}

	if cfg.Publish {
		if err := publishResultToObolAPI(ctx, allCategoriesResult{Registration: res}, cfg.PublishAddr, cfg.PublishPrivateKeyFile); err != nil {
			return res, networkErr(err)
		}
	}

	return res, nil
}

// addRegistrationEntries adds an entry per request, in request order, and the keygen group's, to a --json result.
func addRegistrationEntries(res *cliResult, reqs []*regRequest, results map[string][]testResult, keygenTarget string) {
	if res == nil {
		return
	}

	for _, r := range reqs {
		e := cliEntry{Label: r.Label, MessageType: r.Kind, Status: entryOK}

		if i, err := strconv.Atoi(r.LockIdx); err == nil {
			e.Index = new(i)
		}

		if r.HasXMSS {
			e.XMSSPubkey = hx(r.XMSSPubkey[:])
		}

		if r.HasBLS {
			e.BLSPubkey = hx(r.BLSPubkey[:])
		}

		if r.ChainID != nil && res.ChainID == 0 {
			res.ChainID, res.NetworkName = r.ChainID.Uint64(), r.NetworkName
		}

		e.Checks, e.Error = registrationChecks(results[r.Label])
		if e.Error != nil {
			e.Status = entryFailed
		}

		res.addEntry(e)
	}

	if keygen, ok := results[keygenTarget]; ok && keygenTarget != "" {
		e := cliEntry{Label: keygenTarget, MessageType: registrationGroupKeygen, Status: entryOK}

		e.Checks, e.Error = registrationChecks(keygen)
		if e.Error != nil {
			e.Status = entryFailed
		}

		res.addEntry(e)
	}
}

// registrationChecks returns the checks of a target and, if any failed, the entry error naming them.
func registrationChecks(results []testResult) ([]cliCheck, *cliErrorJSON) {
	var (
		checks []cliCheck
		failed []string
	)

	for _, t := range results {
		c := cliCheck{Name: t.Name, Verdict: string(t.Verdict)}
		if t.Error.error != nil {
			c.Error = t.Error.Error()
		}

		if t.Verdict == testVerdictFail {
			failed = append(failed, t.Name)
		}

		checks = append(checks, c)
	}

	if len(failed) == 0 {
		return checks, nil
	}

	return checks, &cliErrorJSON{Code: codeCheckFailed, Message: "failed checks: " + strings.Join(failed, ", ")}
}

// registrationFileKind is the --json kind of a written registration file.
func registrationFileKind(path string) string {
	if filepath.Base(filepath.Dir(path)) == "deposits" {
		return "deposit_data"
	}

	return "pq_registration_data"
}

// loadRegistrationRequests builds the requests under test from the flags: one request from the key inputs, or one per
// entry of --registration-file.
func loadRegistrationRequests(ctx context.Context, cfg *testRegistrationConfig) error {
	if cfg.Testnet.IsNonZero() {
		eth2util.AddTestNetwork(cfg.Testnet)
	}

	switch cfg.Request {
	case regKindRegistration, regKindConsolidation, regKindIzarDeposit:
	default:
		return errors.New("unknown --request, expected registration, consolidation or izar-deposit", z.Str("request", cfg.Request))
	}

	if cfg.SignPoP && cfg.Request != regKindRegistration {
		return errors.New("--sign-pop signs only the proof of possession of a registration")
	}

	if cfg.Format == "" {
		cfg.Format = string(pqreg.PinnedFormat)
	}

	if _, err := pqreg.ParseFormat(cfg.Format); err != nil {
		return err
	}

	if cfg.Request == regKindIzarDeposit {
		return loadIzarDepositRequests(ctx, cfg)
	}

	if cfg.SignPoP && cfg.RecordsDir == "" {
		return errors.New("--sign-pop needs --records-dir, the leaf records of the key shares")
	}

	var entries []regEntry

	if cfg.CheckFile != "" {
		b, err := os.ReadFile(cfg.CheckFile)
		if err != nil {
			return errors.Wrap(err, "read registration file")
		}

		if err := json.Unmarshal(b, &entries); err != nil {
			return errors.Wrap(err, "parse registration file")
		}

		if len(entries) == 0 {
			return errors.New("registration file has no entries")
		}
	}

	hasKeyInputs := cfg.BLSPubkey != "" || cfg.XMSSPubkey != "" || len(cfg.Keystores) > 0 || cfg.LockFile != "" ||
		cfg.PQLockFile != "" || cfg.TargetPubkey != ""

	if !hasKeyInputs && len(entries) > 0 {
		for i := range entries {
			r := requestFromEntry(cfg, entries[i])
			r.FileEntry = &entries[i]
			r.Label = fmt.Sprintf("entry %d: %s", i, r.Label)
			cfg.requests = append(cfg.requests, r)
		}

		return nil
	}

	reqs, err := requestsFromFlags(ctx, cfg)
	if err != nil {
		return err
	}

	for _, r := range reqs {
		for i := range entries {
			e := entries[i]
			if strings.EqualFold(strings.TrimPrefix(e.BLSPubkey, "0x"), hex.EncodeToString(r.BLSPubkey[:])) {
				r.FileEntry = &e
				break
			}
		}

		cfg.requests = append(cfg.requests, r)
	}

	return nil
}

// requestsFromFlags builds one request per validator of --validator-indices: by default every validator of the locks,
// or index 0 alone when a single-key input (a keystore, a public key or a signature) names one key.
func requestsFromFlags(ctx context.Context, cfg *testRegistrationConfig) ([]*regRequest, error) {
	singleKey := cfg.BLSPubkey != "" || cfg.XMSSPubkey != "" || cfg.VRFRoot != "" || len(cfg.Keystores) > 0 ||
		cfg.TargetPubkey != "" || cfg.Signature != "" || cfg.SignPoP

	idxs := cfg.ValidatorIdxs

	switch {
	case singleKey && len(idxs) > 1:
		return nil, usageErr(errors.New("--validator-indices names more than one validator, but a single-key input " +
			"(--keystore, --bls-pubkey, --xmss-pubkey, --vrf-root, --target-pubkey, --signature or --sign-pop) names one key"))
	case len(idxs) == 0 && singleKey:
		idxs = []int{0}
	case len(idxs) == 0 || len(idxs) > 1:
		n, err := lockValidatorCount(cfg)
		if err != nil {
			return nil, err
		}

		if len(idxs) > 1 && n == 0 {
			return nil, usageErr(errors.New("--validator-indices needs --lock-file or --bls-lock-file"))
		}

		if idxs, err = selectValidators(n, nil, idxs, nil); err != nil {
			return nil, err
		}
	default: // One index: requestFromFlags checks it against the locks.
	}

	if len(idxs) == 0 {
		idxs = []int{0} // No lock and no key input: KeyMaterial reports what is missing.
	}

	reqs := make([]*regRequest, 0, len(idxs))

	for _, i := range idxs {
		c := *cfg
		c.ValidatorIdx = i
		reqs = append(reqs, requestFromFlags(ctx, &c))
	}

	return reqs, nil
}

// lockValidatorCount returns the number of validators of --lock-file, else of --bls-lock-file, else 0.
func lockValidatorCount(cfg *testRegistrationConfig) (int, error) {
	path := cfg.PQLockFile
	if path == "" {
		path = cfg.LockFile
	}

	if path == "" {
		return 0, nil
	}

	b, err := os.ReadFile(path)
	if err != nil {
		return 0, errors.Wrap(err, "read lock file", z.Str("path", path))
	}

	var lock struct {
		Validators []json.RawMessage `json:"distributed_validators"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return 0, errors.Wrap(err, "parse lock file", z.Str("path", path))
	}

	return len(lock.Validators), nil
}

// requestFromFlags builds the request of the key inputs. Input errors land in loadErr, which KeyMaterial reports.
func requestFromFlags(_ context.Context, cfg *testRegistrationConfig) *regRequest {
	r := &regRequest{Kind: cfg.Request, SweepThreshold: cfg.SweepETH, AmountGwei: cfg.AmountETH * pqreg.GweiPerETH, Format: pqreg.Format(cfg.Format)}
	r.Label = r.Kind

	fail := func(err error) *regRequest {
		if r.loadErr == nil {
			r.loadErr = err
		}

		return r
	}

	var (
		lockPin    pqdv.Pin
		hasLockPin bool
	)

	// The v1 lock: BLS public key and withdrawal address.
	if cfg.LockFile != "" {
		b, err := os.ReadFile(cfg.LockFile)
		if err != nil {
			return fail(errors.Wrap(err, "read lock file"))
		}

		var lock cluster.Lock
		if err := json.Unmarshal(b, &lock); err != nil {
			return fail(errors.Wrap(err, "parse lock file"))
		}

		if cfg.ValidatorIdx < 0 || cfg.ValidatorIdx >= len(lock.Validators) {
			return fail(errors.New("validator index not in the lock", z.Int("index", cfg.ValidatorIdx)))
		}

		if pk := lock.Validators[cfg.ValidatorIdx].PubKey; len(pk) == pqreg.BLSPubkeySize {
			copy(r.BLSPubkey[:], pk)
			r.HasBLS = true
		}

		if addrs := lock.WithdrawalAddresses(); cfg.ValidatorIdx < len(addrs) && cfg.WithdrawalHex == "" {
			if err := setHex(r.Withdrawal[:], addrs[cfg.ValidatorIdx]); err == nil {
				r.HasWithdrawal = true
			}
		}

		r.LockIdx = strconv.Itoa(cfg.ValidatorIdx)
	}

	// The PQ lock: leanXMSS public key and VRF root.
	if cfg.PQLockFile != "" {
		lock, err := pq.ReadLock(cfg.PQLockFile, pq.ImportModeOf(cfg.Dealer))
		if err != nil {
			return fail(errors.Wrap(err, "read PQ lock file"))
		}

		if cfg.ValidatorIdx < 0 || cfg.ValidatorIdx >= len(lock.Validators) {
			return fail(errors.New("validator index not in the PQ lock", z.Int("index", cfg.ValidatorIdx)))
		}

		v := lock.Validators[cfg.ValidatorIdx]

		pin, err := v.Pin()
		if err != nil {
			return fail(errors.Wrap(err, "PQ lock key"))
		}

		lockPin, hasLockPin = pin, true

		if err := setHex(r.XMSSPubkey[:], v.XMSSPubKey); err != nil {
			return fail(errors.Wrap(err, "PQ lock xmss_pubkey"))
		}

		r.HasXMSS = true

		if v.VRFRoot != "" {
			if err := setHex(r.VRFRoot[:], v.VRFRoot); err != nil {
				return fail(errors.Wrap(err, "PQ lock vrf_root"))
			}

			r.HasVRF = true
		}
	}

	// Keystores: the public key and VRF root, and the shares for --sign-pop.
	for _, path := range cfg.Keystores {
		ks, xmss, vrf, hasVRF, err := loadRegKeystore(path, cfg)
		if err != nil {
			return fail(err)
		}

		if r.HasXMSS && xmss != r.XMSSPubkey {
			return fail(errors.New("keystore public key differs from the other key inputs", z.Str("keystore", path)))
		}

		r.XMSSPubkey, r.HasXMSS = xmss, true

		if hasVRF {
			if r.HasVRF && vrf != r.VRFRoot {
				return fail(errors.New("keystore VRF root differs from the other key inputs", z.Str("keystore", path)))
			}

			r.VRFRoot, r.HasVRF = vrf, true
		}

		if hasLockPin {
			ks.Pin = lockPin // The operators agreed this key, cache and ranges in the lock.
		}

		r.Keystores = append(r.Keystores, ks)
	}

	// Explicit flags, checked against the files.
	for _, in := range []struct {
		flag, val string
		dst       []byte
		has       *bool
	}{
		{"--bls-pubkey", cfg.BLSPubkey, r.BLSPubkey[:], &r.HasBLS},
		{"--xmss-pubkey", cfg.XMSSPubkey, r.XMSSPubkey[:], &r.HasXMSS},
		{"--vrf-root", cfg.VRFRoot, r.VRFRoot[:], &r.HasVRF},
		{"--withdrawal-address", cfg.WithdrawalHex, r.Withdrawal[:], &r.HasWithdrawal},
	} {
		if in.val == "" {
			continue
		}

		buf := make([]byte, len(in.dst))
		if err := setHex(buf, in.val); err != nil {
			return fail(errors.Wrap(err, in.flag))
		}

		if *in.has && !bytes.Equal(buf, in.dst) {
			return fail(errors.New(in.flag + " differs from the key files"))
		}

		copy(in.dst, buf)
		*in.has = true
	}

	if cfg.TargetPubkey != "" {
		if err := setHex(r.TargetPubkey[:], cfg.TargetPubkey); err != nil {
			return fail(errors.Wrap(err, "--target-pubkey"))
		}
	}

	if cfg.Signature != "" {
		sig, err := decodeHex(cfg.Signature)
		if err != nil {
			return fail(errors.Wrap(err, "--signature"))
		}

		r.Signature, r.SigSource = sig, "--signature"
	}

	if r.HasWithdrawal && r.Kind == regKindIzarDeposit {
		if err := izarCredentials(cfg, r); err != nil {
			return fail(err)
		}
	}

	if err := setChain(cfg, r); err != nil {
		return fail(err)
	}

	switch {
	case r.Kind == regKindIzarDeposit && r.HasXMSS:
		r.Label = "izar deposit 0x" + hex.EncodeToString(r.XMSSPubkey[:])[:16]
	case r.HasBLS:
		r.Label = r.Kind + " 0x" + hex.EncodeToString(r.BLSPubkey[:])[:16]
	default: // The label stays the kind.
	}

	return r
}

// requestFromEntry builds the request of an entry of a registration file.
func requestFromEntry(cfg *testRegistrationConfig, e regEntry) *regRequest {
	r := &regRequest{Kind: regKindRegistration, NetworkName: e.NetworkName, Label: "invalid entry", Format: pqreg.Format(cfg.Format)}

	if e.TargetPubkey != "" {
		r.Kind = regKindConsolidation
	}

	fail := func(err error) *regRequest {
		r.loadErr = err
		return r
	}

	if e.Role != "" && e.Role != "validator" {
		return fail(errors.New("only validator entries are checked", z.Str("role", e.Role)))
	}

	if e.ChainID == 0 {
		return fail(errors.New("entry without chain_id"))
	}

	r.ChainID = new(big.Int).SetUint64(e.ChainID)

	for _, in := range []struct {
		val string
		dst []byte
		has *bool
	}{
		{e.BLSPubkey, r.BLSPubkey[:], &r.HasBLS},
		{e.XMSSPubkey, r.XMSSPubkey[:], &r.HasXMSS},
		{e.VRFRoot, r.VRFRoot[:], &r.HasVRF},
		{e.TargetPubkey, r.TargetPubkey[:], nil},
	} {
		if in.val == "" {
			continue
		}

		if err := setHex(in.dst, in.val); err != nil {
			return fail(err)
		}

		if in.has != nil {
			*in.has = true
		}
	}

	if e.SweepThreshold != nil {
		if *e.SweepThreshold < 0 {
			return fail(errors.New("negative sweep_threshold"))
		}

		r.SweepThreshold = uint64(*e.SweepThreshold)
	}

	if e.Signature != "" {
		sig, err := decodeHex(e.Signature)
		if err != nil {
			return fail(errors.Wrap(err, "signature"))
		}

		r.Signature, r.SigSource = sig, "registration file"
	}

	if cfg.WithdrawalHex != "" {
		if err := setHex(r.Withdrawal[:], cfg.WithdrawalHex); err != nil {
			return fail(errors.Wrap(err, "--withdrawal-address"))
		}

		r.HasWithdrawal = true
	}

	r.Label = r.Kind + " " + shortHex(r.BLSPubkey[:])

	return r
}

// loadRegKeystore reads the clear fields of a tlxmss keystore and finds its password and cache.
func loadRegKeystore(path string, cfg *testRegistrationConfig) (regKeystore, [pqreg.XMSSPubkeySize]byte, [pqreg.VRFRootSize]byte, bool, error) {
	var (
		xmss [pqreg.XMSSPubkeySize]byte
		vrf  [pqreg.VRFRootSize]byte
	)

	b, err := os.ReadFile(path)
	if err != nil {
		return regKeystore{}, xmss, vrf, false, errors.Wrap(err, "read keystore")
	}

	var ks struct {
		Scheme    string           `json:"scheme"`
		Pubkey    string           `json:"pubkey"`
		Threshold int              `json:"threshold"`
		Operators int              `json:"operators"`
		Index     int              `json:"index"`
		Leaves    []dvlayout.Range `json:"leaves"`
		Layout    string           `json:"layout"`
		VRF       *struct {
			Root string `json:"root"`
		} `json:"vrf"`
		Cache struct {
			SHA256       string `json:"sha256"`
			HashTreeRoot string `json:"hash_tree_root"`
		} `json:"cache"`
	}
	if err := json.Unmarshal(b, &ks); err != nil {
		return regKeystore{}, xmss, vrf, false, errors.Wrap(err, "parse keystore", z.Str("keystore", path))
	}

	if err := setHex(xmss[:], ks.Pubkey); err != nil {
		return regKeystore{}, xmss, vrf, false, errors.Wrap(err, "keystore pubkey", z.Str("keystore", path))
	}

	hasVRF := ks.VRF != nil && ks.VRF.Root != ""
	if hasVRF {
		if err := setHex(vrf[:], ks.VRF.Root); err != nil {
			return regKeystore{}, xmss, vrf, false, errors.Wrap(err, "keystore vrf.root", z.Str("keystore", path))
		}
	}

	pin := pqdv.Pin{PublicKey: xmss, Threshold: ks.Threshold, Operators: ks.Operators, Ranges: ks.Leaves, Layout: ks.Layout}
	_ = setHex(pin.CacheSHA256[:], ks.Cache.SHA256)
	_ = setHex(pin.CacheRoot[:], ks.Cache.HashTreeRoot)

	out := regKeystore{Path: path, Index: ks.Index, Threshold: ks.Threshold, Pin: pin}

	if cfg.SignPoP {
		passFile := cfg.PasswordFile
		if passFile == "" {
			passFile = pq.PasswordFileOfKeystore(path)
		}

		pass, err := os.ReadFile(passFile)
		if err != nil {
			return regKeystore{}, xmss, vrf, false, errors.Wrap(err, "read keystore password", z.Str("file", passFile))
		}

		out.Password = bytes.TrimRight(pass, "\r\n")

		out.Cache = cfg.CacheFile
		if out.Cache == "" {
			out.Cache = pq.CacheFileOfKeystore(path, "0x"+strings.TrimPrefix(ks.Pubkey, "0x"))
		}

		out.Records = filepath.Join(cfg.RecordsDir, strconv.Itoa(ks.Index))
	}

	return out, xmss, vrf, hasVRF, nil
}

// setChain sets the chain id of r from the flags.
func setChain(cfg *testRegistrationConfig, r *regRequest) error {
	r.NetworkName = cfg.Network

	if cfg.ChainID != 0 {
		r.ChainID = new(big.Int).SetUint64(cfg.ChainID)
	} else if cfg.Network != "" {
		id, err := networkChainID(cfg.Network)
		if err != nil {
			return err
		}

		r.ChainID = new(big.Int).SetUint64(id)
	}

	return nil
}

// networkChainID returns the chain id of a network charon knows.
func networkChainID(name string) (uint64, error) {
	fv, err := eth2util.NetworkToForkVersionBytes(name)
	if err != nil {
		return 0, errors.Wrap(err, "unknown --network: give --chain-id")
	}

	return eth2util.ForkVersionToChainID(fv)
}

// Test cases.

func regKeyMaterialTest(_ context.Context, _ *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "KeyMaterial"}

	if r.loadErr != nil {
		return failedTestResult(res, r.loadErr)
	}

	switch r.Kind {
	case regKindRegistration:
		switch {
		case !r.HasBLS:
			return failedTestResult(res, errors.New("no BLS public key: --bls-pubkey or --bls-lock-file"))
		case !r.HasXMSS:
			return failedTestResult(res, errors.New("no leanXMSS public key: --keystore, --lock-file or --xmss-pubkey"))
		case !r.HasVRF:
			return failedTestResult(res, errors.New("no VRF root: a validator's pq_data needs one"))
		}

		res.Measurement = "pq_data " + shortHex(r.XMSSPubkey[:])
	case regKindConsolidation:
		if !r.HasBLS {
			return failedTestResult(res, errors.New("no BLS public key: --bls-pubkey or --bls-lock-file"))
		}

		if r.TargetPubkey == [pqreg.BLSPubkeySize]byte{} {
			return failedTestResult(res, errors.New("no --target-pubkey"))
		}
	default: // The kind is checked when the requests load.
	}

	res.Verdict = testVerdictOk

	return res
}

func regChainIDTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "ChainID"}

	if r.ChainID == nil {
		if r.Kind == regKindConsolidation {
			res.Verdict = testVerdictSkipped
			return res
		}

		return failedTestResult(res, errors.New("no chain id: --chain-id or --network"))
	}

	res.Measurement = r.ChainID.String()

	if cfg.ExecutionEndpoint == "" {
		res.Verdict = testVerdictOk
		return res
	}

	var hexID string
	if err := elCall(ctx, cfg, "eth_chainId", []any{}, &hexID); err != nil {
		return failedTestResult(res, err)
	}

	elID, ok := new(big.Int).SetString(strings.TrimPrefix(hexID, "0x"), 16)
	if !ok {
		return failedTestResult(res, errors.New("bad eth_chainId", z.Str("result", hexID)))
	}

	if elID.Cmp(r.ChainID) != 0 {
		return failedTestResult(res, errors.New("execution node is on another chain", z.Str("node", elID.String()), z.Str("signed", r.ChainID.String())))
	}

	res.Verdict = testVerdictOk

	return res
}

// prepareRequest derives what the checks read before any of them runs, so each check stands alone (--test-cases): the
// beacon node's view of the validator (which may give the withdrawal address), the message, the signature (signed here
// with --sign-pop) and the calldata. Errors land on the request for the checks to report.
func prepareRequest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) {
	if r.loadErr != nil {
		return
	}

	if r.Kind == regKindIzarDeposit {
		prepareIzarRequest(ctx, cfg, r)
		return
	}

	if cfg.BeaconEndpoint != "" && r.HasBLS {
		v, found, err := fetchBeaconValidator(ctx, cfg, r.BLSPubkey[:])
		r.beaconErr, r.beaconFound = err, found

		if err == nil && found {
			r.beaconVal = v
			r.BeaconIdx = v.Index

			creds, err := decodeHex(v.Validator.WithdrawalCredentials)
			if !r.HasWithdrawal && err == nil && len(creds) == pqreg.CredentialsSize && (creds[0] == 0x01 || creds[0] == 0x02) {
				copy(r.Withdrawal[:], creds[12:])
				r.HasWithdrawal = true
			}
		}
	}

	switch r.Kind {
	case regKindConsolidation:
		if r.HasBLS {
			r.Calldata, r.cdErr = pqreg.ConsolidationCalldata(r.BLSPubkey, r.TargetPubkey)
		}

		return
	case regKindRegistration:
		if r.ChainID == nil || !r.HasBLS || !r.HasXMSS {
			r.msgErr = errors.New("message needs the chain id and both public keys")
			return
		}

		msg, err := pqreg.PoPMessage(r.ChainID, r.BLSPubkey, r.XMSSPubkey)
		if err != nil {
			r.msgErr = err
			return
		}

		r.Message, r.HasMessage = msg, true
	default: // The kind is checked when the requests load.
	}

	if r.Signature == nil && cfg.SignPoP && r.Kind == regKindRegistration {
		sig, err := signOneOff(r.Keystores, r.ChainID.Uint64(), pqreg.PoPLeaf, r.Message, cfg.ProvisionRecords)
		if err != nil {
			r.signErr = errors.Wrap(err, "sign proof of possession")
			return
		}

		r.Signature, r.SigSource = sig, "signed here"
	}

	if r.Signature == nil {
		return
	}

	if r.Kind == regKindRegistration {
		if !r.HasVRF {
			r.cdErr = errors.New("no VRF root")
			return
		}

		r.Calldata, r.cdErr = pqreg.RegistrationCalldata(r.BLSPubkey, pqreg.PQData(r.XMSSPubkey, r.VRFRoot), r.SweepThreshold, r.Signature)
	}

	if r.cdErr != nil {
		r.Calldata = nil
	}
}

// regSignatureTest reports the signature of the request: given, from the file, or signed here (--sign-pop,
// registration only), and its leaf.
func regSignatureTest(_ context.Context, _ *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "Signature"}

	switch {
	case r.Kind == regKindConsolidation:
		res.Verdict = testVerdictSkipped
		res.Measurement = "no proof of possession"

		return res
	case r.msgErr != nil:
		return failedTestResult(res, r.msgErr)
	case r.signErr != nil:
		return failedTestResult(res, r.signErr)
	case r.Signature == nil:
		res.Verdict = testVerdictSkipped
		res.Measurement = "no signature"
		res.Suggestion = "Give the signature with --signature or --registration-file, or sign the proof of possession with --sign-pop and threshold key shares."

		return res
	}

	leaf, err := r.Format.LeafIndex(r.Signature)
	if err != nil {
		return failedTestResult(res, err)
	}

	if want := uint32(pqreg.PoPLeaf); r.Kind == regKindRegistration && leaf != want {
		return failedTestResult(res, errors.New("signature at an unexpected leaf", z.U64("leaf", uint64(leaf)), z.U64("expected", uint64(want))))
	}

	res.Verdict = testVerdictOk
	res.Measurement = fmt.Sprintf("leaf %d, %s", leaf, r.SigSource)

	return res
}

func regSignatureVerifyTest(_ context.Context, _ *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "SignatureVerify"}

	if r.Kind == regKindConsolidation || r.Signature == nil || !r.HasMessage {
		res.Verdict = testVerdictSkipped
		return res
	}

	if !pqdv.Supported {
		res.Verdict = testVerdictSkipped
		res.Measurement = "built without pq"
		res.Suggestion = "Build charon with -tags pq and the tlxmss library to verify the signature locally, or give --execution-endpoint to verify it with the on-chain verifier."

		return res
	}

	if !pqdv.Verify(r.XMSSPubkey, r.Message, r.Signature) {
		return failedTestResult(res, errors.New("signature does not verify against the key and message"))
	}

	r.verified = true
	res.Verdict = testVerdictOk
	res.Measurement = "tlxmss"

	return res
}

// regCalldataTest reports the calldata's size and compares it with the file's.
func regCalldataTest(_ context.Context, _ *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "Calldata"}

	sizes := map[string]int{
		regKindRegistration:  pqreg.RegistrationSize,
		regKindConsolidation: pqreg.ConsolidationSize,
	}

	switch {
	case r.cdErr != nil:
		return failedTestResult(res, r.cdErr)
	case r.Calldata == nil:
		res.Verdict = testVerdictSkipped
		res.Measurement = "no signature"

		return res
	case len(r.Calldata) != sizes[r.Kind]:
		return failedTestResult(res, errors.New("calldata has the wrong size", z.Int("size", len(r.Calldata)), z.Int("expected", sizes[r.Kind])))
	}

	if r.FileEntry != nil {
		fileCD, err := decodeHex(r.FileEntry.Calldata)
		if err != nil {
			return failedTestResult(res, errors.Wrap(err, "file calldata"))
		}

		if !bytes.Equal(fileCD, r.Calldata) {
			return failedTestResult(res, errors.New("calldata differs from the registration file"))
		}
	}

	res.Verdict = testVerdictOk
	res.Measurement = fmt.Sprintf("%d B", len(r.Calldata))

	return res
}

// regFileTest checks the other fields of a registration file entry against the request.
func regFileTest(_ context.Context, _ *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "RegistrationFile"}

	if r.FileEntry == nil {
		res.Verdict = testVerdictSkipped
		return res
	}

	want := pqRegEntryOf(r)
	got := *r.FileEntry

	for _, f := range []struct{ name, got, want string }{
		{"bls_pubkey", got.BLSPubkey, want.BLSPubkey},
		{"target_pubkey", got.TargetPubkey, want.TargetPubkey},
		{"xmss_pubkey", got.XMSSPubkey, want.XMSSPubkey},
		{"vrf_root", got.VRFRoot, want.VRFRoot},
		{"pq_data", got.PQData, want.PQData},
	} {
		if !strings.EqualFold(f.got, f.want) {
			return failedTestResult(res, errors.New("registration file field differs", z.Str("field", f.name)))
		}
	}

	if r.ChainID != nil && got.ChainID != r.ChainID.Uint64() {
		return failedTestResult(res, errors.New("registration file chain_id differs"))
	}

	res.Verdict = testVerdictOk

	return res
}

// EL checks: read-only JSON-RPC.

func regContract(cfg *testRegistrationConfig, _ *regRequest) string {
	return cfg.RegistrationContract
}

func regELSkip(name string, cfg *testRegistrationConfig, r *regRequest) (testResult, bool) {
	res := testResult{Name: name, Verdict: testVerdictSkipped}

	switch {
	case cfg.ExecutionEndpoint == "":
		res.Measurement = msgNoExecutionEndpoint
	case regContract(cfg, r) == "":
		res.Measurement = "no contract address"
	default:
		return res, false
	}

	return res, true
}

func regELContractTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res, skip := regELSkip("ELContract", cfg, r)
	if skip {
		return res
	}

	addrs := []string{regContract(cfg, r)}
	if r.Kind == regKindRegistration && cfg.Verifier != "" {
		addrs = append(addrs, cfg.Verifier)
	}

	for _, addr := range addrs {
		var code string
		if err := elCall(ctx, cfg, "eth_getCode", []any{addr, blockLatest}, &code); err != nil {
			return failedTestResult(res, err)
		}

		if code == "" || code == "0x" {
			return failedTestResult(res, errors.New("no code at the address: predeploy missing or wrong address", z.Str("address", addr)))
		}
	}

	res.Verdict = testVerdictOk
	res.Measurement = fmt.Sprintf("%d deployed", len(addrs))

	return res
}

func regELFeeTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res, skip := regELSkip("ELFee", cfg, r)
	if skip {
		return res
	}

	var out string
	if err := elCall(ctx, cfg, "eth_call", []any{map[string]string{"to": regContract(cfg, r), rpcTxData: "0x"}, blockLatest}, &out); err != nil {
		return failedTestResult(res, errors.Wrap(err, "fee getter"))
	}

	fee, ok := new(big.Int).SetString(strings.TrimPrefix(out, "0x"), 16)
	if !ok || len(out) != 66 {
		return failedTestResult(res, errors.New("fee getter returned no 32-byte word", z.Str("result", out)))
	}

	res.Measurement = weiString(fee)

	if fee.Cmp(pqreg.FeeWei) != 0 {
		return failedTestResult(res, errors.New("fee differs from the fixed 0.0005 ETH of sys-asm#62: another contract version?"))
	}

	res.Verdict = testVerdictOk

	return res
}

// regELSenderTest checks the withdrawal address can send the request itself: an EOA (or an EIP-7702 delegated EOA)
// with the fee and gas. A contract must make the call from its own code, which this cannot simulate.
func regELSenderTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "ELSender"}

	switch {
	case cfg.ExecutionEndpoint == "":
		res.Verdict, res.Measurement = testVerdictSkipped, msgNoExecutionEndpoint
		return res
	case !r.HasWithdrawal:
		res.Verdict, res.Measurement = testVerdictSkipped, "no withdrawal address"
		return res
	}

	addr := "0x" + hex.EncodeToString(r.Withdrawal[:])

	var code string
	if err := elCall(ctx, cfg, "eth_getCode", []any{addr, blockLatest}, &code); err != nil {
		return failedTestResult(res, err)
	}

	code = strings.ToLower(strings.TrimPrefix(code, "0x"))
	if code != "" && !strings.HasPrefix(code, "ef0100") {
		res = failedTestResult(res, errors.New("withdrawal address is a contract: it can only send the request from its own code"))
		res.Suggestion = "The withdrawal address is a contract (e.g. an Obol Validator Manager or a multisig): it must call the registration contract itself, with the fee. Check that it has a method for it before relying on it."

		return res
	}

	var balHex string
	if err := elCall(ctx, cfg, "eth_getBalance", []any{addr, blockLatest}, &balHex); err != nil {
		return failedTestResult(res, err)
	}

	bal, ok := new(big.Int).SetString(strings.TrimPrefix(balHex, "0x"), 16)
	if !ok {
		return failedTestResult(res, errors.New("bad eth_getBalance", z.Str("result", balHex)))
	}

	res.Measurement = weiString(bal)

	if bal.Cmp(pqreg.FeeWei) < 0 {
		return failedTestResult(res, errors.New("withdrawal address balance is below the fee"))
	}

	res.Verdict = testVerdictOk
	if strings.HasPrefix(code, "ef0100") {
		res.Measurement += ", 7702 EOA"
	}

	return res
}

// regELVerifierTest verifies the proof of possession with the on-chain leanXMSS verifier, as the contract calls it.
func regELVerifierTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "ELVerifierCall", Verdict: testVerdictSkipped}

	switch {
	case r.Kind != regKindRegistration:
		return res
	case cfg.ExecutionEndpoint == "" || cfg.Verifier == "":
		res.Measurement = msgNoExecutionEndpoint
		return res
	case r.Signature == nil || !r.HasMessage:
		res.Measurement = "no signature"
		return res
	}

	data := pqreg.VerifierCalldata(r.XMSSPubkey, r.Message, r.Signature)

	var out string
	if err := elCall(ctx, cfg, "eth_call", []any{map[string]string{"to": cfg.Verifier, rpcTxData: "0x" + hex.EncodeToString(data)}, blockLatest}, &out); err != nil {
		return failedTestResult(res, err)
	}

	if out == "" || out == "0x" {
		return failedTestResult(res, errors.New("verifier returned nothing: no code at the verifier address", z.Str("address", cfg.Verifier)))
	}

	if out != "0x"+strings.Repeat("0", 63)+"1" {
		return failedTestResult(res, errors.New("on-chain verifier rejects the proof of possession", z.Str("result", out)))
	}

	r.verified = true
	res.Verdict = testVerdictOk

	return res
}

// regELSimulateTest runs eth_call and eth_estimateGas of the request from the withdrawal address with the fee.
func regELSimulateTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res, skip := regELSkip("ELSimulate", cfg, r)
	if skip {
		return res
	}

	switch {
	case r.Calldata == nil:
		res.Measurement = "no calldata"
		return res
	case !r.HasWithdrawal:
		res.Measurement = "no withdrawal address"
		return res
	}

	tx := map[string]string{
		"from":    "0x" + hex.EncodeToString(r.Withdrawal[:]),
		"to":      regContract(cfg, r),
		"value":   "0x" + pqreg.FeeWei.Text(16),
		rpcTxData: "0x" + hex.EncodeToString(r.Calldata),
	}

	var out string
	if err := elCall(ctx, cfg, "eth_call", []any{tx, blockLatest}, &out); err != nil {
		res = failedTestResult(res, errors.Wrap(err, "eth_call"))
		if strings.Contains(strings.ToLower(err.Error()), "insufficient funds") {
			res.Suggestion = "Fund the withdrawal address with the fee and gas before sending the request."
		}

		return res
	}

	var gas string
	if err := elCall(ctx, cfg, "eth_estimateGas", []any{tx}, &gas); err != nil {
		return failedTestResult(res, errors.Wrap(err, "eth_estimateGas"))
	}

	g, ok := new(big.Int).SetString(strings.TrimPrefix(gas, "0x"), 16)
	if !ok {
		return failedTestResult(res, errors.New("bad eth_estimateGas", z.Str("result", gas)))
	}

	res.Verdict = testVerdictOk
	res.Measurement = g.String() + " gas"

	return res
}

// CL checks.

// beaconValidator is the part of a validators endpoint entry the checks read.
type beaconValidator struct {
	Index     string `json:"index"`
	Status    string `json:"status"`
	Validator struct {
		Pubkey                string `json:"pubkey"`
		WithdrawalCredentials string `json:"withdrawal_credentials"`
		ExecutionAddress      string `json:"execution_address"` // Izar records have no withdrawal credentials.
		ExitEpoch             string `json:"exit_epoch"`
	} `json:"validator"`
}

// regCLValidatorTest checks the conditions under which the CL silently drops an EIP-8483 request after the fee is
// paid (process_validator_pq_registration_request): an unknown or exiting validator, credentials that are not 0x01
// or 0x02, or a sender that is not the withdrawal address.
func regCLValidatorTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "CLValidator", Verdict: testVerdictSkipped}

	switch {
	case cfg.BeaconEndpoint == "":
		res.Measurement = "no --beacon-endpoint"
		return res
	case !r.HasBLS:
		res.Measurement = "no BLS public key"
		return res
	}

	if r.beaconErr != nil {
		return failedTestResult(res, r.beaconErr)
	}

	if !r.beaconFound {
		return failedTestResult(res, errors.New("validator unknown to the beacon node: the CL would drop the request"))
	}

	v := r.beaconVal

	if v.Validator.ExitEpoch != "" && v.Validator.ExitEpoch != "18446744073709551615" {
		return failedTestResult(res, errors.New("validator is exiting: the CL would drop the request", z.Str("exit_epoch", v.Validator.ExitEpoch)))
	}

	creds, err := decodeHex(v.Validator.WithdrawalCredentials)
	if err != nil || len(creds) != pqreg.CredentialsSize {
		return failedTestResult(res, errors.New("bad withdrawal credentials from the beacon node"))
	}

	if creds[0] != 0x01 && creds[0] != 0x02 {
		return failedTestResult(res, errors.New("validator has no execution withdrawal credentials (0x01 or 0x02): the CL would drop the request"))
	}

	if r.HasWithdrawal && !bytes.Equal(creds[12:], r.Withdrawal[:]) {
		return failedTestResult(res, errors.New("withdrawal address is not the validator's: the CL would drop the request", z.Str("validator_address", "0x"+hex.EncodeToString(creds[12:]))))
	}

	if r.Kind == regKindConsolidation {
		if _, found, err := fetchBeaconValidator(ctx, cfg, r.TargetPubkey[:]); err != nil {
			return failedTestResult(res, err)
		} else if !found {
			return failedTestResult(res, errors.New("consolidation target unknown to the beacon node"))
		}
	}

	res.Verdict = testVerdictOk
	res.Measurement = "index " + v.Index + ", " + v.Status

	return res
}

// regState is the part of a beacon state (debug API) the state checks read.
type regState struct {
	Slot       string `json:"slot"`
	Validators []struct {
		Pubkey string `json:"pubkey"`
	} `json:"validators"`
	PendingDeposits []struct {
		Pubkey                string `json:"pubkey"`
		WithdrawalCredentials string `json:"withdrawal_credentials"`
	} `json:"pending_deposits"`
	Registrations *[]struct {
		ValidatorIndex string `json:"validator_index"`
		PQData         string `json:"pq_data"`
		Slot           string `json:"slot"`
	} `json:"validator_pq_registrations"`
}

// regCLStateTest reads the head state for an existing registration, and the finality of its last write, and warns
// before a resend.
func regCLStateTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "CLRegistrationState", Verdict: testVerdictSkipped}

	if cfg.BeaconEndpoint == "" {
		res.Measurement = "no --beacon-endpoint"
		return res
	}

	if r.Kind == regKindRegistration && (!r.HasXMSS || r.BeaconIdx == "") {
		res.Measurement = "validator index unknown"
		res.Suggestion = "The beacon node did not return the validator: its existing PQ registration was not checked."

		return res
	}

	var st struct {
		Data regState `json:"data"`
	}
	if err := beaconGet(ctx, cfg, "/eth/v2/debug/beacon/states/head", &st); err != nil {
		res.Measurement = "no debug state"
		res.Suggestion = "The beacon node does not serve the debug state API: the existing registration and its finality were not checked."

		return res
	}

	finalizedSlot, err := finalizedSlot(ctx, cfg)
	if err != nil {
		return failedTestResult(res, err)
	}

	if st.Data.Registrations == nil {
		res.Measurement = "no validator_pq_registrations"
		res.Suggestion = "The beacon node's state has no validator_pq_registrations (not Heze): the existing registration was not checked."

		return res
	}

	// The consolidation target must hold a registration of its own.
	if r.Kind == regKindConsolidation {
		target := ""

		for i, v := range st.Data.Validators {
			if pk, err := decodeHex(v.Pubkey); err == nil && bytes.Equal(pk, r.TargetPubkey[:]) {
				target = strconv.Itoa(i)
			}
		}

		for _, reg := range *st.Data.Registrations {
			if target != "" && reg.ValidatorIndex == target {
				res.Verdict, res.Measurement = testVerdictOk, "target registered"
				return res
			}
		}

		return failedTestResult(res, errors.New("consolidation target has no PQ registration: register the target first"))
	}

	want := pqreg.PQData(r.XMSSPubkey, r.VRFRoot)

	for _, reg := range *st.Data.Registrations {
		data, err := decodeHex(reg.PQData)
		if err != nil || len(data) != pqreg.PQDataSize {
			continue
		}

		own := reg.ValidatorIndex == r.BeaconIdx

		if !own && bytes.Equal(data[:pqreg.XMSSPubkeySize], want[:pqreg.XMSSPubkeySize]) {
			return failedTestResult(res, errors.New("leanXMSS key already registered by another validator: the CL would drop the request", z.Str("validator_index", reg.ValidatorIndex)))
		}

		if !own {
			continue
		}

		slot, _ := strconv.ParseUint(reg.Slot, 10, 64)
		final := slot <= finalizedSlot

		switch {
		case bytes.Equal(data, want[:]) && final:
			res.Verdict, res.Measurement = testVerdictOk, "registered, finalized"
			res.Suggestion = "This registration is already on chain and finalized: do not resend it."
		case bytes.Equal(data, want[:]):
			res.Verdict, res.Measurement = testVerdictAvg, "registered, not finalized"
			res.Suggestion = "This registration is on chain but not finalized yet: wait for finality, do not resend it."
		default:
			res.Verdict, res.Measurement = testVerdictAvg, "other pq_data registered"
			res.Suggestion = "The validator has another PQ registration: sending this one overwrites it."
		}

		return res
	}

	res.Verdict, res.Measurement = testVerdictOk, "not registered"

	return res
}

// benchKeyLeaves returns the leaves of a key of the lifetime (the one-off leaves and the attestation window): the key
// that the keygen group times.
func benchKeyLeaves(lifetime uint64) (uint64, error) {
	layout, err := dvlayout.New(dvlayout.OrbitV0, dvlayout.RoleCore, 0)
	if err != nil {
		return 0, err
	}

	ranges, err := layout.KeyRanges(0, lifetime)
	if err != nil {
		return 0, err
	}

	return dvlayout.Count(ranges), nil
}

// Output files.

// pqRegEntryOf returns the file entry of a request, in ethstaker-deposit-cli's field order.
func pqRegEntryOf(r *regRequest) regEntry {
	e := regEntry{
		Role:          "validator",
		Calldata:      "0x" + hex.EncodeToString(r.Calldata),
		NetworkName:   r.NetworkName,
		CharonVersion: version.Version.String(),
	}

	if r.ChainID != nil {
		e.ChainID = r.ChainID.Uint64()
	}

	hx := func(b []byte) string { return "0x" + hex.EncodeToString(b) }

	switch r.Kind {
	case regKindConsolidation:
		e.BLSPubkey, e.TargetPubkey = hx(r.BLSPubkey[:]), hx(r.TargetPubkey[:])
	case regKindRegistration:
		sweep := int(r.SweepThreshold)
		pqData := pqreg.PQData(r.XMSSPubkey, r.VRFRoot)
		e.BLSPubkey, e.XMSSPubkey, e.VRFRoot, e.SweepThreshold = hx(r.BLSPubkey[:]), hx(r.XMSSPubkey[:]), hx(r.VRFRoot[:]), &sweep
		e.PQData, e.Signature = hx(pqData[:]), hx(r.Signature)
	default: // Izar deposits have their own file (izarEntryOf).
	}

	return e
}

// writeRegistrationFiles writes the requests that have calldata: EIP-8483 requests (registrations first) to
// pq_registrations/pq_registration_data-<unix seconds>.json, Izar deposits to deposits/deposit_data-<unix
// seconds>.json.
func writeRegistrationFiles(dir string, reqs []*regRequest, now time.Time) ([]string, error) {
	var (
		regs, cons []regEntry
		izars      []izarDepositEntry
		deps       []depositEntry
	)

	for _, r := range reqs {
		if r.failed || (r.Calldata == nil && r.Kind != regKindDeposit) {
			continue
		}

		switch r.Kind {
		case regKindDeposit:
			deps = append(deps, depositEntryOf(r))
		case regKindIzarDeposit:
			izars = append(izars, izarEntryOf(r))
		case regKindRegistration:
			regs = append(regs, pqRegEntryOf(r))
		case regKindConsolidation:
			cons = append(cons, pqRegEntryOf(r))
		default: // The kind is checked when the requests load.
		}
	}

	var paths []string

	for _, f := range []struct {
		sub, prefix string
		entries     any
		n           int
	}{
		{"pq_registrations", "pq_registration_data", append(regs, cons...), len(regs) + len(cons)},
		{"deposits", "deposit_data", izars, len(izars)},
		{"deposits", "deposit_data", deps, len(deps)},
	} {
		if f.n == 0 {
			continue
		}

		sub := filepath.Join(dir, f.sub)
		if err := os.MkdirAll(sub, 0o755); err != nil {
			return nil, errors.Wrap(err, "create output dir")
		}

		b, err := json.Marshal(f.entries)
		if err != nil {
			return nil, errors.Wrap(err, "marshal registration data")
		}

		path := filepath.Join(sub, fmt.Sprintf("%s-%d.json", f.prefix, now.Unix()))
		if err := os.WriteFile(path, b, 0o644); err != nil { //nolint:gosec // Public data.
			return nil, errors.Wrap(err, "write registration data")
		}

		paths = append(paths, path)
	}

	if len(paths) == 0 {
		return nil, errors.New("no complete request to write: each needs its calldata (and signature)")
	}

	return paths, nil
}

// HTTP helpers.

// elCall makes a JSON-RPC call; a JSON-RPC error (a revert) is returned as an error with its message and data.
func elCall(ctx context.Context, cfg *testRegistrationConfig, method string, params []any, out any) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return errors.Wrap(err, "marshal JSON-RPC request")
	}

	cleanURL, parsedURL, err := parseEndpointURL(cfg.ExecutionEndpoint)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cleanURL, bytes.NewReader(body))
	if err != nil {
		return errors.Wrap(err, "create JSON-RPC request")
	}

	req.Header.Set("Content-Type", "application/json")
	applyBasicAuth(req, parsedURL)

	resp, err := cfg.httpClient.Do(req)
	if err != nil {
		return errors.Wrap(err, "JSON-RPC request", z.Str("method", method))
	}
	defer resp.Body.Close()

	var rpc struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    any    `json:"data"`
		} `json:"error"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rpc); err != nil {
		return errors.Wrap(err, "decode JSON-RPC response", z.Str("method", method), z.Int("status", resp.StatusCode))
	}

	if rpc.Error != nil {
		return errors.New("JSON-RPC error: "+rpc.Error.Message, z.Str("method", method), z.Int("code", rpc.Error.Code), z.Any("data", rpc.Error.Data))
	}

	if err := json.Unmarshal(rpc.Result, out); err != nil {
		return errors.Wrap(err, "decode JSON-RPC result", z.Str("method", method))
	}

	return nil
}

// beaconGet GETs a beacon API path as JSON into out; a non-200 status is an error.
func beaconGet(ctx context.Context, cfg *testRegistrationConfig, path string, out any) error {
	cleanURL, parsedURL, err := parseEndpointURL(strings.TrimSuffix(cfg.BeaconEndpoint, "/") + path)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cleanURL, nil)
	if err != nil {
		return errors.Wrap(err, "create beacon request")
	}

	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, parsedURL)

	resp, err := cfg.httpClient.Do(req)
	if err != nil {
		return errors.Wrap(err, "beacon request", z.Str("path", path))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return beaconStatusError{status: resp.StatusCode, path: path}
	}

	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return errors.Wrap(err, "decode beacon response", z.Str("path", path))
	}

	return nil
}

type beaconStatusError struct {
	status int
	path   string
}

func (e beaconStatusError) Error() string {
	return fmt.Sprintf("beacon node returned %s for %s", httpStatusError(e.status), e.path)
}

func fetchBeaconValidator(ctx context.Context, cfg *testRegistrationConfig, pubkey []byte) (beaconValidator, bool, error) {
	return fetchBeaconValidatorAt(ctx, cfg, "head", pubkey)
}

// fetchBeaconValidatorAt returns the validator of pubkey in the state (head, finalized, ...), and false if it has none.
func fetchBeaconValidatorAt(ctx context.Context, cfg *testRegistrationConfig, state string, pubkey []byte) (beaconValidator, bool, error) {
	var out struct {
		Data beaconValidator `json:"data"`
	}

	err := beaconGet(ctx, cfg, "/eth/v1/beacon/states/"+state+"/validators/0x"+hex.EncodeToString(pubkey), &out)

	var nf beaconStatusError
	if errors.As(err, &nf) && (nf.status == http.StatusNotFound || nf.status == http.StatusBadRequest) {
		return beaconValidator{}, false, nil
	} else if err != nil {
		return beaconValidator{}, false, err
	}

	return out.Data, true, nil
}

// finalizedSlot returns the first slot of the finalized checkpoint's epoch.
func finalizedSlot(ctx context.Context, cfg *testRegistrationConfig) (uint64, error) {
	var fin struct {
		Data struct {
			Finalized struct {
				Epoch string `json:"epoch"`
			} `json:"finalized"`
		} `json:"data"`
	}
	if err := beaconGet(ctx, cfg, "/eth/v1/beacon/states/head/finality_checkpoints", &fin); err != nil {
		return 0, err
	}

	var spec struct {
		Data map[string]any `json:"data"`
	}
	if err := beaconGet(ctx, cfg, "/eth/v1/config/spec", &spec); err != nil {
		return 0, err
	}

	epoch, err := strconv.ParseUint(fin.Data.Finalized.Epoch, 10, 64)
	if err != nil {
		return 0, errors.Wrap(err, "parse finalized epoch")
	}

	spe, ok := spec.Data["SLOTS_PER_EPOCH"].(string)
	if !ok {
		return 0, errors.New("beacon spec without SLOTS_PER_EPOCH")
	}

	slots, err := strconv.ParseUint(spe, 10, 64)
	if err != nil || slots == 0 {
		return 0, errors.New("beacon spec without SLOTS_PER_EPOCH")
	}

	return epoch * slots, nil
}

// hx returns b in hex with a 0x prefix.
func hx(b []byte) string { return "0x" + hex.EncodeToString(b) }

// hexEqual compares two hex strings, ignoring case and a 0x prefix.
func hexEqual(a, b string) bool {
	return strings.EqualFold(strings.TrimPrefix(a, "0x"), strings.TrimPrefix(b, "0x"))
}

// Encoding helpers.

func decodeHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
	if err != nil {
		return nil, errors.Wrap(err, "decode hex")
	}

	return b, nil
}

// setHex decodes s into dst, which it must fill exactly.
func setHex(dst []byte, s string) error {
	b, err := decodeHex(s)
	if err != nil {
		return err
	}

	if len(b) != len(dst) {
		return errors.New("hex value has the wrong size", z.Int("size", len(b)), z.Int("expected", len(dst)))
	}

	copy(dst, b)

	return nil
}

func shortHex(b []byte) string {
	s := hex.EncodeToString(b)
	if len(s) > 16 {
		s = s[:16]
	}

	return "0x" + s
}

func isZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}

	return true
}

// weiString formats wei as ETH.
func weiString(wei *big.Int) string {
	f, _ := new(big.Float).Quo(new(big.Float).SetInt(wei), big.NewFloat(1e18)).Float64()
	return strconv.FormatFloat(f, 'f', -1, 64) + " ETH"
}

// depositEntry is an entry of deposits/deposit_data-<timestamp>.json for an EIP-8394 deposit proof of possession
// (charon create deposit): the binding, its message and the 2,264-byte leanXMSS signature at leaf 1. It has no calldata
// yet: the deposit contract is not fixed. The amount is not signed and goes into the deposit only.
type depositEntry struct {
	XMSSPubkey          string `json:"xmss_pubkey"`
	VRFRoot             string `json:"vrf_root"`
	ExecutionAddress    string `json:"execution_address"`
	MaxEffectiveBalance uint64 `json:"max_effective_balance"`
	ChainID             uint64 `json:"chain_id"`
	NetworkName         string `json:"network_name"`
	Leaf                uint32 `json:"leaf"`
	Message             string `json:"message"`
	Signature           string `json:"signature"`
	ValidatorIndex      string `json:"lock_validator_index,omitempty"`
	CharonVersion       string `json:"charon_version,omitempty"`
}

func depositEntryOf(r *regRequest) depositEntry {
	return depositEntry{
		XMSSPubkey:          hx(r.XMSSPubkey[:]),
		VRFRoot:             hx(r.VRFRoot[:]),
		ExecutionAddress:    hx(r.ExecutionAddress[:]),
		MaxEffectiveBalance: r.MaxEffectiveBalance,
		ChainID:             r.ChainID.Uint64(),
		NetworkName:         r.NetworkName,
		Leaf:                pqreg.DepositLeaf,
		Message:             hx(r.Message[:]),
		Signature:           hx(r.Signature),
		ValidatorIndex:      r.LockIdx,
		CharonVersion:       version.Version.String(),
	}
}
