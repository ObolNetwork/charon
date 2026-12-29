// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/pq"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// The one-off signing of a PQ key (flow spec §6.6): the EIP-8394 deposit binding at leaf 1 (charon alpha pq deposit),
// and the EIP-8483 migration proof of possession at leaf 0 (charon create registration). One request and one partial
// format serve every transport: all shares on one machine (sign --offline, create registration), files between cold
// machines (prepare, sign --offline --request, combine), and the Obol API (sign, fetch). The transport commands sign
// whatever kind the request names. Every signer checks the request against the PQ lock, its keystore and its one-off
// record; combine checks every partial and the signature against the lock.
//
// EIP-8394 is taken as ethereum/EIPs#12968 revises it (a draft): the binding, its message and the calldata are
// provisional until that PR merges and the contract's address is fixed (eth2util/pqregistration/eip8394.go).

const (
	// oneOffRequestVersion and oneOffPartialVersion version the request.json and partial-N.json formats. v0: they
	// change freely until a public devnet runs them.
	oneOffRequestVersion = "charon-pq-one-off-request/v0"
	oneOffPartialVersion = "charon-pq-one-off-partial/v0"
	oneOffRecordVersion  = pq.OneOffSidecarVersion

	// oneOffRecordsDir is the directory next to a keystore that holds the leaf records of its share used for
	// one-offs, one subdirectory per operator index.
	oneOffRecordsDir = pq.OneOffRecordsDir
	// oneOffRecordFile is tlxmss's leaf record of the partition at leaf 0: the one-off region.
	oneOffRecordFile = "leafguard-0"
	// oneOffSidecarFile binds a one-off record to the lock's chain and keeps the messages it signed (N35: the tlxmss
	// record has no chain field).
	oneOffSidecarFile = pq.OneOffSidecarFile

	// unsafeOneOffFlag lifts the one-off record checks. Its name says what it risks (N34).
	unsafeOneOffFlag = "unsafe-risk-key-leakage"
	// unsafeCredsFlag allows a deposit binding to withdrawal credentials other than the cluster lock's.
	unsafeCredsFlag = "unsafe-change-withdrawal-credentials"
	// dormantOneOffsFlag enables the dormant one-off leaves (dvlayout.OneOffKind.Dormant): leaf 1, the deposit binding.
	dormantOneOffsFlag = "enable-dormant-one-offs"
	// dormantOneOffsHelp is the help of dormantOneOffsFlag.
	dormantOneOffsHelp = "Allow signing the dormant one-off leaves, which have no consensus consumer yet: leaf 1, the EIP-8394 deposit binding as ethereum/EIPs#12968 revises it (and leaf 2, the exit, which no command signs). At consensus-specs v1.7.3 Izar deposits are unsigned and exits are EL withdrawal requests, so a binding signed now burns a sign-once leaf for a draft that may change or not ship. Off by default."

	// guardRecordSize and the offsets of tlxmss's leaf record header (src/guard.rs): magic, version, public key,
	// signer-input digest, search version, operator, first leaf.
	guardRecordSize  = 2754
	guardPubkeyAt    = 12
	guardOperatorAt  = 88
	guardFirstLeafAt = 92
	guardMagic       = "TLXMSSLG"
)

// oneOffSigner is one key share's view of the one-off signing steps (tlxmss, pq build tag).
type oneOffSigner interface {
	Round1(leaf uint32, quorum []int, context [32]byte) ([pqdv.ShareSize]byte, error)
	Round2(leaf uint32, msg [pqdv.RootSize]byte, quorum []int, rho [pqdv.ShareSize]byte, proof []byte) ([]byte, error)
	Close()
}

// oneOffCombiner is the public combining handle of a key (tlxmss, pq build tag).
type oneOffCombiner interface {
	Proof(leaf uint32) ([]byte, error)
	CheckRho(leaf uint32, rho [pqdv.ShareSize]byte) error
	CombineRound1(leaf uint32, quorum []int, shares [][pqdv.ShareSize]byte) ([pqdv.ShareSize]byte, error)
	// CombineRound2 returns the signature, verified against the key.
	CombineRound2(leaf uint32, msg [pqdv.RootSize]byte, quorum []int, rho [pqdv.ShareSize]byte, shares [][]byte) ([]byte, error)
	Close()
}

// pqOneOffAPI is the Obol API of PQ one-off partials, the asynchronous transport.
//
// TODO(pq): the Obol API has no PQ endpoints yet. Proposed, mirroring the BLS deposit endpoints:
// POST /pq/one_off/partials/{lock_hash}/{share_index} with a partial, and GET /pq/one_off/{lock_hash}/{request_hash}
// returning the posted partials. The API stores bytes and grants nothing: combine checks everything against the lock.
type pqOneOffAPI interface {
	PostOneOffPartial(ctx context.Context, lockHash string, partial oneOffPartial) error
	GetOneOffPartials(ctx context.Context, lockHash, requestHash string) ([]oneOffPartial, error)
}

// obolOneOffAPI is the Obol API client of PQ one-off partials, until the endpoints exist.
type obolOneOffAPI struct{}

func (obolOneOffAPI) PostOneOffPartial(context.Context, string, oneOffPartial) error {
	return errors.New("the Obol API has no PQ one-off endpoints yet: exchange partial files and use charon alpha pq deposit combine")
}

func (obolOneOffAPI) GetOneOffPartials(context.Context, string, string) ([]oneOffPartial, error) {
	return nil, errors.New("the Obol API has no PQ one-off endpoints yet: exchange partial files and use charon alpha pq deposit combine")
}

// oneOffRequest is request.json: what to sign, per validator. Each signer recomputes the message from the binding; the
// signing root is a check.
type oneOffRequest struct {
	Version     string        `json:"version"`
	LockHash    string        `json:"lock_hash"`
	ForkVersion string        `json:"fork_version"`
	ChainID     uint64        `json:"chain_id"`
	NetworkName string        `json:"network_name"`
	Entries     []oneOffEntry `json:"entries"`
}

// oneOffEntry is one message of one validator.
type oneOffEntry struct {
	MessageType string `json:"message_type"`
	XMSSPubkey  string `json:"xmss_pubkey"`
	VRFRoot     string `json:"vrf_root"`
	Leaf        uint32 `json:"leaf"`
	// The deposit binding: the chain id, the contract, the key, the VRF root (vrf_material), the withdrawal credentials
	// and the sweep threshold. The amount is not signed; it goes into the deposit and finalize calldata.
	WithdrawalCredentials string `json:"withdrawal_credentials,omitempty"`
	DepositContract       string `json:"deposit_contract,omitempty"`
	AmountGwei            uint64 `json:"amount_gwei,omitempty"`
	// The registration binding: the chain id and the BLS key, and the sweep threshold of the calldata.
	BLSPubkey string `json:"bls_pubkey,omitempty"`
	// SweepThreshold is in whole ETH, for both kinds (a deposit signs it in gwei).
	SweepThreshold *uint64 `json:"sweep_threshold,omitempty"`
	SigningRoot    string  `json:"signing_root"`
	// Quorums are the quorums that may sign, in order of preference; combine takes the first complete one.
	Quorums [][]int `json:"quorums"`
	// Rho is the leaf's round-1 value, precomputed or from a round 1 of t shares; every signer checks it against the
	// proven commitment before round 2.
	Rho string `json:"rho,omitempty"`
	// CommitmentProof is the leaf's commitment c_e with its SSZ proof against the lock's cache root, for a signer
	// without the cache.
	CommitmentProof string `json:"commitment_proof"`
}

// oneOffPartial is a partial bundle, partial-<operators>.json: the round-2 outputs of the local shares of one signer
// run for a request, one entry per (validator, operator). It names its request, lock and chain, so combine can take
// bundles in any order and refuse a stale one.
type oneOffPartial struct {
	Version     string               `json:"version"`
	LockHash    string               `json:"lock_hash"`
	RequestHash string               `json:"request_hash"`
	ForkVersion string               `json:"fork_version"`
	ChainID     uint64               `json:"chain_id"`
	NetworkName string               `json:"network_name"`
	Operators   []int                `json:"operators"`
	Entries     []oneOffPartialEntry `json:"entries"`
}

// oneOffPartialEntry is the round-2 output of one operator's share of one validator, one block per quorum of the
// request that holds the operator.
type oneOffPartialEntry struct {
	Operator   int                `json:"operator"`
	XMSSPubkey string             `json:"xmss_pubkey"`
	Leaf       uint32             `json:"leaf"`
	Blocks     []oneOffQuorumPart `json:"blocks"`
}

type oneOffQuorumPart struct {
	Quorum []int  `json:"quorum"`
	Shares string `json:"shares"`
}

// oneOffSidecar is charon-one-off.json in a share's records directory: the chain the record is bound to and the
// messages it signed at the one-off leaves. The key ceremony and the dealer write it at creation.
type oneOffSidecar = pq.OneOffSidecar

// oneOffItem is a checked entry.
type oneOffItem struct {
	Kind     string
	LockIdx  int
	Pin      pqdv.Pin
	XMSS     [pqreg.XMSSPubkeySize]byte
	VRF      [pqreg.VRFRootSize]byte
	Leaf     uint32
	Msg      [pqreg.MessageSize]byte
	Quorums  [][]int
	Rho      [pqdv.ShareSize]byte
	HasRho   bool
	Proof    []byte
	Creds    [pqreg.CredentialsSize]byte
	Contract [20]byte
	Amount   uint64 // gwei
	BLS      [pqreg.BLSPubkeySize]byte
	Sweep    uint64 // whole ETH
}

// oneOffShare is a key share with what opening it takes.
type oneOffShare struct {
	Path     string
	Password []byte
	// Cache is the public cache next to the keystore, empty if there is none (a signer-only open).
	Cache   string
	Records string
	Index   int
	XMSS    [pqreg.XMSSPubkeySize]byte
	LockIdx int
	Pin     pqdv.Pin
}

// oneOffLock is a verified PQ lock with its chain.
type oneOffLock struct {
	pq.Lock

	Dir         string
	ForkVersion [4]byte
	ChainID     uint64
	NetworkName string
	// AllowCredsChange lets a deposit binding name withdrawal credentials other than the lock's (unsafeCredsFlag).
	AllowCredsChange bool
	// be opens tlxmss signers and combiners; tests replace it.
	be oneOffBackend
}

// oneOffBackend is the tlxmss side of one-off signing: the pq build's functions, or fakes in tests.
type oneOffBackend struct {
	openSigner   func(share oneOffShare, provision bool) (oneOffSigner, error)
	openCombiner func(pin pqdv.Pin, cache string) (oneOffCombiner, error)
	recordsHeld  func(dir string) (bool, error)
}

// defaultOneOffBackend is the build's backend; CLI tests swap it for fakes.
var defaultOneOffBackend = oneOffBackend{openSigner: openOneOffSigner, openCombiner: openOneOffCombiner, recordsHeld: recordsHeld}

func (b oneOffBackend) withDefaults() oneOffBackend {
	if b.openSigner == nil {
		b.openSigner = defaultOneOffBackend.openSigner
	}

	if b.openCombiner == nil {
		b.openCombiner = defaultOneOffBackend.openCombiner
	}

	if b.recordsHeld == nil {
		b.recordsHeld = defaultOneOffBackend.recordsHeld
	}

	return b
}

type pqDepositConfig struct {
	LockFile     string
	Keystores    []string
	PasswordFile string
	// Message is the kind of one-off that the command builds: deposit (charon alpha pq deposit) or registration
	// (charon create registration).
	Message         string
	WithdrawalAddrs []string
	CredsPrefix     string
	ChangeCreds     bool
	DepositContract string
	AmountETH       uint64
	Format          string
	BLSLockFile     string
	BLSPubkeys      []string
	SweepETH        uint64
	// Consolidations are the EIP-8483 consolidations of charon create registration: source BLS key → target BLS key.
	Consolidations   map[string]string
	ChainID          uint64
	NetworkName      string
	ValidatorPubkeys []string
	ValidatorIdxs    []int
	JSON             bool
	RequestFile      string
	RhoFile          string
	PartialFiles     []string
	PartialsDir      string
	OutputDir        string
	Offline          bool
	Ceremony         bool
	PublishAddress   string
	PublishTimeout   time.Duration
	Unsafe           bool
	// EnableDormant allows the dormant one-off leaves (--enable-dormant-one-offs).
	EnableDormant bool
	// Dealer expects the lock's keys to be a trusted dealer's (charon create cluster --pq --dealer).
	Dealer bool
	Log    log.Config

	// extra are requests written with the signed ones: charon create registration's consolidations.
	extra []*regRequest
	// blsByIdx are the BLS keys of the registering lock validators, set by charon create registration.
	blsByIdx map[int]string

	// networkFlags are the network flags given on the command line, refused with --offline.
	networkFlags []string
	// result collects the --json result.
	result *cliResult

	// now, newAPI and backend are replaced in tests.
	now     func() time.Time
	newAPI  func(addr string, timeout time.Duration) (pqOneOffAPI, error)
	backend oneOffBackend
}

// withResult returns c with a result to collect entries in, for runs without the command wrapper.
func (c pqDepositConfig) withResult() pqDepositConfig {
	if c.result == nil {
		c.result = newCLIResult("")
	}

	return c
}

func newPQDepositCmd(cmds ...*cobra.Command) *cobra.Command {
	root := &cobra.Command{
		Use:   "deposit",
		Short: "Sign the EIP-8394 deposit bindings of experimental post-quantum validators (dormant)",
		Long: `Sign the deposit binding of new post-quantum (threshold leanXMSS) validators at their fixed leaf 1, once per key: the
EIP-8394 deposit message as ethereum/EIPs#12968 revises it (provisional until it merges).

Dormant: leaf 1 has no consensus consumer yet. At consensus-specs v1.7.3 Izar deposits are unsigned (charon alpha test
registration --request izar-deposit builds and checks them), so every command here refuses a deposit binding unless
--` + dormantOneOffsFlag + ` is given. The commands still sign the requests of charon create registration (leaf 0). It binds the chain, the
deposit contract, the key, its VRF root, the withdrawal credentials (the cluster lock's by default) and the sweep
threshold; the amount is not signed. One signature serves both a direct deposit and a preregistration, which reserves
the key for this binding for good (no value; anyone may later fund it with the finalize calldata). The output,
deposits/deposit_data-<timestamp>.json, has one entry per validator with the deposit, preregister and finalize
calldata. Charon never sends a transaction.

Every command takes a batch: all validators of the lock by default, or --validator-indices or --pubkeys. Entries fail
one by one (exit 3) unless a safety check fails, which refuses the whole run (exit 2) before anything is signed. No
command prompts or reads stdin: a missing input fails with an error naming its flag. --json prints one result object.

All shares on one machine: sign --offline --validator-private-keys. Separate cold machines: prepare, sign --offline
--request on each, combine. Through the Obol API: sign --request, then fetch. The transport commands also sign the
request of charon create registration --prepare. Requires a charon built with the pq build tag. Not for use with real
funds.

` + exitCodesHelp,
		Example: `  # Blank keys now, withdrawal addresses later.
  # 1. Make the keys with no deposit binding: a key ceremony, run by every operator, never signs one.
  charon alpha pq dkg --lock-file .charon/cluster-lock.json --pq-layout orbit-v0 --pq-role core --pq-vrf-slots 8192
  #    Or, for disposable keys, a trusted dealer that makes every operator's directory at once. A dealer sees every
  #    secret: every command that loads its lock needs --dealer, and refuses it without.
  charon create cluster --pq --dealer --pq-no-deposit --nodes 4 --threshold 3 --num-validators 2 \
    --network hoodi --pq-layout orbit-v0 --pq-role core --pq-devnet-lifetime --pq-vrf-slots 8192 --cluster-dir dealt
  #    Both write each share's one-off records (one_off_records/<operator>, bound to the lock's chain) and the one-off
  #    round 1 (one_off_rho.json) next to its keystore, so nothing below needs an override or a round-1 exchange.

  # 2. Later, once the withdrawal addresses and the final contract address are known, sign every binding in one batch
  #    on a cold machine that holds threshold many shares of each key (no network). --withdrawal-addresses takes one
  #    address for all validators or one per validator in lock order. If the cluster lock already names withdrawal
  #    addresses, a different one also needs --` + unsafeCredsFlag + ` here (and on every signer and
  #    combine below). For the dealer's keys of step 1, with the shares of operators 0, 1 and 2:
  charon alpha pq deposit sign --offline --dealer --enable-dormant-one-offs --lock-file dealt/node0/pq/cluster-lock.json \
    --validator-private-keys "$(ls dealt/node0/pq/validator_*/keystore.json dealt/node1/pq/validator_*/keystore.json dealt/node2/pq/validator_*/keystore.json | paste -sd, -)" \
    --withdrawal-addresses 0x...,0x... --deposit-contract 0x... --sweep-threshold 2048 --output-dir out \
    --json > sign-result.json
  #    (keys of a key ceremony: drop --dealer and give each operator's pq/cluster-lock.json and keystores).
  #    Or, with each operator's share on its own cold machine, one bundle per machine. prepare takes each key's rho
  #    from the one_off_rho.json next to the lock:
  charon alpha pq deposit prepare --dealer --enable-dormant-one-offs --lock-file dealt/node0/pq/cluster-lock.json \
    --withdrawal-addresses 0x...,0x... --deposit-contract 0x... --sweep-threshold 2048 --request request.json
  #    On the cold machine of each operator i (any threshold many), next to its own lock and shares:
  charon alpha pq deposit sign --offline --dealer --enable-dormant-one-offs --lock-file dealt/node<i>/pq/cluster-lock.json \
    --request request.json --partials-dir .
  charon alpha pq deposit combine --dealer --enable-dormant-one-offs --lock-file dealt/node0/pq/cluster-lock.json \
    --request request.json --output-dir out --json     # any order, any machine

  # 3. On an online machine: check each key is unused, then send the calldata with any wallet.
  charon alpha test registration --request deposit --registration-file out/deposits/deposit_data-*.json \
    --deposit-contract 0x... --execution-endpoint http://localhost:8545 --json
  jq -r '.[].preregister_calldata' out/deposits/deposit_data-*.json   # preregister now, finalize when funded`,
	}

	root.AddCommand(cmds...)

	return root
}

func bindPQDepositLockFlags(cmd *cobra.Command, c *pqDepositConfig) {
	f := cmd.Flags()
	f.StringVar(&c.LockFile, "lock-file", ".charon/pq/cluster-lock.json", "PQ cluster lock (charon alpha pq dkg, v2.0.0). Each validator's public cache is read from validator_<index>/cache.ssz next to it.")
	f.Uint64Var(&c.ChainID, "chain-id", 0, "Chain id of the lock's network; required when charon does not know its fork version.")
	f.StringVar(&c.NetworkName, "network-name", "", "network_name of the output files; required when charon does not know the lock's fork version.")
	f.BoolVar(&c.Dealer, "dealer", false, "Expect the PQ lock's keys to be a trusted dealer's (charon create cluster --pq --dealer), who saw every secret. Without it a dealer's lock is refused, and with it a key ceremony's.")
	f.BoolVar(&c.JSON, "json", false, "Print one JSON result object to stdout: entries with per-entry status, written files, errors with stable codes. Logs go to stderr.")
	f.BoolVar(&c.EnableDormant, dormantOneOffsFlag, false, dormantOneOffsHelp)
	bindLogFlags(f, &c.Log)
}

// checkDormantOneOffs refuses the items of a dormant one-off kind (the deposit binding at leaf 1) unless
// --enable-dormant-one-offs is given: no consensus consumer reads them at consensus-specs v1.7.3.
func checkDormantOneOffs(c pqDepositConfig, items []oneOffItem) error {
	for _, it := range items {
		var kind dvlayout.OneOffKind

		switch it.Leaf {
		case dvlayout.DepositBindingLeaf:
			kind = dvlayout.OneOffDepositBinding
		case dvlayout.ExitLeaf:
			kind = dvlayout.OneOffExit
		default:
			continue
		}

		if kind.Dormant() && !c.EnableDormant {
			return usageErr(errors.Wrap(dvlayout.ErrDormantOneOff, "give --"+dormantOneOffsFlag+" to sign a deposit binding (no consensus consumer yet)", z.U64("leaf", uint64(it.Leaf))))
		}
	}

	return nil
}

// bindPQDepositSelectFlags binds the batch selection of lock validators.
func bindPQDepositSelectFlags(cmd *cobra.Command, c *pqDepositConfig) {
	f := cmd.Flags()
	f.IntSliceVar(&c.ValidatorIdxs, "validator-indices", nil, "Indexes of the lock validators to include, comma separated; empty includes every validator of the lock. Per-validator lists such as --withdrawal-addresses follow the selected validators in lock order.")
	f.StringSliceVar(&c.ValidatorPubkeys, "pubkeys", nil, "leanXMSS public keys of the lock validators to include, instead of --validator-indices.")
}

func bindPQDepositMessageFlags(cmd *cobra.Command, c *pqDepositConfig) {
	c.Message = regKindDeposit

	f := cmd.Flags()
	f.StringVar(&c.DepositContract, "deposit-contract", "", "Address of the EIP-8394 deposit contract (not fixed yet). It is part of the signed message: a binding to a wrong address burns the key's sign-once leaf.")
	f.StringSliceVar(&c.WithdrawalAddrs, "withdrawal-addresses", nil, "Withdrawal address, one for all selected validators or one per selected validator in lock order; empty uses the cluster lock's. A different address needs --"+unsafeCredsFlag+". A binding is permanent: never use a placeholder.")
	f.BoolVar(&c.ChangeCreds, unsafeCredsFlag, false, "Allow --withdrawal-addresses to differ from the cluster lock's withdrawal addresses. Every signer and combine need it too.")
	f.StringVar(&c.CredsPrefix, "withdrawal-credentials-prefix", "", "Withdrawal credentials prefix 0x01 or 0x02; empty uses 0x02 for a compounding cluster, else 0x01.")
	f.Uint64Var(&c.SweepETH, "sweep-threshold", 0, "Sweep threshold in whole ETH, 0 for none or 32 to 2048. It is signed.")
	f.Uint64Var(&c.AmountETH, "amount", 32, "Amount in whole ETH of the deposit and finalize calldata. It is not signed: any funder may choose another.")
	bindLeanXMSSFormatFlag(cmd, c)
}

func bindLeanXMSSFormatFlag(cmd *cobra.Command, c *pqDepositConfig) {
	cmd.Flags().StringVar(&c.Format, "leanxmss-format", string(pqreg.PinnedFormat), "leanXMSS wire format: leanxmss-160-v1, the lean-xmss format that charon's tlxmss pin signs (P ‖ root keys, big-endian leaf index).")
}

func bindPQDepositKeyFlags(cmd *cobra.Command, c *pqDepositConfig) {
	f := cmd.Flags()
	f.StringSliceVar(&c.Keystores, "validator-private-keys", nil, "tlxmss keystores (key shares) to sign with, comma separated; empty uses validator_*/keystore.json next to the lock. Each share's one-off record must be in one_off_records/<operator index> next to its keystore.")
	f.StringVar(&c.PasswordFile, "keystore-password-file", "", "Password file of all keystores; empty reads keystore.txt next to each keystore. Never prompted for.")
	f.BoolVar(&c.Unsafe, unsafeOneOffFlag, false, "Developer override: sign even if a share's one-off record is missing (a fresh one is made) or not bound to the lock's chain. The key ceremony and charon create cluster --pq --dealer write both, so only keys made otherwise need it. A missing record may have signed another message at the same leaf: this risks key leakage. Never use it with real funds.")
}

func bindPQDepositOutputFlags(cmd *cobra.Command, c *pqDepositConfig) {
	cmd.Flags().StringVar(&c.OutputDir, "output-dir", ".charon", "Directory of the output files: deposits/deposit_data-<timestamp>.json for deposit bindings, pq_registrations/pq_registration_data-<timestamp>.json for registrations, one file per run.")
}

func bindPQDepositAPIFlags(cmd *cobra.Command, c *pqDepositConfig) {
	cmd.Flags().StringVar(&c.PublishAddress, publishAddress.String(), "https://api.obol.tech/v1", "The URL of the remote API.")
	cmd.Flags().DurationVar(&c.PublishTimeout, publishTimeout.String(), time.Minute, "Timeout of each remote API request.")
}

// pqDepositRunE initialises the logger (stderr), notes the network flags given, runs the command and prints the
// --json result.
func pqDepositRunE(c *pqDepositConfig, command string, runFunc func(context.Context, pqDepositConfig) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		if err := log.InitLogger(c.Log); err != nil {
			return err
		}

		cfg := *c
		cfg.result = newCLIResult(command)

		for _, name := range []string{publishAddress.String(), publishTimeout.String(), "ceremony"} {
			if fl := cmd.Flags().Lookup(name); fl != nil && fl.Changed {
				cfg.networkFlags = append(cfg.networkFlags, "--"+name)
			}
		}

		err := runFunc(cmd.Context(), cfg)

		if cfg.JSON {
			sortEntries(cfg.result)
			cfg.result.finish(err)

			if werr := cfg.result.writeJSON(cmd.OutOrStdout()); werr != nil && err == nil {
				err = werr
			}
		}

		return err
	}
}

// sortEntries puts the result entries in lock order.
func sortEntries(res *cliResult) {
	slices.SortStableFunc(res.Entries, func(a, b cliEntry) int {
		switch {
		case a.Index == nil && b.Index == nil:
			return 0
		case a.Index == nil:
			return 1
		case b.Index == nil:
			return -1
		default:
			return *a.Index - *b.Index
		}
	})
}

func newPQDepositSignCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign the one-off messages of a batch of validators with local key shares",
		Long: `Sign a one-off message of each selected post-quantum key.
- With --offline and no --request (all shares on one machine): signs with the local --validator-private-keys of
  each selected key (threshold many at least), combines, verifies and writes one output file for the batch. Each
  share updates its own one-off record. A key with too few local shares fails alone (exit 3).
- With --offline --request: signs every entry of the request that a local share holds and writes one partial
  bundle, partial-<operators>.json, after checking it in full against the request and the lock. Combine takes the
  bundles in any order.
- With --request and without --offline: posts the bundle to the Obol API, for charon alpha pq deposit fetch.
- With --ceremony: the synchronous ceremony over the cluster's p2p connections (not implemented yet).
Every share's one-off record must be next to its keystore, bound to the lock's chain, and not held by a running
signer. All shares are checked before any signs: one refusal stops the run with nothing signed (exit 2).
--offline refuses the network flags (--publish-address, --publish-timeout, --ceremony).

` + exitCodesHelp,
		Example: `  # All shares on one machine: every validator of the lock, to the lock's withdrawal addresses.
  charon alpha pq deposit sign --offline --deposit-contract 0x... --sweep-threshold 2048 --json

  # A cold machine signs a request from prepare and writes its partial bundle.
  charon alpha pq deposit sign --offline --request request.json --partials-dir /media/usb --json`,
		Args: cobra.NoArgs,
		RunE: pqDepositRunE(&c, "charon alpha pq deposit sign", runFunc),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositSelectFlags(cmd, &c)
	bindPQDepositMessageFlags(cmd, &c)
	bindPQDepositKeyFlags(cmd, &c)
	bindPQDepositOutputFlags(cmd, &c)
	bindPQDepositAPIFlags(cmd, &c)

	f := cmd.Flags()
	f.BoolVar(&c.Offline, "offline", false, "Sign on this machine without any network access.")
	f.BoolVar(&c.Ceremony, "ceremony", false, "Sign in a synchronous ceremony with the other operators over the cluster's p2p connections (not implemented yet).")
	f.StringVar(&c.RequestFile, "request", "", "A request.json written by charon alpha pq deposit prepare or charon create registration --prepare.")
	f.StringVar(&c.PartialsDir, "partials-dir", ".", "With --offline --request: directory of the partial bundle to write, partial-<operators>.json.")

	return cmd
}

func newPQDepositPrepareCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "prepare",
		Short: "Write one request bundle of a batch of validators for signers on separate machines",
		Long: `Write one request bundle for the batch: its version, chain, lock hash and per validator the key, its fixed leaf,
the exact binding and message, the quorums, the leaf's round-1 value rho and its commitment proof against the lock's
cache root, so that a signer needs neither the cache nor a network. It needs no key share. Every signer checks the
request against the lock. A validator without a round-1 value (--rho-file) or leaf data fails alone (exit 3) and is
left out of the bundle. The request path must not exist yet.

` + exitCodesHelp,
		Example: `  # A request for validators 0 to 2, bound to one new withdrawal address.
  charon alpha pq deposit prepare --validator-indices 0,1,2 --withdrawal-addresses 0x... --` + unsafeCredsFlag + ` \
    --deposit-contract 0x... --request request.json --json`,
		Args: cobra.NoArgs,
		RunE: pqDepositRunE(&c, "charon alpha pq deposit prepare", runFunc),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositSelectFlags(cmd, &c)
	bindPQDepositMessageFlags(cmd, &c)

	f := cmd.Flags()
	f.StringVar(&c.RequestFile, "request", "request.json", "Path of the request bundle to write; it must not exist.")
	f.StringVar(&c.RhoFile, "rho-file", "", "Precomputed round-1 values of the one-off leaves, {\"<xmss_pubkey>\": {\"<leaf>\": \"<rho>\"}}, each checked against the cache; empty reads the one_off_rho.json of each validator_* directory next to the lock, which the key ceremony and the dealer write. A validator without one is left out.")

	return cmd
}

func newPQDepositCombineCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "combine",
		Short: "Combine the partial bundles of a request, in any order, and write the output file",
		Long: `Combine the partial bundles of a request, in any order: each is checked against the lock and the request, and a
bundle of another request, lock or chain is reported under rejected and skipped. Per validator, the first complete
quorum is combined and the signature verified against the lock's key; a validator without a complete quorum is
reported with the operators that signed and those missing (exit 3). The output file holds every validator that has
a quorum.

` + exitCodesHelp,
		Example: `  # Combine whatever partial bundles have arrived; rerun once the missing operators send theirs.
  charon alpha pq deposit combine --request request.json --partials partial-0.json,partial-2.json,partial-3.json --json`,
		Args: cobra.NoArgs,
		RunE: pqDepositRunE(&c, "charon alpha pq deposit combine", runFunc),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositOutputFlags(cmd, &c)
	cmd.Flags().BoolVar(&c.ChangeCreds, unsafeCredsFlag, false, "Accept a deposit binding to withdrawal credentials other than the cluster lock's.")

	f := cmd.Flags()
	f.StringVar(&c.RequestFile, "request", "request.json", "The request bundle the partials sign.")
	f.StringSliceVar(&c.PartialFiles, "partials", nil, "The partial bundles, in any order; empty reads partial-*.json next to the request.")

	return cmd
}

func newPQDepositFetchCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "fetch", //nolint:goconst // A command name, as the other fetch commands.
		Short: "Fetch the partials of a request from the Obol API, combine them and write the output file",
		Long: `Fetch the partials of a request from the Obol API and combine them as charon alpha pq deposit combine does. Each API
request times out after --publish-timeout; an API error exits 4.

` + exitCodesHelp,
		Example: `  charon alpha pq deposit fetch --request request.json --json`,
		Args:    cobra.NoArgs,
		RunE:    pqDepositRunE(&c, "charon alpha pq deposit fetch", runFunc),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositOutputFlags(cmd, &c)
	bindPQDepositAPIFlags(cmd, &c)
	cmd.Flags().BoolVar(&c.ChangeCreds, unsafeCredsFlag, false, "Accept a deposit binding to withdrawal credentials other than the cluster lock's.")

	cmd.Flags().StringVar(&c.RequestFile, "request", "request.json", "The request bundle the partials sign.")

	return cmd
}

// Run functions.

func runPQDepositSign(ctx context.Context, c pqDepositConfig) error {
	switch {
	case c.Ceremony && c.Offline:
		return usageErr(errors.New("--ceremony needs the network: drop --offline, or drop --ceremony to sign on this machine"))
	case c.Ceremony:
		return runOneOffCeremony(ctx, c)
	case c.Offline && len(c.networkFlags) > 0:
		return usageErr(errors.New("--offline signs without any network access: drop " + strings.Join(c.networkFlags, ", ")))
	case c.Offline && c.RequestFile == "":
		return runOneOffLocal(ctx, c)
	case c.RequestFile == "":
		return usageErr(errors.New("sign needs --request (from charon alpha pq deposit prepare), --offline for all shares on this machine, or --ceremony"))
	default:
		return runOneOffSignRequest(ctx, c)
	}
}

// runOneOffCeremony is the synchronous p2p ceremony (level 2).
//
// TODO(pq): follow charon alpha proposer edit (dkg.ProposerConfigEditConfig): all operators run the command at the same
// time with the same flags; connect to the lock's peers over the relays; agree on the request hash (each node builds
// the request from its flags and the lock, and refuses a peer with another hash); exchange the round-1 shares of the
// one-off leaves over the cluster's authenticated connections if the request has no rho; each node runs round 2 for the
// quorums that hold it, after the same record checks as sign --offline, and broadcasts its partial; every node
// combines the first complete quorum, verifies and writes the output files. The request and partial formats are the
// ones of the file transport.
func runOneOffCeremony(context.Context, pqDepositConfig) error {
	return usageErr(errors.New("the synchronous one-off ceremony is not implemented yet: use --offline, or prepare, sign --offline --request and combine"))
}

// selectedValidators returns the lock validators of --validator-indices or --pubkeys, all by default, in lock order.
func selectedValidators(c pqDepositConfig, lock oneOffLock) ([]int, error) {
	return selectValidators(len(lock.Validators), func(i int) string { return lock.Validators[i].XMSSPubKey }, c.ValidatorIdxs, c.ValidatorPubkeys)
}

// failEntry records a failed entry and logs it.
func failEntry(ctx context.Context, c pqDepositConfig, it oneOffItem, code string, err error) {
	log.Warn(ctx, "One-off entry failed", err, z.Int("index", it.LockIdx), z.Str("xmss_pubkey", shortHex(it.XMSS[:])), z.Str("code", code))

	e := entryOf(it)
	e.Status, e.Error = entryFailed, entryError(code, err)
	c.result.addEntry(e)
}

func entryError(code string, err error) *cliErrorJSON {
	return &cliErrorJSON{Code: code, Message: err.Error()}
}

// entryOf returns the result entry of an item, without its status.
func entryOf(it oneOffItem) cliEntry {
	e := cliEntry{Index: new(it.LockIdx), MessageType: it.Kind, XMSSPubkey: hx(it.XMSS[:])}
	if it.Kind == regKindRegistration {
		e.BLSPubkey = hx(it.BLS[:])
	}

	return e
}

// runOneOffLocal signs with the local shares of each selected key, combines and writes one output file (mode A).
func runOneOffLocal(ctx context.Context, c pqDepositConfig) error {
	c = c.withResult()

	lock, err := loadOneOffLock(c)
	if err != nil {
		return err
	}

	sel, err := selectedValidators(c, lock)
	if err != nil {
		return err
	}

	shares, err := loadOneOffShares(c, lock)
	if err != nil {
		return err
	}

	// Only the shares of the selected validators sign.
	shares = slices.DeleteFunc(shares, func(s oneOffShare) bool { return !slices.Contains(sel, s.LockIdx) })
	if len(shares) == 0 {
		return usageErr(errors.New("no local key share of a selected validator: give --validator-private-keys"))
	}

	byKey := make(map[int][]oneOffShare)

	for _, s := range shares {
		if s.Cache == "" {
			return usageErr(errors.New("all shares on one machine needs the public cache next to each keystore", z.Str("keystore", s.Path)))
		}

		byKey[s.LockIdx] = append(byKey[s.LockIdx], s)
	}

	req, err := oneOffRequestFromFlags(c, lock, sel)
	if err != nil {
		return err
	}

	all, err := checkOneOffRequest(req, lock, false)
	if err != nil {
		return err
	}

	if err := checkDormantOneOffs(c, all); err != nil {
		return err
	}

	local := make(map[int]map[int]*oneOffShare) // lock index → operator → share

	for i := range shares {
		s := &shares[i]
		if local[s.LockIdx] == nil {
			local[s.LockIdx] = make(map[int]*oneOffShare)
		}

		local[s.LockIdx][s.Index] = s
	}

	// A key with too few local shares fails alone; every share signs, so each updates its own record.
	var items []oneOffItem

	for _, it := range all {
		it.Quorums = localQuorums(it.Pin, local[it.LockIdx])
		if len(it.Quorums) == 0 {
			failEntry(ctx, c, it, codeInsufficientShares, errors.New(strconv.Itoa(len(local[it.LockIdx]))+" local key shares, threshold "+
				strconv.Itoa(it.Pin.Threshold)+": give more --validator-private-keys"))

			continue
		}

		items = append(items, it)
	}

	if len(items) == 0 {
		return partialErr(len(all), len(all))
	}

	// Preflight: every signing share's record is checked and opened before any share signs; one refusal stops the run.
	signers := make(map[*oneOffShare]oneOffSigner)
	defer func() {
		for _, s := range signers {
			s.Close()
		}
	}()

	for i := range shares {
		s := &shares[i]
		if len(itemsOf(items, s.XMSS)) == 0 {
			continue
		}

		signer, err := openCheckedSigner(ctx, *s, items, lock, c.Unsafe)
		if err != nil {
			return err
		}

		signers[s] = signer
	}

	// Round 1 (message independent): a key whose round-1 value fails alone.
	kept := items[:0]

	for _, it := range items {
		quorum := it.Quorums[0]

		rho, proof, err := localRound1(lock, it, quorum, func(op int) oneOffSigner { return signers[local[it.LockIdx][op]] }, byKey[it.LockIdx][0].Cache)
		if err != nil {
			failEntry(ctx, c, it, codeLeafData, err)
			continue
		}

		it.Rho, it.HasRho, it.Proof = rho, true, proof
		kept = append(kept, it)
	}

	items = kept
	if len(items) == 0 {
		return partialErr(len(all), len(all))
	}

	req = encodeOneOffRequest(req, items)
	reqHash := oneOffRequestHash(req)

	var partials []sourcedPartial

	for i := range shares {
		s := &shares[i]
		if signers[s] == nil || len(itemsOf(items, s.XMSS)) == 0 {
			continue
		}

		p, err := oneOffRound2(signers[s], *s, items, req, reqHash, lock)
		if err != nil {
			return err
		}

		partials = append(partials, sourcedPartial{source: s.Path, p: p})
	}

	return combineAndWrite(ctx, c, lock, req, items, partials, len(all), func(lockIdx int) string { return byKey[lockIdx][0].Cache })
}

// localRound1 runs round 1 of a key's quorum with local signers and returns rho, checked against the leaf's
// commitment, with the commitment proof.
func localRound1(lock oneOffLock, it oneOffItem, quorum []int, signer func(op int) oneOffSigner, cache string) ([pqdv.ShareSize]byte, []byte, error) {
	comb, err := lock.be.openCombiner(it.Pin, cache)
	if err != nil {
		return [pqdv.ShareSize]byte{}, nil, err
	}
	defer comb.Close()

	ctxt := pqdv.Round1Context(it.XMSS, oneOffDutyCode(it.Kind), uint64(it.Leaf), 0)

	round1 := make([][pqdv.ShareSize]byte, 0, len(quorum))

	for _, j := range quorum {
		share, err := signer(j).Round1(it.Leaf, quorum, ctxt)
		if err != nil {
			return [pqdv.ShareSize]byte{}, nil, errors.Wrap(err, "round 1", z.Int("operator", j))
		}

		round1 = append(round1, share)
	}

	rho, err := comb.CombineRound1(it.Leaf, quorum, round1)
	if err != nil {
		return [pqdv.ShareSize]byte{}, nil, errors.Wrap(err, "round 1 value")
	}

	proof, err := comb.Proof(it.Leaf)
	if err != nil {
		return [pqdv.ShareSize]byte{}, nil, errors.Wrap(err, "commitment proof")
	}

	return rho, proof, nil
}

// runPQDepositPrepare writes one request bundle of the selected validators for signers on other machines.
func runPQDepositPrepare(ctx context.Context, c pqDepositConfig) error {
	c = c.withResult()

	lock, err := loadOneOffLock(c)
	if err != nil {
		return err
	}

	sel, err := selectedValidators(c, lock)
	if err != nil {
		return err
	}

	if _, err := os.Stat(c.RequestFile); err == nil {
		return withCode(exitUsage, codeExists, errors.New("the request file exists: remove it or give another --request", z.Str("path", c.RequestFile)))
	}

	req, err := oneOffRequestFromFlags(c, lock, sel)
	if err != nil {
		return err
	}

	all, err := checkOneOffRequest(req, lock, false)
	if err != nil {
		return err
	}

	if err := checkDormantOneOffs(c, all); err != nil {
		return err
	}

	rhos, err := readRhoFiles(c.RhoFile, lock)
	if err != nil {
		return usageErr(err)
	}

	var items []oneOffItem

	for _, it := range all {
		comb, err := lock.be.openCombiner(it.Pin, lockCachePath(lock, it.LockIdx))
		if err == nil {
			it.Proof, err = comb.Proof(it.Leaf)
			if rho, ok := rhos[strings.ToLower(hx(it.XMSS[:]))][strconv.FormatUint(uint64(it.Leaf), 10)]; ok && err == nil {
				if err = setHex(it.Rho[:], rho); err == nil {
					it.HasRho = true
					err = comb.CheckRho(it.Leaf, it.Rho)
				}
			}

			comb.Close()
		}

		switch {
		case err != nil:
			failEntry(ctx, c, it, codeLeafData, errors.Wrap(err, "leaf public data"))
		case !it.HasRho:
			failEntry(ctx, c, it, codeMissingRho, errors.New("no round-1 value for the leaf: no "+pq.OneOffRhoFile+" next to the lock, give --rho-file", z.U64("leaf", uint64(it.Leaf))))
		default:
			items = append(items, it)
		}
	}

	if len(items) == 0 {
		return partialErr(len(all), len(all))
	}

	// TODO(pq): the chain checks of flow spec §6.1, as charon alpha test registration runs them: for a deposit binding,
	// the key's EIP-8394 registry word must be zero (ELKeyRegistry); for a registration, the beacon reads.

	req = encodeOneOffRequest(req, items)
	reqHash := oneOffRequestHash(req)

	b, err := json.MarshalIndent(req, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal request")
	}

	if err := writeNewFile(c.RequestFile, b, 0o644); err != nil {
		return err
	}

	log.Info(ctx, "Wrote one-off request", z.Str("path", c.RequestFile), z.Str("request_hash", reqHash), z.Int("entries", len(items)))

	c.result.RequestHash = reqHash
	c.result.addFile("request", c.RequestFile)

	for _, it := range items {
		e := entryOf(it)
		e.Status = entryOK
		c.result.addEntry(e)
	}

	return partialErr(len(all)-len(items), len(all))
}

// runOneOffSignRequest signs a request with each local share and writes one partial bundle offline, else posts it to
// the Obol API.
func runOneOffSignRequest(ctx context.Context, c pqDepositConfig) error {
	c = c.withResult()

	lock, req, items, err := loadOneOffRequest(c)
	if err != nil {
		return err
	}

	// --validator-indices or --pubkeys sign a subset of the request; the others are left to another run.
	if len(c.ValidatorIdxs) > 0 || len(c.ValidatorPubkeys) > 0 {
		sel, err := selectedValidators(c, lock)
		if err != nil {
			return err
		}

		items = slices.DeleteFunc(items, func(it oneOffItem) bool { return !slices.Contains(sel, it.LockIdx) })
		if len(items) == 0 {
			return usageErr(errors.New("--validator-indices or --pubkeys selects no validator of the request"))
		}
	}

	shares, err := loadOneOffShares(c, lock)
	if err != nil {
		return err
	}

	shares = slices.DeleteFunc(shares, func(s oneOffShare) bool { return len(itemsOf(items, s.XMSS)) == 0 })
	if len(shares) == 0 {
		return usageErr(errors.New("no local key share of a validator of the request: give --validator-private-keys"))
	}

	var ops []int

	for _, s := range shares {
		if !slices.Contains(ops, s.Index) {
			ops = append(ops, s.Index)
		}
	}

	slices.Sort(ops)

	reqHash := oneOffRequestHash(req)
	c.result.RequestHash = reqHash

	var (
		api  pqOneOffAPI
		path string
	)

	if c.Offline {
		// The bundle path is checked before any share signs.
		names := make([]string, 0, len(ops))
		for _, op := range ops {
			names = append(names, strconv.Itoa(op))
		}

		path = filepath.Join(c.PartialsDir, "partial-"+strings.Join(names, "-")+".json")
		if _, err := os.Stat(path); err == nil {
			return withCode(exitUsage, codeExists, errors.New("the partial bundle exists: move it away or give another --partials-dir", z.Str("path", path)))
		}
	} else if api, err = newOneOffAPI(c); err != nil {
		return err
	}

	// Preflight: every share's record is checked and opened before any share signs; one refusal stops the run.
	signers := make([]oneOffSigner, 0, len(shares))
	defer func() {
		for _, s := range signers {
			s.Close()
		}
	}()

	for _, s := range shares {
		signer, err := openCheckedSigner(ctx, s, items, lock, c.Unsafe)
		if err != nil {
			return err
		}

		signers = append(signers, signer)
	}

	bundle := oneOffPartial{
		Version: oneOffPartialVersion, LockHash: req.LockHash, RequestHash: reqHash, ForkVersion: req.ForkVersion,
		ChainID: req.ChainID, NetworkName: req.NetworkName, Operators: ops,
	}

	for i, s := range shares {
		p, err := oneOffRound2(signers[i], s, items, req, reqHash, lock)
		if err != nil {
			return err
		}

		bundle.Entries = append(bundle.Entries, p.Entries...)
	}

	// The bundle is checked in full before it leaves this machine: as combine checks it, and complete for every local
	// share.
	if err := checkPartial(lock, req, reqHash, items, bundle); err != nil {
		return errors.Wrap(err, "check partial bundle")
	}

	if err := checkPartialComplete(items, shares, bundle); err != nil {
		return errors.Wrap(err, "check partial bundle")
	}

	for _, it := range items {
		var signed []int

		for _, s := range shares {
			if s.XMSS == it.XMSS {
				signed = append(signed, s.Index)
			}
		}

		if len(signed) == 0 {
			continue
		}

		slices.Sort(signed)

		e := entryOf(it)
		e.Status, e.OperatorsSigned = entryOK, signed
		c.result.addEntry(e)
	}

	if api != nil {
		postCtx, cancel := context.WithTimeout(ctx, c.PublishTimeout)
		defer cancel()

		if err := api.PostOneOffPartial(postCtx, lock.LockHash, bundle); err != nil {
			return networkErr(errors.Wrap(err, "post partial bundle to the Obol API"))
		}

		log.Info(ctx, "Posted one-off partial bundle", z.Any("operators", ops), z.Str("request_hash", reqHash))

		return nil
	}

	b, err := json.MarshalIndent(bundle, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal partial bundle")
	}

	if err := writeNewFile(path, b, 0o644); err != nil {
		return err
	}

	log.Info(ctx, "Wrote one-off partial bundle", z.Str("path", path), z.Any("operators", ops))
	c.result.addFile("partial", path)

	return nil
}

// sourcedPartial is a partial bundle with where it came from, for the rejected report.
type sourcedPartial struct {
	source string
	p      oneOffPartial
}

func runPQDepositCombine(ctx context.Context, c pqDepositConfig) error {
	c = c.withResult()

	lock, req, items, err := loadOneOffRequest(c)
	if err != nil {
		return err
	}

	c.result.RequestHash = oneOffRequestHash(req)

	paths := c.PartialFiles
	if len(paths) == 0 {
		if paths, err = filepath.Glob(filepath.Join(filepath.Dir(c.RequestFile), "partial-*.json")); err != nil {
			return errors.Wrap(err, "find partial files")
		}
	}

	if len(paths) == 0 {
		return usageErr(errors.New("no partial bundles: give --partials, or put partial-*.json next to the request"))
	}

	var partials []sourcedPartial

	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err == nil {
			var p oneOffPartial
			if err = json.Unmarshal(b, &p); err == nil {
				partials = append(partials, sourcedPartial{source: path, p: p})
				continue
			}
		}

		rejectPartial(ctx, c, path, withCode(exitUsage, codeInvalid, errors.Wrap(err, "read partial bundle")))
	}

	return combineAndWrite(ctx, c, lock, req, items, partials, len(items), func(i int) string { return lockCachePath(lock, i) })
}

func runPQDepositFetch(ctx context.Context, c pqDepositConfig) error {
	c = c.withResult()

	lock, req, items, err := loadOneOffRequest(c)
	if err != nil {
		return err
	}

	reqHash := oneOffRequestHash(req)
	c.result.RequestHash = reqHash

	api, err := newOneOffAPI(c)
	if err != nil {
		return err
	}

	fetchCtx, cancel := context.WithTimeout(ctx, c.PublishTimeout)
	defer cancel()

	got, err := api.GetOneOffPartials(fetchCtx, lock.LockHash, reqHash)
	if err != nil {
		return networkErr(errors.Wrap(err, "fetch partials from the Obol API"))
	}

	partials := make([]sourcedPartial, 0, len(got))
	for i, p := range got {
		partials = append(partials, sourcedPartial{source: "api:" + strconv.Itoa(i), p: p})
	}

	return combineAndWrite(ctx, c, lock, req, items, partials, len(items), func(i int) string { return lockCachePath(lock, i) })
}

func newOneOffAPI(c pqDepositConfig) (pqOneOffAPI, error) {
	if c.newAPI != nil {
		api, err := c.newAPI(c.PublishAddress, c.PublishTimeout)
		return api, networkErr(err)
	}

	return obolOneOffAPI{}, nil
}

// rejectPartial records a partial bundle that is not used, and logs it.
func rejectPartial(ctx context.Context, c pqDepositConfig, source string, err error) {
	log.Warn(ctx, "Skipping partial bundle", err, z.Str("source", source))

	if c.result != nil {
		c.result.Rejected = append(c.result.Rejected, cliRejected{Path: source, Error: cliErrorJSON{Code: errorCode(err), Message: err.Error()}})
	}
}

// combineAndWrite combines the partials, writes one output file of the entries with a quorum and records every entry.
// total is the size of the batch, including entries that failed before.
func combineAndWrite(ctx context.Context, c pqDepositConfig, lock oneOffLock, req oneOffRequest, items []oneOffItem,
	partials []sourcedPartial, total int, cacheFor func(lockIdx int) string,
) error {
	results, err := combineOneOffs(ctx, c, lock, req, items, partials, cacheFor)
	if err != nil {
		return err
	}

	// TODO(pq): re-run the chain checks of flow spec §6.1 before writing (see prepare).

	now := time.Now
	if c.now != nil {
		now = c.now
	}

	reqs := make([]*regRequest, 0, len(items))
	failed := total - len(items)

	for i, it := range items {
		res := results[i]
		if res.err != nil {
			failEntry(ctx, c, it, res.code, res.err)
			c.result.Entries[len(c.result.Entries)-1].OperatorsSigned = res.signed
			c.result.Entries[len(c.result.Entries)-1].OperatorsMissing = res.missing
			failed++

			continue
		}

		r, err := signedRequest(lock, it, res.sig)
		if err != nil {
			return err
		}

		reqs = append(reqs, r)

		e := entryOf(it)
		e.Status, e.OperatorsSigned = entryOK, res.quorum
		c.result.addEntry(e)
	}

	if len(reqs) > 0 {
		reqs = append(reqs, c.extra...)

		paths, err := writeRegistrationFiles(c.OutputDir, reqs, now())
		if err != nil {
			return err
		}

		for _, p := range paths {
			log.Info(ctx, "Wrote one-off output file", z.Str("path", p))
			c.result.addFile(registrationFileKind(p), p)
		}

		addExtraEntries(c)
	}

	return partialErr(failed, total)
}

// signedRequest returns the output request of a signed item, with its calldata.
func signedRequest(lock oneOffLock, it oneOffItem, sig []byte) (*regRequest, error) {
	r := &regRequest{
		Kind:           it.Kind,
		XMSSPubkey:     it.XMSS,
		VRFRoot:        it.VRF,
		BLSPubkey:      it.BLS,
		Credentials:    it.Creds,
		SweepThreshold: it.Sweep,
		Contract:       it.Contract,
		AmountGwei:     it.Amount,
		Format:         pqreg.PinnedFormat,
		Message:        it.Msg,
		Signature:      sig,
		NetworkName:    lock.NetworkName,
	}
	r.ChainID = new(big.Int).SetUint64(lock.ChainID)

	var err error

	if it.Kind == regKindRegistration {
		r.Calldata, err = pqreg.RegistrationCalldata(it.BLS, pqreg.PQData(it.XMSS, it.VRF), it.Sweep, sig)
	} else {
		d := r.deposit()

		r.Calldata, err = pqreg.Eip8394DepositCalldata(d, sig)
		if err == nil {
			r.PreregisterCalldata, err = pqreg.Eip8394PreregisterCalldata(d, sig)
		}

		if err == nil {
			r.FinalizeCalldata, err = pqreg.Eip8394FinalizeCalldata(d)
		}
	}

	if err != nil {
		return nil, errors.Wrap(err, "calldata")
	}

	return r, nil
}

// addExtraEntries records the unsigned requests written with the signed ones: charon create registration's
// consolidations.
func addExtraEntries(c pqDepositConfig) {
	for _, r := range c.extra {
		c.result.addEntry(cliEntry{MessageType: r.Kind, BLSPubkey: hx(r.BLSPubkey[:]), Status: entryOK})
	}
}

// Request building and checks.

// loadOneOffLock reads and verifies the PQ lock and resolves its chain.
func loadOneOffLock(c pqDepositConfig) (oneOffLock, error) {
	l, err := pq.ReadLock(c.LockFile, pq.ImportModeOf(c.Dealer))
	if err != nil {
		return oneOffLock{}, usageErr(errors.Wrap(err, "read PQ lock: give --lock-file", z.Str("path", c.LockFile)))
	}

	lock := oneOffLock{Lock: l, Dir: filepath.Dir(c.LockFile), be: c.backend.withDefaults()}

	if len(l.Definition.ForkVersion) != 4 {
		return oneOffLock{}, errors.New("PQ lock without a fork version")
	}

	copy(lock.ForkVersion[:], l.Definition.ForkVersion)

	lock.ChainID, lock.NetworkName = c.ChainID, c.NetworkName
	lock.AllowCredsChange = c.ChangeCreds

	if c.Format != "" {
		if _, err := pqreg.ParseFormat(c.Format); err != nil {
			return oneOffLock{}, usageErr(err)
		}
	}

	if id, err := eth2util.ForkVersionToChainID(l.Definition.ForkVersion); err == nil {
		if c.ChainID != 0 && c.ChainID != id {
			return oneOffLock{}, usageErr(errors.New("--chain-id differs from the lock's network", z.U64("chain_id", c.ChainID), z.U64("network_chain_id", id)))
		}

		name, _ := eth2util.ForkVersionToNetwork(l.Definition.ForkVersion)
		if c.NetworkName != "" && c.NetworkName != name {
			return oneOffLock{}, usageErr(errors.New("--network-name differs from the lock's network", z.Str("network", name)))
		}

		lock.ChainID, lock.NetworkName = id, name
	}

	if lock.ChainID == 0 || lock.NetworkName == "" {
		return oneOffLock{}, usageErr(errors.New("charon does not know the lock's network: give --chain-id and --network-name",
			z.Str("fork_version", hx(lock.ForkVersion[:]))))
	}

	if c.result != nil {
		c.result.LockHash, c.result.ChainID, c.result.NetworkName = lock.LockHash, lock.ChainID, lock.NetworkName
	}

	return lock, nil
}

// loadOneOffRequest reads the lock and the request, and checks the request against the lock; it needs the round-1
// values.
func loadOneOffRequest(c pqDepositConfig) (oneOffLock, oneOffRequest, []oneOffItem, error) {
	lock, err := loadOneOffLock(c)
	if err != nil {
		return oneOffLock{}, oneOffRequest{}, nil, err
	}

	b, err := os.ReadFile(c.RequestFile)
	if err != nil {
		return oneOffLock{}, oneOffRequest{}, nil, usageErr(errors.Wrap(err, "read request: give --request"))
	}

	var req oneOffRequest
	if err := json.Unmarshal(b, &req); err != nil {
		return oneOffLock{}, oneOffRequest{}, nil, usageErr(errors.Wrap(err, "parse request"))
	}

	// A request that does not match the lock is refused as a whole: nothing of it is signed or combined.
	items, err := checkOneOffRequest(req, lock, true)
	if err != nil {
		return oneOffLock{}, oneOffRequest{}, nil, safetyErr(codeRequestMismatch, err)
	}

	if err := checkDormantOneOffs(c, items); err != nil {
		return oneOffLock{}, oneOffRequest{}, nil, err
	}

	// Signers, combiners and the request hash use the canonical encoding.
	return lock, encodeOneOffRequest(req, items), items, nil
}

// oneOffRequestFromFlags builds the request of the lock validators from the flags, without rho and proofs.
func oneOffRequestFromFlags(c pqDepositConfig, lock oneOffLock, lockIdxs []int) (oneOffRequest, error) {
	req := oneOffRequest{
		Version:     oneOffRequestVersion,
		LockHash:    lock.LockHash,
		ForkVersion: hx(lock.ForkVersion[:]),
		ChainID:     lock.ChainID,
		NetworkName: lock.NetworkName,
	}

	if len(lockIdxs) == 0 {
		return oneOffRequest{}, errors.New("no validator to sign for")
	}

	var bls []string

	switch c.Message {
	case regKindDeposit:
		if len(c.WithdrawalAddrs) > 1 && len(c.WithdrawalAddrs) != len(lockIdxs) {
			return oneOffRequest{}, usageErr(errors.New("--withdrawal-addresses needs one address for all selected validators or one per selected validator",
				z.Int("addresses", len(c.WithdrawalAddrs)), z.Int("validators", len(lockIdxs))))
		}

		if c.DepositContract == "" {
			return oneOffRequest{}, usageErr(errors.New("a deposit binding needs --deposit-contract: the EIP-8394 contract address is signed and not fixed yet"))
		}
	case regKindRegistration:
		var err error
		if bls, err = blsPubkeysFor(c, lock, lockIdxs); err != nil {
			return oneOffRequest{}, err
		}
	default:
		return oneOffRequest{}, errors.New("unknown one-off message, expected deposit or registration", z.Str("message", c.Message))
	}

	prefix := c.CredsPrefix
	if prefix == "" {
		prefix = "0x01"
		if lock.Definition.Compounding {
			prefix = "0x02"
		}
	}

	for n, i := range lockIdxs {
		v := lock.Validators[i]
		e := oneOffEntry{MessageType: c.Message, XMSSPubkey: v.XMSSPubKey, VRFRoot: v.VRFRoot}

		pin, err := v.Pin()
		if err != nil {
			return oneOffRequest{}, err
		}

		for _, set := range pqdv.AllQuorums(pin.Operators, pin.Threshold) {
			e.Quorums = append(e.Quorums, pqdv.Members(set))
		}

		if c.Message == regKindDeposit {
			addr := lockWithdrawalAddress(lock, i)

			switch {
			case len(c.WithdrawalAddrs) == 1:
				addr = c.WithdrawalAddrs[0]
			case len(c.WithdrawalAddrs) > 1:
				addr = c.WithdrawalAddrs[n]
			case addr == "":
				return oneOffRequest{}, usageErr(errors.New("the cluster lock has no withdrawal address for the validator: give --withdrawal-addresses", z.Int("index", i)))
			default: // The lock's address.
			}

			var a [20]byte
			if err := setHex(a[:], addr); err != nil {
				return oneOffRequest{}, usageErr(errors.Wrap(err, "--withdrawal-addresses"))
			}

			p, err := strconv.ParseUint(strings.TrimPrefix(prefix, "0x"), 16, 8)
			if err != nil {
				return oneOffRequest{}, usageErr(errors.Wrap(err, "--withdrawal-credentials-prefix"))
			}

			creds, err := pqreg.ExecutionCredentials(byte(p), a)
			if err != nil {
				return oneOffRequest{}, err
			}

			sweep := c.SweepETH
			e.Leaf = dvlayout.DepositBindingLeaf
			e.WithdrawalCredentials = hx(creds[:])
			e.DepositContract = c.DepositContract
			e.AmountGwei = c.AmountETH * pqreg.GweiPerETH
			e.SweepThreshold = &sweep
		} else {
			sweep := c.SweepETH
			e.Leaf = dvlayout.PoPLeaf
			e.BLSPubkey = bls[n]
			e.SweepThreshold = &sweep
		}

		req.Entries = append(req.Entries, e)
	}

	// The signing roots: computed by the check, as every signer does.
	items, err := checkOneOffRequest(req, lock, false)
	if err != nil {
		return oneOffRequest{}, err
	}

	return encodeOneOffRequest(req, items), nil
}

// lockWithdrawalAddress returns the withdrawal address of a lock validator, empty if the lock has none.
func lockWithdrawalAddress(lock oneOffLock, lockIdx int) string {
	addrs := lock.Definition.ValidatorAddresses
	if lockIdx >= len(addrs) {
		return ""
	}

	var a [20]byte
	if err := setHex(a[:], addrs[lockIdx].WithdrawalAddress); err != nil || a == [20]byte{} {
		return ""
	}

	return addrs[lockIdx].WithdrawalAddress
}

// blsPubkeysFor returns the BLS public keys of the lock validators: from --bls-public-keys, or from the v1 lock of the
// same cluster definition.
func blsPubkeysFor(c pqDepositConfig, lock oneOffLock, lockIdxs []int) ([]string, error) {
	if c.blsByIdx != nil {
		out := make([]string, 0, len(lockIdxs))

		for _, i := range lockIdxs {
			key, ok := c.blsByIdx[i]
			if !ok {
				return nil, errors.New("validator consolidates: it has no registration to sign", z.Int("index", i))
			}

			out = append(out, key)
		}

		return out, nil
	}

	if len(c.BLSPubkeys) > 0 {
		if len(c.BLSPubkeys) != len(lockIdxs) {
			return nil, errors.New("--bls-public-keys needs one key per validator", z.Int("keys", len(c.BLSPubkeys)), z.Int("validators", len(lockIdxs)))
		}

		return c.BLSPubkeys, nil
	}

	if c.BLSLockFile == "" {
		return nil, usageErr(errors.New("a registration needs the BLS keys: --bls-lock-file or --bls-public-keys"))
	}

	b, err := os.ReadFile(c.BLSLockFile)
	if err != nil {
		return nil, usageErr(errors.Wrap(err, "read BLS lock: give --bls-lock-file"))
	}

	var bl cluster.Lock
	if err := json.Unmarshal(b, &bl); err != nil {
		return nil, errors.Wrap(err, "parse BLS lock")
	}

	if err := bl.VerifyHashes(); err != nil {
		return nil, errors.Wrap(err, "BLS lock hashes")
	}

	if !bytes.Equal(bl.DefinitionHash, lock.Definition.DefinitionHash) {
		return nil, errors.New("the BLS lock is of another cluster definition than the PQ lock")
	}

	var out []string

	for _, i := range lockIdxs {
		if i >= len(bl.Validators) {
			return nil, errors.New("validator not in the BLS lock", z.Int("index", i))
		}

		out = append(out, hx(bl.Validators[i].PubKey))
	}

	return out, nil
}

// checkOneOffRequest checks a request against the lock, recomputing each message from its binding, and returns its
// entries. needRho also requires each entry's round-1 value and commitment proof.
func checkOneOffRequest(req oneOffRequest, lock oneOffLock, needRho bool) ([]oneOffItem, error) {
	switch {
	case req.Version != oneOffRequestVersion:
		return nil, safetyErr(codeRequestMismatch, errors.New("unsupported request version", z.Str("version", req.Version)))
	case !hexEqual(req.LockHash, lock.LockHash):
		return nil, safetyErr(codeRequestMismatch, errors.New("request is for another lock", z.Str("lock_hash", req.LockHash)))
	case !hexEqual(req.ForkVersion, hx(lock.ForkVersion[:])):
		return nil, safetyErr(codeRequestMismatch, errors.New("request is for another chain than the lock", z.Str("fork_version", req.ForkVersion)))
	case req.ChainID != lock.ChainID || req.NetworkName != lock.NetworkName:
		return nil, safetyErr(codeRequestMismatch, errors.New("request chain id or network name differs from the lock's", z.U64("chain_id", req.ChainID), z.Str("network", req.NetworkName)))
	case len(req.Entries) == 0:
		return nil, errors.New("request without entries")
	}

	items := make([]oneOffItem, 0, len(req.Entries))

	for n, e := range req.Entries {
		it, err := checkOneOffEntry(e, lock, needRho)
		if err != nil {
			return nil, errors.Wrap(err, "request entry", z.Int("entry", n))
		}

		for _, prev := range items {
			if prev.XMSS == it.XMSS && prev.Leaf == it.Leaf {
				return nil, errors.New("request signs a leaf twice", z.Int("entry", n))
			}
		}

		items = append(items, it)
	}

	return items, nil
}

func checkOneOffEntry(e oneOffEntry, lock oneOffLock, needRho bool) (oneOffItem, error) {
	it := oneOffItem{Kind: e.MessageType, Quorums: e.Quorums}

	it.LockIdx = slices.IndexFunc(lock.Validators, func(v pq.LockValidator) bool { return hexEqual(v.XMSSPubKey, e.XMSSPubkey) })
	if it.LockIdx < 0 {
		return oneOffItem{}, errors.New("key not in the PQ lock", z.Str("xmss_pubkey", e.XMSSPubkey))
	}

	v := lock.Validators[it.LockIdx]

	pin, err := v.Pin()
	if err != nil {
		return oneOffItem{}, err
	}

	it.Pin, it.XMSS = pin, pin.PublicKey

	if v.VRFRoot == "" {
		return oneOffItem{}, errors.New("the lock's key has no VRF root: a validator's pq_data needs one")
	}

	if !hexEqual(e.VRFRoot, v.VRFRoot) {
		return oneOffItem{}, errors.New("request VRF root differs from the lock's")
	}

	if err := setHex(it.VRF[:], v.VRFRoot); err != nil {
		return oneOffItem{}, errors.Wrap(err, "lock vrf_root")
	}

	switch e.MessageType {
	case regKindDeposit:
		if e.Leaf != dvlayout.DepositBindingLeaf {
			return oneOffItem{}, errors.New("a deposit binding signs at leaf 1 only: a re-bind is not supported", z.U64("leaf", uint64(e.Leaf)))
		}

		if err := setHex(it.Creds[:], e.WithdrawalCredentials); err != nil {
			return oneOffItem{}, errors.Wrap(err, "withdrawal_credentials")
		}

		if it.Creds[0] != 0x01 && it.Creds[0] != 0x02 {
			return oneOffItem{}, errors.New("withdrawal credentials need the prefix 0x01 or 0x02")
		}

		if isZeroBytes(it.Creds[12:]) {
			return oneOffItem{}, safetyErr(codeZeroAddress, errors.New("refusing to bind a key to the zero address: a binding is permanent"))
		}

		if addr := lockWithdrawalAddress(lock, it.LockIdx); addr != "" && !hexEqual(addr, hx(it.Creds[12:])) && !lock.AllowCredsChange {
			return oneOffItem{}, safetyErr(codeCredsMismatch, errors.New("deposit binding to another withdrawal address than the cluster lock's: refused without --"+unsafeCredsFlag,
				z.Str("lock_address", addr), z.Str("address", hx(it.Creds[12:]))))
		}

		if err := setHex(it.Contract[:], e.DepositContract); err != nil {
			return oneOffItem{}, errors.Wrap(err, "deposit_contract")
		}

		if e.SweepThreshold == nil {
			return oneOffItem{}, errors.New("deposit binding without sweep_threshold")
		}

		it.Sweep, it.Amount = *e.SweepThreshold, e.AmountGwei

		d := pqreg.Eip8394Deposit{XMSSPubkey: it.XMSS, VRFMaterial: it.VRF, Credentials: it.Creds, SweepThresholdGwei: it.Sweep * pqreg.GweiPerETH, AmountGwei: it.Amount}
		if err := d.Check(); err != nil {
			return oneOffItem{}, err
		}

		if it.Amount == 0 {
			return oneOffItem{}, errors.New("deposit binding without amount_gwei")
		}

		it.Msg, err = pqreg.Eip8394Message(new(big.Int).SetUint64(lock.ChainID), it.Contract, d)
		if err != nil {
			return oneOffItem{}, err
		}
	case regKindRegistration:
		if e.Leaf != dvlayout.PoPLeaf {
			return oneOffItem{}, errors.New("a registration proof of possession signs at leaf 0 only", z.U64("leaf", uint64(e.Leaf)))
		}

		if err := setHex(it.BLS[:], e.BLSPubkey); err != nil {
			return oneOffItem{}, errors.Wrap(err, "bls_pubkey")
		}

		if e.SweepThreshold == nil {
			return oneOffItem{}, errors.New("registration without sweep_threshold")
		}

		it.Sweep = *e.SweepThreshold
		if err := pqreg.CheckSweepThreshold(it.Sweep); err != nil {
			return oneOffItem{}, err
		}

		it.Msg, err = pqreg.PoPMessage(new(big.Int).SetUint64(lock.ChainID), it.BLS, it.XMSS)
		if err != nil {
			return oneOffItem{}, err
		}
	default:
		return oneOffItem{}, errors.New("unknown message_type", z.Str("message_type", e.MessageType))
	}

	it.Leaf = e.Leaf

	if e.SigningRoot != "" && !hexEqual(e.SigningRoot, hx(it.Msg[:])) {
		return oneOffItem{}, errors.New("request signing root differs from the one of its binding")
	}

	if err := checkQuorums(e.Quorums, pin); err != nil {
		return oneOffItem{}, err
	}

	if e.Rho != "" {
		if err := setHex(it.Rho[:], e.Rho); err != nil {
			return oneOffItem{}, errors.Wrap(err, "rho")
		}

		it.HasRho = true
	}

	if e.CommitmentProof != "" {
		if it.Proof, err = decodeHex(e.CommitmentProof); err != nil {
			return oneOffItem{}, errors.Wrap(err, "commitment_proof")
		}
	}

	if needRho && (!it.HasRho || len(it.Proof) == 0) {
		return oneOffItem{}, errors.New("request without the leaf's round-1 value (rho) and commitment proof: prepare it with --rho-file")
	}

	return it, nil
}

// checkQuorums returns an error unless each quorum is threshold many distinct operators of the key, ascending, and no
// quorum repeats.
func checkQuorums(quorums [][]int, pin pqdv.Pin) error {
	if len(quorums) == 0 {
		return errors.New("request entry without quorums")
	}

	seen := make(map[string]bool)

	for _, q := range quorums {
		if len(q) != pin.Threshold {
			return errors.New("quorum size differs from the threshold", z.Int("size", len(q)), z.Int("threshold", pin.Threshold))
		}

		for i, op := range q {
			if op < 0 || op >= pin.Operators || (i > 0 && q[i-1] >= op) {
				return errors.New("quorum operators must be distinct, ascending and of the key", z.Any("quorum", q))
			}
		}

		key := fmt.Sprint(q)
		if seen[key] {
			return errors.New("quorum repeats", z.Any("quorum", q))
		}

		seen[key] = true
	}

	return nil
}

// encodeOneOffRequest returns the canonical request of checked items: the header of req and the entries of items.
func encodeOneOffRequest(req oneOffRequest, items []oneOffItem) oneOffRequest {
	out := oneOffRequest{
		Version:     oneOffRequestVersion,
		LockHash:    strings.ToLower(req.LockHash),
		ForkVersion: strings.ToLower(req.ForkVersion),
		ChainID:     req.ChainID,
		NetworkName: req.NetworkName,
	}

	for _, it := range items {
		e := oneOffEntry{
			MessageType: it.Kind,
			XMSSPubkey:  hx(it.XMSS[:]),
			VRFRoot:     hx(it.VRF[:]),
			Leaf:        it.Leaf,
			SigningRoot: hx(it.Msg[:]),
			Quorums:     it.Quorums,
		}

		sweep := it.Sweep
		e.SweepThreshold = &sweep

		if it.Kind == regKindDeposit {
			e.WithdrawalCredentials, e.DepositContract, e.AmountGwei = hx(it.Creds[:]), hx(it.Contract[:]), it.Amount
		} else {
			e.BLSPubkey = hx(it.BLS[:])
		}

		if it.HasRho {
			e.Rho = hx(it.Rho[:])
		}

		if len(it.Proof) > 0 {
			e.CommitmentProof = hx(it.Proof)
		}

		out.Entries = append(out.Entries, e)
	}

	return out
}

// oneOffRequestHash returns the SHA-256 of the canonical request's JSON, which every partial names.
func oneOffRequestHash(req oneOffRequest) string {
	b, err := json.Marshal(req)
	if err != nil {
		panic(err) // Plain strings and numbers always marshal.
	}

	sum := sha256.Sum256(b)

	return hx(sum[:])
}

func oneOffDutyCode(kind string) pqdv.DutyCode {
	if kind == regKindRegistration {
		return pqdv.DutyProofOfPossession
	}

	return pqdv.DutyPreregistration // The leaf-1 binding: now the EIP-8394 deposit message.
}

// localQuorums returns the quorums of the key's operators whose shares are all local, in the canonical order.
func localQuorums(pin pqdv.Pin, local map[int]*oneOffShare) [][]int {
	var out [][]int

	for _, set := range pqdv.AllQuorums(pin.Operators, pin.Threshold) {
		q := pqdv.Members(set)
		if !slices.ContainsFunc(q, func(op int) bool { return local[op] == nil }) {
			out = append(out, q)
		}
	}

	return out
}

func itemsOf(items []oneOffItem, xmss [pqreg.XMSSPubkeySize]byte) []oneOffItem {
	var out []oneOffItem

	for _, it := range items {
		if it.XMSS == xmss {
			out = append(out, it)
		}
	}

	return out
}

// lockCachePath is the public cache of a lock validator, as charon alpha pq dkg writes it.
func lockCachePath(lock oneOffLock, lockIdx int) string {
	return filepath.Join(lock.Dir, fmt.Sprintf("validator_%d", lockIdx), "cache.ssz")
}

// readRhoFiles reads precomputed round-1 values: --rho-file if given, else every validator_*/one_off_rho.json in the
// validator keys tree next to the lock's pq dir, which the key ceremony and the dealer write. Each value is checked against the cache before use.
func readRhoFiles(path string, lock oneOffLock) (map[string]map[string]string, error) {
	if path != "" {
		return readRhoFile(path)
	}

	files, err := filepath.Glob(filepath.Join(pq.ValidatorKeysDir(lock.Dir), "validator_*", pq.OneOffRhoFile))
	if err != nil {
		return nil, errors.Wrap(err, "find rho files")
	}

	out := make(map[string]map[string]string)

	for _, f := range files {
		rhos, err := readRhoFile(f)
		if err != nil {
			return nil, err
		}

		maps.Copy(out, rhos)
	}

	return out, nil
}

// readRhoFile reads precomputed round-1 values, by lowercase public key and leaf.
func readRhoFile(path string) (map[string]map[string]string, error) {
	out := make(map[string]map[string]string)
	if path == "" {
		return out, nil
	}

	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "read rho file")
	}

	var raw map[string]map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, errors.Wrap(err, "parse rho file")
	}

	for k, v := range raw {
		if !strings.HasPrefix(k, "0x") {
			k = "0x" + k
		}

		out[strings.ToLower(k)] = v
	}

	return out, nil
}

// Shares, records and signing.

// loadOneOffShares reads the clear fields of the keystores, matches each to its lock validator and finds its password,
// cache and one-off records.
func loadOneOffShares(c pqDepositConfig, lock oneOffLock) ([]oneOffShare, error) {
	paths := c.Keystores
	if len(paths) == 0 {
		var err error
		if paths, err = filepath.Glob(filepath.Join(pq.ValidatorKeysDir(lock.Dir), "validator_*", "keystore.json")); err != nil {
			return nil, errors.Wrap(err, "find keystores")
		}
	}

	if len(paths) == 0 {
		return nil, usageErr(errors.New("no key shares: give --validator-private-keys"))
	}

	var shares []oneOffShare

	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, usageErr(errors.Wrap(err, "read keystore: give --validator-private-keys", z.Str("keystore", path)))
		}

		var ks struct {
			Pubkey string `json:"pubkey"`
			Index  int    `json:"index"`
		}
		if err := json.Unmarshal(b, &ks); err != nil {
			return nil, errors.Wrap(err, "parse keystore", z.Str("keystore", path))
		}

		s := oneOffShare{Path: path, Index: ks.Index}
		if err := setHex(s.XMSS[:], ks.Pubkey); err != nil {
			return nil, errors.Wrap(err, "keystore pubkey", z.Str("keystore", path))
		}

		s.LockIdx = slices.IndexFunc(lock.Validators, func(v pq.LockValidator) bool { return hexEqual(v.XMSSPubKey, ks.Pubkey) })
		if s.LockIdx < 0 {
			return nil, errors.New("key share of a key that is not in the PQ lock", z.Str("keystore", path))
		}

		if s.Pin, err = lock.Validators[s.LockIdx].Pin(); err != nil {
			return nil, err
		}

		if s.Index < 0 || s.Index >= s.Pin.Operators {
			return nil, errors.New("keystore operator index not of the key", z.Str("keystore", path))
		}

		if slices.ContainsFunc(shares, func(o oneOffShare) bool { return o.XMSS == s.XMSS && o.Index == s.Index }) {
			return nil, errors.New("two keystores of the same share", z.Str("keystore", path))
		}

		dir := filepath.Dir(path)

		passFile := c.PasswordFile
		if passFile == "" {
			passFile = filepath.Join(dir, "keystore.txt")
		}

		pass, err := os.ReadFile(passFile)
		if err != nil {
			return nil, usageErr(errors.Wrap(err, "read keystore password: give --keystore-password-file, or put keystore.txt next to the keystore", z.Str("file", passFile)))
		}

		s.Password = bytes.TrimRight(pass, "\r\n")

		if cache := pq.CachePath(path); fileExists(cache) {
			s.Cache = cache
		}

		s.Records = pq.OneOffRecords(dir, s.Index)

		shares = append(shares, s)
	}

	return shares, nil
}

// checkOneOffRecords runs the secure-cold-signing checks of a share before it opens: its records directory is not held
// by a running signer, its one-off record exists and is of this share, and its sidecar binds it to the lock's chain
// and has not signed another message at the request's leaves. It returns whether the records are to be provisioned:
// only under the override, for a share without any.
func checkOneOffRecords(ctx context.Context, s oneOffShare, items []oneOffItem, lock oneOffLock, unsafe bool) (bool, error) {
	ctx = log.WithCtx(ctx, z.Str("records", s.Records))

	held, err := lock.be.recordsHeld(s.Records)
	if err != nil {
		return false, err
	} else if held {
		// tlxmss enforces this lock itself: no override lifts it.
		return false, safetyErr(codeRecordsHeld, errors.New("a running signer holds the share's leaf records: stop it, or sign from a cold copy of the share and its records", z.Str("records", s.Records)))
	}

	var provision bool

	rec, err := os.ReadFile(filepath.Join(s.Records, oneOffRecordFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		if !unsafe {
			return false, safetyErr(codeNoRecord, errors.New("no one-off record next to the key share: refusing to sign, since the share may have signed another message at a one-off leaf",
				z.Str("records", s.Records), z.Str("override", "--"+unsafeOneOffFlag)))
		}

		if entries, _ := os.ReadDir(s.Records); len(entries) > 0 {
			return false, safetyErr(codeRecordMismatch, errors.New("records dir without a one-off record but not empty: move it aside", z.Str("records", s.Records)))
		}

		log.Error(ctx, "Provisioning a fresh one-off record: it does not know messages signed before, this risks key leakage", nil,
			z.Str("flag", "--"+unsafeOneOffFlag))

		provision = true
	case err != nil:
		return false, errors.Wrap(err, "read one-off record")
	default:
		if err := checkGuardRecord(rec, s); err != nil {
			return false, safetyErr(codeRecordMismatch, err)
		}
	}

	sc, ok, err := readOneOffSidecar(s.Records)
	if err != nil {
		return false, safetyErr(codeRecordMismatch, err)
	}

	switch {
	case provision:
	case !ok:
		if !unsafe {
			return false, safetyErr(codeRecordMismatch, errors.New("one-off record not bound to a chain: no "+oneOffSidecarFile, z.Str("override", "--"+unsafeOneOffFlag)))
		}

		log.Error(ctx, "Signing with a one-off record not bound to a chain: this risks key leakage", nil)
	case !hexEqual(sc.XMSSPubkey, hx(s.XMSS[:])) || sc.Operator != s.Index || !hexEqual(sc.ForkVersion, hx(lock.ForkVersion[:])):
		if !unsafe {
			return false, safetyErr(codeRecordMismatch, errors.New("one-off record bound to another key, operator or chain", z.Str("fork_version", sc.ForkVersion),
				z.Str("override", "--"+unsafeOneOffFlag)))
		}

		log.Error(ctx, "Signing with a one-off record bound to another key or chain: this risks key leakage", nil)
	default: // Bound to this key, operator and chain.
	}

	// A different message at a one-off leaf is never signed: tlxmss refuses it as well.
	for _, it := range items {
		prev, signed := sc.Signed[strconv.FormatUint(uint64(it.Leaf), 10)]
		if !signed || hexEqual(prev, hx(it.Msg[:])) {
			continue
		}

		if it.Leaf == dvlayout.DepositBindingLeaf {
			return false, safetyErr(codeBindingConflict, errors.New("the share already signed another deposit binding at leaf 1: a re-bind is not supported", z.Str("signed_root", prev)))
		}

		return false, safetyErr(codeBindingConflict, errors.New("the share already signed another message at this one-off leaf", z.U64("leaf", uint64(it.Leaf)), z.Str("signed_root", prev)))
	}

	return provision, nil
}

// openCheckedSigner runs the record checks of a share and opens it. Fresh records (only under the override) are bound
// to the lock's chain at once, so a failed signing leaves no unbound record behind.
func openCheckedSigner(ctx context.Context, s oneOffShare, items []oneOffItem, lock oneOffLock, unsafe bool) (oneOffSigner, error) {
	provision, err := checkOneOffRecords(ctx, s, itemsOf(items, s.XMSS), lock, unsafe)
	if err != nil {
		return nil, err
	}

	signer, err := lock.be.openSigner(s, provision)
	if err != nil {
		return nil, err
	}

	if provision {
		if err := recordOneOffs(s, nil, lock); err != nil {
			signer.Close()
			return nil, err
		}
	}

	return signer, nil
}

// checkGuardRecord checks the header of tlxmss's one-off leaf record against the share; the open checks the rest.
func checkGuardRecord(rec []byte, s oneOffShare) error {
	if len(rec) != guardRecordSize || string(rec[:len(guardMagic)]) != guardMagic {
		return errors.New("one-off record is not a tlxmss leaf record", z.Str("records", s.Records))
	}

	if !bytes.Equal(rec[guardPubkeyAt:guardPubkeyAt+pqreg.XMSSPubkeySize], s.XMSS[:]) {
		return errors.New("one-off record is of another key", z.Str("records", s.Records))
	}

	if op := binary.LittleEndian.Uint32(rec[guardOperatorAt:]); int(op) != s.Index {
		return errors.New("one-off record is of another operator", z.Str("records", s.Records), z.U64("record_operator", uint64(op)))
	}

	if first := binary.LittleEndian.Uint32(rec[guardFirstLeafAt:]); first != 0 {
		return errors.New("one-off record is not of the one-off partition", z.Str("records", s.Records))
	}

	return nil
}

func readOneOffSidecar(dir string) (oneOffSidecar, bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, oneOffSidecarFile))
	if errors.Is(err, os.ErrNotExist) {
		return oneOffSidecar{}, false, nil
	} else if err != nil {
		return oneOffSidecar{}, false, errors.Wrap(err, "read one-off sidecar")
	}

	var sc oneOffSidecar
	if err := json.Unmarshal(b, &sc); err != nil {
		return oneOffSidecar{}, false, errors.Wrap(err, "parse one-off sidecar")
	}

	if sc.Version != oneOffRecordVersion {
		return oneOffSidecar{}, false, errors.New("unsupported one-off sidecar version", z.Str("version", sc.Version))
	}

	return sc, true, nil
}

// recordOneOffs adds the messages the share signed to its sidecar, making it (bound to the lock's chain) if missing.
func recordOneOffs(s oneOffShare, items []oneOffItem, lock oneOffLock) error {
	sc, ok, err := readOneOffSidecar(s.Records)
	if err != nil {
		return err
	}

	if !ok {
		sc = oneOffSidecar{
			Version:     oneOffRecordVersion,
			XMSSPubkey:  hx(s.XMSS[:]),
			Operator:    s.Index,
			LockHash:    lock.LockHash,
			ForkVersion: hx(lock.ForkVersion[:]),
			Signed:      make(map[string]string),
		}
	}

	if sc.Signed == nil {
		sc.Signed = make(map[string]string)
	}

	for _, it := range itemsOf(items, s.XMSS) {
		sc.Signed[strconv.FormatUint(uint64(it.Leaf), 10)] = hx(it.Msg[:])
	}

	return pq.WriteOneOffSidecar(s.Records, sc)
}

// oneOffRound2 returns the share's partial: its round-2 outputs for every quorum of the request that holds it. It
// records each signed message in the share's sidecar as soon as it signs it, so a failure later in the batch leaves no
// signed message unrecorded.
func oneOffRound2(signer oneOffSigner, s oneOffShare, items []oneOffItem, req oneOffRequest, reqHash string, lock oneOffLock) (oneOffPartial, error) {
	p := oneOffPartial{
		Version: oneOffPartialVersion, LockHash: req.LockHash, RequestHash: reqHash, ForkVersion: req.ForkVersion,
		ChainID: req.ChainID, NetworkName: req.NetworkName, Operators: []int{s.Index},
	}

	for _, it := range itemsOf(items, s.XMSS) {
		if !it.HasRho {
			return oneOffPartial{}, errors.New("request without the leaf's round-1 value")
		}

		e := oneOffPartialEntry{Operator: s.Index, XMSSPubkey: hx(it.XMSS[:]), Leaf: it.Leaf}

		for _, q := range it.Quorums {
			if !slices.Contains(q, s.Index) {
				continue
			}

			shares, err := signer.Round2(it.Leaf, it.Msg, q, it.Rho, it.Proof)
			if errors.Is(err, pqdv.ErrRefused) {
				return oneOffPartial{}, safetyErr(codeBindingConflict, errors.Wrap(err, "round 2 refused: the leaf records refuse a second message at a one-off leaf",
					z.Int("operator", s.Index), z.U64("leaf", uint64(it.Leaf))))
			} else if err != nil {
				return oneOffPartial{}, errors.Wrap(err, "round 2", z.Int("operator", s.Index), z.U64("leaf", uint64(it.Leaf)))
			}

			if err := recordOneOffs(s, []oneOffItem{it}, lock); err != nil {
				return oneOffPartial{}, err
			}

			e.Blocks = append(e.Blocks, oneOffQuorumPart{Quorum: q, Shares: hx(shares)})
		}

		if len(e.Blocks) == 0 {
			return oneOffPartial{}, errors.New("the share is in no quorum of the request", z.Int("operator", s.Index))
		}

		p.Entries = append(p.Entries, e)
	}

	return p, nil
}

// checkPartial checks a partial bundle against the lock and the request: its header, and that each entry is of a
// request entry, an operator of the key, once, with blocks only for quorums of the request that hold the operator.
func checkPartial(lock oneOffLock, req oneOffRequest, reqHash string, items []oneOffItem, p oneOffPartial) error {
	mismatch := func(msg string, fields ...z.Field) error {
		return withCode(exitSafety, codeRequestMismatch, errors.New(msg, fields...))
	}

	switch {
	case p.Version != oneOffPartialVersion:
		return mismatch("unsupported partial bundle version", z.Str("version", p.Version))
	case !hexEqual(p.LockHash, lock.LockHash):
		return mismatch("partial bundle of another lock", z.Str("lock_hash", p.LockHash))
	case !hexEqual(p.RequestHash, reqHash):
		return mismatch("partial bundle of another request", z.Str("request_hash", p.RequestHash))
	case !hexEqual(p.ForkVersion, req.ForkVersion), p.ChainID != req.ChainID, p.NetworkName != req.NetworkName:
		return mismatch("partial bundle of another chain", z.U64("chain_id", p.ChainID), z.Str("network", p.NetworkName))
	case len(p.Entries) == 0:
		return mismatch("partial bundle without entries")
	}

	var ops []int

	seen := make(map[string]bool)

	for _, e := range p.Entries {
		idx := slices.IndexFunc(items, func(it oneOffItem) bool { return hexEqual(e.XMSSPubkey, hx(it.XMSS[:])) && it.Leaf == e.Leaf })
		if idx < 0 {
			return mismatch("partial bundle signs an entry that is not in the request", z.Str("xmss_pubkey", e.XMSSPubkey))
		}

		if e.Operator < 0 || e.Operator >= items[idx].Pin.Operators {
			return mismatch("partial bundle entry of an operator that is not of the key", z.Int("operator", e.Operator))
		}

		key := fmt.Sprint(idx, "/", e.Operator)
		if seen[key] {
			return mismatch("partial bundle has an entry twice", z.Int("operator", e.Operator))
		}

		seen[key] = true

		if len(e.Blocks) == 0 {
			return mismatch("partial bundle entry without blocks", z.Int("operator", e.Operator))
		}

		for _, b := range e.Blocks {
			if !slices.ContainsFunc(items[idx].Quorums, func(q []int) bool { return slices.Equal(q, b.Quorum) }) || !slices.Contains(b.Quorum, e.Operator) {
				return mismatch("partial bundle block for a quorum of the request without its operator", z.Int("operator", e.Operator))
			}

			if shares, err := decodeHex(b.Shares); err != nil || len(shares) == 0 {
				return mismatch("partial bundle block without valid shares", z.Int("operator", e.Operator))
			}
		}

		if !slices.Contains(ops, e.Operator) {
			ops = append(ops, e.Operator)
		}
	}

	slices.Sort(ops)

	if !slices.Equal(ops, p.Operators) {
		return mismatch("partial bundle operators differ from its entries", z.Any("operators", p.Operators))
	}

	return nil
}

// checkPartialComplete checks that a signer's bundle holds, for every local share, a block for every quorum of the
// request that holds its operator.
func checkPartialComplete(items []oneOffItem, shares []oneOffShare, p oneOffPartial) error {
	for _, s := range shares {
		for _, it := range itemsOf(items, s.XMSS) {
			idx := slices.IndexFunc(p.Entries, func(e oneOffPartialEntry) bool {
				return e.Operator == s.Index && e.Leaf == it.Leaf && hexEqual(e.XMSSPubkey, hx(it.XMSS[:]))
			})
			if idx < 0 {
				return errors.New("partial bundle misses a local share's entry", z.Int("operator", s.Index), z.Int("index", it.LockIdx))
			}

			for _, q := range it.Quorums {
				if slices.Contains(q, s.Index) && !slices.ContainsFunc(p.Entries[idx].Blocks, func(b oneOffQuorumPart) bool { return slices.Equal(b.Quorum, q) }) {
					return errors.New("partial bundle misses a quorum of a local share", z.Int("operator", s.Index), z.Any("quorum", q))
				}
			}
		}
	}

	return nil
}

// combined is the outcome of one entry of a combine: its signature and quorum, or why it has none, with the
// operators that signed and those missing.
type combined struct {
	sig     []byte
	quorum  []int
	signed  []int
	missing []int
	code    string
	err     error
}

// combineOneOffs checks the partial bundles against the lock and the request, skipping (and reporting) the bundles that
// do not match, and combines the first complete quorum of each entry into a verified signature. An entry without a
// complete quorum, or whose combine fails, fails alone. Two different bundles of one operator refuse the run.
func combineOneOffs(ctx context.Context, c pqDepositConfig, lock oneOffLock, req oneOffRequest, items []oneOffItem, partials []sourcedPartial,
	cacheFor func(lockIdx int) string,
) ([]combined, error) {
	reqHash := oneOffRequestHash(req)

	// blocks[entry][operator][quorum] = shares
	blocks := make([]map[int]map[string][]byte, len(items))
	for i := range blocks {
		blocks[i] = make(map[int]map[string][]byte)
	}

	for _, sp := range partials {
		p := sp.p
		if err := checkPartial(lock, req, reqHash, items, p); err != nil {
			rejectPartial(ctx, c, sp.source, err)
			continue
		}

		for _, e := range p.Entries {
			idx := slices.IndexFunc(items, func(it oneOffItem) bool { return hexEqual(e.XMSSPubkey, hx(it.XMSS[:])) && it.Leaf == e.Leaf })

			for _, b := range e.Blocks {
				shares, _ := decodeHex(b.Shares) // Checked.

				byQ := blocks[idx][e.Operator]
				if byQ == nil {
					byQ = make(map[string][]byte)
					blocks[idx][e.Operator] = byQ
				}

				key := fmt.Sprint(b.Quorum)
				if prev, ok := byQ[key]; ok && !bytes.Equal(prev, shares) {
					return nil, safetyErr(codeConflictPartial, errors.New("two different partials of one operator", z.Int("operator", e.Operator), z.Str("source", sp.source)))
				}

				byQ[key] = shares
			}
		}
	}

	out := make([]combined, len(items))

	for i, it := range items {
		for op := range blocks[i] {
			out[i].signed = append(out[i].signed, op)
		}

		slices.Sort(out[i].signed)

		for op := range it.Pin.Operators {
			if !slices.Contains(out[i].signed, op) {
				out[i].missing = append(out[i].missing, op)
			}
		}

		var quorum []int

		for _, q := range it.Quorums {
			if !slices.ContainsFunc(q, func(op int) bool { return blocks[i][op][fmt.Sprint(q)] == nil }) {
				quorum = q
				break
			}
		}

		if quorum == nil {
			out[i].code = codeMissingOperators
			out[i].err = errors.New("no complete quorum of partials: operators " + fmt.Sprint(out[i].signed) + " signed, " +
				fmt.Sprint(out[i].missing) + " missing, threshold " + strconv.Itoa(it.Pin.Threshold))

			continue
		}

		shares := make([][]byte, 0, len(quorum))
		for _, op := range quorum {
			shares = append(shares, blocks[i][op][fmt.Sprint(quorum)])
		}

		sig, err := combineEntry(lock, it, quorum, shares, cacheFor(it.LockIdx))
		if err != nil {
			out[i].code, out[i].err = codeCombineFailed, err
			continue
		}

		out[i].sig, out[i].quorum = sig, quorum
	}

	return out, nil
}

// combineEntry combines one entry's quorum into a signature verified against the key, at the request's leaf.
func combineEntry(lock oneOffLock, it oneOffItem, quorum []int, shares [][]byte, cache string) ([]byte, error) {
	comb, err := lock.be.openCombiner(it.Pin, cache)
	if err != nil {
		return nil, err
	}
	defer comb.Close()

	if err := comb.CheckRho(it.Leaf, it.Rho); err != nil {
		return nil, errors.Wrap(err, "combine", z.Any("quorum", quorum))
	}

	sig, err := comb.CombineRound2(it.Leaf, it.Msg, quorum, it.Rho, shares)
	if err != nil {
		return nil, errors.Wrap(err, "combine", z.Any("quorum", quorum))
	}

	if leaf, err := pqreg.LeafIndex(sig); err != nil || leaf != it.Leaf {
		return nil, errors.New("combined signature is not at the request's leaf")
	}

	return sig, nil
}

// Helpers.

// writeNewFile writes a file that must not exist yet.
func writeNewFile(path string, b []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return errors.Wrap(err, "create file", z.Str("path", path))
	}

	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return errors.Wrap(err, "write file", z.Str("path", path))
	}

	if err := f.Close(); err != nil {
		return errors.Wrap(err, "close file", z.Str("path", path))
	}

	return nil
}
