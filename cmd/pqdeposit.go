// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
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
	oneOffRecordVersion  = "charon-pq-one-off-record/v0"

	// oneOffRecordsDir is the directory next to a keystore that holds the leaf records of its share used for
	// one-offs, one subdirectory per operator index.
	oneOffRecordsDir = "one_off_records"
	// oneOffRecordFile is tlxmss's leaf record of the partition at leaf 0: the one-off region.
	oneOffRecordFile = "leafguard-0"
	// oneOffSidecarFile binds a one-off record to the lock's chain and keeps the messages it signed (N35: the tlxmss
	// record has no chain field).
	oneOffSidecarFile = "charon-one-off.json"

	// unsafeOneOffFlag lifts the one-off record checks. Its name says what it risks (N34).
	unsafeOneOffFlag = "unsafe-risk-key-leakage"
	// unsafeCredsFlag allows a deposit binding to withdrawal credentials other than the cluster lock's.
	unsafeCredsFlag = "unsafe-change-withdrawal-credentials"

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

// oneOffPartial is partial-N.json: one operator's round-2 outputs for a request.
type oneOffPartial struct {
	Version     string               `json:"version"`
	LockHash    string               `json:"lock_hash"`
	RequestHash string               `json:"request_hash"`
	Operator    int                  `json:"operator"`
	Entries     []oneOffPartialEntry `json:"entries"`
}

// oneOffPartialEntry is the round-2 output of one validator, one block per quorum of the request that holds the
// operator.
type oneOffPartialEntry struct {
	XMSSPubkey string             `json:"xmss_pubkey"`
	Leaf       uint32             `json:"leaf"`
	Blocks     []oneOffQuorumPart `json:"blocks"`
}

type oneOffQuorumPart struct {
	Quorum []int  `json:"quorum"`
	Shares string `json:"shares"`
}

// oneOffSidecar is charon-one-off.json in a share's records directory: the chain the record is bound to and the
// messages it signed at the one-off leaves.
type oneOffSidecar struct {
	Version     string            `json:"version"`
	XMSSPubkey  string            `json:"xmss_pubkey"`
	Operator    int               `json:"operator"`
	LockHash    string            `json:"lock_hash"`
	ForkVersion string            `json:"fork_version"`
	Signed      map[string]string `json:"signed"`
}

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
	Log              log.Config

	// extra are requests written with the signed ones: charon create registration's consolidations.
	extra []*regRequest
	// blsByIdx are the BLS keys of the registering lock validators, set by charon create registration.
	blsByIdx map[int]string

	// now and newAPI are replaced in tests.
	now    func() time.Time
	newAPI func(addr string, timeout time.Duration) (pqOneOffAPI, error)
}

func newPQDepositCmd(cmds ...*cobra.Command) *cobra.Command {
	root := &cobra.Command{
		Use:   "deposit",
		Short: "Sign the EIP-8394 deposit binding of an experimental post-quantum validator",
		Long: `Sign the deposit binding of a new post-quantum (threshold leanXMSS) validator at its fixed leaf 1, once per key: the
EIP-8394 deposit message as ethereum/EIPs#12968 revises it (provisional until it merges). It binds the chain, the
deposit contract, the key, its VRF root, the withdrawal credentials (the cluster lock's by default) and the sweep
threshold; the amount is not signed. One signature serves both a direct deposit and a preregistration, which reserves
the key for this binding for good (no value; anyone may later fund it with the finalize calldata). The output,
deposits/deposit_data-<timestamp>.json, carries the deposit, preregister and finalize calldata.
All shares on one machine: sign --offline --validator-private-keys. Separate cold machines: prepare, sign --offline
--request on each, combine. Through the Obol API: sign, then fetch. The transport commands also sign the request of
charon create registration --prepare. Requires a charon built with the pq build tag. Not for use with real funds.`,
	}

	root.AddCommand(cmds...)

	return root
}

func bindPQDepositLockFlags(cmd *cobra.Command, c *pqDepositConfig) {
	f := cmd.Flags()
	f.StringVar(&c.LockFile, "lock-file", ".charon/pq/cluster-lock.json", "PQ cluster lock (charon alpha pq dkg, v2.0.0). Each validator's public cache is read from validator_<index>/cache.ssz next to it.")
	f.Uint64Var(&c.ChainID, "chain-id", 0, "Chain id of the lock's network; required when charon does not know its fork version.")
	f.StringVar(&c.NetworkName, "network-name", "", "network_name of the output files; required when charon does not know the lock's fork version.")
	bindLogFlags(f, &c.Log)
}

func bindPQDepositMessageFlags(cmd *cobra.Command, c *pqDepositConfig) {
	c.Message = regKindDeposit

	f := cmd.Flags()
	f.StringVar(&c.DepositContract, "deposit-contract", "", "Address of the EIP-8394 deposit contract (not fixed yet). It is part of the signed message: a binding to a wrong address burns the key's sign-once leaf.")
	f.StringSliceVar(&c.WithdrawalAddrs, "withdrawal-addresses", nil, "Withdrawal address, one for all validators or one per validator; empty uses the cluster lock's. A different address needs --"+unsafeCredsFlag+". A binding is permanent: never use a placeholder.")
	f.BoolVar(&c.ChangeCreds, unsafeCredsFlag, false, "Allow --withdrawal-addresses to differ from the cluster lock's withdrawal addresses. Every signer needs it too.")
	f.StringVar(&c.CredsPrefix, "withdrawal-credentials-prefix", "", "Withdrawal credentials prefix 0x01 or 0x02; empty uses 0x02 for a compounding cluster, else 0x01.")
	f.Uint64Var(&c.SweepETH, "sweep-threshold", 0, "Sweep threshold in whole ETH, 0 for none or 32 to 2048. It is signed.")
	f.Uint64Var(&c.AmountETH, "amount", 32, "Amount in whole ETH of the deposit and finalize calldata. It is not signed: any funder may choose another.")
	bindLeanXMSSFormatFlag(cmd, c)
}

func bindLeanXMSSFormatFlag(cmd *cobra.Command, c *pqDepositConfig) {
	cmd.Flags().StringVar(&c.Format, "leanxmss-format", string(pqreg.PinnedFormat), "leanXMSS wire format: leanvm-0.24, which charon's tlxmss pin signs. The lean-xmss spec format is a follow-up.")
}

func bindPQDepositKeyFlags(cmd *cobra.Command, c *pqDepositConfig) {
	f := cmd.Flags()
	f.StringSliceVar(&c.Keystores, "validator-private-keys", nil, "tlxmss keystores (key shares) to sign with, comma separated; empty uses validator_*/keystore.json next to the lock. Each share's one-off record must be in one_off_records/<operator index> next to its keystore.")
	f.StringVar(&c.PasswordFile, "keystore-password-file", "", "Password file of all keystores; empty reads keystore.txt next to each keystore.")
	f.BoolVar(&c.Unsafe, unsafeOneOffFlag, false, "Developer override: sign even if a share's one-off record is missing (a fresh one is made) or not bound to the lock's chain. A missing record may have signed another message at the same leaf: this risks key leakage. Never use it with real funds.")
}

func bindPQDepositOutputFlags(cmd *cobra.Command, c *pqDepositConfig) {
	cmd.Flags().StringVar(&c.OutputDir, "output-dir", ".charon", "Directory of the output files: deposits/deposit_data-<timestamp>.json for deposit bindings, pq_registrations/pq_registration_data-<timestamp>.json for registrations.")
}

func bindPQDepositAPIFlags(cmd *cobra.Command, c *pqDepositConfig) {
	cmd.Flags().StringVar(&c.PublishAddress, publishAddress.String(), "https://api.obol.tech/v1", "The URL of the remote API.")
	cmd.Flags().DurationVar(&c.PublishTimeout, publishTimeout.String(), 5*time.Minute, "Timeout of the remote API requests.")
}

func pqDepositRunE(c *pqDepositConfig, runFunc func(context.Context, pqDepositConfig) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		if err := log.InitLogger(c.Log); err != nil {
			return err
		}

		return runFunc(cmd.Context(), *c)
	}
}

func newPQDepositSignCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign a one-off message with local key shares",
		Long: `Sign a one-off message of a post-quantum key.
- With --offline and no --request (all shares on one machine): signs with threshold many --validator-private-keys of
  each key, combines, verifies and writes the output files. Each share updates its own one-off record.
- With --offline --request: signs the request with each local share and writes partial-<operator>.json for combine.
- With --request and without --offline: posts each partial to the Obol API, for charon alpha pq deposit fetch.
- With --ceremony: the synchronous ceremony over the cluster's p2p connections (not implemented yet).
Every share's one-off record must be next to its keystore, bound to the lock's chain, and not held by a running signer.`,
		Args: cobra.NoArgs,
		RunE: pqDepositRunE(&c, runFunc),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositMessageFlags(cmd, &c)
	bindPQDepositKeyFlags(cmd, &c)
	bindPQDepositOutputFlags(cmd, &c)
	bindPQDepositAPIFlags(cmd, &c)

	f := cmd.Flags()
	f.BoolVar(&c.Offline, "offline", false, "Sign on this machine without any network access.")
	f.BoolVar(&c.Ceremony, "ceremony", false, "Sign in a synchronous ceremony with the other operators over the cluster's p2p connections (not implemented yet).")
	f.StringVar(&c.RequestFile, "request", "", "A request.json written by charon alpha pq deposit prepare.")
	f.StringVar(&c.PartialsDir, "partials-dir", ".", "With --offline --request: directory of the partial-<operator>.json files.")

	return cmd
}

func newPQDepositPrepareCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "prepare",
		Short: "Write the request.json of a one-off message for signers on separate machines",
		Long: `Write the request of a one-off message: per validator the key, its fixed leaf, the exact binding and message, the
quorums, the leaf's round-1 value rho and its commitment proof against the lock's cache root, so that a signer needs
neither the cache nor a network. It needs no key share. Every signer checks the request against the lock.`,
		Args: cobra.NoArgs,
		RunE: pqDepositRunE(&c, runFunc),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositMessageFlags(cmd, &c)

	f := cmd.Flags()
	f.StringSliceVar(&c.ValidatorPubkeys, "validator-public-keys", nil, "leanXMSS public keys of the validators to include; empty includes every validator of the lock.")
	f.StringVar(&c.RequestFile, "request", "request.json", "Path of the request to write.")
	f.StringVar(&c.RhoFile, "rho-file", "", "Precomputed round-1 values of the one-off leaves, {\"<xmss_pubkey>\": {\"<leaf>\": \"<rho>\"}}, each checked against the cache. Signers refuse a request without them.")

	return cmd
}

func newPQDepositCombineCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "combine",
		Short: "Combine the partial-<operator>.json files of a request and write the output files",
		Long: `Combine the partials of a request: each is checked against the lock and the request, the first complete quorum of
each validator is combined, the signature is verified against the lock's key, and the output files are written.`,
		Args: cobra.NoArgs,
		RunE: pqDepositRunE(&c, runFunc),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositOutputFlags(cmd, &c)
	cmd.Flags().BoolVar(&c.ChangeCreds, unsafeCredsFlag, false, "Accept a deposit binding to withdrawal credentials other than the cluster lock's.")

	f := cmd.Flags()
	f.StringVar(&c.RequestFile, "request", "request.json", "The request.json the partials sign.")
	f.StringSliceVar(&c.PartialFiles, "partials", nil, "The partial files; empty reads partial-*.json next to the request.")

	return cmd
}

func newPQDepositFetchCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "fetch", //nolint:goconst // A command name, as the other fetch commands.
		Short: "Fetch the partials of a request from the Obol API, combine them and write the output files",
		Args:  cobra.NoArgs,
		RunE:  pqDepositRunE(&c, runFunc),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositOutputFlags(cmd, &c)
	bindPQDepositAPIFlags(cmd, &c)
	cmd.Flags().BoolVar(&c.ChangeCreds, unsafeCredsFlag, false, "Accept a deposit binding to withdrawal credentials other than the cluster lock's.")

	cmd.Flags().StringVar(&c.RequestFile, "request", "request.json", "The request.json the partials sign.")

	return cmd
}

// Run functions.

func runPQDepositSign(ctx context.Context, c pqDepositConfig) error {
	switch {
	case c.Ceremony:
		return runOneOffCeremony(ctx, c)
	case c.Offline && c.RequestFile == "":
		return runOneOffLocal(ctx, c)
	case c.RequestFile == "":
		return errors.New("sign needs --request (from charon alpha pq deposit prepare), --offline for all shares on this machine, or --ceremony")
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
	return errors.New("the synchronous one-off ceremony is not implemented yet: use --offline, or prepare, sign --offline --request and combine")
}

// runOneOffLocal signs with threshold many local shares of each key, combines and writes the output files (mode A).
func runOneOffLocal(ctx context.Context, c pqDepositConfig) error {
	lock, err := loadOneOffLock(c)
	if err != nil {
		return err
	}

	shares, err := loadOneOffShares(c, lock)
	if err != nil {
		return err
	}

	byKey := make(map[int][]oneOffShare)

	var lockIdxs []int

	if c.blsByIdx != nil { // Only the registering validators of charon create registration.
		shares = slices.DeleteFunc(shares, func(s oneOffShare) bool { _, ok := c.blsByIdx[s.LockIdx]; return !ok })
		if len(shares) == 0 {
			return errors.New("no local key share of a registering validator")
		}
	}

	for _, s := range shares {
		if s.Cache == "" {
			return errors.New("all shares on one machine needs the public cache next to each keystore", z.Str("keystore", s.Path))
		}

		if _, ok := byKey[s.LockIdx]; !ok {
			lockIdxs = append(lockIdxs, s.LockIdx)
		}

		byKey[s.LockIdx] = append(byKey[s.LockIdx], s)
	}

	slices.Sort(lockIdxs)

	req, err := oneOffRequestFromFlags(c, lock, lockIdxs)
	if err != nil {
		return err
	}

	items, err := checkOneOffRequest(req, lock, false)
	if err != nil {
		return err
	}

	// Each share's record is checked and opened once, for both rounds.
	signers := make(map[*oneOffShare]oneOffSigner)
	defer func() {
		for _, s := range signers {
			s.Close()
		}
	}()

	local := make(map[int]map[int]*oneOffShare) // lock index → operator → share

	for i := range shares {
		s := &shares[i]

		signer, err := openCheckedSigner(ctx, *s, items, lock, c.Unsafe)
		if err != nil {
			return err
		}

		signers[s] = signer

		if local[s.LockIdx] == nil {
			local[s.LockIdx] = make(map[int]*oneOffShare)
		}

		local[s.LockIdx][s.Index] = s
	}

	for i := range items {
		it := &items[i]

		// Every share signs: the quorums are all those of local shares, so each share updates its own record.
		it.Quorums = localQuorums(it.Pin, local[it.LockIdx])
		if len(it.Quorums) == 0 {
			return errors.New("fewer distinct local key shares than the threshold", z.Str("xmss_pubkey", shortHex(it.XMSS[:])),
				z.Int("shares", len(local[it.LockIdx])), z.Int("threshold", it.Pin.Threshold))
		}

		quorum := it.Quorums[0]

		comb, err := openOneOffCombiner(it.Pin, byKey[it.LockIdx][0].Cache)
		if err != nil {
			return err
		}

		ctxt := pqdv.Round1Context(it.XMSS, oneOffDutyCode(it.Kind), uint64(it.Leaf), 0)

		round1 := make([][pqdv.ShareSize]byte, 0, len(quorum))

		for _, j := range quorum {
			share, err := signers[local[it.LockIdx][j]].Round1(it.Leaf, quorum, ctxt)
			if err != nil {
				comb.Close()
				return errors.Wrap(err, "round 1", z.Int("operator", j))
			}

			round1 = append(round1, share)
		}

		// The combiner checks rho against the leaf's commitment.
		it.Rho, err = comb.CombineRound1(it.Leaf, quorum, round1)
		if err == nil {
			it.HasRho = true
			it.Proof, err = comb.Proof(it.Leaf)
		}

		comb.Close()

		if err != nil {
			return errors.Wrap(err, "round 1 value and commitment proof")
		}
	}

	req = encodeOneOffRequest(req, items)
	reqHash := oneOffRequestHash(req)

	var partials []oneOffPartial

	for i := range shares {
		s := &shares[i]

		p, err := oneOffRound2(signers[s], *s, items, req, reqHash)
		if err != nil {
			return err
		}

		if err := recordOneOffs(*s, items, lock); err != nil {
			return err
		}

		partials = append(partials, p)
	}

	return combineAndWrite(ctx, c, lock, req, items, partials, func(lockIdx int) string { return byKey[lockIdx][0].Cache })
}

// runPQDepositPrepare writes a request for signers on other machines.
func runPQDepositPrepare(ctx context.Context, c pqDepositConfig) error {
	lock, err := loadOneOffLock(c)
	if err != nil {
		return err
	}

	var lockIdxs []int

	if len(c.ValidatorPubkeys) == 0 {
		for i := range lock.Validators {
			lockIdxs = append(lockIdxs, i)
		}
	}

	for _, pk := range c.ValidatorPubkeys {
		idx := slices.IndexFunc(lock.Validators, func(v pq.LockValidator) bool { return hexEqual(v.XMSSPubKey, pk) })
		if idx < 0 {
			return errors.New("validator public key not in the PQ lock", z.Str("xmss_pubkey", pk))
		}

		lockIdxs = append(lockIdxs, idx)
	}

	req, err := oneOffRequestFromFlags(c, lock, lockIdxs)
	if err != nil {
		return err
	}

	items, err := checkOneOffRequest(req, lock, false)
	if err != nil {
		return err
	}

	rhos, err := readRhoFile(c.RhoFile)
	if err != nil {
		return err
	}

	for i := range items {
		it := &items[i]

		comb, err := openOneOffCombiner(it.Pin, lockCachePath(lock, it.LockIdx))
		if err != nil {
			return err
		}

		it.Proof, err = comb.Proof(it.Leaf)
		if err == nil {
			if rho, ok := rhos[strings.ToLower(hx(it.XMSS[:]))][strconv.FormatUint(uint64(it.Leaf), 10)]; ok {
				if err = setHex(it.Rho[:], rho); err == nil {
					it.HasRho = true
					err = comb.CheckRho(it.Leaf, it.Rho)
				}
			}
		}

		comb.Close()

		if err != nil {
			return errors.Wrap(err, "leaf public data", z.Str("xmss_pubkey", shortHex(it.XMSS[:])))
		}

		if !it.HasRho {
			log.Warn(ctx, "No round-1 value for the leaf: signers refuse the request until it has one", nil,
				z.Str("xmss_pubkey", shortHex(it.XMSS[:])), z.U64("leaf", uint64(it.Leaf)))
		}
	}

	// TODO(pq): the chain checks of flow spec §6.1, as charon alpha test registration runs them: for a deposit binding,
	// the key's EIP-8394 registry word must be zero (ELKeyRegistry); for a registration, the beacon reads.

	req = encodeOneOffRequest(req, items)

	b, err := json.MarshalIndent(req, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal request")
	}

	if err := writeNewFile(c.RequestFile, b, 0o644); err != nil {
		return err
	}

	log.Info(ctx, "Wrote one-off request", z.Str("path", c.RequestFile), z.Str("request_hash", oneOffRequestHash(req)))

	return nil
}

// runOneOffSignRequest signs a request with each local share: partial files offline, else posted to the Obol API.
func runOneOffSignRequest(ctx context.Context, c pqDepositConfig) error {
	lock, req, items, err := loadOneOffRequest(c)
	if err != nil {
		return err
	}

	shares, err := loadOneOffShares(c, lock)
	if err != nil {
		return err
	}

	var api pqOneOffAPI

	if !c.Offline {
		if api, err = newOneOffAPI(c); err != nil {
			return err
		}
	}

	reqHash := oneOffRequestHash(req)
	byOp := make(map[int]*oneOffPartial)

	var ops []int

	for _, s := range shares {
		if len(itemsOf(items, s.XMSS)) == 0 {
			continue
		}

		signer, err := openCheckedSigner(ctx, s, items, lock, c.Unsafe)
		if err != nil {
			return err
		}

		p, err := oneOffRound2(signer, s, items, req, reqHash)

		signer.Close()

		if err != nil {
			return err
		}

		if err := recordOneOffs(s, items, lock); err != nil {
			return err
		}

		if prev, ok := byOp[s.Index]; ok {
			prev.Entries = append(prev.Entries, p.Entries...)
		} else {
			byOp[s.Index] = &p
			ops = append(ops, s.Index)
		}
	}

	if len(ops) == 0 {
		return errors.New("no local key share of a validator of the request")
	}

	slices.Sort(ops)

	for _, op := range ops {
		p := *byOp[op]

		if api != nil {
			if err := api.PostOneOffPartial(ctx, lock.LockHash, p); err != nil {
				return errors.Wrap(err, "post partial to the Obol API", z.Int("operator", op))
			}

			log.Info(ctx, "Posted one-off partial", z.Int("operator", op), z.Str("request_hash", reqHash))

			continue
		}

		b, err := json.MarshalIndent(p, "", " ")
		if err != nil {
			return errors.Wrap(err, "marshal partial")
		}

		path := filepath.Join(c.PartialsDir, fmt.Sprintf("partial-%d.json", op))
		if err := writeNewFile(path, b, 0o644); err != nil {
			return err
		}

		log.Info(ctx, "Wrote one-off partial", z.Str("path", path), z.Int("operator", op))
	}

	return nil
}

func runPQDepositCombine(ctx context.Context, c pqDepositConfig) error {
	lock, req, items, err := loadOneOffRequest(c)
	if err != nil {
		return err
	}

	paths := c.PartialFiles
	if len(paths) == 0 {
		if paths, err = filepath.Glob(filepath.Join(filepath.Dir(c.RequestFile), "partial-*.json")); err != nil {
			return errors.Wrap(err, "find partial files")
		}
	}

	var partials []oneOffPartial

	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			return errors.Wrap(err, "read partial", z.Str("path", path))
		}

		var p oneOffPartial
		if err := json.Unmarshal(b, &p); err != nil {
			return errors.Wrap(err, "parse partial", z.Str("path", path))
		}

		partials = append(partials, p)
	}

	return combineAndWrite(ctx, c, lock, req, items, partials, func(i int) string { return lockCachePath(lock, i) })
}

func runPQDepositFetch(ctx context.Context, c pqDepositConfig) error {
	lock, req, items, err := loadOneOffRequest(c)
	if err != nil {
		return err
	}

	api, err := newOneOffAPI(c)
	if err != nil {
		return err
	}

	partials, err := api.GetOneOffPartials(ctx, lock.LockHash, oneOffRequestHash(req))
	if err != nil {
		return errors.Wrap(err, "fetch partials from the Obol API")
	}

	return combineAndWrite(ctx, c, lock, req, items, partials, func(i int) string { return lockCachePath(lock, i) })
}

func newOneOffAPI(c pqDepositConfig) (pqOneOffAPI, error) {
	if c.newAPI != nil {
		return c.newAPI(c.PublishAddress, c.PublishTimeout)
	}

	return obolOneOffAPI{}, nil
}

// combineAndWrite combines the partials and writes the output files.
func combineAndWrite(ctx context.Context, c pqDepositConfig, lock oneOffLock, req oneOffRequest, items []oneOffItem,
	partials []oneOffPartial, cacheFor func(lockIdx int) string,
) error {
	sigs, err := combineOneOffs(lock, req, items, partials, cacheFor)
	if err != nil {
		return err
	}

	// TODO(pq): re-run the chain checks of flow spec §6.1 before writing (see prepare).

	now := time.Now
	if c.now != nil {
		now = c.now
	}

	reqs := make([]*regRequest, 0, len(items))

	for i, it := range items {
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
			Signature:      sigs[i],
			NetworkName:    lock.NetworkName,
		}
		r.ChainID = new(big.Int).SetUint64(lock.ChainID)

		if it.Kind == regKindRegistration {
			r.Calldata, err = pqreg.RegistrationCalldata(it.BLS, pqreg.PQData(it.XMSS, it.VRF), it.Sweep, sigs[i])
		} else {
			d := r.deposit()

			r.Calldata, err = pqreg.Eip8394DepositCalldata(d, sigs[i])
			if err == nil {
				r.PreregisterCalldata, err = pqreg.Eip8394PreregisterCalldata(d, sigs[i])
			}

			if err == nil {
				r.FinalizeCalldata, err = pqreg.Eip8394FinalizeCalldata(d)
			}
		}

		if err != nil {
			return errors.Wrap(err, "calldata")
		}

		reqs = append(reqs, r)
	}

	reqs = append(reqs, c.extra...)

	paths, err := writeRegistrationFiles(c.OutputDir, reqs, now())
	if err != nil {
		return err
	}

	for _, p := range paths {
		log.Info(ctx, "Wrote one-off output file", z.Str("path", p))
	}

	return nil
}

// Request building and checks.

// loadOneOffLock reads and verifies the PQ lock and resolves its chain.
func loadOneOffLock(c pqDepositConfig) (oneOffLock, error) {
	l, err := pq.ReadLock(c.LockFile, pq.ImportDKG)
	if err != nil {
		return oneOffLock{}, err
	}

	lock := oneOffLock{Lock: l, Dir: filepath.Dir(c.LockFile)}

	if len(l.Definition.ForkVersion) != 4 {
		return oneOffLock{}, errors.New("PQ lock without a fork version")
	}

	copy(lock.ForkVersion[:], l.Definition.ForkVersion)

	lock.ChainID, lock.NetworkName = c.ChainID, c.NetworkName
	lock.AllowCredsChange = c.ChangeCreds

	if c.Format != "" && pqreg.Format(c.Format) != pqreg.PinnedFormat {
		return oneOffLock{}, errors.New("charon's tlxmss pin signs only the leanvm-0.24 format: the lean-xmss spec format is a follow-up",
			z.Str("format", c.Format))
	}

	if id, err := eth2util.ForkVersionToChainID(l.Definition.ForkVersion); err == nil {
		if c.ChainID != 0 && c.ChainID != id {
			return oneOffLock{}, errors.New("--chain-id differs from the lock's network", z.U64("chain_id", c.ChainID), z.U64("network_chain_id", id))
		}

		name, _ := eth2util.ForkVersionToNetwork(l.Definition.ForkVersion)
		if c.NetworkName != "" && c.NetworkName != name {
			return oneOffLock{}, errors.New("--network-name differs from the lock's network", z.Str("network", name))
		}

		lock.ChainID, lock.NetworkName = id, name
	}

	if lock.ChainID == 0 || lock.NetworkName == "" {
		return oneOffLock{}, errors.New("charon does not know the lock's network: give --chain-id and --network-name",
			z.Str("fork_version", hx(lock.ForkVersion[:])))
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
		return oneOffLock{}, oneOffRequest{}, nil, errors.Wrap(err, "read request")
	}

	var req oneOffRequest
	if err := json.Unmarshal(b, &req); err != nil {
		return oneOffLock{}, oneOffRequest{}, nil, errors.Wrap(err, "parse request")
	}

	items, err := checkOneOffRequest(req, lock, true)
	if err != nil {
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
			return oneOffRequest{}, errors.New("--withdrawal-addresses needs one address for all validators or one per validator",
				z.Int("addresses", len(c.WithdrawalAddrs)), z.Int("validators", len(lockIdxs)))
		}

		if c.DepositContract == "" {
			return oneOffRequest{}, errors.New("a deposit binding needs --deposit-contract: the EIP-8394 contract address is signed and not fixed yet")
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
				return oneOffRequest{}, errors.New("the cluster lock has no withdrawal address for the validator: give --withdrawal-addresses", z.Int("index", i))
			default: // The lock's address.
			}

			var a [20]byte
			if err := setHex(a[:], addr); err != nil {
				return oneOffRequest{}, errors.Wrap(err, "--withdrawal-addresses")
			}

			p, err := strconv.ParseUint(strings.TrimPrefix(prefix, "0x"), 16, 8)
			if err != nil {
				return oneOffRequest{}, errors.Wrap(err, "--withdrawal-credentials-prefix")
			}

			creds, err := pqreg.ExecutionCredentials(byte(p), a)
			if err != nil {
				return oneOffRequest{}, err
			}

			sweep := c.SweepETH
			e.Leaf = dvlayout.PreregistrationLeaf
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
		return nil, errors.New("a registration needs the BLS keys: --bls-lock-file or --bls-public-keys")
	}

	b, err := os.ReadFile(c.BLSLockFile)
	if err != nil {
		return nil, errors.Wrap(err, "read BLS lock")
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
		return nil, errors.New("unsupported request version", z.Str("version", req.Version))
	case !hexEqual(req.LockHash, lock.LockHash):
		return nil, errors.New("request is for another lock", z.Str("lock_hash", req.LockHash))
	case !hexEqual(req.ForkVersion, hx(lock.ForkVersion[:])):
		return nil, errors.New("request is for another chain than the lock", z.Str("fork_version", req.ForkVersion))
	case req.ChainID != lock.ChainID || req.NetworkName != lock.NetworkName:
		return nil, errors.New("request chain id or network name differs from the lock's", z.U64("chain_id", req.ChainID), z.Str("network", req.NetworkName))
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
		if e.Leaf != dvlayout.PreregistrationLeaf {
			return oneOffItem{}, errors.New("a deposit binding signs at leaf 1 only: a re-bind is not supported", z.U64("leaf", uint64(e.Leaf)))
		}

		if err := setHex(it.Creds[:], e.WithdrawalCredentials); err != nil {
			return oneOffItem{}, errors.Wrap(err, "withdrawal_credentials")
		}

		if it.Creds[0] != 0x01 && it.Creds[0] != 0x02 {
			return oneOffItem{}, errors.New("withdrawal credentials need the prefix 0x01 or 0x02")
		}

		if isZeroBytes(it.Creds[12:]) {
			return oneOffItem{}, errors.New("refusing to bind a key to the zero address: a binding is permanent")
		}

		if addr := lockWithdrawalAddress(lock, it.LockIdx); addr != "" && !hexEqual(addr, hx(it.Creds[12:])) && !lock.AllowCredsChange {
			return oneOffItem{}, errors.New("deposit binding to another withdrawal address than the cluster lock's: refused without --"+unsafeCredsFlag,
				z.Str("lock_address", addr), z.Str("address", hx(it.Creds[12:])))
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
		if paths, err = filepath.Glob(filepath.Join(lock.Dir, "validator_*", "keystore.json")); err != nil {
			return nil, errors.Wrap(err, "find keystores")
		}
	}

	if len(paths) == 0 {
		return nil, errors.New("no key shares: give --validator-private-keys")
	}

	var shares []oneOffShare

	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.Wrap(err, "read keystore")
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
			return nil, errors.Wrap(err, "read keystore password", z.Str("file", passFile))
		}

		s.Password = bytes.TrimRight(pass, "\r\n")

		if _, err := os.Stat(filepath.Join(dir, "cache.ssz")); err == nil {
			s.Cache = filepath.Join(dir, "cache.ssz")
		}

		s.Records = filepath.Join(dir, oneOffRecordsDir, strconv.Itoa(s.Index))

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

	held, err := recordsHeld(s.Records)
	if err != nil {
		return false, err
	} else if held {
		// tlxmss enforces this lock itself: no override lifts it.
		return false, errors.New("a running signer holds the share's leaf records: stop it, or sign from a cold copy of the share and its records", z.Str("records", s.Records))
	}

	var provision bool

	rec, err := os.ReadFile(filepath.Join(s.Records, oneOffRecordFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		if !unsafe {
			return false, errors.New("no one-off record next to the key share: refusing to sign, since the share may have signed another message at a one-off leaf",
				z.Str("records", s.Records), z.Str("override", "--"+unsafeOneOffFlag))
		}

		if entries, _ := os.ReadDir(s.Records); len(entries) > 0 {
			return false, errors.New("records dir without a one-off record but not empty: move it aside", z.Str("records", s.Records))
		}

		log.Error(ctx, "Provisioning a fresh one-off record: it does not know messages signed before, this risks key leakage", nil,
			z.Str("flag", "--"+unsafeOneOffFlag))

		provision = true
	case err != nil:
		return false, errors.Wrap(err, "read one-off record")
	default:
		if err := checkGuardRecord(rec, s); err != nil {
			return false, err
		}
	}

	sc, ok, err := readOneOffSidecar(s.Records)
	if err != nil {
		return false, err
	}

	switch {
	case provision:
	case !ok:
		if !unsafe {
			return false, errors.New("one-off record not bound to a chain: no "+oneOffSidecarFile, z.Str("override", "--"+unsafeOneOffFlag))
		}

		log.Error(ctx, "Signing with a one-off record not bound to a chain: this risks key leakage", nil)
	case !hexEqual(sc.XMSSPubkey, hx(s.XMSS[:])) || sc.Operator != s.Index || !hexEqual(sc.ForkVersion, hx(lock.ForkVersion[:])):
		if !unsafe {
			return false, errors.New("one-off record bound to another key, operator or chain", z.Str("fork_version", sc.ForkVersion),
				z.Str("override", "--"+unsafeOneOffFlag))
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

		if it.Leaf == dvlayout.PreregistrationLeaf {
			return false, errors.New("the share already signed another deposit binding at leaf 1: a re-bind is not supported", z.Str("signed_root", prev))
		}

		return false, errors.New("the share already signed another message at this one-off leaf", z.U64("leaf", uint64(it.Leaf)), z.Str("signed_root", prev))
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

	signer, err := openOneOffSigner(s, provision)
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

	b, err := json.MarshalIndent(sc, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal one-off sidecar")
	}

	tmp := filepath.Join(s.Records, "."+oneOffSidecarFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return errors.Wrap(err, "write one-off sidecar")
	}

	if err := os.Rename(tmp, filepath.Join(s.Records, oneOffSidecarFile)); err != nil {
		return errors.Wrap(err, "write one-off sidecar")
	}

	return nil
}

// oneOffRound2 returns the share's partial: its round-2 outputs for every quorum of the request that holds it.
func oneOffRound2(signer oneOffSigner, s oneOffShare, items []oneOffItem, req oneOffRequest, reqHash string) (oneOffPartial, error) {
	p := oneOffPartial{Version: oneOffPartialVersion, LockHash: req.LockHash, RequestHash: reqHash, Operator: s.Index}

	for _, it := range itemsOf(items, s.XMSS) {
		if !it.HasRho {
			return oneOffPartial{}, errors.New("request without the leaf's round-1 value")
		}

		e := oneOffPartialEntry{XMSSPubkey: hx(it.XMSS[:]), Leaf: it.Leaf}

		for _, q := range it.Quorums {
			if !slices.Contains(q, s.Index) {
				continue
			}

			shares, err := signer.Round2(it.Leaf, it.Msg, q, it.Rho, it.Proof)
			if errors.Is(err, pqdv.ErrRefused) {
				return oneOffPartial{}, errors.Wrap(err, "round 2 refused: the leaf records refuse a second message at a one-off leaf",
					z.Int("operator", s.Index), z.U64("leaf", uint64(it.Leaf)))
			} else if err != nil {
				return oneOffPartial{}, errors.Wrap(err, "round 2", z.Int("operator", s.Index), z.U64("leaf", uint64(it.Leaf)))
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

// combineOneOffs checks the partials against the lock and the request, and combines the first complete quorum of each
// entry into a verified signature.
func combineOneOffs(lock oneOffLock, req oneOffRequest, items []oneOffItem, partials []oneOffPartial,
	cacheFor func(lockIdx int) string,
) ([][]byte, error) {
	reqHash := oneOffRequestHash(req)

	// blocks[entry][operator][quorum] = shares
	blocks := make([]map[int]map[string][]byte, len(items))
	for i := range blocks {
		blocks[i] = make(map[int]map[string][]byte)
	}

	for _, p := range partials {
		switch {
		case p.Version != oneOffPartialVersion:
			return nil, errors.New("unsupported partial version", z.Str("version", p.Version))
		case !hexEqual(p.LockHash, lock.LockHash):
			return nil, errors.New("partial is for another lock", z.Int("operator", p.Operator))
		case !hexEqual(p.RequestHash, reqHash):
			return nil, errors.New("partial is for another request", z.Int("operator", p.Operator))
		}

		for _, e := range p.Entries {
			idx := slices.IndexFunc(items, func(it oneOffItem) bool { return hexEqual(e.XMSSPubkey, hx(it.XMSS[:])) && it.Leaf == e.Leaf })
			if idx < 0 {
				return nil, errors.New("partial signs an entry that is not in the request", z.Int("operator", p.Operator))
			}

			if p.Operator < 0 || p.Operator >= items[idx].Pin.Operators {
				return nil, errors.New("partial of an operator that is not of the key", z.Int("operator", p.Operator))
			}

			for _, b := range e.Blocks {
				if !slices.ContainsFunc(items[idx].Quorums, func(q []int) bool { return slices.Equal(q, b.Quorum) }) || !slices.Contains(b.Quorum, p.Operator) {
					return nil, errors.New("partial block for a quorum of the request without its operator", z.Int("operator", p.Operator))
				}

				shares, err := decodeHex(b.Shares)
				if err != nil {
					return nil, errors.Wrap(err, "partial shares", z.Int("operator", p.Operator))
				}

				byQ := blocks[idx][p.Operator]
				if byQ == nil {
					byQ = make(map[string][]byte)
					blocks[idx][p.Operator] = byQ
				}

				key := fmt.Sprint(b.Quorum)
				if prev, ok := byQ[key]; ok && !bytes.Equal(prev, shares) {
					return nil, errors.New("two different partials of one operator", z.Int("operator", p.Operator))
				}

				byQ[key] = shares
			}
		}
	}

	sigs := make([][]byte, len(items))

	for i, it := range items {
		var quorum []int

		for _, q := range it.Quorums {
			if !slices.ContainsFunc(q, func(op int) bool { return blocks[i][op][fmt.Sprint(q)] == nil }) {
				quorum = q
				break
			}
		}

		if quorum == nil {
			ops := make([]int, 0, len(blocks[i]))
			for op := range blocks[i] {
				ops = append(ops, op)
			}

			slices.Sort(ops)

			return nil, errors.New("no complete quorum of partials", z.Str("xmss_pubkey", shortHex(it.XMSS[:])), z.Any("operators", ops))
		}

		shares := make([][]byte, 0, len(quorum))
		for _, op := range quorum {
			shares = append(shares, blocks[i][op][fmt.Sprint(quorum)])
		}

		comb, err := openOneOffCombiner(it.Pin, cacheFor(it.LockIdx))
		if err != nil {
			return nil, err
		}

		if err = comb.CheckRho(it.Leaf, it.Rho); err == nil {
			sigs[i], err = comb.CombineRound2(it.Leaf, it.Msg, quorum, it.Rho, shares)
		}

		comb.Close()

		if err != nil {
			return nil, errors.Wrap(err, "combine", z.Str("xmss_pubkey", shortHex(it.XMSS[:])), z.Any("quorum", quorum))
		}

		if leaf, err := pqreg.LeafIndex(sigs[i]); err != nil || leaf != it.Leaf {
			return nil, errors.New("combined signature is not at the request's leaf")
		}
	}

	return sigs, nil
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
