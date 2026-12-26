// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/version"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/eth2util"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// regKindIzarDeposit is the unsigned deposit of a new validator under Izar (consensus-specs v1.7.3): the 48-byte pubkey
// 0x00×8 ‖ XMSS key and the VRF root in the signature field, sent to the deposit contract. Nothing binds the key to its
// withdrawal credentials before the first deposit lands, so the checks refuse a key that the CL already knows, or has
// pending, with another execution address (a front-run), and flag a first deposit that is not finalized yet.
const regKindIzarDeposit = "izar-deposit"

// izarDepositEntry is an entry of deposits/deposit_data-<timestamp>.json for an Izar deposit: ethstaker-deposit-cli's
// deposit_data fields (pubkey is the 48-byte deposit pubkey, signature the VRF root and 56 zero bytes, amount in gwei),
// plus the key, VRF root, sweep threshold in whole ETH and the deposit contract calldata.
type izarDepositEntry struct {
	Pubkey                string `json:"pubkey"`
	WithdrawalCredentials string `json:"withdrawal_credentials"`
	Amount                uint64 `json:"amount"`
	Signature             string `json:"signature"`
	DepositMessageRoot    string `json:"deposit_message_root"`
	DepositDataRoot       string `json:"deposit_data_root"`
	ForkVersion           string `json:"fork_version,omitempty"`
	NetworkName           string `json:"network_name"`
	XMSSPubkey            string `json:"xmss_pubkey"`
	VRFRoot               string `json:"vrf_root"`
	SweepThreshold        uint64 `json:"sweep_threshold"`
	Calldata              string `json:"calldata"`
	DepositCLIVersion     string `json:"deposit_cli_version,omitempty"`
	CharonVersion         string `json:"charon_version,omitempty"`
}

// izarState is what prepareIzarRequest reads of the key from the beacon node.
type izarState struct {
	read  bool
	err   error
	state pqreg.IzarKeyState
	// validatorIdx is the index of the key's validator, if any.
	validatorIdx string
	// unfinalized is true when the key's validator is in the head state but not yet in the finalized one: a reorg could
	// still drop its first deposit.
	unfinalized bool
	// pending is the number of pending deposits of the key that create a validator; firstSlot the slot of the first.
	pending   int
	firstSlot uint64
	finalized uint64
}

// loadIzarDepositRequests builds the Izar deposit requests: one per entry of --registration-file without key inputs,
// else one per validator of the key inputs, each matched with the file's entry for its key.
func loadIzarDepositRequests(ctx context.Context, cfg *testRegistrationConfig) error {
	if err := pqreg.CheckIzarSweepThreshold(cfg.SweepETH); err != nil {
		return usageErr(err)
	}

	var entries []izarDepositEntry

	if cfg.CheckFile != "" {
		b, err := os.ReadFile(cfg.CheckFile)
		if err != nil {
			return errors.Wrap(err, "read deposit file")
		}

		if err := json.Unmarshal(b, &entries); err != nil {
			return errors.Wrap(err, "parse deposit file")
		}

		if len(entries) == 0 {
			return errors.New("deposit file has no entries")
		}
	}

	hasKeyInputs := cfg.XMSSPubkey != "" || len(cfg.Keystores) > 0 || cfg.LockFile != "" || cfg.PQLockFile != ""

	if !hasKeyInputs && len(entries) > 0 {
		for i := range entries {
			r := requestFromIzarEntry(cfg, entries[i])
			r.izarFile = &entries[i]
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
			if hexEqual(entries[i].XMSSPubkey, hex.EncodeToString(r.XMSSPubkey[:])) {
				r.izarFile = &entries[i]
				break
			}
		}

		cfg.requests = append(cfg.requests, r)
	}

	return nil
}

// requestFromIzarEntry builds the request of an entry of an Izar deposit_data file from its deposit fields; the
// RegistrationFile check compares the rest.
func requestFromIzarEntry(cfg *testRegistrationConfig, e izarDepositEntry) *regRequest {
	r := &regRequest{Kind: regKindIzarDeposit, NetworkName: e.NetworkName, Label: "invalid entry", AmountGwei: e.Amount}

	fail := func(err error) *regRequest {
		r.loadErr = err
		return r
	}

	pk, err := decodeHex(e.Pubkey)
	if err != nil {
		return fail(errors.Wrap(err, "pubkey"))
	}

	if r.XMSSPubkey, err = pqreg.ParseXMSSPubkey(pk); err != nil {
		return fail(err)
	}

	sig, err := decodeHex(e.Signature)
	if err != nil || len(sig) != pqreg.IzarDepositSignatureSize {
		return fail(errors.New("signature must be 96 bytes: the VRF root and 56 zero bytes"))
	}

	if !isZeroBytes(sig[pqreg.VRFRootSize:]) {
		return fail(errors.New("signature after the VRF root must be zero: an Izar deposit is unsigned"))
	}

	copy(r.VRFRoot[:], sig)

	if err := setHex(r.Credentials[:], e.WithdrawalCredentials); err != nil {
		return fail(errors.Wrap(err, "withdrawal_credentials"))
	}

	copy(r.Withdrawal[:], r.Credentials[12:])
	r.HasXMSS, r.HasVRF, r.HasWithdrawal = true, true, true
	r.SweepThreshold = e.SweepThreshold

	if cfg.ChainID != 0 || cfg.Network != "" {
		if err := setChain(cfg, r); err != nil {
			return fail(err)
		}

		r.NetworkName = e.NetworkName
	}

	r.Label = "izar deposit " + shortHex(r.XMSSPubkey[:])

	return r
}

// izarCredentials sets the request's Izar withdrawal credentials from its withdrawal address, the prefix flag and the
// sweep threshold.
func izarCredentials(cfg *testRegistrationConfig, r *regRequest) error {
	prefix, err := strconv.ParseUint(strings.TrimPrefix(cfg.CredsPrefix, "0x"), 16, 8)
	if err != nil {
		return errors.Wrap(err, "--withdrawal-credentials-prefix")
	}

	r.Credentials, err = pqreg.IzarWithdrawalCredentials(byte(prefix), r.Withdrawal, r.SweepThreshold)

	return err
}

// izarDepositOf returns the request's deposit.
func izarDepositOf(r *regRequest) pqreg.IzarDeposit {
	return pqreg.IzarDeposit{XMSSPubkey: r.XMSSPubkey, VRFRoot: r.VRFRoot, Credentials: r.Credentials, AmountGwei: r.AmountGwei}
}

// prepareIzarRequest builds the calldata and reads the key's validator and pending deposits from the beacon node.
func prepareIzarRequest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) {
	if !r.HasXMSS || !r.HasVRF || !r.HasWithdrawal {
		r.cdErr = errors.New("an Izar deposit needs the leanXMSS key, its VRF root and the withdrawal address")
		return
	}

	r.Calldata, r.cdErr = izarDepositOf(r).Calldata()

	if cfg.BeaconEndpoint == "" {
		return
	}

	r.izar = readIzarState(ctx, cfg, r.XMSSPubkey, r.Withdrawal)
	r.BeaconIdx = r.izar.validatorIdx
}

// readIzarState reads the key's validator (by the padded 48-byte key, then the 40-byte key, as beacon APIs may show
// either) and its pending deposits, and the finalized slot.
func readIzarState(ctx context.Context, cfg *testRegistrationConfig, key [pqreg.XMSSPubkeySize]byte, ours [20]byte) izarState {
	var s izarState

	padded := pqreg.IzarDepositPubkey(key)

	v, found, err := fetchBeaconValidator(ctx, cfg, padded[:])
	if err == nil && !found {
		v, found, err = fetchBeaconValidator(ctx, cfg, key[:])
	}

	if err != nil {
		s.err = err
		return s
	}

	var validator *[20]byte

	if found {
		addr, err := beaconExecutionAddress(v)
		if err != nil {
			s.err = err
			return s
		}

		validator = &addr
		s.validatorIdx = v.Index

		// The validator decides the key only once its first deposit is final.
		_, final, err := fetchBeaconValidatorAt(ctx, cfg, "finalized", padded[:])
		if err == nil && !final {
			_, final, err = fetchBeaconValidatorAt(ctx, cfg, "finalized", key[:])
		}

		if err != nil {
			s.err = errors.Wrap(err, "read the finalized validator")
			return s
		}

		s.unfinalized = !final
	}

	var pd struct {
		Data []struct {
			Pubkey                string `json:"pubkey"`
			WithdrawalCredentials string `json:"withdrawal_credentials"`
			Slot                  string `json:"slot"`
		} `json:"data"`
	}

	if err := beaconGet(ctx, cfg, "/eth/v1/beacon/states/head/pending_deposits", &pd); err != nil {
		s.err = errors.Wrap(err, "read pending deposits")
		return s
	}

	var pending [][20]byte

	for _, d := range pd.Data {
		pk, err := decodeHex(d.Pubkey)
		if err != nil {
			continue
		}

		if k, err := pqreg.ParseXMSSPubkey(pk); err != nil || k != key {
			continue
		}

		creds, err := decodeHex(d.WithdrawalCredentials)
		if err != nil || len(creds) != pqreg.CredentialsSize || creds[0] == 0x00 {
			continue // A 0x00 prefix creates no validator.
		}

		if len(pending) == 0 {
			s.firstSlot, _ = strconv.ParseUint(d.Slot, 10, 64)
		}

		pending = append(pending, [20]byte(creds[12:]))
	}

	s.pending = len(pending)

	if s.pending > 0 {
		if s.finalized, err = finalizedSlot(ctx, cfg); err != nil {
			s.err = err
			return s
		}
	}

	s.state = pqreg.IzarDepositState(ours, validator, pending)
	s.read = true

	return s
}

// beaconExecutionAddress returns the execution address of a validator from the beacon API: Izar's execution_address,
// or the last 20 bytes of execution withdrawal credentials.
func beaconExecutionAddress(v beaconValidator) ([20]byte, error) {
	var addr [20]byte

	if v.Validator.ExecutionAddress != "" {
		return addr, setHex(addr[:], v.Validator.ExecutionAddress)
	}

	creds, err := decodeHex(v.Validator.WithdrawalCredentials)
	if err != nil || len(creds) != pqreg.CredentialsSize || (creds[0] != 0x01 && creds[0] != 0x02) {
		return addr, errors.New("validator has neither an execution address nor execution withdrawal credentials")
	}

	copy(addr[:], creds[12:])

	return addr, nil
}

// izarRegistrationTest returns the Izar deposit's version of the named check.
func izarRegistrationTest(name string) func(context.Context, *testRegistrationConfig, *regRequest) testResult {
	skipped := func(msg string) func(context.Context, *testRegistrationConfig, *regRequest) testResult {
		return func(context.Context, *testRegistrationConfig, *regRequest) testResult {
			return testResult{Name: name, Verdict: testVerdictSkipped, Measurement: msg}
		}
	}

	switch name {
	case "KeyMaterial":
		return izarKeyMaterialTest
	case "ChainID":
		return func(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
			if r.ChainID == nil {
				return testResult{Name: name, Verdict: testVerdictSkipped, Measurement: "unsigned: binds no chain id"}
			}

			return regChainIDTest(ctx, cfg, r)
		}
	case "Signature", "SignatureVerify":
		return skipped("unsigned (consensus-specs v1.7.3): the signature field holds the VRF root")
	case "Calldata":
		return izarCalldataTest
	case "RegistrationFile":
		return izarFileTest
	case "ELContract":
		return izarELContractTest
	case "ELFee":
		return skipped("no fee")
	case "ELSender", "ELVerifierCall":
		return skipped("no signature or sender check on chain")
	case "ELSimulate":
		return izarELSimulateTest
	case "ELKeyRegistry":
		return skipped("EIP-8394 only")
	case "CLValidator":
		return izarCLValidatorTest
	case "CLRegistrationState":
		return izarCLPendingTest
	default:
		return skipped("not an Izar deposit check")
	}
}

func izarKeyMaterialTest(_ context.Context, _ *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "KeyMaterial"}

	switch {
	case r.loadErr != nil:
		return failedTestResult(res, r.loadErr)
	case !r.HasXMSS:
		return failedTestResult(res, errors.New("no leanXMSS public key: --keystore, --pq-lock-file or --xmss-pubkey"))
	case !r.HasVRF:
		return failedTestResult(res, errors.New("no VRF root: an Izar deposit carries it (a key made with --pq-vrf-slots)"))
	case !r.HasWithdrawal:
		return failedTestResult(res, errors.New("no withdrawal address: --withdrawal-address or --lock-file"))
	}

	if err := izarDepositOf(r).Check(); err != nil {
		return failedTestResult(res, err)
	}

	res.Verdict = testVerdictOk
	res.Measurement = fmt.Sprintf("Izar (consensus-specs v1.7.3), unsigned, sweep %d ETH", pqreg.IzarSweepThreshold(r.Credentials))

	return res
}

func izarCalldataTest(_ context.Context, _ *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "Calldata"}

	if r.cdErr != nil {
		return failedTestResult(res, r.cdErr)
	}

	root, err := izarDepositOf(r).DataRoot()
	if err != nil {
		return failedTestResult(res, err)
	}

	res.Verdict = testVerdictOk
	res.Measurement = fmt.Sprintf("deposit, %d bytes, deposit_data_root %s", len(r.Calldata), shortHex(root[:]))

	return res
}

// izarFileTest compares a deposit file entry with the deposit built from its key, credentials and amount.
func izarFileTest(_ context.Context, _ *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "RegistrationFile", Verdict: testVerdictSkipped}

	if r.izarFile == nil {
		return res
	}

	if r.cdErr != nil {
		return failedTestResult(res, r.cdErr)
	}

	want := izarEntryOf(r)
	got := *r.izarFile

	for _, f := range []struct{ name, got, want string }{
		{"pubkey", got.Pubkey, want.Pubkey},
		{"xmss_pubkey", got.XMSSPubkey, want.XMSSPubkey},
		{"vrf_root", got.VRFRoot, want.VRFRoot},
		{"withdrawal_credentials", got.WithdrawalCredentials, want.WithdrawalCredentials},
		{"signature", got.Signature, want.Signature},
		{"deposit_message_root", got.DepositMessageRoot, want.DepositMessageRoot},
		{"deposit_data_root", got.DepositDataRoot, want.DepositDataRoot},
		{"calldata", got.Calldata, want.Calldata},
	} {
		if !hexEqual(f.got, f.want) {
			return failedTestResult(res, errors.New("file entry differs from the deposit of its key", z.Str("field", f.name)))
		}
	}

	if got.Amount != want.Amount || got.SweepThreshold != pqreg.IzarSweepThreshold(r.Credentials) && got.SweepThreshold != 0 {
		return failedTestResult(res, errors.New("file entry amount or sweep threshold differs from its credentials"))
	}

	res.Verdict = testVerdictOk

	return res
}

func izarELContractTest(ctx context.Context, cfg *testRegistrationConfig, _ *regRequest) testResult {
	res := testResult{Name: "ELContract", Verdict: testVerdictSkipped}

	switch {
	case cfg.ExecutionEndpoint == "":
		res.Measurement = msgNoExecutionEndpoint
		return res
	case cfg.DepositContract == "":
		res.Measurement = "no --deposit-contract"
		return res
	}

	var code string
	if err := elCall(ctx, cfg, "eth_getCode", []any{cfg.DepositContract, blockLatest}, &code); err != nil {
		return failedTestResult(res, err)
	}

	if code == "" || code == "0x" {
		return failedTestResult(res, errors.New("no code at the deposit contract address", z.Str("address", cfg.DepositContract)))
	}

	res.Verdict = testVerdictOk
	res.Measurement = "deployed"

	return res
}

// izarELSimulateTest simulates the deposit from the withdrawal address with the amount as value.
func izarELSimulateTest(ctx context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "ELSimulate", Verdict: testVerdictSkipped}

	switch {
	case cfg.ExecutionEndpoint == "":
		res.Measurement = msgNoExecutionEndpoint
		return res
	case cfg.DepositContract == "":
		res.Measurement = "no --deposit-contract"
		return res
	case r.Calldata == nil:
		res.Measurement = "no calldata"
		return res
	}

	value := new(big.Int).Mul(new(big.Int).SetUint64(r.AmountGwei), big.NewInt(pqreg.GweiPerETH))
	tx := map[string]string{
		"from":    hx(r.Withdrawal[:]),
		"to":      cfg.DepositContract,
		"value":   "0x" + value.Text(16),
		rpcTxData: hx(r.Calldata),
	}

	var out string
	if err := elCall(ctx, cfg, "eth_call", []any{tx, blockLatest}, &out); err != nil {
		res = failedTestResult(res, errors.Wrap(err, "eth_call deposit"))
		if strings.Contains(strings.ToLower(err.Error()), "insufficient funds") {
			res.Suggestion = "The simulation sends from the withdrawal address: fund it with the amount and gas, or send from another funded account."
		}

		return res
	}

	var gas string
	if err := elCall(ctx, cfg, "eth_estimateGas", []any{tx}, &gas); err != nil {
		return failedTestResult(res, errors.Wrap(err, "eth_estimateGas deposit"))
	}

	g, ok := new(big.Int).SetString(strings.TrimPrefix(gas, "0x"), 16)
	if !ok {
		return failedTestResult(res, errors.New("bad eth_estimateGas", z.Str("result", gas)))
	}

	res.Verdict = testVerdictOk
	res.Measurement = g.String() + " gas"
	res.Suggestion = "Send it privately (a private transaction RPC or builder), not to the public mempool: an unsigned deposit can be front-run."

	return res
}

// izarCLValidatorTest refuses a key whose validator has another execution address: a deposit would top it up.
func izarCLValidatorTest(_ context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "CLValidator", Verdict: testVerdictSkipped}

	switch {
	case cfg.BeaconEndpoint == "":
		res.Measurement = "no --beacon-endpoint"
		return res
	case r.izar.err != nil:
		return failedTestResult(res, r.izar.err)
	case !r.izar.read:
		res.Measurement = "not read"
		return res
	case r.izar.validatorIdx == "":
		res.Verdict = testVerdictOk
		res.Measurement = "no validator: a deposit creates it"

		return res
	case r.izar.state == pqreg.IzarKeyTaken:
		res = failedTestResult(res, errors.New("the key's validator has another execution address: a deposit would fund someone else's validator", z.Str("index", r.izar.validatorIdx)))
		res.Suggestion = "Never deposit to this key: it was front-run, or is not the key you funded."

		return res
	}

	if r.izar.unfinalized {
		res.Verdict = testVerdictAvg
		res.Measurement = "index " + r.izar.validatorIdx + " with our execution address, not finalized"
		res.Suggestion = "Wait until the validator is finalized before topping it up: a reorg could drop its first deposit and let another deposit take the key."

		return res
	}

	res.Verdict = testVerdictOk
	res.Measurement = "index " + r.izar.validatorIdx + " with our execution address: a deposit tops it up"

	return res
}

// izarCLPendingTest refuses a key whose first pending deposit has another execution address, and flags our own first
// deposit until it is finalized.
func izarCLPendingTest(_ context.Context, cfg *testRegistrationConfig, r *regRequest) testResult {
	res := testResult{Name: "CLRegistrationState", Verdict: testVerdictSkipped}

	switch {
	case cfg.BeaconEndpoint == "":
		res.Measurement = "no --beacon-endpoint"
		return res
	case r.izar.err != nil:
		return failedTestResult(res, r.izar.err)
	case !r.izar.read:
		res.Measurement = "not read"
		return res
	case r.izar.pending == 0:
		res.Verdict = testVerdictOk
		res.Measurement = "no pending deposit"

		return res
	case r.izar.state == pqreg.IzarKeyTaken:
		res = failedTestResult(res, errors.New("a pending deposit for the key has another execution address and comes first: a deposit would fund someone else's validator"))
		res.Suggestion = "Never deposit to this key."

		return res
	case r.izar.validatorIdx == "" && r.izar.firstSlot > r.izar.finalized:
		res.Verdict = testVerdictAvg
		res.Measurement = fmt.Sprintf("%d pending, first at slot %d, not finalized (finalized slot %d)", r.izar.pending, r.izar.firstSlot, r.izar.finalized)
		res.Suggestion = "Wait until the first deposit is finalized before sending more: a reorg could drop it and let another deposit take the key."

		return res
	}

	res.Verdict = testVerdictOk
	res.Measurement = fmt.Sprintf("%d pending, the first with our execution address", r.izar.pending)

	return res
}

// izarEntryOf returns the deposit file entry of a request.
func izarEntryOf(r *regRequest) izarDepositEntry {
	d := izarDepositOf(r)
	pk := pqreg.IzarDepositPubkey(r.XMSSPubkey)
	sig := pqreg.IzarDepositSignature(r.VRFRoot)
	msgRoot, _ := d.MessageRoot()
	dataRoot, _ := d.DataRoot()

	e := izarDepositEntry{
		Pubkey:                hex.EncodeToString(pk[:]),
		WithdrawalCredentials: hex.EncodeToString(r.Credentials[:]),
		Amount:                r.AmountGwei,
		Signature:             hex.EncodeToString(sig[:]),
		DepositMessageRoot:    hex.EncodeToString(msgRoot[:]),
		DepositDataRoot:       hex.EncodeToString(dataRoot[:]),
		NetworkName:           r.NetworkName,
		XMSSPubkey:            hx(r.XMSSPubkey[:]),
		VRFRoot:               hx(r.VRFRoot[:]),
		SweepThreshold:        pqreg.IzarSweepThreshold(r.Credentials),
		Calldata:              hx(r.Calldata),
		CharonVersion:         version.Version.String(),
	}

	if fv, err := eth2util.NetworkToForkVersion(r.NetworkName); err == nil {
		e.ForkVersion = strings.TrimPrefix(fv, "0x")
	}

	return e
}
