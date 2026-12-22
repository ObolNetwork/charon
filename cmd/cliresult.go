// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"encoding/json"
	"io"
	"slices"
	"strconv"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// Agent-friendly command results: stable exit codes, stable error codes and one JSON result object on stdout (--json),
// for the experimental post-quantum registration and deposit commands. Logs always go to stderr.

// The exit codes of the commands that document them.
const (
	exitOK      = 0
	exitUsage   = 1 // usage or input error, and any unclassified failure
	exitSafety  = 2 // safety refusal: nothing was signed or written
	exitPartial = 3 // one or more entries failed; the others were written
	exitNetwork = 4 // network or API error, including timeouts
)

// exitCodesHelp documents the exit codes in the help of the commands that use them.
const exitCodesHelp = `Exit codes:
  0  ok: every entry succeeded
  1  usage or input error (bad flags, unreadable or invalid files)
  2  safety refusal: a missing or foreign one-off record, a different binding already signed, withdrawal credentials
     other than the lock's, a request or bundle of another lock or chain. The run stops and writes no output file;
     the record checks of every share run before any share signs.
  3  partial batch failure: one or more entries failed (see the result's entries); the others were written
  4  network or API error, including timeouts
With --json, stdout holds exactly one result object (version charon-cli-result/v0) and logs go to stderr; a flag
that does not parse exits 1 before any output.`

// cliResultVersion versions the --json result object. v0: it may change until a public devnet runs these commands.
const cliResultVersion = "charon-cli-result/v0"

// Stable error codes of the --json result, at the top level and per entry.
const (
	codeUsage    = "usage"
	codeInvalid  = "invalid_input"
	codeExists   = "output_exists"
	codeNetwork  = "network"
	codePartial  = "partial_failure"
	codeInternal = "error"

	// Safety refusals (exit 2).
	codeNoRecord        = "no_one_off_record"
	codeRecordMismatch  = "record_mismatch"
	codeRecordsHeld     = "records_held"
	codeBindingConflict = "binding_conflict"
	codeCredsMismatch   = "withdrawal_credentials_mismatch"
	codeZeroAddress     = "zero_address"
	codeRequestMismatch = "request_mismatch"
	codeConflictPartial = "conflicting_partials"

	// Per-entry failures (exit 3 when others succeed or not).
	codeInsufficientShares = "insufficient_shares"
	codeMissingOperators   = "missing_operators"
	codeMissingRho         = "missing_rho"
	codeLeafData           = "leaf_data"
	codeCombineFailed      = "combine_failed"
	codeCheckFailed        = "check_failed"
)

// cliError is an error with its stable code and exit code.
type cliError struct {
	code string
	exit int
	err  error
}

func (e cliError) Error() string { return e.err.Error() }
func (e cliError) Unwrap() error { return e.err }

// withCode returns err with a stable code and exit code; nil stays nil and an already coded error keeps its code.
func withCode(exit int, code string, err error) error {
	if err == nil {
		return nil
	}

	var ce cliError
	if errors.As(err, &ce) {
		return err
	}

	return cliError{code: code, exit: exit, err: err}
}

func usageErr(err error) error { return withCode(exitUsage, codeUsage, err) }

func safetyErr(code string, err error) error { return withCode(exitSafety, code, err) }

func networkErr(err error) error { return withCode(exitNetwork, codeNetwork, err) }

// ExitCode returns the process exit code of a command error: 0 for nil, the coded exit code, else 1.
func ExitCode(err error) int {
	if err == nil {
		return exitOK
	}

	var ce cliError
	if errors.As(err, &ce) {
		return ce.exit
	}

	return exitUsage
}

// errorCode returns the stable code of a command error.
func errorCode(err error) string {
	var ce cliError
	if errors.As(err, &ce) {
		return ce.code
	}

	return codeInternal
}

// cliResult is the --json result object.
type cliResult struct {
	Version     string        `json:"version"`
	Command     string        `json:"command"`
	Status      string        `json:"status"` // ok, partial or failed
	ExitCode    int           `json:"exit_code"`
	LockHash    string        `json:"lock_hash,omitempty"`
	ChainID     uint64        `json:"chain_id,omitempty"`
	NetworkName string        `json:"network_name,omitempty"`
	RequestHash string        `json:"request_hash,omitempty"`
	Entries     []cliEntry    `json:"entries"`
	Files       []cliFile     `json:"files"`
	Rejected    []cliRejected `json:"rejected,omitempty"`
	Error       *cliErrorJSON `json:"error,omitempty"`
}

// cliEntry is the result of one validator's entry.
type cliEntry struct {
	Index            *int          `json:"index,omitempty"` // in the cluster lock
	Label            string        `json:"label,omitempty"`
	MessageType      string        `json:"message_type,omitempty"`
	XMSSPubkey       string        `json:"xmss_pubkey,omitempty"`
	BLSPubkey        string        `json:"bls_pubkey,omitempty"`
	Status           string        `json:"status"` // ok or failed
	OperatorsSigned  []int         `json:"operators_signed,omitempty"`
	OperatorsMissing []int         `json:"operators_missing,omitempty"`
	Checks           []cliCheck    `json:"checks,omitempty"`
	Error            *cliErrorJSON `json:"error,omitempty"`
}

// cliCheck is the verdict of one check of charon alpha test registration.
type cliCheck struct {
	Name    string `json:"name"`
	Verdict string `json:"verdict"`
	Error   string `json:"error,omitempty"`
}

// cliFile is a file the command wrote.
type cliFile struct {
	Kind string `json:"kind"` // request, partial, deposit_data, pq_registration_data
	Path string `json:"path"`
}

// cliRejected is an input file the command did not use.
type cliRejected struct {
	Path  string       `json:"path"`
	Error cliErrorJSON `json:"error"`
}

type cliErrorJSON struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

const (
	entryOK     = "ok"
	entryFailed = "failed"
)

func newCLIResult(command string) *cliResult {
	return &cliResult{Version: cliResultVersion, Command: command, Entries: []cliEntry{}, Files: []cliFile{}}
}

// addFile records a written file; nil results ignore it.
func (r *cliResult) addFile(kind, path string) {
	if r != nil {
		r.Files = append(r.Files, cliFile{Kind: kind, Path: path})
	}
}

// addEntry records an entry; nil results ignore it.
func (r *cliResult) addEntry(e cliEntry) {
	if r != nil {
		r.Entries = append(r.Entries, e)
	}
}

// failedEntries returns the number of failed entries.
func (r *cliResult) failedEntries() int {
	if r == nil {
		return 0
	}

	var n int

	for _, e := range r.Entries {
		if e.Status != entryOK {
			n++
		}
	}

	return n
}

// finish sets the status and exit code from the command error.
func (r *cliResult) finish(err error) {
	r.ExitCode = ExitCode(err)

	switch {
	case err == nil:
		r.Status = "ok"
	case r.ExitCode == exitPartial:
		r.Status = "partial"
	default:
		r.Status = "failed"
	}

	if err != nil {
		r.Error = &cliErrorJSON{Code: errorCode(err), Message: err.Error()}
	}
}

// writeJSON writes the result as one JSON object and a newline.
func (r *cliResult) writeJSON(w io.Writer) error {
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal result")
	}

	if _, err := w.Write(append(b, '\n')); err != nil {
		return errors.Wrap(err, "write result")
	}

	return nil
}

// partialErr returns the exit-3 error of a batch with failed entries, nil if none failed.
func partialErr(failed, total int) error {
	if failed == 0 {
		return nil
	}

	return withCode(exitPartial, codePartial, errors.New("entries failed", z.Int("failed", failed), z.Int("total", total)))
}

// selectValidators returns the lock indexes chosen by --validator-indices or --pubkeys, ascending, or all of them when
// neither is given. Positional per-validator lists (such as --withdrawal-addresses) follow this order.
func selectValidators(total int, pubkeyAt func(int) string, indices []int, pubkeys []string) ([]int, error) {
	if len(indices) > 0 && len(pubkeys) > 0 {
		return nil, usageErr(errors.New("give --validator-indices or --pubkeys, not both"))
	}

	var out []int

	switch {
	case len(indices) > 0:
		for _, i := range indices {
			if i < 0 || i >= total {
				return nil, usageErr(errors.New("--validator-indices names a validator that is not in the lock", z.Int("index", i), z.Int("validators", total)))
			}

			out = append(out, i)
		}
	case len(pubkeys) > 0:
		for _, pk := range pubkeys {
			idx := -1

			for i := range total {
				if hexEqual(pubkeyAt(i), pk) {
					idx = i
					break
				}
			}

			if idx < 0 {
				return nil, usageErr(errors.New("--pubkeys names a key that is not in the lock", z.Str("pubkey", pk)))
			}

			out = append(out, idx)
		}
	default:
		for i := range total {
			out = append(out, i)
		}
	}

	slices.Sort(out)

	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, usageErr(errors.New("a validator is selected twice", z.Str("index", strconv.Itoa(out[i]))))
		}
	}

	return out, nil
}
