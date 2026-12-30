// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"

	"github.com/obolnetwork/charon/app/errors"
)

// The one-off files of a key share, next to its keystore, as the alpha one-off tooling reads them. v2.0 key ceremonies
// and dealers write none (design log 29).
const (
	// OneOffRecordsDir holds the share's leaf records for one-off signing, one subdirectory per operator index
	// (OneOffRecords): provisioned at creation, so the one-off record (leafguard-0) exists from the start.
	OneOffRecordsDir = "one_off_records"
	// OneOffRhoFile is tlxmss's one_off_rho.json: rho of every one-off leaf of the key's layout,
	// {"0x<pubkey>": {"<leaf>": "0x<rho>"}}, each checked against its commitment when written.
	OneOffRhoFile = "one_off_rho.json"
	// OneOffSidecarFile binds the share's one-off records to the lock's chain and keeps the messages signed at the
	// one-off leaves (the tlxmss record has no chain field).
	OneOffSidecarFile = "charon-one-off.json"
	// OneOffSidecarVersion versions OneOffSidecarFile. v0: it changes freely until a public devnet runs it.
	OneOffSidecarVersion = "charon-pq-one-off-record/v0"
)

// OneOffRecords returns the one-off records directory of operator's share in a validator directory.
func OneOffRecords(validatorDir string, operator int) string {
	return filepath.Join(validatorDir, OneOffRecordsDir, strconv.Itoa(operator))
}

// OneOffSidecar is OneOffSidecarFile in a share's one-off records directory: the key, operator, lock and chain the
// records are bound to, and the message (the padded signing root) signed at each one-off leaf, by leaf.
type OneOffSidecar struct {
	Version     string            `json:"version"`
	XMSSPubkey  string            `json:"xmss_pubkey"`
	Operator    int               `json:"operator"`
	LockHash    string            `json:"lock_hash"`
	ForkVersion string            `json:"fork_version"`
	Signed      map[string]string `json:"signed"`
}

// WriteOneOffSidecar writes the sidecar to the records directory, replacing any through a rename.
func WriteOneOffSidecar(records string, sc OneOffSidecar) error {
	b, err := json.MarshalIndent(sc, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal one-off sidecar")
	}

	tmp := filepath.Join(records, "."+OneOffSidecarFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return errors.Wrap(err, "write one-off sidecar")
	}

	if err := os.Rename(tmp, filepath.Join(records, OneOffSidecarFile)); err != nil {
		return errors.Wrap(err, "write one-off sidecar")
	}

	return nil
}
