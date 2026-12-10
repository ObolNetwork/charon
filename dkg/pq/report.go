// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"encoding/json"
	"os"
	"runtime"
	"time"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// Report is the JSON data-collection report of `--report-file`.
type Report struct {
	DefinitionHash string            `json:"definition_hash"`
	LockHash       string            `json:"lock_hash,omitempty"`
	OperatorIndex  int               `json:"operator_index"`
	PeerName       string            `json:"peer_name"`
	CharonVersion  string            `json:"charon_version"`
	Threshold      int               `json:"threshold"`
	Operators      int               `json:"operators"`
	Leaves         uint32            `json:"leaves"`
	VRFSlots       uint32            `json:"vrf_slots"`
	StartedAt      time.Time         `json:"started_at"`
	ConnectedAt    *time.Time        `json:"connected_at,omitempty"`
	FinishedAt     time.Time         `json:"finished_at"`
	DurationSecs   float64           `json:"duration_seconds"`
	Success        bool              `json:"success"`
	Error          string            `json:"error,omitempty"`
	FailureReason  string            `json:"failure_reason,omitempty"`
	Host           ReportHost        `json:"host"`
	Validators     []ReportValidator `json:"validators"`
	Peers          []ReportPeer      `json:"peers"`
	// Staging is the disposition of the staging dir of the unencrypted key shares, once created.
	Staging *ReportStaging `json:"staging,omitempty"`
}

// ReportHost describes the machine of the operator.
type ReportHost struct {
	GOOS   string `json:"goos"`
	GOARCH string `json:"goarch"`
	CPUs   int    `json:"cpus"`
}

// ReportValidator holds the numbers of one ceremony.
type ReportValidator struct {
	Index        int     `json:"index"`
	XMSSPubKey   string  `json:"xmss_pubkey,omitempty"`
	DurationSecs float64 `json:"duration_seconds"`
	Rounds       uint64  `json:"rounds"`
	BatchesDone  uint64  `json:"batches_done"`
	BatchesTotal uint64  `json:"batches_total"`
	// WordBytesSent counts the payload bytes that tlxmss sent to all peers.
	WordBytesSent uint64 `json:"word_bytes_sent"`
	// SentBytes and ReceivedBytes count the wire bytes of this ceremony per peer index.
	SentBytes     map[int]uint64 `json:"sent_bytes"`
	ReceivedBytes map[int]uint64 `json:"received_bytes"`
	// ErasureFailed is set if tlxmss could not erase the ceremony's MPC keys (TLXMSS_ERASURE) while the key completed.
	ErasureFailed bool `json:"erasure_failed,omitempty"`
	// StagingWiped is set once tlxmss wiped the ceremony's staging dir; StagingError says why not.
	StagingWiped bool   `json:"staging_wiped"`
	StagingError string `json:"staging_error,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ReportPeer holds the link numbers of one peer.
type ReportPeer struct {
	Index         int       `json:"index"`
	PeerID        string    `json:"peer_id"`
	Name          string    `json:"name"`
	SentBytes     uint64    `json:"sent_bytes"`
	ReceivedBytes uint64    `json:"received_bytes"`
	Connection    string    `json:"connection"` // direct, relay or none: the last connection seen during the run
	RemoteAddr    string    `json:"remote_addr,omitempty"`
	RTTMillis     []float64 `json:"rtt_ms_samples"`
	// Security is the libp2p security protocol of the frame streams; Hybrid is true if p2p.RequireHybrid accepted them
	// (X25519MLKEM768 key exchange), as frames need.
	Security string `json:"security,omitempty"`
	Hybrid   bool   `json:"hybrid_pq"`
}

func newReportHost() ReportHost {
	return ReportHost{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CPUs: runtime.NumCPU()}
}

func writeReport(path string, report any) error {
	b, err := json.MarshalIndent(report, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal report")
	}

	//nolint:gosec // The report holds no secrets.
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return errors.Wrap(err, "write report", z.Str("path", path))
	}

	return nil
}
