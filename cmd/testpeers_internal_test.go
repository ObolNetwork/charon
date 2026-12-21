// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/eth2util/enr"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/relay"
)

//go:generate go test . -run=TestPeersTest -update

func TestPeersTest(t *testing.T) {
	peer1PrivKey := base64ToPrivKey(t, "GCc1IKup3kKVxSd9iSu8iX5hc37coxAXasYpGFd/cwo=")
	peer2PrivKey := base64ToPrivKey(t, "9PhpdrWEDJugHgoXhpbk2KqR4Gj5QZP/YNxNeJ3Q2+A=")
	peer3PrivKey := base64ToPrivKey(t, "GpicOFPB/c/ZKIy1/fOt/4BmEekhFuyxa/SGcjrNe9o=")
	freeTCPAddr := testutil.AvailableAddr(t)
	// start local relay
	ctx := t.Context()
	relayAddr := relay.StartRelay(ctx, t)

	tests := []struct {
		name        string
		config      testPeersConfig
		expected    testCategoryResult
		expectedErr string
		prepare     func(*testing.T, testPeersConfig) testPeersConfig
	}{
		{
			name: "default scenario",
			config: testPeersConfig{
				testConfig: testConfig{
					OutputJSON: "",
					Quiet:      false,
					TestCases:  nil,
					Timeout:    10 * time.Second,
				},
				ENRs: []string{
					"enr:-HW4QBHlcyD3fYWUMADiOv4OxODaL5wJG0a7P7d_ltu4VZe1MibZ1N-twFaoaq0BoCtXcY71etxLJGeEZT5p3XCO6GOAgmlkgnY0iXNlY3AyNTZrMaEDI2HRUlVBag__njkOWEEQRLlC9ylIVCrIXOuNBSlrx6o",
					"enr:-HW4QDwUF804f4WhUjwcp4JJ-PrRH0glQZv8s2cVHlBRPJ3SYcYO-dvJGsKhztffrski5eujJkl8oAc983MZy6-PqF2AgmlkgnY0iXNlY3AyNTZrMaECPEPryjkmUBnQFyjmMw9rl7DVtKL0243nN5iepqsvKDw",
					"enr:-HW4QPSBgUTag8oZs3zIsgWzlBUrSgT8pgZmFJa7HWwKXUcRLlISa68OJtp-JTzhUXsJ2vSGwKGACn0OTatWdJATxn-AgmlkgnY0iXNlY3AyNTZrMaECA3R_ffXLXCLJsfEwf6xeoAFgWnDIOdq8kS0Yqkhwbr0",
				},
				Log:                     log.DefaultConfig(),
				LoadTestDuration:        2 * time.Second,
				DirectConnectionTimeout: time.Second,
				P2P: p2p.Config{
					TCPAddrs: []string{freeTCPAddr.String()},
					Relays:   []string{relayAddr},
				},
			},
			expected: testCategoryResult{
				CategoryName: peersTestCategory,
				Targets: map[string][]testResult{
					"self": {
						{Name: "Libp2pTCPPortOpen", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					fmt.Sprintf("relay %v", relayAddr): {
						{Name: "PingRelay", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingMeasureRelay", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					"peer inexpensive-farm enr:-HW4QBHlc...rx6o": {
						{Name: "Ping", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingMeasure", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingLoad", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "DirectConn", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					"peer anxious-pencil enr:-HW4QDwUF...vKDw": {
						{Name: "Ping", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingMeasure", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingLoad", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "DirectConn", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					"peer important-pen enr:-HW4QPSBg...wbr0": {
						{Name: "Ping", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingMeasure", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingLoad", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "DirectConn", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
				},
				Score: categoryScoreC,
			},
			expectedErr: "",
			prepare: func(t *testing.T, conf testPeersConfig) testPeersConfig {
				t.Helper()

				// start peers
				enr1 := startPeer(t, ctx, conf, &peer1PrivKey)
				enr2 := startPeer(t, ctx, conf, &peer2PrivKey)
				enr3 := startPeer(t, ctx, conf, &peer3PrivKey)

				newConfig := conf
				newConfig.ENRs = []string{enr1.String(), enr2.String(), enr3.String()}

				return newConfig
			},
		},
		{
			name: "quiet",
			config: testPeersConfig{
				testConfig: testConfig{
					OutputJSON: "",
					Quiet:      true,
					TestCases:  nil,
					Timeout:    3 * time.Second,
				},
				ENRs: []string{
					"enr:-HW4QBHlcyD3fYWUMADiOv4OxODaL5wJG0a7P7d_ltu4VZe1MibZ1N-twFaoaq0BoCtXcY71etxLJGeEZT5p3XCO6GOAgmlkgnY0iXNlY3AyNTZrMaEDI2HRUlVBag__njkOWEEQRLlC9ylIVCrIXOuNBSlrx6o",
					"enr:-HW4QDwUF804f4WhUjwcp4JJ-PrRH0glQZv8s2cVHlBRPJ3SYcYO-dvJGsKhztffrski5eujJkl8oAc983MZy6-PqF2AgmlkgnY0iXNlY3AyNTZrMaECPEPryjkmUBnQFyjmMw9rl7DVtKL0243nN5iepqsvKDw",
					"enr:-HW4QPSBgUTag8oZs3zIsgWzlBUrSgT8pgZmFJa7HWwKXUcRLlISa68OJtp-JTzhUXsJ2vSGwKGACn0OTatWdJATxn-AgmlkgnY0iXNlY3AyNTZrMaECA3R_ffXLXCLJsfEwf6xeoAFgWnDIOdq8kS0Yqkhwbr0",
				},
				P2P: p2p.Config{
					TCPAddrs: []string{freeTCPAddr.String()},
					Relays:   []string{relayAddr},
				},
				Log: log.DefaultConfig(),
			},
			expected: testCategoryResult{
				CategoryName: peersTestCategory,
				Targets: map[string][]testResult{
					"self": {
						{Name: "Libp2pTCPPortOpen", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					fmt.Sprintf("relay %v", relayAddr): {
						{Name: "PingRelay", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingMeasureRelay", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					"peer inexpensive-farm enr:-HW4QBHlc...rx6o": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
					"peer anxious-pencil enr:-HW4QDwUF...vKDw": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
					"peer important-pen enr:-HW4QPSBg...wbr0": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
				},
				Score: categoryScoreC,
			},
			expectedErr: "",
		},
		{
			name: "unsupported test",
			config: testPeersConfig{
				testConfig: testConfig{
					OutputJSON: "",
					Quiet:      false,
					TestCases:  []string{"notSupportedTest"},
					Timeout:    200 * time.Millisecond,
				},
				ENRs: []string{
					"enr:-HW4QBHlcyD3fYWUMADiOv4OxODaL5wJG0a7P7d_ltu4VZe1MibZ1N-twFaoaq0BoCtXcY71etxLJGeEZT5p3XCO6GOAgmlkgnY0iXNlY3AyNTZrMaEDI2HRUlVBag__njkOWEEQRLlC9ylIVCrIXOuNBSlrx6o",
					"enr:-HW4QDwUF804f4WhUjwcp4JJ-PrRH0glQZv8s2cVHlBRPJ3SYcYO-dvJGsKhztffrski5eujJkl8oAc983MZy6-PqF2AgmlkgnY0iXNlY3AyNTZrMaECPEPryjkmUBnQFyjmMw9rl7DVtKL0243nN5iepqsvKDw",
					"enr:-HW4QPSBgUTag8oZs3zIsgWzlBUrSgT8pgZmFJa7HWwKXUcRLlISa68OJtp-JTzhUXsJ2vSGwKGACn0OTatWdJATxn-AgmlkgnY0iXNlY3AyNTZrMaECA3R_ffXLXCLJsfEwf6xeoAFgWnDIOdq8kS0Yqkhwbr0",
				},
				P2P: p2p.Config{
					TCPAddrs: []string{freeTCPAddr.String()},
					Relays:   []string{relayAddr},
				},
				Log: log.DefaultConfig(),
			},
			expected:    testCategoryResult{},
			expectedErr: "test case not supported",
		},
		{
			name: "custom test cases",
			config: testPeersConfig{
				testConfig: testConfig{
					OutputJSON: "",
					Quiet:      false,
					TestCases:  []string{"Ping"},
					Timeout:    200 * time.Millisecond,
				},
				ENRs: []string{
					"enr:-HW4QBHlcyD3fYWUMADiOv4OxODaL5wJG0a7P7d_ltu4VZe1MibZ1N-twFaoaq0BoCtXcY71etxLJGeEZT5p3XCO6GOAgmlkgnY0iXNlY3AyNTZrMaEDI2HRUlVBag__njkOWEEQRLlC9ylIVCrIXOuNBSlrx6o",
					"enr:-HW4QDwUF804f4WhUjwcp4JJ-PrRH0glQZv8s2cVHlBRPJ3SYcYO-dvJGsKhztffrski5eujJkl8oAc983MZy6-PqF2AgmlkgnY0iXNlY3AyNTZrMaECPEPryjkmUBnQFyjmMw9rl7DVtKL0243nN5iepqsvKDw",
					"enr:-HW4QPSBgUTag8oZs3zIsgWzlBUrSgT8pgZmFJa7HWwKXUcRLlISa68OJtp-JTzhUXsJ2vSGwKGACn0OTatWdJATxn-AgmlkgnY0iXNlY3AyNTZrMaECA3R_ffXLXCLJsfEwf6xeoAFgWnDIOdq8kS0Yqkhwbr0",
				},
				P2P: p2p.Config{
					TCPAddrs: []string{freeTCPAddr.String()},
					Relays:   []string{relayAddr},
				},
				Log: log.DefaultConfig(),
			},
			expected: testCategoryResult{
				CategoryName: peersTestCategory,
				Targets: map[string][]testResult{
					"peer inexpensive-farm enr:-HW4QBHlc...rx6o": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
					"peer anxious-pencil enr:-HW4QDwUF...vKDw": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
					"peer important-pen enr:-HW4QPSBg...wbr0": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
				},
				Score: categoryScoreC,
			},
			expectedErr: "",
		},
		{
			name: "write to file",
			config: testPeersConfig{
				testConfig: testConfig{
					OutputJSON: filepath.Join(t.TempDir(), "write-to-file-test.json.tmp"),
					Quiet:      false,
					Timeout:    3 * time.Second,
				},
				ENRs: []string{
					"enr:-HW4QBHlcyD3fYWUMADiOv4OxODaL5wJG0a7P7d_ltu4VZe1MibZ1N-twFaoaq0BoCtXcY71etxLJGeEZT5p3XCO6GOAgmlkgnY0iXNlY3AyNTZrMaEDI2HRUlVBag__njkOWEEQRLlC9ylIVCrIXOuNBSlrx6o",
					"enr:-HW4QDwUF804f4WhUjwcp4JJ-PrRH0glQZv8s2cVHlBRPJ3SYcYO-dvJGsKhztffrski5eujJkl8oAc983MZy6-PqF2AgmlkgnY0iXNlY3AyNTZrMaECPEPryjkmUBnQFyjmMw9rl7DVtKL0243nN5iepqsvKDw",
					"enr:-HW4QPSBgUTag8oZs3zIsgWzlBUrSgT8pgZmFJa7HWwKXUcRLlISa68OJtp-JTzhUXsJ2vSGwKGACn0OTatWdJATxn-AgmlkgnY0iXNlY3AyNTZrMaECA3R_ffXLXCLJsfEwf6xeoAFgWnDIOdq8kS0Yqkhwbr0",
				},
				P2P: p2p.Config{
					TCPAddrs: []string{freeTCPAddr.String()},
					Relays:   []string{relayAddr},
				},
				Log: log.DefaultConfig(),
			},
			expected: testCategoryResult{
				CategoryName: peersTestCategory,
				Targets: map[string][]testResult{
					"self": {
						{Name: "Libp2pTCPPortOpen", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					fmt.Sprintf("relay %v", relayAddr): {
						{Name: "PingRelay", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingMeasureRelay", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					"peer inexpensive-farm enr:-HW4QBHlc...rx6o": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
					"peer anxious-pencil enr:-HW4QDwUF...vKDw": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
					"peer important-pen enr:-HW4QPSBg...wbr0": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
				},
				Score: categoryScoreC,
			},
			expectedErr: "",
		},
		{
			name: "publish to Obol API",
			config: testPeersConfig{
				testConfig: testConfig{
					Publish: true,
					Quiet:   false,
					Timeout: 3 * time.Second,
				},
				ENRs: []string{
					"enr:-HW4QBHlcyD3fYWUMADiOv4OxODaL5wJG0a7P7d_ltu4VZe1MibZ1N-twFaoaq0BoCtXcY71etxLJGeEZT5p3XCO6GOAgmlkgnY0iXNlY3AyNTZrMaEDI2HRUlVBag__njkOWEEQRLlC9ylIVCrIXOuNBSlrx6o",
					"enr:-HW4QDwUF804f4WhUjwcp4JJ-PrRH0glQZv8s2cVHlBRPJ3SYcYO-dvJGsKhztffrski5eujJkl8oAc983MZy6-PqF2AgmlkgnY0iXNlY3AyNTZrMaECPEPryjkmUBnQFyjmMw9rl7DVtKL0243nN5iepqsvKDw",
					"enr:-HW4QPSBgUTag8oZs3zIsgWzlBUrSgT8pgZmFJa7HWwKXUcRLlISa68OJtp-JTzhUXsJ2vSGwKGACn0OTatWdJATxn-AgmlkgnY0iXNlY3AyNTZrMaECA3R_ffXLXCLJsfEwf6xeoAFgWnDIOdq8kS0Yqkhwbr0",
				},
				P2P: p2p.Config{
					TCPAddrs: []string{freeTCPAddr.String()},
					Relays:   []string{relayAddr},
				},
				Log: log.DefaultConfig(),
			},
			expected: testCategoryResult{
				CategoryName: peersTestCategory,
				Targets: map[string][]testResult{
					"self": {
						{Name: "Libp2pTCPPortOpen", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					fmt.Sprintf("relay %v", relayAddr): {
						{Name: "PingRelay", Verdict: testVerdictOk, Measurement: "", Suggestion: "", Error: testResultError{}},
						{Name: "PingMeasureRelay", Verdict: testVerdictGood, Measurement: "", Suggestion: "", Error: testResultError{}},
					},
					"peer inexpensive-farm enr:-HW4QBHlc...rx6o": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
					"peer anxious-pencil enr:-HW4QDwUF...vKDw": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
					"peer important-pen enr:-HW4QPSBg...wbr0": {
						{Name: "Ping", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingMeasure", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "PingLoad", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
						{Name: "DirectConn", Verdict: testVerdictFail, Measurement: "", Suggestion: "", Error: errTimeoutInterrupted},
					},
				},
				Score: categoryScoreC,
			},
			expectedErr: "",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			conf := test.config
			temp := t.TempDir()
			_, err := p2p.NewSavedPrivKey(temp)
			require.NoError(t, err)

			conf.PrivateKeyFile = p2p.KeyPath(temp)
			if conf.Publish {
				var server *httptest.Server

				server, conf = testPublishToObolAPI(t, test.expected, conf, temp)
				defer server.Close()
			}

			if test.prepare != nil {
				conf = test.prepare(t, conf)
			}

			var buf bytes.Buffer

			_, err = runTestPeers(ctx, &buf, conf)
			if test.expectedErr != "" {
				require.ErrorContains(t, err, test.expectedErr)
				return
			} else {
				require.NoError(t, err)
			}

			if conf.Quiet {
				require.Empty(t, buf.String())
			} else {
				testWriteOut(t, test.expected, buf)
			}

			if test.config.OutputJSON != "" {
				testWriteFile(t, test.expected, test.config.OutputJSON)
			}
		})
	}
}

func TestPeersTestFlags(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		expectedErr string
	}{
		{
			name:        "default scenario",
			args:        []string{"peers", "--enrs=\"test.endpoint\""},
			expectedErr: "",
		},
		{
			name:        "no enrs flag",
			args:        []string{"peers"},
			expectedErr: "--enrs, --lock-file or --definition-file must be specified.",
		},
		{
			name:        "no output json on quiet",
			args:        []string{"peers", "--enrs=\"test.endpoint\"", "--quiet"},
			expectedErr: "on --quiet, an --output-json is required",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cmd := newAlphaCmd(newTestPeersCmd(func(context.Context, io.Writer, testPeersConfig) (testCategoryResult, error) {
				return testCategoryResult{}, nil
			}))
			cmd.SetArgs(test.args)

			err := cmd.Execute()
			if test.expectedErr != "" {
				require.ErrorContains(t, err, test.expectedErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func testWriteOut(t *testing.T, expectedRes testCategoryResult, buf bytes.Buffer) {
	t.Helper()

	bufTests := strings.Split(buf.String(), "\n")
	bufTests = slices.Delete(bufTests, 0, 8)
	bufTests = slices.Delete(bufTests, len(bufTests)-4, len(bufTests))

	nTargets := len(slices.Collect(maps.Keys(expectedRes.Targets)))
	require.Len(t, bufTests, len(slices.Concat(slices.Collect(maps.Values(expectedRes.Targets))...))+nTargets*2)

	for range nTargets {
		bufTests = bufTests[1:]
		target := strings.Trim(bufTests[0], " ")

		bufTests = bufTests[1:]
		for _, test := range expectedRes.Targets[target] {
			name, res, exist := strings.Cut(bufTests[0], " ")
			require.True(t, exist)
			require.Equal(t, name, test.Name)
			// do not test verdicts based on measurements
			if test.Verdict == testVerdictOk || test.Verdict == testVerdictFail {
				require.Contains(t, res, test.Verdict)
			}

			require.Contains(t, res, test.Suggestion)

			if test.Error.error != nil {
				require.Contains(t, res, test.Error.Error())
			}

			bufTests = bufTests[1:]
		}
	}

	require.Empty(t, bufTests)
}

func testWriteFile(t *testing.T, expectedRes testCategoryResult, path string) {
	t.Helper()

	file, err := os.ReadFile(path)
	require.NoError(t, err)

	var res allCategoriesResult

	err = json.Unmarshal(file, &res)
	require.NoError(t, err)

	var actualRes testCategoryResult

	switch expectedRes.CategoryName {
	case peersTestCategory:
		actualRes = res.Peers
	case beaconTestCategory:
		actualRes = res.Beacon
	case validatorTestCategory:
		actualRes = res.Validator
	case mevTestCategory:
		actualRes = res.MEV
	case infraTestCategory:
		actualRes = res.Infra
	default:
		t.Error("unknown category")
	}

	require.Equal(t, expectedRes.CategoryName, actualRes.CategoryName)
	require.Len(t, actualRes.Targets, len(expectedRes.Targets))

	checkFinalScore := true

	for targetName, testResults := range actualRes.Targets {
		for idx, testRes := range testResults {
			// do not test verdicts based on measurements
			if expectedRes.Targets[targetName][idx].Verdict == testVerdictOk || expectedRes.Targets[targetName][idx].Verdict == testVerdictFail {
				require.Equal(t, expectedRes.Targets[targetName][idx].Verdict, testRes.Verdict)
			} else {
				checkFinalScore = false
			}

			require.Equal(t, expectedRes.Targets[targetName][idx].IsAcceptable, testRes.IsAcceptable)

			if expectedRes.Targets[targetName][idx].Error.error != nil {
				require.ErrorContains(t, testRes.Error.error, expectedRes.Targets[targetName][idx].Error.Error())
			} else {
				require.NoError(t, testRes.Error.error)
			}

			require.Equal(t, expectedRes.Targets[targetName][idx].Name, testRes.Name)
			require.Equal(t, expectedRes.Targets[targetName][idx].Suggestion, testRes.Suggestion)
		}
	}
	// check final score only if there are no tests based on actual measurement
	if checkFinalScore {
		require.Equal(t, expectedRes.Score, actualRes.Score)
	}
}

func testPublishToObolAPI(t *testing.T, expectedRes testCategoryResult, conf testPeersConfig, keyPath string) (*httptest.Server, testPeersConfig) {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, r.URL.Path, "/test")
		require.Equal(t, r.Method, http.MethodPost)
		require.Equal(t, r.Header.Get("Content-Type"), "application/json")

		w.WriteHeader(http.StatusOK)

		b, err := io.ReadAll(r.Body)
		require.NoError(t, err)

		var res obolAPIResult

		err = json.Unmarshal(b, &res)
		require.NoError(t, err)
		require.Equal(t, expectedRes.CategoryName, res.Data.Peers.CategoryName)
		require.NotEmpty(t, res.ENR)
		require.NotEmpty(t, res.Sig)
	}))
	conf.PublishAddr = server.URL
	conf.PublishPrivateKeyFile = p2p.KeyPath(keyPath)

	return server, conf
}

func startPeer(t *testing.T, ctx context.Context, conf testPeersConfig, peerPrivKey *k1.PrivateKey) enr.Record {
	t.Helper()

	peerConf := conf
	freeTCPAddr := testutil.AvailableAddr(t)
	peerConf.P2P.TCPAddrs = []string{fmt.Sprintf("127.0.0.1:%v", freeTCPAddr.Port)}

	relays, err := p2p.NewRelays(ctx, peerConf.P2P.Relays, "test", "test")
	require.NoError(t, err)

	hostPrivKey, err := k1util.Load(conf.PrivateKeyFile)
	require.NoError(t, err)
	hostENR, err := enr.New(hostPrivKey)
	require.NoError(t, err)
	hostAsPeer, err := p2p.NewPeerFromENR(hostENR, 1)
	require.NoError(t, err)

	connGater, err := p2p.NewConnGater([]peer.ID{hostAsPeer.ID}, relays)
	require.NoError(t, err)

	peerTCPNode, err := p2p.NewNode(ctx, peerConf.P2P, peerPrivKey, connGater, false, p2p.NodeTypeTCP, nil)
	require.NoError(t, err)

	t.Cleanup(func() {
		err := peerTCPNode.Close()
		require.NoError(t, err)
	})

	for _, relay := range relays {
		go p2p.NewRelayReserver(peerTCPNode, relay)(ctx)
	}

	go p2p.NewRelayRouter(peerTCPNode, []peer.ID{hostAsPeer.ID}, relays)(ctx)

	// Proactively connect to the host, simulating what happens when all peers run
	// testpeers simultaneously: each peer dials the others it is responsible for.
	// NewRelayRouter only adds peerstore addresses; something must trigger the dial.
	go func() {
		for ctx.Err() == nil {
			if len(peerTCPNode.Network().ConnsToPeer(hostAsPeer.ID)) > 0 {
				return
			}

			_ = peerTCPNode.Connect(ctx, peer.AddrInfo{ID: hostAsPeer.ID})

			time.Sleep(time.Second)
		}
	}()

	peerENR, err := enr.New(peerPrivKey)
	require.NoError(t, err)

	return peerENR
}

func base64ToPrivKey(t *testing.T, base64Key string) k1.PrivateKey {
	t.Helper()

	peer1PrivKeyBytes, err := base64.StdEncoding.DecodeString(base64Key)
	require.NoError(t, err)

	return *k1.PrivKeyFromBytes(peer1PrivKeyBytes)
}

// TestPeersTestSkipsSelf checks this node is not tested as a peer when the ENRs list it, as a lock file does.
func TestPeersTestSkipsSelf(t *testing.T) {
	ctx := t.Context()
	relayAddr := relay.StartRelay(ctx, t)

	temp := t.TempDir()
	privKey, err := p2p.NewSavedPrivKey(temp)
	require.NoError(t, err)

	self, err := enr.New(privKey)
	require.NoError(t, err)

	conf := testPeersConfig{
		Quiet: true, Timeout: 10 * time.Second,
		ENRs:           []string{self.String()},
		PrivateKeyFile: p2p.KeyPath(temp),
		Log:            log.DefaultConfig(),
		P2P: p2p.Config{
			TCPAddrs: []string{testutil.AvailableAddr(t).String()},
			Relays:   []string{relayAddr},
		},
	}

	res, err := runTestPeers(ctx, io.Discard, conf)
	require.NoError(t, err)
	require.Contains(t, res.Targets, "self")

	for target := range res.Targets {
		require.False(t, strings.HasPrefix(target, "peer "), target)
	}
}

func TestWithoutSelf(t *testing.T) {
	newENR := func(opts ...enr.Option) (string, peer.ID) {
		key, err := k1.GeneratePrivateKey()
		require.NoError(t, err)

		record, err := enr.New(key, opts...)
		require.NoError(t, err)

		id, err := p2p.PeerIDFromKey(record.PubKey)
		require.NoError(t, err)

		return record.String(), id
	}

	// This node's ENR is matched by its key: the text may differ from the one charon derives.
	self, selfID := newENR(enr.WithIP(net.IPv4(127, 0, 0, 1)), enr.WithTCP(3610))
	other1, _ := newENR()
	other2, _ := newENR()

	got, err := withoutSelf([]string{other1, self, other2}, selfID)
	require.NoError(t, err)
	require.Equal(t, []string{other1, other2}, got)

	got, err = withoutSelf([]string{other1, other2}, selfID)
	require.NoError(t, err)
	require.Equal(t, []string{other1, other2}, got)

	_, err = withoutSelf([]string{"not-an-enr"}, selfID)
	require.ErrorContains(t, err, "decode enr")
}
