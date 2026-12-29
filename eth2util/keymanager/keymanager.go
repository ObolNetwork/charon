// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

// Package keymanager provides ETH2 keymanager API (https://ethereum.github.io/keymanager-APIs/) functionalities.
package keymanager

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/eth2util/keystore"
)

// New returns a new Client.
func New(baseURL, authToken string) Client {
	return Client{
		baseURL:   baseURL,
		authToken: authToken,
	}
}

// Client is the REST client for keymanager API requests.
type Client struct {
	baseURL   string // Base keymanager URL
	authToken string // Authentication token
}

// ImportKeystores pushes the keystores and passwords to keymanager.
// See https://ethereum.github.io/keymanager-APIs/#/Local%20Key%20Manager/importKeystores.
func (c Client) ImportKeystores(ctx context.Context, keystores []keystore.Keystore, passwords []string) error {
	if len(keystores) != len(passwords) {
		return errors.New("keystores and passwords length mismatch",
			z.Int("keystores", len(keystores)), z.Int("passwords", len(passwords)))
	}

	keymanagerURL, err := url.ParseRequestURI(c.baseURL)
	if err != nil {
		return errors.Wrap(err, "parse address", z.Str("addr", c.baseURL))
	}

	keystoresURL := keymanagerURL.JoinPath("/eth/v1/keystores")

	req, err := newReq(keystores, passwords)
	if err != nil {
		return err
	}

	return postKeys(ctx, keystoresURL.String(), c.authToken, req)
}

// VerifyConnection returns an error if the provided keymanager address is not reachable.
func (c Client) VerifyConnection(ctx context.Context) error {
	keymanagerURL, err := url.Parse(c.baseURL)
	if err != nil {
		return errors.Wrap(err, "parse address", z.Str("addr", c.baseURL))
	}

	var d net.Dialer

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	conn, err := d.DialContext(ctx, "tcp", keymanagerURL.Host)
	if err != nil {
		return errors.Wrap(err, "ping address", z.Str("addr", c.baseURL))
	}

	_ = conn.Close()

	return nil
}

// keymanagerReq represents the keymanager API request body for POST request.
// Refer: https://ethereum.github.io/keymanager-APIs/#/Local%20Key%20Manager/importKeystores
type keymanagerReq struct {
	Keystores []string `json:"keystores"`
	Passwords []string `json:"passwords"`
}

// Keymanager API import statuses of a keystore that is present in the keymanager.
const (
	statusImported  = "imported"
	statusDuplicate = "duplicate"
)

// keymanagerResp represents the keymanager API response body for POST request, with a result per keystore in the request order.
type keymanagerResp struct {
	Data []struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	} `json:"data"`
}

// postKeys pushes the secrets to the provided keymanager address. The HTTP request timeout is calculated based on the amount of keystores being pushed. For each keystore, the timeout is incremented by 2 seconds.
func postKeys(ctx context.Context, addr, authToken string, reqBody keymanagerReq) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(2*len(reqBody.Keystores))*time.Second)
	defer cancel()

	reqBytes, err := json.Marshal(reqBody)
	if err != nil {
		return errors.New("marshal keymanager request body")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(reqBytes))
	if err != nil {
		return errors.Wrap(err, "new post request", z.Str("url", addr))
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)

	resp, err := new(http.Client).Do(req)
	if err != nil {
		return errors.Wrap(err, "post validator keys to keymanager")
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return errors.Wrap(err, "read response")
	}

	_ = resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		return errors.New("post keys to keymanager failed", z.Int("status", resp.StatusCode), z.Str("body", string(data)))
	}

	return checkResults(data, len(reqBody.Keystores))
}

// checkResults returns an error unless the response body reports all the keystores as imported or duplicate.
func checkResults(body []byte, keystores int) error {
	var resp keymanagerResp
	if err := json.Unmarshal(body, &resp); err != nil {
		return errors.Wrap(err, "unmarshal keymanager response", z.Str("body", string(body)))
	}

	if len(resp.Data) != keystores {
		return errors.New("keymanager response results mismatch",
			z.Int("keystores", keystores), z.Int("results", len(resp.Data)))
	}

	for i, result := range resp.Data {
		// A duplicate keystore is already present in the keymanager.
		if result.Status == statusImported || result.Status == statusDuplicate {
			continue
		}

		return errors.New("keymanager did not import keystore",
			z.Int("index", i), z.Str("status", result.Status), z.Str("message", result.Message))
	}

	return nil
}

func newReq(keystores []keystore.Keystore, passwords []string) (keymanagerReq, error) {
	var req keymanagerReq

	req.Passwords = passwords

	for _, ks := range keystores {
		data, err := json.Marshal(ks)
		if err != nil {
			return keymanagerReq{}, errors.Wrap(err, "marshal keystore")
		}

		req.Keystores = append(req.Keystores, string(data))
	}

	return req, nil
}
