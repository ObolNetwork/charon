// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package dkg

import (
	"context"
	"testing"

	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/peerinfo"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/dkg/share"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/eth2util/deposit"
	"github.com/obolnetwork/charon/p2p"
	"github.com/obolnetwork/charon/tbls"
	"github.com/obolnetwork/charon/tbls/tblsconv"
	"github.com/obolnetwork/charon/testutil"
)

func TestInvalidSignatures(t *testing.T) {
	const (
		n  = 4
		th = 3
	)

	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	secretShares, err := tbls.ThresholdSplit(secret, n, th)
	require.NoError(t, err)

	pubshares := make(map[int]tbls.PublicKey)

	for idx, share := range secretShares {
		pubkey, err := tbls.SecretToPublicKey(share)
		require.NoError(t, err)

		pubshares[idx] = pubkey
	}

	shares := share.Share{
		PubKey:       pubkey,
		SecretShare:  secretShares[0],
		PublicShares: pubshares,
	}

	getSigs := func(msg []byte) []core.ParSignedData {
		var sigs []core.ParSignedData

		for i := range n - 1 {
			sig, err := tbls.Sign(secretShares[i+1], msg)
			require.NoError(t, err)

			sigs = append(sigs, core.NewPartialSignature(tblsconv.SigToCore(sig), i+1))
		}

		invalidSig, err := tbls.Sign(secretShares[n-1], []byte("invalid msg"))
		require.NoError(t, err)

		sigs = append(sigs, core.NewPartialSignature(tblsconv.SigToCore(invalidSig), n))

		return sigs
	}

	corePubkey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)

	// Aggregate and verify deposit data signatures
	msg := testutil.RandomDepositMsg(t)

	_, err = aggDepositData(
		map[core.PubKey][]core.ParSignedData{corePubkey: getSigs([]byte("any digest"))},
		[]share.Share{shares},
		map[core.PubKey]eth2p0.DepositMessage{corePubkey: msg},
		eth2util.Goerli.Name,
	)
	require.EqualError(t, err, "invalid deposit data partial signature from peer")

	// Aggregate and verify cluster lock hash signatures
	lockMsg := []byte("cluster lock hash")

	_, _, err = aggLockHashSig(map[core.PubKey][]core.ParSignedData{corePubkey: getSigs(lockMsg)}, map[core.PubKey]share.Share{corePubkey: shares}, lockMsg)
	require.EqualError(t, err, "invalid lock hash partial signature from peer: signature not verified")
}

func TestValidSignatures(t *testing.T) {
	const (
		n  = 4
		th = 3
	)

	secret, err := tbls.GenerateSecretKey()
	require.NoError(t, err)

	pubkey, err := tbls.SecretToPublicKey(secret)
	require.NoError(t, err)

	secretShares, err := tbls.ThresholdSplit(secret, n, th)
	require.NoError(t, err)

	pubshares := make(map[int]tbls.PublicKey)

	for idx, share := range secretShares {
		pubkey, err := tbls.SecretToPublicKey(share)
		require.NoError(t, err)

		pubshares[idx] = pubkey
	}

	shares := share.Share{
		PubKey:       pubkey,
		SecretShare:  secret,
		PublicShares: pubshares,
	}

	getSigs := func(msg []byte) []core.ParSignedData {
		var sigs []core.ParSignedData

		for i := range n - 1 {
			pk := secretShares[i+1]
			sig, err := tbls.Sign(pk, msg)
			require.NoError(t, err)

			coreSig := tblsconv.SigToCore(sig)
			sigs = append(sigs, core.NewPartialSignature(coreSig, i+1))
		}

		return sigs
	}

	corePubkey, err := core.PubKeyFromBytes(pubkey[:])
	require.NoError(t, err)
	eth2Pubkey, err := corePubkey.ToETH2()
	require.NoError(t, err)

	withdrawalAddr := testutil.RandomETHAddress()
	network := eth2util.Goerli.Name

	msg, err := deposit.NewMessage(eth2Pubkey, withdrawalAddr, deposit.DefaultDepositAmount, true)
	require.NoError(t, err)
	sigRoot, err := deposit.GetMessageSigningRoot(msg, network)
	require.NoError(t, err)

	_, err = aggDepositData(
		map[core.PubKey][]core.ParSignedData{corePubkey: getSigs(sigRoot[:])},
		[]share.Share{shares},
		map[core.PubKey]eth2p0.DepositMessage{corePubkey: msg},
		network,
	)
	require.NoError(t, err)

	// Aggregate and verify cluster lock hash signatures
	lockMsg := []byte("cluster lock hash")

	_, _, err = aggLockHashSig(map[core.PubKey][]core.ParSignedData{corePubkey: getSigs(lockMsg)}, map[core.PubKey]share.Share{corePubkey: shares}, lockMsg)
	require.NoError(t, err)
}

func TestValidateKeymanagerFlags(t *testing.T) {
	tests := []struct {
		name      string
		addr      string
		authToken string
		errMsg    string
	}{
		{
			name:      "Both keymanager flags provided",
			addr:      "https://keymanager@example.com",
			authToken: "keymanager-auth-token",
			errMsg:    "",
		},
		{
			name:   "Address provided but auth token absent",
			addr:   "https://keymanager@example.com",
			errMsg: "--keymanager-address provided but --keymanager-auth-token not set, fix configuration flags",
		},
		{
			name:      "Auth token provided by address absent",
			authToken: "keymanager-auth-token",
			errMsg:    "--keymanager-auth-token provided but --keymanager-address not set, fix configuration flags",
		},
		{
			name:      "Malformed address provided",
			addr:      "https://keymanager@example.com:-80",
			authToken: "keymanager-auth-token",
			errMsg:    "parse keymanager address",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateKeymanagerFlags(context.Background(), tt.addr, tt.authToken)
			if tt.errMsg != "" {
				require.ErrorContains(t, err, tt.errMsg)
			}
		})
	}
}

func TestCheckThreshold(t *testing.T) {
	tests := []struct {
		name         string
		threshold    int
		numOperators int
		errMsg       string
		warnMsg      string
	}{
		{
			name:         "safe threshold",
			threshold:    3,
			numOperators: 4,
		},
		{
			name:         "unsafe low threshold",
			threshold:    4,
			numOperators: 7,
			warnMsg:      "Cluster definition threshold differs from recommended value",
		},
		{
			name:         "threshold of half the operators",
			threshold:    2,
			numOperators: 4,
			errMsg:       "threshold below minimum",
		},
		{
			name:         "unsafe high threshold",
			threshold:    4,
			numOperators: 4,
			warnMsg:      "Cluster definition threshold differs from recommended value",
		},
		{
			name:         "threshold below minimum",
			threshold:    1,
			numOperators: 4,
			errMsg:       "threshold below minimum",
		},
		{
			name:         "threshold exceeds number of nodes",
			threshold:    5,
			numOperators: 4,
			errMsg:       "threshold exceeds number of nodes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf zaptest.Buffer

			log.InitLogfmtForT(t, &buf)

			err := checkThreshold(context.Background(), tt.threshold, tt.numOperators)
			if tt.errMsg != "" {
				require.ErrorContains(t, err, tt.errMsg)
				return
			}

			require.NoError(t, err)

			if tt.warnMsg != "" {
				require.Contains(t, buf.String(), tt.warnMsg)
			} else {
				require.Empty(t, buf.String())
			}
		})
	}
}

func TestSetupP2PPeerInfo(t *testing.T) {
	key, err := k1.GeneratePrivateKey()
	require.NoError(t, err)

	pID, err := p2p.PeerIDFromKey(key.PubKey())
	require.NoError(t, err)

	client := testutil.CreateHost(t, testutil.AvailableAddr(t))
	defer client.Close()

	peers := []p2p.Peer{{ID: pID, Index: 0}, {ID: client.ID(), Index: 1}}
	conf := Config{P2P: p2p.Config{TCPAddrs: []string{testutil.AvailableAddr(t).String()}}}

	node, shutdown, err := setupP2P(t.Context(), key, conf, peers, testutil.RandomBytes32(), "uuid")
	require.NoError(t, err)

	defer shutdown()

	client.Peerstore().AddAddrs(node.ID(), node.Addrs(), peerstore.PermanentAddrTTL)

	_, _, ok, err := peerinfo.DoOnce(t.Context(), client, node.ID())
	require.NoError(t, err)
	require.True(t, ok)
}
