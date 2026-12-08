// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/lifecycle"
	"github.com/obolnetwork/charon/core"
	vapimocks "github.com/obolnetwork/charon/core/validatorapi/mocks"
	"github.com/obolnetwork/charon/testutil"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

func TestWireVAPIRouterForTLS(t *testing.T) {
	const testVersion = "v1.0.0"

	life := new(lifecycle.Manager)
	handler := vapimocks.NewHandler(t)
	handler.On("NodeVersion", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		t.Log("NodeVersion called")
	}).Return(&eth2api.Response[string]{
		Data: testVersion,
	}, nil)

	vapiCalls := func() {}
	certPath, keyPath := generateTestTLSCertAndKey(t)
	conf := &Config{
		VCTLSCertFile: certPath,
		VCTLSKeyFile:  keyPath,
	}

	port := testutil.GetFreePort(t)
	endpoint := fmt.Sprintf("localhost:%v", port)
	err := wireVAPIRouter(life, endpoint, handler, vapiCalls, conf)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	doneCh := make(chan error)

	go func() {
		doneCh <- life.Run(ctx)
	}()

	vapiClient := createTLSClient(t, certPath, keyPath)
	require.Eventually(t, func() bool {
		resp, err := vapiClient.Get(fmt.Sprintf("https://%s/eth/v1/node/version", endpoint))
		if err != nil {
			return false
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return false
		}

		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return false
		}

		return bytes.Contains(b, []byte(testVersion))
	}, 5*time.Second, 100*time.Millisecond)

	cancel()

	err = <-doneCh
	require.NoError(t, err)
}

func TestCalculateTrackerDelay(t *testing.T) {
	tests := []struct {
		name         string
		slotDuration time.Duration
		slotDelay    int64
	}{
		{
			name:         "slow slots",
			slotDuration: time.Second,
			slotDelay:    11,
		},
		{
			name:         "fast slots",
			slotDuration: time.Second * 12,
			slotDelay:    2,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			const currentSlot = 100

			ctx := context.Background()
			now := time.Now()
			genesis := now.Add(-test.slotDuration * currentSlot)

			bmock, err := beaconmock.New(
				t.Context(),
				beaconmock.WithSlotDuration(test.slotDuration),
				beaconmock.WithGenesisTime(genesis),
			)
			require.NoError(t, err)

			fromSlot, err := calculateTrackerDelay(ctx, bmock, now)
			require.NoError(t, err)
			require.EqualValues(t, currentSlot+test.slotDelay, fromSlot)
		})
	}
}

func TestCurrentEpochFunc(t *testing.T) {
	const slotDuration = 12 * time.Second

	for _, test := range []struct {
		name    string
		genesis time.Time
		epoch   uint64
	}{
		{name: "after genesis", genesis: time.Now().Add(-slotDuration * (3*16 + 5)), epoch: 3},
		{name: "before genesis", genesis: time.Now().Add(time.Hour), epoch: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.EqualValues(t, test.epoch, currentEpochFunc(test.genesis, slotDuration, 16)())
		})
	}
}

func TestSetFeeRecipient(t *testing.T) {
	set := beaconmock.ValidatorSetA
	for i := range len(set) {
		clone, err := set.Clone()
		require.NoError(t, err)

		// Make i+1 validators inactive
		inactive := i + 1

		for index, validator := range clone {
			validator.Status = eth2v1.ValidatorStatePendingQueued
			clone[index] = validator

			inactive--
			if inactive == 0 {
				break
			}
		}

		bmock, err := beaconmock.New(t.Context(), beaconmock.WithValidatorSet(clone))
		require.NoError(t, err)

		// Only expect preparations for active validators.
		var active int

		bmock.SubmitProposalPreparationsFunc = func(ctx context.Context, preparations []*eth2v1.ProposalPreparation) error {
			if len(preparations) == 0 {
				return errors.New("empty slice")
			}

			active = len(preparations)

			return nil
		}

		fn := setFeeRecipient(bmock, func(core.PubKey) string {
			return "0xdead"
		})
		err = fn(context.Background(), core.Slot{SlotsPerEpoch: 1})
		require.NoError(t, err)

		require.Equal(t, active, len(clone)-(i+1))
	}
}

func createTLSClient(t *testing.T, certPath, keyPath string) *http.Client {
	t.Helper()

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)

	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates:       []tls.Certificate{cert},
				InsecureSkipVerify: true,
			},
		},
	}

	return tlsClient
}

func generateTestTLSCertAndKey(t *testing.T) (certPath, keyPath string) {
	t.Helper()

	tempDir := t.TempDir()
	certPath = path.Join(tempDir, "test_cert.pem")
	keyPath = path.Join(tempDir, "test_key.pem")

	t.Cleanup(func() {
		os.Remove(certPath)
		os.Remove(keyPath)
	})

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"ACME"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Generate a self-signed certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	require.NoError(t, err)

	certFile, err := os.Create(certPath)
	require.NoError(t, err)

	defer certFile.Close()

	err = pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	require.NoError(t, err)

	keyFile, err := os.Create(keyPath)
	require.NoError(t, err)

	defer keyFile.Close()

	privBytes, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)

	err = pem.Encode(keyFile, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
	require.NoError(t, err)

	return certPath, keyPath
}

func TestValCacheRefreshSlot(t *testing.T) {
	for _, slotsPerEpoch := range []uint64{32, 8} {
		for idx := range slotsPerEpoch {
			slot := core.Slot{Slot: 10*slotsPerEpoch + idx, SlotsPerEpoch: slotsPerEpoch}

			// Not in the first two slots and the last slot of an epoch.
			require.Equal(t, idx >= 2 && idx <= slotsPerEpoch-2, valCacheRefreshSlot(slot), "slot index %d of %d", idx, slotsPerEpoch)
		}
	}
}

func TestValCacheRefresher(t *testing.T) {
	const slotsPerEpoch = 32

	var (
		fetched   []uint64
		fetchErr  error
		current   uint64
		refreshFn = func(context.Context) error {
			fetched = append(fetched, current)

			return fetchErr
		}
		refresh = valCacheRefresher(refreshFn)
		tick    = func(slot uint64) error {
			current = slot

			// A slot in the past, so that the refresher doesn't wait for late in the slot.
			return refresh(t.Context(), core.Slot{Slot: slot, SlotsPerEpoch: slotsPerEpoch, SlotDuration: time.Second, Time: time.Now().Add(-time.Minute)})
		}
	)

	// Not refreshed in the first two slots of an epoch, then once.
	for slot := uint64(320); slot < 330; slot++ {
		require.NoError(t, tick(slot))
	}

	require.Equal(t, []uint64{322}, fetched)

	// Retried the next slots when failing.
	fetched = nil
	fetchErr = errors.New("beacon node down")

	require.NoError(t, tick(352))
	require.NoError(t, tick(353))
	require.ErrorContains(t, tick(354), "beacon node down")
	require.ErrorContains(t, tick(355), "beacon node down")

	fetchErr = nil

	require.NoError(t, tick(356))
	require.NoError(t, tick(357))
	require.Equal(t, []uint64{354, 355, 356}, fetched)

	// A slot of an earlier epoch, of a refresh that was held up, doesn't refresh again.
	fetched = nil

	require.NoError(t, tick(330))
	require.NoError(t, tick(358))
	require.Empty(t, fetched)

	// Not retried in the last slot of an epoch.
	fetched = nil
	fetchErr = errors.New("beacon node down")

	require.ErrorContains(t, tick(414), "beacon node down")
	require.NoError(t, tick(415))
	require.Equal(t, []uint64{414}, fetched)

	// Not refreshed when cancelled while waiting for late in the slot.
	fetched = nil
	fetchErr = nil

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	require.NoError(t, refresh(ctx, core.Slot{Slot: 450, SlotsPerEpoch: slotsPerEpoch, SlotDuration: time.Hour, Time: time.Now()}))
	require.Empty(t, fetched)
}

func TestDutiesCacheUpdater(t *testing.T) {
	const slotsPerEpoch = 32

	var (
		trimmed []eth2p0.Epoch
		updated [][]eth2p0.ValidatorIndex
		getErr  error
		get     = func(context.Context) (eth2wrap.ActiveValidators, eth2wrap.CompleteValidators, error) {
			return eth2wrap.ActiveValidators{7: {}}, eth2wrap.CompleteValidators{}, getErr
		}
		newUpdater = func() func(uint64) error {
			trimmed, updated = nil, nil

			update := dutiesCacheUpdater(
				func(epoch eth2p0.Epoch) { trimmed = append(trimmed, epoch) },
				func(vidxs []eth2p0.ValidatorIndex) { updated = append(updated, vidxs) },
				get,
			)

			return func(slot uint64) error {
				return update(t.Context(), core.Slot{Slot: slot, SlotsPerEpoch: slotsPerEpoch})
			}
		}
	)

	t.Run("start mid epoch", func(t *testing.T) {
		tick := newUpdater()

		// Updated in the first slot seen, then in the first slot of each epoch.
		for slot := uint64(330); slot < 386; slot++ {
			require.NoError(t, tick(slot))
		}

		require.Equal(t, []eth2p0.Epoch{10, 11, 12}, trimmed)
		require.Equal(t, [][]eth2p0.ValidatorIndex{{7}, {7}, {7}}, updated)
	})

	t.Run("start in first slot of epoch", func(t *testing.T) {
		tick := newUpdater()

		require.NoError(t, tick(320))
		require.NoError(t, tick(321))
		require.Len(t, updated, 1)
	})

	t.Run("retry after error", func(t *testing.T) {
		tick := newUpdater()

		getErr = errors.New("beacon node down")

		require.ErrorContains(t, tick(352), "beacon node down")
		require.ErrorContains(t, tick(353), "beacon node down")
		require.Empty(t, updated)

		getErr = nil

		require.NoError(t, tick(354))
		require.NoError(t, tick(355))
		require.Len(t, updated, 1)
	})

	t.Run("overlapping updates", func(t *testing.T) {
		var (
			calls   atomic.Int64
			entered = make(chan struct{})
			release = make(chan struct{})
			last    atomic.Int64
		)

		// The first call reads validator 7, then stalls before updating.
		update := dutiesCacheUpdater(
			func(eth2p0.Epoch) {},
			func(vidxs []eth2p0.ValidatorIndex) { last.Store(int64(vidxs[0])) },
			func(context.Context) (eth2wrap.ActiveValidators, eth2wrap.CompleteValidators, error) {
				if calls.Add(1) > 1 {
					return eth2wrap.ActiveValidators{8: {}}, eth2wrap.CompleteValidators{}, nil
				}

				close(entered)
				<-release

				return eth2wrap.ActiveValidators{7: {}}, eth2wrap.CompleteValidators{}, nil
			},
		)

		var wg sync.WaitGroup

		wg.Go(func() {
			assert.NoError(t, update(t.Context(), core.Slot{Slot: 383, SlotsPerEpoch: slotsPerEpoch}))
		})

		<-entered

		next := make(chan struct{})

		wg.Go(func() {
			defer close(next)

			assert.NoError(t, update(t.Context(), core.Slot{Slot: 384, SlotsPerEpoch: slotsPerEpoch}))
		})

		// The next epoch's update must not overtake the stalled one.
		select {
		case <-next:
		case <-time.After(50 * time.Millisecond):
		}

		close(release)
		wg.Wait()

		require.EqualValues(t, 8, last.Load())
	})
}
