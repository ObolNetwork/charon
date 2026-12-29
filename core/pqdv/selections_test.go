// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pqdv_test

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core"
	pbv1 "github.com/obolnetwork/charon/core/corepb/v1"
	"github.com/obolnetwork/charon/core/dutydb"
	coremocks "github.com/obolnetwork/charon/core/mocks"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/core/validatorapi"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
	"github.com/obolnetwork/charon/eth2util/pqapi"
	"github.com/obolnetwork/charon/testutil/beaconmock"
)

// anyKey is a combining key that accepts any round-1 shares: rho is their XOR.
type anyKey struct{}

func (anyKey) PublicKey() [pqdv.PublicKeySize]byte { return [pqdv.PublicKeySize]byte{} }

func (anyKey) Ranges() []dvlayout.Range {
	return []dvlayout.Range{{First: dvlayout.AttestationBase, Last: dvlayout.AttestationBase + 100}}
}

func (anyKey) CombineRound1(_ uint32, _ []int, shares [][pqdv.ShareSize]byte) ([pqdv.ShareSize]byte, error) {
	var rho [pqdv.ShareSize]byte
	for _, s := range shares {
		for i := range rho {
			rho[i] ^= s[i]
		}
	}

	return rho, nil
}

func (anyKey) CombineRound2(uint32, [pqdv.RootSize]byte, []int, [pqdv.ShareSize]byte, [][]byte) ([pqdv.SignatureSize]byte, error) {
	return [pqdv.SignatureSize]byte{}, nil
}

func (anyKey) CommitmentProof(uint32) (pqdv.CommitmentProof, error) {
	return pqdv.CommitmentProof{}, nil
}

// opening is a round-2 opening a VC's signer performs: a validator's leaf for a root.
type opening struct {
	validator eth2p0.ValidatorIndex
	leaf      uint32
	root      [32]byte
}

// TestSelectionsFollowResponseRoot checks that the selections of an attestation_data response are those of the
// validators whose decided signing root is the root of that response's data. Two validators of different committees
// decided equal checkpoints and different heads; whichever entry the duty DB stored first (it serves committee 0), a
// VC that opens the leaf of every listed validator for the response data opens no leaf for a root other than the
// validator's decided one.
func TestSelectionsFollowResponseRoot(t *testing.T) {
	const slot = uint64(20)

	type val struct {
		pubkey core.PubKey
		index  eth2p0.ValidatorIndex
		comm   eth2p0.CommitteeIndex
		head   eth2p0.Root
	}

	vals := []val{
		{pubkey: "0xaa", index: 7, comm: 1, head: eth2p0.Root{0xa}},
		{pubkey: "0xbb", index: 8, comm: 2, head: eth2p0.Root{0xb}},
	}

	attData := func(v val) core.AttestationData {
		return core.AttestationData{
			Data: eth2p0.AttestationData{
				Slot:            eth2p0.Slot(slot),
				BeaconBlockRoot: v.head,
				Source:          &eth2p0.Checkpoint{Epoch: 0, Root: eth2p0.Root{2}},
				Target:          &eth2p0.Checkpoint{Epoch: eth2p0.Epoch(slot / 16), Root: eth2p0.Root{3}},
			},
			Duty: eth2v1.AttesterDuty{Slot: eth2p0.Slot(slot), ValidatorIndex: v.index, CommitteeIndex: v.comm},
		}
	}

	signingRoot := func(_ context.Context, data eth2p0.AttestationData) ([32]byte, error) {
		return data.HashTreeRoot()
	}

	for _, order := range [][]int{{0, 1}, {1, 0}} {
		t.Run(fmt.Sprintf("stored %v", order), func(t *testing.T) {
			ctx := t.Context()

			keys := make(map[core.PubKey]pqdv.ValidatorKey)
			set := make(core.UnsignedDataSet)
			decided := make(map[eth2p0.ValidatorIndex][32]byte)

			for _, v := range vals {
				keys[v.pubkey] = pqdv.ValidatorKey{Key: anyKey{}, Index: v.index}
				set[v.pubkey] = attData(v)

				root, err := signingRoot(ctx, attData(v).Data)
				require.NoError(t, err)

				decided[v.index] = root
			}

			layout, err := dvlayout.NewGasperV0(0, dvlayout.DevnetLifetimeEpochs).WithClassLeaves(1)
			require.NoError(t, err)

			comp, err := pqdv.New(pqdv.Config{
				Operators:     4,
				Threshold:     3,
				Index:         0,
				Layout:        layout,
				SlotsPerEpoch: 16,
				Keys:          keys,
				SigningRoot:   signingRoot,
				Verify:        func([pqdv.PublicKeySize]byte, [pqdv.RootSize]byte, []byte) bool { return true },
				CurrentSlot:   func() uint64 { return 0 },
				RhoWait:       time.Second,
				Deadline:      func(core.Duty) time.Time { return time.Now().Add(time.Hour) },
				FencePath:     filepath.Join(t.TempDir(), "pq-fence.json"),
				FenceMode:     pqdv.FenceProvision,
			})
			require.NoError(t, err)

			// Every operator's COMMIT carries round-1 shares of every quorum for both validators: rho forms.
			commits := make(map[int64][]*pbv1.QBFTPQRound1)
			for source := range int64(4) {
				for _, v := range vals {
					commits[source] = append(commits[source], &pbv1.QBFTPQRound1{Pubkey: []byte(v.pubkey), Shares: make([]byte, 3*pqdv.ShareSize)})
				}
			}

			value, err := core.UnsignedDataSetToProto(set)
			require.NoError(t, err)

			duty := core.NewAttesterDuty(slot)
			comp.Decided(ctx, duty, [32]byte{1}, value, 1, commits)

			deadliner := coremocks.NewDeadliner(t)
			deadliner.On("Add", mock.Anything).Return(core.DeadlineScheduled).Maybe()
			deadliner.On("C").Return((<-chan core.Duty)(make(chan core.Duty))).Maybe()

			db := dutydb.NewMemDB(deadliner)

			// The order the duty DB stores the entries in decides whose head it serves for committee 0.
			for _, i := range order {
				require.NoError(t, db.Store(ctx, duty, core.UnsignedDataSet{vals[i].pubkey: set[vals[i].pubkey]}))
			}

			bmock, err := beaconmock.New(ctx)
			require.NoError(t, err)

			vapi, err := validatorapi.NewComponentInsecure(t, bmock, 1)
			require.NoError(t, err)
			vapi.RegisterAwaitAttestation(db.AwaitAttestation)

			router, err := validatorapi.NewRouter(vapi, false, validatorapi.WithPQ(comp,
				validatorapi.NewPQBeaconDuties(pqapi.New(bmock.Address(), 5*time.Second, nil), nil)))
			require.NoError(t, err)

			server := httptest.NewServer(router)
			defer server.Close()

			var openings []opening

			listed := make(map[eth2p0.ValidatorIndex]bool)

			// The VC fetches committee 0 (post-electra), then each committee, in the reverse order of the store.
			comms := []eth2p0.CommitteeIndex{0}
			for i := len(order) - 1; i >= 0; i-- {
				comms = append(comms, vals[order[i]].comm)
			}

			for _, comm := range comms {
				data, sels := fetchAttestationData(t, server.URL, slot, comm)

				root, err := signingRoot(ctx, data)
				require.NoError(t, err)

				for _, sel := range sels {
					if sel.Rho == nil {
						continue
					}

					idx, err := strconv.ParseUint(sel.ValidatorIndex, 10, 64)
					require.NoError(t, err)

					leaf, err := strconv.ParseUint(sel.Leaf, 10, 32)
					require.NoError(t, err)

					// The signer opens the validator's leaf for the response data's root.
					openings = append(openings, opening{validator: eth2p0.ValidatorIndex(idx), leaf: uint32(leaf), root: root})
					listed[eth2p0.ValidatorIndex(idx)] = true
				}
			}

			var wrong int

			for _, o := range openings {
				if decided[o.validator] != o.root {
					wrong++
				}
			}

			require.Zero(t, wrong, "openings of a leaf for a root other than the validator's decided one")

			// Each validator is served by the response of its own committee.
			for _, v := range vals {
				require.True(t, listed[v.index], "validator %d has a selection", v.index)
			}
		})
	}
}

type testHeaderSelection struct {
	ValidatorIndex string   `json:"validator_index"`
	Leaf           string   `json:"leaf_index"`
	Rho            *string  `json:"rho"`
	Quorums        []string `json:"quorums"`
}

// fetchAttestationData fetches attestation_data of a slot and committee, with its selections header.
func fetchAttestationData(t *testing.T, url string, slot uint64, comm eth2p0.CommitteeIndex) (eth2p0.AttestationData, []testHeaderSelection) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		fmt.Sprintf("%s/eth/v1/validator/attestation_data?slot=%d&committee_index=%d", url, slot, comm), nil)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	var body struct {
		Data eth2p0.AttestationData `json:"data"`
	}

	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))

	var header struct {
		SigningRoot string                `json:"signing_root"`
		Selections  []testHeaderSelection `json:"selections"`
	}

	require.NoError(t, json.Unmarshal([]byte(resp.Header.Get(pqdv.HeaderSelections)), &header))

	// As a VC must: the header names the signing root of this body, padded to 40 bytes, or it is refused.
	root, err := body.Data.HashTreeRoot()
	require.NoError(t, err)

	padded := pqdv.PadRoot(root)
	require.Equal(t, "0x"+hex.EncodeToString(padded[:]), header.SigningRoot)
	require.True(t, slices.IsSortedFunc(header.Selections, func(a, b testHeaderSelection) int {
		x, _ := strconv.ParseUint(a.ValidatorIndex, 10, 64)
		y, _ := strconv.ParseUint(b.ValidatorIndex, 10, 64)

		return cmp.Compare(x, y)
	}))

	return body.Data, header.Selections
}
