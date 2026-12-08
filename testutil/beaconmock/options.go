// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package beaconmock

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"math"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/OffchainLabs/go-bitfield"
	eth2client "github.com/attestantio/go-eth2-client"
	eth2api "github.com/attestantio/go-eth2-client/api"
	eth2v1 "github.com/attestantio/go-eth2-client/api/v1"
	eth2spec "github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	eth2p0 "github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/jonboulle/clockwork"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth2wrap"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/core"
	"github.com/obolnetwork/charon/testutil"
)

// Option defines a functional option to configure the mock beacon client.
type Option func(*Mock)

type ValidatorSet map[eth2p0.ValidatorIndex]*eth2v1.Validator

// Validators is a convenience function to return the validators as a slice.
func (s ValidatorSet) Validators() []*eth2v1.Validator {
	var resp []*eth2v1.Validator
	for _, validator := range s {
		resp = append(resp, validator)
	}

	return resp
}

// ByPublicKey is a convenience function to return a validator by its public key.
func (s ValidatorSet) ByPublicKey(pubkey eth2p0.BLSPubKey) (*eth2v1.Validator, bool) {
	for _, validator := range s {
		if pubkey == validator.Validator.PublicKey {
			return validator, true
		}
	}

	return nil, false
}

// CorePubKeys is a convenience function to extract the core workflow public keys from the validators.
func (s ValidatorSet) CorePubKeys() ([]core.PubKey, error) {
	var resp []core.PubKey

	for _, validator := range s {
		pk, err := core.PubKeyFromBytes(validator.Validator.PublicKey[:])
		if err != nil {
			return nil, errors.Wrap(err, "unmarshal pubkey")
		}

		resp = append(resp, pk)
	}

	return resp, nil
}

// PublicKeys is a convenience function to extract the eth2 client bls public keys from the validators.
func (s ValidatorSet) PublicKeys() []eth2p0.BLSPubKey {
	var resp []eth2p0.BLSPubKey
	for _, validator := range s {
		resp = append(resp, validator.Validator.PublicKey)
	}

	return resp
}

// Clone returns a copy of this validator set.
func (s ValidatorSet) Clone() (ValidatorSet, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, errors.Wrap(err, "marshal set")
	}

	resp := make(ValidatorSet)

	err = json.Unmarshal(b, &resp)
	if err != nil {
		return nil, errors.Wrap(err, "unmarshal set")
	}

	return resp, nil
}

// ValidatorSetA defines a set of 3 validators.
var ValidatorSetA = ValidatorSet{
	1: {
		Index:   1,
		Balance: 1,
		Status:  eth2v1.ValidatorStateActiveOngoing,
		Validator: &eth2p0.Validator{
			PublicKey:                  mustPKFromHex("0x914cff835a769156ba43ad50b931083c2dadd94e8359ce394bc7a3e06424d0214922ddf15f81640530b9c25c0bc0d490"),
			EffectiveBalance:           1,
			ActivationEligibilityEpoch: 0,
			ActivationEpoch:            0,
			ExitEpoch:                  math.MaxUint64, // FAR_FUTURE_EPOCH
			WithdrawableEpoch:          math.MaxUint64, // FAR_FUTURE_EPOCH
			WithdrawalCredentials:      []byte("12345678901234567890123456789012"),
		},
	},
	2: {
		Index:   2,
		Balance: 2,
		Status:  eth2v1.ValidatorStateActiveOngoing,
		Validator: &eth2p0.Validator{
			PublicKey:                  mustPKFromHex("0x8dae41352b69f2b3a1c0b05330c1bf65f03730c520273028864b11fcb94d8ce8f26d64f979a0ee3025467f45fd2241ea"),
			EffectiveBalance:           2,
			ActivationEligibilityEpoch: 0,
			ActivationEpoch:            0,
			ExitEpoch:                  math.MaxUint64, // FAR_FUTURE_EPOCH
			WithdrawableEpoch:          math.MaxUint64, // FAR_FUTURE_EPOCH
			WithdrawalCredentials:      []byte("12345678901234567890123456789012"),
		},
	},
	3: {
		Index:   3,
		Balance: 3,
		Status:  eth2v1.ValidatorStateActiveOngoing,
		Validator: &eth2p0.Validator{
			PublicKey:                  mustPKFromHex("0x8ee91545183c8c2db86633626f5074fd8ef93c4c9b7a2879ad1768f600c5b5906c3af20d47de42c3b032956fa8db1a76"),
			EffectiveBalance:           3,
			ActivationEligibilityEpoch: 0,
			ActivationEpoch:            0,
			ExitEpoch:                  math.MaxUint64, // FAR_FUTURE_EPOCH
			WithdrawableEpoch:          math.MaxUint64, // FAR_FUTURE_EPOCH
			WithdrawalCredentials:      []byte("12345678901234567890123456789012"),
		},
	},
}

// mustBuilderRegistration creates a builder registration, panicking on error.
func mustBuilderRegistration(feeRecipient, pubkey, signature string) *eth2api.VersionedSignedValidatorRegistration {
	return &eth2api.VersionedSignedValidatorRegistration{
		Version: eth2spec.BuilderVersionV1,
		V1: &eth2v1.SignedValidatorRegistration{
			Message: &eth2v1.ValidatorRegistration{
				FeeRecipient: MustExecutionAddress(feeRecipient),
				GasLimit:     30000000,
				Timestamp:    time.Unix(1609459200, 0), // 2021-01-01 00:00:00 UTC
				Pubkey:       MustBLSPubKey(pubkey),
			},
			Signature: MustBLSSignature(signature),
		},
	}
}

// BuilderRegistrationSetA defines a set of 3 deterministic builder registrations for ValidatorSetA.
var BuilderRegistrationSetA = []*eth2api.VersionedSignedValidatorRegistration{
	mustBuilderRegistration(
		"0x0000000000000000000000000000000000000001",
		"0x914cff835a769156ba43ad50b931083c2dadd94e8359ce394bc7a3e06424d0214922ddf15f81640530b9c25c0bc0d490",
		"0xa1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
	),
	mustBuilderRegistration(
		"0x0000000000000000000000000000000000000002",
		"0x8dae41352b69f2b3a1c0b05330c1bf65f03730c520273028864b11fcb94d8ce8f26d64f979a0ee3025467f45fd2241ea",
		"0xb2b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
	),
	mustBuilderRegistration(
		"0x0000000000000000000000000000000000000003",
		"0x8ee91545183c8c2db86633626f5074fd8ef93c4c9b7a2879ad1768f600c5b5906c3af20d47de42c3b032956fa8db1a76",
		"0xc3b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
	),
}

// WithValidatorSet configures the mock with the provided validator set.
func WithValidatorSet(set ValidatorSet) Option {
	return func(mock *Mock) {
		mock.ValidatorsByPubKeyFunc = func(ctx context.Context, _ string, pubkeys []eth2p0.BLSPubKey) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
			resp := make(map[eth2p0.ValidatorIndex]*eth2v1.Validator)

			if len(pubkeys) == 0 {
				for idx, val := range set {
					resp[idx] = cloneValidator(val)
				}

				return resp, nil
			}

			for _, pubkey := range pubkeys {
				val, ok := set.ByPublicKey(pubkey)
				if ok {
					resp[val.Index] = cloneValidator(val)
				} else {
					log.Debug(ctx, "Pubkey not found")
				}
			}

			return resp, nil
		}

		mock.ValidatorsFunc = func(ctx context.Context, opts *eth2api.ValidatorsOpts) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
			resp := make(map[eth2p0.ValidatorIndex]*eth2v1.Validator)

			if len(opts.Indices) == 0 {
				for idx, val := range set {
					resp[idx] = cloneValidator(val)
				}

				return resp, nil
			}

			for _, index := range opts.Indices {
				val, ok := set[index]
				if ok {
					resp[index] = cloneValidator(val)
				} else {
					log.Debug(ctx, "Index not found")
				}
			}

			return resp, nil
		}

		activeVals := make(eth2wrap.ActiveValidators)
		completeVals := make(eth2wrap.CompleteValidators)

		for _, val := range set {
			if val.Status.IsActive() {
				activeVals[val.Index] = val.Validator.PublicKey
				completeVals[val.Index] = val
			}
		}

		mock.CachedValidatorsFunc = func(_ context.Context) (eth2wrap.ActiveValidators, eth2wrap.CompleteValidators, error) {
			return activeVals, completeVals, nil
		}

		type getValidatorsResponse struct {
			Data []*eth2v1.Validator `json:"data"`
		}

		var resp getValidatorsResponse
		for _, v := range set {
			resp.Data = append(resp.Data, v)
		}

		respJSON, err := json.Marshal(resp)
		if err != nil {
			//nolint:forbidigo // formatting an error in panic, it's okay
			panic(fmt.Errorf("could not marshal pre-generated mock validator response, %w", err))
		}

		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: "/eth/v1/beacon/states/head/validators",
			Key:      "",
			Value:    string(respJSON),
		})
	}
}

// cloneValidator returns a cloned value that is safe for modification.
func cloneValidator(val *eth2v1.Validator) *eth2v1.Validator {
	tempv1 := *val
	tempp0 := *tempv1.Validator
	tempv1.Validator = &tempp0

	return &tempv1
}

// WithEndpoint configures the http mock with the endpoint override.
func WithEndpoint(endpoint string, value string) Option {
	return func(mock *Mock) {
		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: endpoint,
			Value:    value,
		})
	}
}

// WithGenesisTime configures the http mock with the provided genesis time.
func WithGenesisTime(t0 time.Time) Option {
	return func(mock *Mock) {
		value := strconv.FormatInt(t0.Unix(), 10)
		mock.overrides = append(mock.overrides,
			staticOverride{
				Endpoint: "/eth/v1/beacon/genesis",
				Key:      "genesis_time",
				Value:    value,
			},
			staticOverride{
				Endpoint: specEndpoint,
				Key:      "MIN_GENESIS_TIME",
				Value:    value,
			})
	}
}

// WithGenesisValidatorsRoot configures the http mock with the provided genesis validators root.
func WithGenesisValidatorsRoot(root [32]byte) Option {
	return func(mock *Mock) {
		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: "/eth/v1/beacon/genesis",
			Key:      "genesis_validators_root",
			Value:    fmt.Sprintf("%#x", root),
		})
	}
}

// WithSpecOverride configures the http mock with the provided network spec key and value.
func WithSpecOverride(key string, value string) Option {
	return func(mock *Mock) {
		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: specEndpoint,
			Key:      key,
			Value:    value,
		})
	}
}

// WithSlotDuration configures the http mock with the provided slots duration.
func WithSlotDuration(duration time.Duration) Option {
	return func(mock *Mock) {
		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: specEndpoint,
			Key:      "SECONDS_PER_SLOT",
			Value:    strconv.Itoa(int(duration.Seconds())),
		})
	}
}

// WithSlotsPerEpoch configures the http mock with the provided slots per epoch.
func WithSlotsPerEpoch(slotsPerEpoch int) Option {
	return func(mock *Mock) {
		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: specEndpoint,
			Key:      "SLOTS_PER_EPOCH",
			Value:    strconv.Itoa(slotsPerEpoch),
		})
	}
}

// WithDeterministicAttesterDuties configures the mock to provide deterministic
// duties based on provided arguments and config.
// Note it depends on ValidatorsFunc being populated, e.g. via WithValidatorSet.
func WithDeterministicAttesterDuties(factor int) Option {
	// Aggregation duties assigned using committee_length=factor and TARGET_AGGREGATORS_PER_COMMITTEE (=16).
	// So validators are aggregators 1 out of every committee_length/TARGET_AGGREGATORS_PER_COMMITTEE or factor/16.
	// So if all validators are aggregators if factor<=16.
	commLength := max(uint64(factor), 1)

	valCommIndex := commLength - 1 // Validator always last index in committee.

	return func(mock *Mock) {
		mock.AttesterDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.AttesterDuty, error) {
			opts := &eth2api.ValidatorsOpts{
				State:   "",
				Indices: indices,
			}

			eth2Resp, err := mock.Validators(ctx, opts)
			if err != nil {
				return nil, err
			}

			vals := eth2Resp.Data

			slotsPerEpoch, err := mock.SlotsPerEpoch(ctx)
			if err != nil {
				return nil, err
			}

			slices.Sort(indices)

			var resp []*eth2v1.AttesterDuty

			for i, index := range indices {
				val, ok := vals[index]
				if !ok {
					continue
				}

				slotOffset := (i * factor) % int(slotsPerEpoch)

				resp = append(resp, &eth2v1.AttesterDuty{
					PubKey:                  val.Validator.PublicKey,
					Slot:                    eth2p0.Slot(slotsPerEpoch*uint64(epoch) + uint64(slotOffset)),
					ValidatorIndex:          index,
					CommitteeIndex:          eth2p0.CommitteeIndex(index),
					CommitteeLength:         commLength,
					CommitteesAtSlot:        slotsPerEpoch,
					ValidatorCommitteeIndex: valCommIndex,
				})
			}

			return resp, nil
		}
		mock.CachedAttesterDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (eth2wrap.AttesterDutyWithMeta, error) {
			d, err := mock.AttesterDutiesFunc(ctx, epoch, vidxs)
			if err != nil {
				return eth2wrap.AttesterDutyWithMeta{}, err
			}

			return eth2wrap.AttesterDutyWithMeta{Duties: d, Metadata: nil}, nil
		}
	}
}

// WithDeterministicProposerDuties configures the mock to provide deterministic v1 and v2 duties based on provided
// arguments and config, the two returning the same duties as under the fulu proposer lookahead.
// Note it depends on ValidatorsFunc being populated, e.g. via WithValidatorSet.
func WithDeterministicProposerDuties(factor int) Option {
	return func(mock *Mock) {
		mock.ProposerDutiesFunc = deterministicProposerDuties(mock, factor)
		mock.CachedProposerDutiesFunc = wrapDutiesWithMeta(mock.ProposerDutiesFunc)
		mock.ProposerDutiesV2Func = mock.ProposerDutiesFunc
		mock.CachedProposerDutiesV2Func = mock.CachedProposerDutiesFunc
	}
}

// WithDeterministicProposerDutiesV2 configures the mock to provide deterministic v2 duties based on provided arguments and config.
// Note it depends on ValidatorsFunc being populated, e.g. via WithValidatorSet.
func WithDeterministicProposerDutiesV2(factor int) Option {
	return func(mock *Mock) {
		mock.ProposerDutiesV2Func = deterministicProposerDuties(mock, factor)
		mock.CachedProposerDutiesV2Func = wrapDutiesWithMeta(mock.ProposerDutiesV2Func)
	}
}

// deterministicProposerDuties returns a proposer duties function assigning deterministic
// duties based on the provided factor and the mock's validator set.
func deterministicProposerDuties(mock *Mock, factor int) func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
	return func(ctx context.Context, epoch eth2p0.Epoch, _ []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
		vals, err := mock.ActiveValidators(ctx)
		if err != nil {
			return nil, err
		}

		valIdxs := vals.Indices()

		slices.Sort(valIdxs)

		slotsPerEpoch, err := mock.SlotsPerEpoch(ctx)
		if err != nil {
			return nil, err
		}

		slotsAssigned := make(map[int]bool)

		var resp []*eth2v1.ProposerDuty

		for i, valIdx := range valIdxs {
			offset := (i * factor) % int(slotsPerEpoch)
			if slotsAssigned[offset] {
				break
			}

			slotsAssigned[offset] = true

			resp = append(resp, &eth2v1.ProposerDuty{
				PubKey:         vals[valIdx],
				Slot:           eth2p0.Slot(slotsPerEpoch*uint64(epoch) + uint64(offset)),
				ValidatorIndex: valIdx,
			})

			// there can be only one proposer per slot, in this case it would be the first validator who will propose
			if factor == 0 {
				break
			}
		}

		return resp, nil
	}
}

// wrapDutiesWithMeta wraps a proposer duties function into the cached duties-with-metadata shape.
func wrapDutiesWithMeta(fn func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error)) func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (eth2wrap.ProposerDutyWithMeta, error) {
	return func(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (eth2wrap.ProposerDutyWithMeta, error) {
		d, err := fn(ctx, epoch, vidxs)
		if err != nil {
			return eth2wrap.ProposerDutyWithMeta{}, err
		}

		return eth2wrap.ProposerDutyWithMeta{Duties: d, Metadata: nil}, nil
	}
}

// WithNoProposerDuties configures the mock to override the v1 and v2 proposer duties funcs to return nothing.
func WithNoProposerDuties() Option {
	return func(mock *Mock) {
		mock.ProposerDutiesFunc = func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
			return nil, nil
		}
		mock.CachedProposerDutiesFunc = func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (eth2wrap.ProposerDutyWithMeta, error) {
			return eth2wrap.ProposerDutyWithMeta{}, nil
		}
		mock.ProposerDutiesV2Func = mock.ProposerDutiesFunc
		mock.CachedProposerDutiesV2Func = mock.CachedProposerDutiesFunc
	}
}

// WithNoAttesterDuties configures the mock to override AttesterDutiesFunc to return nothing.
func WithNoAttesterDuties() Option {
	return func(mock *Mock) {
		mock.AttesterDutiesFunc = func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.AttesterDuty, error) {
			return nil, nil
		}
		mock.CachedAttesterDutiesFunc = func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (eth2wrap.AttesterDutyWithMeta, error) {
			return eth2wrap.AttesterDutyWithMeta{}, nil
		}
	}
}

// WithNoSyncCommitteeDuties configures the mock to override SyncCommitteeDutiesFunc to return nothing.
func WithNoSyncCommitteeDuties() Option {
	return func(mock *Mock) {
		mock.SyncCommitteeDutiesFunc = func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.SyncCommitteeDuty, error) {
			return nil, nil
		}
		mock.CachedSyncCommDutiesFunc = func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (eth2wrap.SyncDutyWithMeta, error) {
			return eth2wrap.SyncDutyWithMeta{}, nil
		}
	}
}

// WithDeterministicSyncCommDuties configures the mock to override SyncCommitteeDutiesFunc to return sync committee
// duties for all validators for first N epochs in every K epochs. N is also used as EPOCHS_PER_SYNC_COMMITTEE_PERIOD.
func WithDeterministicSyncCommDuties(n, k int) Option {
	return func(mock *Mock) {
		mock.SyncCommitteeDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.SyncCommitteeDuty, error) {
			if int(epoch)%k >= n {
				return nil, nil
			}

			opts := &eth2api.ValidatorsOpts{
				State:   "",
				Indices: indices,
			}

			eth2Resp, err := mock.Validators(ctx, opts)
			if err != nil {
				return nil, err
			}

			vals := eth2Resp.Data

			var resp []*eth2v1.SyncCommitteeDuty

			for i, index := range indices {
				val, ok := vals[index]
				if !ok {
					continue
				}

				resp = append(resp, &eth2v1.SyncCommitteeDuty{
					PubKey:                        val.Validator.PublicKey,
					ValidatorIndex:                index,
					ValidatorSyncCommitteeIndices: []eth2p0.CommitteeIndex{eth2p0.CommitteeIndex(i)},
				})
			}

			return resp, nil
		}
		mock.CachedSyncCommDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, vidxs []eth2p0.ValidatorIndex) (eth2wrap.SyncDutyWithMeta, error) {
			d, err := mock.SyncCommitteeDutiesFunc(ctx, epoch, vidxs)
			if err != nil {
				return eth2wrap.SyncDutyWithMeta{}, err
			}

			return eth2wrap.SyncDutyWithMeta{Duties: d, Metadata: nil}, nil
		}

		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: specEndpoint,
			Key:      "EPOCHS_PER_SYNC_COMMITTEE_PERIOD",
			Value:    strconv.Itoa(n),
		})
	}
}

// WithDeterministicPTCDuties configures the mock to override PTCDutiesFunc to return payload
// timeliness committee duties for all validators on every slot of the first N epochs in every K epochs.
func WithDeterministicPTCDuties(n, k int) Option {
	return func(mock *Mock) {
		mock.PTCDutiesFunc = func(ctx context.Context, epoch eth2p0.Epoch, indices []eth2p0.ValidatorIndex) ([]*eth2v1.PTCDuty, error) {
			if int(epoch)%k >= n {
				return nil, nil
			}

			opts := &eth2api.ValidatorsOpts{
				State:   "",
				Indices: indices,
			}

			eth2Resp, err := mock.Validators(ctx, opts)
			if err != nil {
				return nil, err
			}

			vals := eth2Resp.Data

			slotsPerEpoch, err := mock.SlotsPerEpoch(ctx)
			if err != nil {
				return nil, err
			}

			var resp []*eth2v1.PTCDuty

			for _, index := range indices {
				val, ok := vals[index]
				if !ok {
					continue
				}

				for s := range slotsPerEpoch {
					resp = append(resp, &eth2v1.PTCDuty{
						PubKey:         val.Validator.PublicKey,
						ValidatorIndex: index,
						Slot:           eth2p0.Slot(uint64(epoch)*slotsPerEpoch + s),
					})
				}
			}

			return resp, nil
		}
	}
}

// WithSyncCommitteeSize configures the http mock with the provided sync committee size.
func WithSyncCommitteeSize(size int) Option {
	return func(mock *Mock) {
		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: specEndpoint,
			Key:      "SYNC_COMMITTEE_SIZE",
			Value:    strconv.Itoa(size),
		})
	}
}

// WithSyncCommitteeSubnetCount configures the http mock with the provided sync committee subnet count.
func WithSyncCommitteeSubnetCount(count int) Option {
	return func(mock *Mock) {
		mock.overrides = append(mock.overrides, staticOverride{
			Endpoint: specEndpoint,
			Key:      "SYNC_COMMITTEE_SUBNET_COUNT",
			Value:    strconv.Itoa(count),
		})
	}
}

// WithClock configures the mock with the provided clock.
func WithClock(clock clockwork.Clock) Option {
	return func(mock *Mock) {
		mock.clock = clock
	}
}

// defaultMock returns a minimum viable mock that doesn't panic and returns mostly empty responses.
func defaultMock(httpMock HTTPMock, httpServer *http.Server, clock clockwork.Clock, headProducer *headProducer) Mock {
	attStore := newAttestationStore(httpMock)

	return Mock{
		clock:        clock,
		HTTPMock:     httpMock,
		httpServer:   httpServer,
		headProducer: headProducer,
		ProposalFunc: func(_ context.Context, opts *eth2api.ProposalOpts) (*eth2api.VersionedProposal, error) {
			var block *eth2api.VersionedProposal
			if opts.BuilderBoostFactor == nil || *opts.BuilderBoostFactor == 0 {
				block = &eth2api.VersionedProposal{
					Version: eth2spec.DataVersionCapella,
					Capella: testutil.RandomCapellaBeaconBlock(),
				}
				block.Capella.Slot = opts.Slot
				block.Capella.Body.RANDAOReveal = opts.RandaoReveal
				block.Capella.Body.Graffiti = opts.Graffiti
				block.ExecutionValue = big.NewInt(1)
				block.ConsensusValue = big.NewInt(1)
			} else {
				block = &eth2api.VersionedProposal{
					Version:        eth2spec.DataVersionCapella,
					CapellaBlinded: testutil.RandomCapellaBlindedBeaconBlock(),
				}
				block.CapellaBlinded.Slot = opts.Slot
				block.CapellaBlinded.Body.RANDAOReveal = opts.RandaoReveal
				block.CapellaBlinded.Body.Graffiti = opts.Graffiti
				block.ExecutionValue = big.NewInt(1)
				block.ConsensusValue = big.NewInt(1)
				block.Blinded = true
			}

			return block, nil
		},
		EPBSProposalFunc: func(_ context.Context, opts *eth2api.EPBSProposalOpts) (*eth2api.VersionedEPBSProposal, error) {
			// Payload-included self-built proposal, the stateless form DV setups request.
			contents := testutil.RandomGloasBlockContents()
			contents.Block.Slot = opts.Slot
			contents.Block.Body.RANDAOReveal = opts.RandaoReveal
			contents.Block.Body.Graffiti = opts.Graffiti

			// The execution payload slot equals the beacon block slot in gloas; charon keys the
			// envelope duty off it, so keep the mock spec-consistent.
			contents.ExecutionPayloadEnvelope.Payload.SlotNumber = uint64(opts.Slot)

			// Anchor the envelope to the block so client-side consistency guards pass.
			blockRoot, err := contents.Block.HashTreeRoot()
			if err != nil {
				return nil, err
			}

			contents.ExecutionPayloadEnvelope.BeaconBlockRoot = blockRoot

			return &eth2api.VersionedEPBSProposal{
				Version:                  eth2spec.DataVersionGloas,
				ExecutionPayloadIncluded: true,
				GloasContents:            contents,
				ConsensusValue:           big.NewInt(1),
				ExecutionValue:           big.NewInt(1),
			}, nil
		},
		SignedBeaconBlockFunc: func(context.Context, string) (*eth2spec.VersionedSignedBeaconBlock, error) {
			return testutil.RandomDenebVersionedSignedBeaconBlock(), nil // Note the slot is probably wrong.
		},
		ProposerDutiesFunc: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
			return []*eth2v1.ProposerDuty{}, nil
		},
		CachedProposerDutiesFunc: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (eth2wrap.ProposerDutyWithMeta, error) {
			return eth2wrap.ProposerDutyWithMeta{Duties: []*eth2v1.ProposerDuty{}, Metadata: nil}, nil
		},
		CachedProposerDutiesV2Func: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (eth2wrap.ProposerDutyWithMeta, error) {
			return eth2wrap.ProposerDutyWithMeta{Duties: []*eth2v1.ProposerDuty{}, Metadata: nil}, nil
		},
		ProposerDutiesV2Func: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.ProposerDuty, error) {
			return []*eth2v1.ProposerDuty{}, nil
		},
		SubmitProposerPreferencesFunc: func(context.Context, *eth2api.SubmitProposerPreferencesOpts) error {
			return nil
		},
		SubmitBuilderPreferencesFunc: func(context.Context, *eth2api.SubmitBuilderPreferencesOpts) error {
			return nil
		},
		SubmitExecutionPayloadEnvelopeFunc: func(context.Context, *eth2api.SubmitExecutionPayloadEnvelopeOpts) error {
			return nil
		},
		SignedExecutionPayloadEnvelopeFunc: func(context.Context, string) (*eth2spec.VersionedSignedExecutionPayloadEnvelope, error) {
			// Default to no revealed payload; inclusion tests override this per-scenario.
			return nil, eth2client.ErrNoExecutionPayloadEnvelope
		},
		AttesterDutiesFunc: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.AttesterDuty, error) {
			return []*eth2v1.AttesterDuty{}, nil
		},
		PTCDutiesFunc: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.PTCDuty, error) {
			return []*eth2v1.PTCDuty{}, nil
		},
		PayloadAttestationDataFunc: func(_ context.Context, slot eth2p0.Slot) (*eth2spec.VersionedPayloadAttestationData, error) {
			return &eth2spec.VersionedPayloadAttestationData{
				Version: eth2spec.DataVersionGloas,
				Gloas: &gloas.PayloadAttestationData{
					BeaconBlockRoot:   testutil.RandomRoot(),
					Slot:              slot,
					PayloadPresent:    true,
					BlobDataAvailable: true,
				},
			}, nil
		},
		SubmitPayloadAttestationMessagesFunc: func(context.Context, *eth2api.SubmitPayloadAttestationMessagesOpts) error {
			return nil
		},
		CachedAttesterDutiesFunc: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (eth2wrap.AttesterDutyWithMeta, error) {
			return eth2wrap.AttesterDutyWithMeta{Duties: []*eth2v1.AttesterDuty{}, Metadata: nil}, nil
		},
		BeaconBlockAttestationsFunc: func(context.Context, *eth2api.BeaconBlockAttestationsOpts) ([]*eth2spec.VersionedAttestation, error) {
			return []*eth2spec.VersionedAttestation{}, nil
		},
		BlockFunc: func(context.Context, string) (*eth2spec.VersionedSignedBeaconBlock, error) {
			return &eth2spec.VersionedSignedBeaconBlock{}, nil
		},
		NodePeerCountFunc: func(context.Context, *eth2api.NodePeerCountOpts) (*eth2v1.PeerCount, error) {
			return &eth2v1.PeerCount{Connected: 80}, nil
		},
		AttestationDataFunc: func(ctx context.Context, slot eth2p0.Slot, index eth2p0.CommitteeIndex) (*eth2p0.AttestationData, error) {
			return attStore.NewAttestationData(ctx, slot, index)
		},
		AggregateAttestationFunc: func(_ context.Context, _ eth2p0.Slot, root eth2p0.Root) (*eth2spec.VersionedAttestation, error) {
			attData, err := attStore.AttestationDataByRoot(root)
			if err != nil {
				return nil, err
			}

			valIdx := eth2p0.ValidatorIndex(0)
			commBits := bitfield.NewBitvector64()
			commBits.SetBitAt(0, true)

			return &eth2spec.VersionedAttestation{
				Version:        eth2spec.DataVersionFulu,
				ValidatorIndex: &valIdx,
				Fulu: &electra.Attestation{
					AggregationBits: bitfield.NewBitlist(0),
					Data:            attData,
					CommitteeBits:   commBits,
				},
			}, nil
		},
		CachedValidatorsFunc: func(context.Context) (eth2wrap.ActiveValidators, eth2wrap.CompleteValidators, error) {
			return nil, nil, nil
		},
		ValidatorsFunc: func(context.Context, *eth2api.ValidatorsOpts) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
			return nil, nil
		},
		ValidatorsByPubKeyFunc: func(context.Context, string, []eth2p0.BLSPubKey) (map[eth2p0.ValidatorIndex]*eth2v1.Validator, error) {
			return nil, nil
		},
		SubmitAttestationsFunc: func(context.Context, *eth2api.SubmitAttestationsOpts) error {
			return nil
		},
		SubmitProposalFunc: func(context.Context, *eth2api.SubmitProposalOpts) error {
			return nil
		},
		SubmitBlindedProposalFunc: func(context.Context, *eth2api.SubmitBlindedProposalOpts) error {
			return nil
		},
		SubmitVoluntaryExitFunc: func(context.Context, *eth2p0.SignedVoluntaryExit) error {
			return nil
		},
		GenesisFunc: func(ctx context.Context, opts *eth2api.GenesisOpts) (*eth2v1.Genesis, error) {
			resp, err := httpMock.Genesis(ctx, opts)
			if err != nil {
				return nil, err
			}

			return resp.Data, nil
		},
		NodeSyncingFunc: func(ctx context.Context, opts *eth2api.NodeSyncingOpts) (*eth2v1.SyncState, error) {
			resp, err := httpMock.NodeSyncing(ctx, opts)
			if err != nil {
				return nil, err
			}

			return resp.Data, nil
		},
		SubmitValidatorRegistrationsFunc: func(context.Context, []*eth2api.VersionedSignedValidatorRegistration) error {
			return nil
		},
		BeaconCommitteeSelectionsFunc: func(_ context.Context, opts *eth2api.BeaconCommitteeSelectionsOpts) ([]*eth2v1.BeaconCommitteeSelection, error) {
			return opts.Selections, nil
		},
		SubmitAggregateAttestationsFunc: func(context.Context, *eth2api.SubmitAggregateAttestationsOpts) error {
			return nil
		},
		SlotsPerEpochFunc: func(ctx context.Context) (uint64, error) {
			respSpec, err := httpMock.Spec(ctx, &eth2api.SpecOpts{})
			if err != nil {
				return 0, errors.Wrap(err, "getting spec")
			}

			slotsPerEpoch, ok := respSpec.Data["SLOTS_PER_EPOCH"].(uint64)
			if !ok {
				return 0, errors.New("fetch slots per epoch")
			}

			return slotsPerEpoch, nil
		},
		SubmitProposalPreparationsFunc: func(context.Context, []*eth2v1.ProposalPreparation) error {
			return nil
		},
		SyncCommitteeDutiesFunc: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) ([]*eth2v1.SyncCommitteeDuty, error) {
			return []*eth2v1.SyncCommitteeDuty{}, nil
		},
		CachedSyncCommDutiesFunc: func(context.Context, eth2p0.Epoch, []eth2p0.ValidatorIndex) (eth2wrap.SyncDutyWithMeta, error) {
			return eth2wrap.SyncDutyWithMeta{Duties: []*eth2v1.SyncCommitteeDuty{}, Metadata: nil}, nil
		},
		SyncCommitteeSelectionsFunc: func(_ context.Context, opts *eth2api.SyncCommitteeSelectionsOpts) ([]*eth2v1.SyncCommitteeSelection, error) {
			return opts.Selections, nil
		},
		SubmitSyncCommitteeMessagesFunc: func(context.Context, []*altair.SyncCommitteeMessage) error {
			return nil
		},
		SubmitSyncCommitteeSubscriptionsFunc: func(context.Context, []*eth2v1.SyncCommitteeSubscription) error {
			return nil
		},
		SyncCommitteeContributionFunc: func(_ context.Context, slot eth2p0.Slot, subcommitteeIndex uint64, beaconBlockRoot eth2p0.Root) (*altair.SyncCommitteeContribution, error) {
			aggBits := bitfield.NewBitvector128()
			aggBits.SetBitAt(uint64(slot%128), true)

			return &altair.SyncCommitteeContribution{
				Slot:              slot,
				SubcommitteeIndex: subcommitteeIndex,
				BeaconBlockRoot:   beaconBlockRoot,
				AggregationBits:   aggBits,
				Signature:         testutil.RandomEth2SignatureWithSeed(int64(slot)),
			}, nil
		},
		SubmitSyncCommitteeContributionsFunc: func(context.Context, []*altair.SignedContributionAndProof) error {
			return nil
		},
		ForkScheduleFunc: func(ctx context.Context, opts *eth2api.ForkScheduleOpts) ([]*eth2p0.Fork, error) {
			eth2Resp, err := httpMock.ForkSchedule(ctx, opts)
			if err != nil {
				return nil, err
			}

			return eth2Resp.Data, nil
		},
		NodeVersionFunc: func(_ context.Context, _ *eth2api.NodeVersionOpts) (*eth2api.Response[string], error) {
			return &eth2api.Response[string]{Data: "charon/static_beacon_mock"}, nil
		},
		NodeVersionV2Func: func(_ context.Context, _ *eth2api.NodeVersionV2Opts) (*eth2api.Response[*eth2v1.NodeVersionV2], error) {
			return &eth2api.Response[*eth2v1.NodeVersionV2]{
				Data: &eth2v1.NodeVersionV2{
					BeaconNode: &eth2v1.ClientVersion{
						Code:    "CH",
						Name:    "charon",
						Version: "static_beacon_mock",
						Commit:  "0x00000000",
					},
				},
			}, nil
		},
		ProxyFunc: func(_ context.Context, req *http.Request) (*http.Response, error) {
			targetURL, err := url.Parse("http://" + httpServer.Addr)
			if err != nil {
				return nil, errors.Wrap(err, "parse mock server address")
			}

			rp := httputil.NewSingleHostReverseProxy(targetURL)
			rp.ErrorLog = stdlog.New(io.Discard, "", 0)
			captureWriter := newResponseCapture()
			rp.ServeHTTP(captureWriter, req)

			bodyBytes := captureWriter.body.Bytes()
			res := &http.Response{
				StatusCode:    captureWriter.status,
				Status:        http.StatusText(captureWriter.status),
				Header:        captureWriter.header.Clone(),
				Body:          io.NopCloser(bytes.NewReader(bodyBytes)),
				ContentLength: int64(len(bodyBytes)),
				Request:       req,
			}

			return res, nil
		},
		PendingDepositsFunc: func(context.Context, *eth2api.PendingDepositsOpts) ([]*electra.PendingDeposit, error) {
			return []*electra.PendingDeposit{}, nil
		},
	}
}

// responseCapture is a buffered ResponseWriter that records headers, status and body.
type responseCapture struct {
	header      http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
}

func newResponseCapture() *responseCapture {
	return &responseCapture{header: make(http.Header), status: http.StatusOK}
}

func (c *responseCapture) Header() http.Header { return c.header }

func (c *responseCapture) WriteHeader(code int) {
	if c.wroteHeader {
		return
	}

	c.wroteHeader = true
	c.status = code
}

func (c *responseCapture) Write(p []byte) (int, error) {
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}

	n, err := c.body.Write(p)
	if err != nil {
		return n, errors.Wrap(err, "write to capture buffer")
	}

	return n, nil
}

// Flush implements http.Flusher for compatibility with ReverseProxy flush calls
// No need for Flush implementation since we buffer the entire response to memory
func (*responseCapture) Flush() {}

func mustPKFromHex(pubkeyHex string) eth2p0.BLSPubKey {
	pubkeyHex = strings.TrimPrefix(pubkeyHex, "0x")

	b, err := hex.DecodeString(pubkeyHex)
	if err != nil {
		panic(err)
	}

	var resp eth2p0.BLSPubKey

	n := copy(resp[:], b)
	if n != 48 {
		panic("invalid pubkey hex")
	}

	return resp
}

// must20ByteArray converts a byte slice to a 20-byte array, panicking if wrong size.
func must20ByteArray(b []byte) [20]byte {
	if len(b) != 20 {
		panic(fmt.Sprintf("expected 20 bytes, got %d", len(b)))
	}

	var arr [20]byte
	copy(arr[:], b)

	return arr
}

// must48ByteArray converts a byte slice to a 48-byte array, panicking if wrong size.
func must48ByteArray(b []byte) [48]byte {
	if len(b) != 48 {
		panic(fmt.Sprintf("expected 48 bytes, got %d", len(b)))
	}

	var arr [48]byte
	copy(arr[:], b)

	return arr
}

// must96ByteArray converts a byte slice to a 96-byte array, panicking if wrong size.
func must96ByteArray(b []byte) [96]byte {
	if len(b) != 96 {
		panic(fmt.Sprintf("expected 96 bytes, got %d", len(b)))
	}

	var arr [96]byte
	copy(arr[:], b)

	return arr
}

// MustBytesFromHex converts a hex string to bytes, panicking on error.
func MustBytesFromHex(hexStr string) []byte {
	hexStr = strings.TrimPrefix(hexStr, "0x")

	b, err := hex.DecodeString(hexStr)
	if err != nil {
		panic(err)
	}

	return b
}

// MustExecutionAddress converts a hex string to an execution address (20 bytes), panicking on error.
func MustExecutionAddress(hexStr string) [20]byte {
	return must20ByteArray(MustBytesFromHex(hexStr))
}

// MustBLSPubKey converts a hex string to a BLS public key (48 bytes), panicking on error.
func MustBLSPubKey(hexStr string) [48]byte {
	return must48ByteArray(MustBytesFromHex(hexStr))
}

// MustBLSSignature converts a hex string to a BLS signature (96 bytes), panicking on error.
func MustBLSSignature(hexStr string) [96]byte {
	return must96ByteArray(MustBytesFromHex(hexStr))
}
