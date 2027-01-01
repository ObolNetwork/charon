// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// charon create deposit: the EIP-8394 deposit proof of possession of a leanXMSS cluster's new validators, as
// ethereum/EIPs#12968 revises it (an open draft) and consensus-specs #6117 puts it in Izar. Each key signs it once, at
// its fixed leaf 1; the same proof serves a direct deposit and a preregistration, and a top-up needs none.
// It follows the 12-30 EIP draft and does not match the merged EIP-8394 yet (see pqregistration.DepositDomain's
// package comment): it is for disposable keys until the EIP, the spec and the deposit contract converge.

func newCreateDepositCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var c pqDepositConfig

	cmd := &cobra.Command{
		Use:   "deposit",
		Short: "Create experimental EIP-8394 deposit proofs (an older draft, not the merged EIP) for a leanXMSS cluster's validators",
		Long: `Sign the deposit proof of possession of the validators of a leanXMSS lock (charon dkg or charon create cluster) at
their fixed leaf 1, once per key: keccak256 over the chain id and the configuration (leanXMSS key, VRF root, execution
address, maximum effective balance), as the 12-30 draft of ethereum/EIPs#12968 had EIP-8394. The merged EIP-8394
signs differently (the full record with the amount for a direct deposit, a separate domain for a preregistration), so
these proofs are for disposable keys until it, consensus-specs and the deposit contract converge. The execution address is each
validator's withdrawal address in the lock. The amount is not signed. Leaf 1 signs only once: signing again with the
same binding gives the same proof, and a different binding is refused.
It writes deposits/deposit_data-<timestamp>.json with the binding, the message and the signature. It has no calldata
yet: the deposit contract is not fixed. All shares sign on one machine (--validator-private-keys with at least
threshold shares of each key). Requires a charon built with the pq build tag. Not for use with real funds.

` + exitCodesHelp,
		Example: `  charon create deposit --lock-file .charon/cluster-lock.json --max-effective-balance 8192 \
    --validator-private-keys op0/validator_keys/keystore-0.json,op1/validator_keys/keystore-0.json,op2/validator_keys/keystore-0.json --json`,
		Args: cobra.NoArgs,
		RunE: pqDepositRunE(&c, "charon create deposit", func(ctx context.Context, cfg pqDepositConfig) error {
			if err := checkMaxEffectiveBalance(cfg.MaxEBETH * pqreg.GweiPerETH); err != nil {
				return usageErr(errors.Wrap(err, "give --max-effective-balance"))
			}

			cfg.Message = regKindDeposit

			return runFunc(ctx, cfg)
		}),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositSelectFlags(cmd, &c)
	bindPQDepositKeyFlags(cmd, &c)
	bindPQDepositOutputFlags(cmd, &c)

	cmd.Flags().Uint64Var(&c.MaxEBETH, "max-effective-balance", 0, "Maximum effective balance of each validator in whole ETH, 32 to 8192 (MAX_EFFECTIVE_BALANCE_IZAR). It is part of the signed message.")

	return cmd
}
