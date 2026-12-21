Runtime bytecode of ethereum/sys-asm#62 at bc5fa024efe8aa08387923604ddd988ad457782d:

- `pq_validator_registrations.hex`: `bytecode/pq_validator_registrations/main.hex`;
- `leanxmss.hex`: `vendor/lean-xmss/leanxmss.hex`, the ethereum/lean-xmss verifier at 681639474482cf4128fc6699243ff5d56a82d11b.

`TestSysAsmContract` runs both in an in-process EVM against the tlxmss-signed vector in `cmd/testdata/pqregistration`.

`eip8394_vector.json` is written by `gen_eip8394_vector.py` straight from the Python pseudocode of EIP-8394 as
ethereum/EIPs#12968 (head d5a394b6, a draft) revises it, with a stand-in contract address. `TestEip8394Vector` checks
the Go encoders against it. There is no EIP-8394 bytecode yet.
