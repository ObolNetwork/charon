# EIP-8483 registration test vectors

- `keystore-{0..3}-pbkdf2.json`, `cache.ssz`, `password.txt`: the 3-of-4 key of the tlxmss threshold keystore ERC
  vectors (tlxmss `leanvm-latest`, leanVM bindings-v0.26.0, `vectors/erc/3-of-4`), dealt from fixed seeds, with a VRF
  root. Cheap KDF: test only. tlxmss `checksum-and-deposit-pop` (de94d56) writes these vectors for chain 1; the files
  here are the same shares and ciphertext with `chain_id` 31337, the checksum resealed, for the registration's chain.
- `vector.json`: the registration that `TestRegistrationSignPoP` (pq build tag) signs with operators 0, 1 and 2 at
  leaf 0 for chain id 31337 and the BLS key of ethstaker-deposit-cli's tests. Regenerate with
  `CGO_LDFLAGS=-L<tlxmss>/target/release go test -tags pq ./cmd -run TestRegistrationSignPoP -update`.
  `eth2util/pqregistration` `TestSysAsmContract` runs it through the sys-asm#62 contract and verifier bytecode.
- `ethstaker_vector.json`: ethstaker-deposit-cli (`main`, 3f8ac01, py-lean-pq 0.25.0) `compute_pop_message`,
  `build_pq_registration_calldata` and `build_pq_consolidation_calldata` run on the inputs of `vector.json`
  (`gen_ethstaker_vector.py`), and `ethstaker_verifies_vector`: ethstaker's `verify_pq_registration_entry` on
  `vector.json` (schema, calldata, and the signature verified by py-lean-pq, a second leanXMSS implementation).
