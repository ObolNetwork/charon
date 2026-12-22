"""Writes eip8394_vector.json: the EIP-8394 deposit encodings of ethereum/EIPs#12968 (head d5a394b6), written straight
from the EIP's Python pseudocode, as an independent check of charon's Go encoders. Provisional: the PR is a draft.

Run with any Python that has pycryptodome: python -I gen_eip8394_vector.py > eip8394_vector.json
"""
import json

from Crypto.Hash import keccak


def keccak256(b: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=b).digest()


POP_DOMAIN = keccak256(b"PQ validator deposit v1")
OCCUPANCY_SLOT_DOMAIN = keccak256(b"PQ validator key occupancy")

CHAIN_ID = 31337
# CREDENTIAL_DEPOSIT_CONTRACT_ADDRESS is TBD in the EIP: a stand-in.
CONTRACT = bytes.fromhex("0000000000000000000000000000000000008394")

pubkey = bytes(range(40))
vrf_material = bytes(range(40, 80))
withdrawal_credentials = b"\x02" + b"\x00" * 11 + bytes.fromhex("11" * 20)
sweep_threshold = 2048 * 10**9  # gwei
amount = 32 * 10**9  # gwei

# CredentialDepositRequest.encode()
record = (
    pubkey
    + vrf_material
    + withdrawal_credentials
    + sweep_threshold.to_bytes(8, "little")
    + amount.to_bytes(8, "little")
)
assert len(record) == 128
signed_fields = record[:120]

# deposit_digest(chain_id, signed_fields)
digest = keccak256(POP_DOMAIN + CHAIN_ID.to_bytes(32, "big") + CONTRACT + signed_fields)
message = digest + bytes(8)  # leanxmss_verify(pubkey, digest + bytes(8), signature)

occupancy_slot = int.from_bytes(keccak256(OCCUPANCY_SLOT_DOMAIN + pubkey), "big")

# A stand-in signature: leaf 1, big-endian, as leanXMSS encodes the leaf index since leanVM 0.25 (lean-xmss 627950c).
signature = (1).to_bytes(4, "big") + b"\xaa" * 2260

top_up_record = pubkey + amount.to_bytes(8, "little")

print(json.dumps({
    "source": "ethereum/EIPs#12968 at d5a394b68763d97ac45eae32bcf81aede9b47e90 (draft)",
    "pop_domain": POP_DOMAIN.hex(),
    "occupancy_slot_domain": OCCUPANCY_SLOT_DOMAIN.hex(),
    "chain_id": CHAIN_ID,
    "contract": CONTRACT.hex(),
    "pubkey": pubkey.hex(),
    "vrf_material": vrf_material.hex(),
    "withdrawal_credentials": withdrawal_credentials.hex(),
    "sweep_threshold_gwei": sweep_threshold,
    "amount_gwei": amount,
    "record": record.hex(),
    "digest": digest.hex(),
    "message": message.hex(),
    "occupancy_slot": "%064x" % occupancy_slot,
    "signature": signature.hex(),
    "deposit_calldata": (b"\x00" + record + signature).hex(),
    "preregister_calldata": (b"\x06" + signed_fields + signature).hex(),
    "finalize_calldata": (b"\x07" + record).hex(),
    "top_up_calldata": (b"\x01" + top_up_record).hex(),
    "occupancy_lookup_calldata": (b"\x03" + pubkey).hex(),
}, indent=1))
