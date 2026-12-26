"""Writes ethstaker_vector.json: ethstaker-deposit-cli's EIP-8483 encodings run on the inputs of vector.json.

Run from an ethstaker-deposit-cli checkout (main at 3f8ac01, py-lean-pq 0.25.0: the lean-xmss format) with its environment:
    cd <ethstaker-deposit-cli> && uv run python <this file>
It reads vector.json from, and writes ethstaker_vector.json to, the directory of this file.
"""
import json
from pathlib import Path

from ethstaker_deposit.pq_registration import (
    POP_DOMAIN,
    build_pq_consolidation_calldata,
    build_pq_registration_calldata,
    compute_pop_message,
    verify_pq_registration_entry,
)
from ethstaker_deposit.settings import get_devnet_chain_setting

CHAIN_ID = 31337
TARGET = bytes.fromhex('a' * 96)

# The directory of this file, not a command-line path.
d = Path(__file__).resolve().parent
e = json.loads((d / 'vector.json').read_text())[0]
h = lambda s: bytes.fromhex(s[2:])  # noqa: E731
bls, xmss, vrf, sig = h(e['bls_pubkey']), h(e['xmss_pubkey']), h(e['vrf_root']), h(e['signature'])

out = {'chain_id': CHAIN_ID, 'pop_domain': '0x' + POP_DOMAIN.hex(),
       'pop_message': '0x' + compute_pop_message(chain_id=CHAIN_ID, bls_pubkey=bls, xmss_pubkey=xmss).hex(),
       'registrations': [], 'consolidation': {}}
for sweep in (0, 32, 1000, 2048):
    pq_data, calldata = build_pq_registration_calldata(role='validator', bls_pubkey=bls, xmss_pubkey=xmss,
                                                       signature=sig, vrf_root=vrf, sweep_threshold=sweep)
    out['registrations'].append({'sweep_threshold': sweep, 'pq_data': '0x' + pq_data.hex(),
                                 'calldata': '0x' + calldata.hex()})
out['consolidation'] = {'bls_pubkey': '0x' + bls.hex(), 'target_pubkey': '0x' + TARGET.hex(),
                        'calldata': '0x' + build_pq_consolidation_calldata(bls, TARGET).hex()}
# ethstaker's own check of charon's entry: the schema, the calldata and the signature, verified by py-lean-pq.
devnet = get_devnet_chain_setting(network_name='devnet', genesis_fork_version='20000910',
                                  exit_fork_version='40000910', genesis_validator_root='21' * 32)._replace(CHAIN_ID=CHAIN_ID)
out['ethstaker_verifies_vector'] = verify_pq_registration_entry(e, devnet)
(d / 'ethstaker_vector.json').write_text(json.dumps(out, indent=1) + '\n')
