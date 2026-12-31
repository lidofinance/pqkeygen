"""Checks pqkeygen's EIP-8483 registrations against the EthStaker deposit CLI's own code. TEST MNEMONIC ONLY.

For each entry of a pqkeygen registration file for the contract of hegota-devnet-1 from a pruned key, this derives
the same key with EthStaker's ERC-8517 functions and py-lean-pq, picks the leaf with EthStaker's use_pop_leaf on an
empty EIP-8559 file, signs with py-lean-pq and builds the calldata with EthStaker's build_pq_registration_calldata.
The calldata must be byte for byte pqkeygen's. EthStaker uses the hegota-devnet-1 domain and a little-endian sweep
threshold, so the eip8483-pr12998 version is not comparable.

    python -I ci/ethstaker-crosscheck.py ETHSTAKER_CHECKOUT REGISTRATION_JSON MNEMONIC_FILE B

Run it with a Python that has EthStaker's requirements.txt installed (py-lean-pq 0.25.0, eth_utils, ...).
"""

import json
import os
import sys
import tempfile


def main() -> int:
    checkout, reg_file, mnemonic_file, b = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    sys.path.insert(0, checkout)
    # EthStaker at afc4a20 has the OCCASIONAL range of an earlier draft of ERC-8570.
    from ethstaker_deposit import signing_protection
    signing_protection.POP_LEAF_REGION = 2**15 - 2**10
    from ethstaker_deposit.key_handling.key_derivation.mnemonic import get_seed  # noqa: F401 (import check)
    from ethstaker_deposit.key_handling.key_derivation.path import mnemonic_and_path_to_pq_seed
    from ethstaker_deposit.key_handling.key_derivation.pq_tree import derive_xmss_seed, vrf_root
    from ethstaker_deposit.pq_registration import build_pq_registration_calldata, compute_pop_message
    from ethstaker_deposit.signing_protection import use_pop_leaf
    from py_lean_pq import XmssSecretKey

    mnemonic = open(mnemonic_file, encoding='utf-8').read().strip()
    entries = json.load(open(reg_file, encoding='utf-8'))
    leaves = 2**b
    for e in entries:
        assert e['eip8483'] == 'hegota-devnet-1', e['eip8483']
        chain_id, path = e['chain_id'], e['path']
        account_seed = mnemonic_and_path_to_pq_seed(mnemonic=mnemonic, path=path, password='')
        key = XmssSecretKey.from_seed_pruned(derive_xmss_seed(account_seed), 0, leaves - 1)
        xmss_pubkey = bytes(key.public_key)
        bls = bytes.fromhex(e['bls_pubkey'][2:])
        message = compute_pop_message(chain_id=chain_id, bls_pubkey=bls, xmss_pubkey=xmss_pubkey)
        with tempfile.TemporaryDirectory() as d:
            leaf = use_pop_leaf(os.path.join(d, 'sp.json'), bytes(32), xmss_pubkey, message, leaves - 1)
        signature = bytes(key.sign(message, leaf))
        _, calldata = build_pq_registration_calldata(
            role='validator', bls_pubkey=bls, xmss_pubkey=xmss_pubkey, signature=signature,
            vrf_root=vrf_root(account_seed, leaves), sweep_threshold=e['sweep_threshold'])
        ours = bytes.fromhex(e['calldata'][2:])
        same = calldata == ours
        print(f"{path}: EthStaker leaf {leaf}, pqkeygen leaf {e['leaf_index']}, calldata "
              f"{'identical' if same else 'DIFFERENT'} ({len(calldata)} bytes)")
        if not same:
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
