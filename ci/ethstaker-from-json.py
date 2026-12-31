"""Runs one validators.json through the EthStaker deposit CLI and compares with pqkeygen's registrations. TEST MNEMONIC
ONLY.

    python -I ci/ethstaker-from-json.py ETHSTAKER_CHECKOUT VALIDATORS_JSON NETWORK_JSON MNEMONIC_FILE LEAVES START OURS

NETWORK_JSON is the file of pqkeygen's --network-file, given to EthStaker as its --devnet_chain_setting without a change.
LEAVES is the size of the pruned keys. START is --start_index, or - for a file with indices. OURS is pqkeygen's
registration file for hegota-devnet-1, the contract version EthStaker has. Both sides start with keys that never signed,
so every calldata must be the same, byte for byte, and so must the key index of every BLS public key.

crates/cli/tests/register.rs runs it when PQKEYGEN_ETHSTAKER and PQKEYGEN_ETHSTAKER_PYTHON are set.
"""

import json
import os
import sys
import tempfile


def main() -> int:
    checkout, validators, network, mnemonic_file, leaves, start, ours = sys.argv[1:8]
    sys.path.insert(0, checkout)
    # EthStaker at afc4a20 has the OCCASIONAL range of an earlier draft of ERC-8570.
    from ethstaker_deposit import signing_protection
    signing_protection.POP_LEAF_REGION = 2**15 - 2**10
    from click.testing import CliRunner
    from ethstaker_deposit.cli.pq_registration import _load_from_json
    from ethstaker_deposit.deposit import cli

    def text(path):
        with open(path, encoding='utf-8') as f:
            return f.read()

    role, entries, _ = _load_from_json(validators)
    index = {e.pubkey.hex(): e.account_index if start == '-' else int(start) + n for n, e in enumerate(entries)}
    want = {e['bls_pubkey'][2:]: e for e in json.loads(text(ours))}
    assert role == 'validator'
    assert index == {k: int(e['path'].split('/')[-2]) for k, e in want.items()}, 'another key index'

    with tempfile.TemporaryDirectory() as tmp:
        args = ['--language', 'english', '--ignore_connectivity', '--non_interactive', 'pq-registration',
                '--devnet_chain_setting', text(network), '--mnemonic', text(mnemonic_file).strip(),
                '--from_json', validators, '--devnet_leanxmss_leaves', leaves, '--folder', tmp,
                '--keystore_password', 'test password, not a real one']
        result = CliRunner().invoke(cli, args + ([] if start == '-' else ['--start_index', start]))
        if result.exit_code != 0:
            print(result.output, repr(result.exception))
            return 1
        [name] = os.listdir(os.path.join(tmp, 'pq_registrations'))
        theirs = json.loads(text(os.path.join(tmp, 'pq_registrations', name)))
    assert len(theirs) == len(want)
    for e in theirs:
        our = want[e['bls_pubkey'][2:]]
        same = all(our[k] == e[k] for k in e if k != 'deposit_cli_version' and k in our)
        print(f"{our['path']}: BLS {e['bls_pubkey'][:18]}..., calldata "
              f"{'identical' if our['calldata'] == e['calldata'] and same else 'DIFFERENT'}")
        if our['calldata'] != e['calldata'] or not same:
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
