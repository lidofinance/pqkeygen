"""Checks a pqkeygen output directory against the EthStaker deposit CLI's own code. TEST MNEMONIC ONLY.

    python -I ci/ethstaker-layout.py ETHSTAKER_CHECKOUT OUT MNEMONIC_FILE PASSWORD_FILE CHAIN_JSON BLS_PUBKEYS

For every key in OUT/manifest.json, which must be pruned keys 0 to N-1 with keystores: the file names must be the ones
EthStaker's functions give, and EthStaker's Keystore class must open the keystore. Then its `pq-registration` command
runs on OUT/validator_keys with --pq_keystores_folder: it has to find the keystores, accept them, sign, and record each
leaf in pqkeygen's signing_protection file. CHAIN_JSON is its --devnet_chain_setting, BLS_PUBKEYS its --bls_pubkeys.

With CHAIN_JSON "full" OUT holds one full mainnet test key, passphrase TREZOR: the names, then EthStaker's check of the
keystore and the .xmsscache. Nothing is signed.

EthStaker at 1006268c has older forms of ERC-8517 and ERC-8519, so this fails until it has the present ones.

crates/cli/tests/register.rs runs it when PQKEYGEN_ETHSTAKER and PQKEYGEN_ETHSTAKER_PYTHON are set.
"""

import json
import os
import sys
import tempfile


def main() -> int:
    checkout, out, mnemonic_file, password_file, chain_json, bls_pubkeys = sys.argv[1:7]
    sys.path.insert(0, checkout)
    # EthStaker at afc4a20 has the OCCASIONAL range of an earlier draft of ERC-8570.
    from ethstaker_deposit import signing_protection
    signing_protection.POP_LEAF_REGION = 2**15 - 2**10
    from click.testing import CliRunner
    from ethstaker_deposit.cli.pq_registration import _find_pq_keystores
    from ethstaker_deposit.credentials import CredentialList
    from ethstaker_deposit.deposit import cli
    from ethstaker_deposit.key_handling.keystore import LeanXmssKeystore
    from ethstaker_deposit.settings import MainnetSetting, get_devnet_chain_setting
    from ethstaker_deposit.signing_protection import signing_protection_path
    from ethstaker_deposit.utils.constants import DEFAULT_VALIDATOR_KEYS_FOLDER_NAME

    def text(path):
        with open(path, encoding='utf-8') as f:
            return f.read()

    mnemonic, password = text(mnemonic_file).strip(), text(password_file).rstrip('\n')
    keys = json.loads(text(os.path.join(out, 'manifest.json')))['keys']
    full = chain_json == 'full'
    leaves = None if full else 2**keys[0]['b']
    if full:
        chain = MainnetSetting
    else:
        d = json.loads(chain_json)
        chain = get_devnet_chain_setting(d['network_name'], d['genesis_fork_version'], d['exit_fork_version'],
                                         d['genesis_validator_root'], chain_id=d['chain_id'])
    credentials = CredentialList.from_mnemonic(
        mnemonic=mnemonic, mnemonic_password='TREZOR' if full else '', num_keys=len(keys), amounts=[0] * len(keys),
        chain_setting=chain, start_index=0, hex_withdrawal_address=None, devnet_leanxmss_leaves=leaves)
    folder = os.path.join(out, DEFAULT_VALIDATOR_KEYS_FOLDER_NAME)

    found = _find_pq_keystores(folder, credentials)
    for credential, path, key in zip(credentials.credentials, found, keys):
        assert os.path.basename(path) == key['keystore'], (path, key['keystore'])
        assert os.path.basename(signing_protection_path(path)) == key['signing_protection']
        if full:
            assert os.path.basename(LeanXmssKeystore.cache_path(path)) == key['xmss_cache']['file']
        else:
            # The name EthStaker gives its own keystore of this key at this time, and the files it writes with it.
            with tempfile.TemporaryDirectory() as tmp:
                own = credential.save_signing_keystore(password, tmp, key['time'] + 0.9, pq=True)
                assert os.path.basename(own) == key['keystore'], own
                assert sorted(os.listdir(tmp)) == sorted([key['keystore'], key['signing_protection']])
                assert json.loads(text(signing_protection_path(own))) == json.loads(
                    text(os.path.join(folder, key['signing_protection'])))
        keystore = LeanXmssKeystore.from_file(path)
        assert keystore.decrypt(password) == credential.pq_seed
        assert keystore.pubkey == key['pubkey']
        print(f"{key['path']}: names as EthStaker's, keystore opens")
    assert credentials.verify_keystores(found, password, pq=True)
    if full:
        print('EthStaker loads the full key from the .xmsscache')
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        result = CliRunner().invoke(cli, [
            '--language', 'english', '--ignore_connectivity', '--non_interactive', 'pq-registration',
            '--devnet_chain_setting', chain_json, '--mnemonic', mnemonic, '--bls_pubkeys', bls_pubkeys,
            '--devnet_leanxmss_leaves', str(leaves), '--pq_keystores_folder', folder,
            '--pq_registrations_folder', tmp, '--keystore_password', password])
        print(result.output)
        if result.exit_code != 0:
            print(repr(result.exception))
            return 1
        [name] = os.listdir(os.path.join(tmp, 'pq_registrations'))
        entries = json.loads(text(os.path.join(tmp, 'pq_registrations', name)))
    for entry, key in zip(entries, keys, strict=True):
        assert entry['xmss_pubkey'] == '0x' + key['pubkey'] and entry['vrf_root'] == '0x' + key['vrf_root']
        used = json.loads(text(os.path.join(folder, key['signing_protection'])))['data'][0]['used_leaf_ranges']
        assert len(used) == 1, used
        print(f"{key['path']}: EthStaker signed at leaf {used[0]['first']}, recorded in pqkeygen's file")
    return 0


if __name__ == '__main__':
    sys.exit(main())
