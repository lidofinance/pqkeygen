# Security policy

pqkeygen is for Ethereum devnets and testnets, not for mainnet.

## Report a vulnerability

[Open a private security advisory](https://github.com/lidofinance/pqkeygen/security/advisories/new). There is no bug
bounty program for this repository.

> [!IMPORTANT]
> Please do not open a public issue or pull request, and do not disclose the vulnerability in any other way, before the Lido
> contributors have fixed it.

Please include:

- the crate or script and the commit you looked at, and the backend if it matters,
- what an attacker needs (the output directory, the checkpoint key, access to the GPU, nothing),
- what they get: a seed or mnemonic, a forged signature, a key that does not match its mnemonic,
- steps or a test that shows it.

Never send a real mnemonic, password or key file.

## What happens next

1. The Lido contributors look at your report. They may ask you for more information.
2. If they confirm it, they work on a fix.
3. After the fix is merged, they publish a security advisory. It names you if you want to be credited.

## Scope

These matter most:

- seed derivation (ERC-8517) and the keystore's encryption (ERC-8519),
- a wrong key that passes the checks: a wrong tree node, authentication path or root,
- forged checkpoints,
- secrets left in memory, in files or on a GPU after a key is done,
- signing: a leaf used twice, or any randomizer other than the smallest valid one ([AGENTS.md](AGENTS.md)),
- the offline ISO: a way to get a network, swap, or an unsigned kernel module.

Report bugs in the vendored leanVM code (`third_party/leanvm`) here too if they affect pqkeygen. Its upstream is
[leanEthereum/leanVM](https://github.com/leanEthereum/leanVM).
