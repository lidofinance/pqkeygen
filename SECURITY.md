# Security policy

pqkeygen is not audited. It is for Ethereum devnets and testnets, not for mainnet.

## Report a vulnerability

The Lido contributors appreciate your efforts to disclose your findings responsibly and will make every effort to acknowledge your contributions.

To report a vulnerability, [open a private security advisory](https://github.com/lidofinance/pqkeygen/security/advisories/new). There is no bug bounty program for this repository.

> [!IMPORTANT]
> Please DO NOT file a public issue or pull request on GitHub or disclose the vulnerability publicly in any way before it has been addressed by the Lido contributors.

Please include:

- the crate or script and the commit you looked at, and the backend if it matters,
- what an attacker needs (the output directory, the checkpoint key, access to the GPU, nothing),
- what they get: a seed or mnemonic, a forged signature, a key that does not match its mnemonic,
- steps or a test that shows it.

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

## Process

1. Submit your report through the channel above.
2. The Lido contributors will evaluate your report and may request additional information or clarification.
3. Once validated, the team will work on a fix.
4. After the fix is merged, a security advisory will be published, and your contribution will be acknowledged (if you wish to be credited).
