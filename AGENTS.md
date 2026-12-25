# Notes for agents working on pqkeygen

## Signing must return the smallest randomizer

Key building has no randomizer search: every node is fixed by the seed and its position, so thread or GPU
scheduling cannot change the output.

Code that signs is different. Today that is `register` (the EIP-8483 proof of possession):

- leanXMSS signing searches randomizers until the encoding is valid. Many randomizers are valid.
- The lean-xmss spec makes signing deterministic: the signer MUST return the smallest valid randomizer.
  The same key, leaf and message then give the same signature, and signing again reveals nothing new.
- A signer that returns another valid randomizer (for example the first hit of a multi-thread or GPU search)
  reveals other chain positions at that leaf. That is as bad as signing two different messages at one leaf.
- Verification cannot tell the two apart. Nothing outside the signer can detect the fault.
- ERC-8570 (leanXMSS leaf management, ethereum/ERCs PR 2401) lets occasional signers sign the same message again
  at a leaf derived from sha256(message) mod 2^20. That is safe only for a signer that returns the smallest
  randomizer.

Rules:

- Sign through the leanVM single-thread signer.
- If signing is ever parallelized, keep every valid hit and return the one with the smallest randomizer.
  Add a test that compares the result with the leanVM single-thread signature, byte for byte.
- Occasional signatures (proof of possession, offline exits) use leaves 0 to 2^20 - 1 only. Duty signers use
  2^20 and up (ERC-8570).
