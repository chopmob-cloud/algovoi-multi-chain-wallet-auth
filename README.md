# algovoi-multi-chain-wallet-auth

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

Multi-chain wallet authentication primitives, extracted from the AlgoVoi
production gateway in support of
[A2A #1737](https://github.com/a2aproject/A2A/discussions/1737).

A SIWE-inspired challenge-response pattern that lets a customer prove ownership
of a self-custody wallet without an email and password. The challenge message
states explicitly that signing proves ownership only and does not authorise any
payment or recurring charge; the private key never leaves the wallet.

## Supported chains (v1)

- EVM (Base): EIP-191 `personal_sign` over a UTF-8 message
- Algorand / VOI: Ed25519 over the message
- Solana: Ed25519 over the message

Stellar, Hedera, and Tempo are deliberately deferred for v1.

## Usage

Single-module package (`wallet_auth.py`): build a challenge for a wallet
address, then verify the returned signature against that challenge.

## License

Apache 2.0. See [LICENSE](./LICENSE).

## Related

<!-- related:begin -->
Part of the AlgoVoi **identity** category — [browse the identity category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Aidentity).

- [`use-wallet-algovoi`](https://github.com/chopmob-cloud/use-wallet-algovoi): the wallet adapter for @txnlab/use-wallet v5
- `AlgoVoi`: the Manifest V3 Web3 wallet extension, with x402, MPP, AP2 and A2A support built in
- [`algovoi-platform`](https://github.com/chopmob-cloud/algovoi-platform): the payment rails and verifiable compliance estate
- [`algovoi-delegation-ref`](https://github.com/chopmob-cloud/algovoi-delegation-ref): Open, content-addressed delegation references for AlgoVoi Keystone
- [`algovoi-jcs-conformance-vectors`](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors): Conformance vector sets for JCS RFC 8785 canonicalisation across x402, AP2, A2A, MPP receipt anchor sets
- [`algovoi-journey-ref`](https://github.com/chopmob-cloud/algovoi-journey-ref): Open, content-addressed journey references for AlgoVoi Keystone
- [`algovoi-key-credential-binding`](https://github.com/chopmob-cloud/algovoi-key-credential-binding): RFC 9421 key-to-credential binding: reference verifier and conformance vectors (Python + TypeScript)
- [`algovoi-keystone-alias`](https://github.com/chopmob-cloud/algovoi-keystone-alias): Keystone L2 alias layering over the RFC 8785 JCS substrate: resolve @aliases to concrete refs, then canonicalize

_Private repos, not publicly linkable: `AlgoVoi`._
<!-- related:end -->
