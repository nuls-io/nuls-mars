# NULS Mars

NULS is an open protocol foundation for customizable blockchain networks. NULS Mars is its Rust reference implementation: a modular workspace for exploring how networks define consensus, execution, security, governance, and evolution. Its current frontiers include zero-knowledge privacy, proof-of-compute, post-quantum cryptography, and multi-VM execution. [Visit NULS](https://nuls.io/).

## Explore the protocol

- [Full NULS Mars protocol reference](https://nuls.io/protocol) — the published specification set and reading path.
- [Protocol overview and architecture](https://nuls.io/docs) — design principles, system architecture, frontier modules, ChainBox, and the workspace module map.
- [NULS ChainBox](https://nuls.io/docs) — learn how network creators compose and validate chain choices.
- [NULS Mars test explorer](https://test-explorer.nuls.io) — inspect the public test network.

The NULS Mars website introduces the project’s protocol direction and research frontiers. The documents distinguish design intent, implementation, testnet status, and production admission; the presence of code alone is not a production-readiness claim.

## This code package

This Rust workspace includes the node, ledger, storage, P2P networking, APIs, cross-chain components, contract system, and EVM, WASM, SVM, and Move virtual machines.

The supported node profile in this package is **PBFT only**. Node configuration validation rejects non-PBFT consensus types. Legacy and experimental consensus source remains in the wider workspace for compatibility, but it cannot be activated through the shipped node configuration.

PBFT validator messages use the genesis-bound PBFT-v3 format and the `PqHigh` ML-DSA-87 signature profile. This describes the implementation; it is not a security audit or deployment approval.

## Build and run

Requirements: Rust 1.96 or newer and Cargo.

Build all workspace modules:

```sh
cargo build --release --workspace
```

Run the local four-validator PBFT protocol demonstration:

```sh
cargo run --release
```

Show the node command-line options:

```sh
cargo run --release -p nuls-node --bin nuls-node -- --help
```

A full node requires an operator-provided PBFT genesis and configuration. No production validator keys or deployment credentials are included.

## Follow NULS

Join the community, follow project updates, and help shape the protocol:

- [X / Twitter](https://twitter.com/nuls)
- [Discord](https://discord.gg/aRCwbj47WN)
- [Telegram](https://t.me/Nulsio)
- [Medium](https://nuls.medium.com)
- [Community forum](https://forum.nuls.io)
- [GitHub organization](https://github.com/nuls-io)

The package is dual-licensed under MIT or Apache-2.0; see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
