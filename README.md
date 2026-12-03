# NULS Mars Open Package

This is an English-only open-source distribution of the NULS Mars Rust workspace. It includes the node and its supporting modules, including the ledger, network stack, APIs, cross-chain support, contract system, and EVM, WASM, SVM, and Move virtual machines.

## Consensus profile

The supported node profile is **PBFT only**. Node configuration validation rejects any other consensus type, and the default built-in consensus registry selects PBFT. The source workspace retains legacy and experimental consensus crates for compatibility, but the shipped node configuration cannot activate them.

PBFT validator messages use the genesis-bound PBFT-v3 format and the `PqHigh` ML-DSA-87 signature profile. This describes the implementation profile; it is not a production audit or deployment approval.

## Run the local protocol demonstration

Requirements: Rust 1.96 or newer and Cargo.

```sh
cargo run --release
```

The demo creates four ephemeral validator keys in memory, signs `PrePrepare`, `Prepare`, and `Commit` messages, and verifies a finality certificate. It does not write private keys to disk.

## Build the full workspace

```sh
cargo build --release --workspace
```

Show the node command-line options:

```sh
cargo run --release -p nuls-node --bin nuls-node -- --help
```

A full node requires an operator-provided PBFT configuration and genesis. No production keys, private deployment configuration, or validator identity bundle is included in this package.

## Modules

- Core types, account and cryptography libraries, transactions, blocks, ledger, and storage.
- P2P networking, protocol handling, node runtime, and PBFT finality.
- Contract runtime and EVM, WASM, SVM, and Move virtual machines.
- Native APIs, service API, CLI, compute pool, cross-chain support, and chain orchestration.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/BUILD.md](docs/BUILD.md), and [docs/SECURITY.md](docs/SECURITY.md). The package is dual-licensed under MIT or Apache-2.0; see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
