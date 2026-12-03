# Architecture

## Runtime modules

The workspace contains the Rust node, account and transaction types, cryptography, block and ledger processing, durable storage, authenticated P2P networking, APIs, cross-chain components, contract execution, and the EVM, WASM, SVM, and Move virtual machines.

The node connects these modules through the chain store, execution pipeline, protocol profiles, service registry, and network message handlers. The VM crates are isolated behind the contract and VM-core interfaces.

## Consensus restriction

The supported node configuration accepts PBFT only. The default built-in registry selects PBFT, and `NodeConfig::validate` rejects other consensus identifiers before node startup. Protocol upgrades must retain the PBFT consensus kind.

PBFT messages bind the chain ID, genesis commitment, validator-set ID, height, view, phase, block hash, and signer. The protocol log validates unique validator signatures, prepared certificates, view-change proofs, and commit quorums before emitting a finality certificate. For a committee of size `n`, the quorum is `n - floor((n - 1) / 3)`.

## Virtual machines

The package includes the EVM, WASM, SVM, and Move execution crates. `nuls-contract` and `nuls-vm-core` provide the common execution boundary and state-access interfaces. Protocol configuration controls VM activation; the VM packages do not select or replace the PBFT consensus engine.

## Local demonstration boundary

The root `cargo run --release` target exercises PBFT message signing, quorum progression, and certificate verification with ephemeral keys. It does not start a P2P network or execute block bodies. The full node binary is built separately and requires an explicit genesis and PBFT configuration.
