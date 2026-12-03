# Build and Run

## Requirements

- Rust 1.96.0, selected by `rust-toolchain.toml`.
- Cargo and a C toolchain for native dependencies.
- Network access on the first build to fetch crates that are not cached locally.

## Build all workspace modules

```sh
cargo build --release --workspace
```

## Run the PBFT protocol demonstration

```sh
cargo run --release
```

The demonstration uses random ephemeral signing keys and prints only finality status.

## Run the full node

```sh
cargo run --release -p nuls-node --bin nuls-node -- --help
cargo run --release -p nuls-node --bin nuls-node -- --config /path/to/pbft-node.toml
```

Provide a reviewed PBFT genesis and configuration at the local path. Keep validator secret material in the configured signer or a protected key-custody system; never add it to this repository.
