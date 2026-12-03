# Native API Bridge

This crate defines the native node API boundary, request and response types, and shared service errors. It connects the node runtime to the CLI and service API without selecting a consensus engine.

The PBFT-only release profile exposes chain queries, account and balance views, transaction submission, block queries, and VM-facing API data through the shared bridge types.
