# NULS Mars Service API

This crate provides the read-only service API, chain indexing, snapshot inspection and import, and PostgreSQL-backed query support. It consumes node and bridge data; it does not participate in consensus.

## Main components

- HTTP service and public response types.
- Incremental block and transaction indexing.
- PostgreSQL query storage and schema migrations.
- Snapshot validation, inspection, and import helpers.

Database credentials and deployment-specific connection settings must be supplied outside the source tree.
