# Security Scope

This package contains a blockchain node and supporting execution modules. The checked-in PBFT protocol and the local demo are not a substitute for an independent security audit or release review.

The demo generates ephemeral keys at runtime and does not persist them. A full node requires operator-provided validator keys, authenticated peer configuration, durable anti-equivocation state, and a reviewed genesis. Keep private keys and credentials outside the source tree, command line, logs, and public configuration files.

The node release profile rejects non-PBFT consensus configuration. Production deployment still requires reviewed chain parameters, key custody, interoperability evidence, recovery procedures, and release approval.

External PostgreSQL integration tests that require database credentials are excluded from this distribution. Use a separate disposable test database and locally supplied credentials if you maintain an internal integration-test suite.
