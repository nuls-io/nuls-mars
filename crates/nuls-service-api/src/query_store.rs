//! Immutable PostgreSQL migrations for the normalized query store.
//!
//! This is deliberately distinct from `state_store`: snapshots only help
//! crash recovery, while this schema is for a later canonical repository and
//! public read path. Production reads use the incremental PostgreSQL repository.

use postgres::Client;
use sha2::{Digest, Sha256};

const MIGRATION_LOCK_NAMESPACE: i32 = 60_493;
const MIGRATION_LOCK_KEY: &str = "nuls-service-api-query-store-migrations";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryStoreMigration {
    pub id: &'static str,
    pub name: &'static str,
    pub sql: &'static str,
}

impl QueryStoreMigration {
    pub fn checksum(self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.sql.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

/// Ordered, Rust-owned migrations. Once applied to any database, entries are
/// immutable; changes require a new migration id.
pub const fn migration_plan() -> [QueryStoreMigration; 4] {
    [
        QueryStoreMigration {
            id: "001",
            name: "canonical_block_query_store",
            sql: CANONICAL_QUERY_STORE_SQL,
        },
        QueryStoreMigration {
            id: "002",
            name: "incremental_queries",
            sql: include_str!("../sql/002_incremental_queries.sql"),
        },
        QueryStoreMigration {
            id: "003",
            name: "asset_effects_and_balances",
            sql: include_str!("../sql/003_asset_effects.sql"),
        },
        QueryStoreMigration {
            id: "004",
            name: "bounded_vm_receipt_backlog",
            sql: include_str!("../sql/004_vm_receipt_backlog.sql"),
        },
    ]
}

/// Explicit migration entrypoint. The caller must use a dedicated migration
/// credential. Runtime startup never invokes this function.
pub fn migrate_query_store(database_url: &str) -> Result<(), String> {
    let mut client = crate::state_store::private_local_client(database_url)?;
    apply_migrations(&mut client)
}

fn apply_migrations(client: &mut Client) -> Result<(), String> {
    client
        .batch_execute("SET statement_timeout = '5000'; SET lock_timeout = '1000';")
        .map_err(|_| "PostgreSQL query-store session could not be configured".to_owned())?;
    client
        .query_one(
            "SELECT pg_advisory_lock(hashtext($1), $2)",
            &[&MIGRATION_LOCK_KEY, &MIGRATION_LOCK_NAMESPACE],
        )
        .map_err(|_| "PostgreSQL query-store migration lock could not be acquired".to_owned())?;

    let outcome = (|| -> Result<(), String> {
        client
            .batch_execute(
                "CREATE SCHEMA IF NOT EXISTS explorer;\
                 CREATE TABLE IF NOT EXISTS explorer.nuls_service_api_schema_migrations (\
                   id TEXT PRIMARY KEY,\
                   name TEXT NOT NULL,\
                   checksum TEXT NOT NULL,\
                   applied_at TIMESTAMPTZ NOT NULL DEFAULT now()\
                 );",
            )
            .map_err(|_| {
                "PostgreSQL query-store migration metadata could not be created".to_owned()
            })?;
        for migration in migration_plan() {
            let existing = client
                .query_opt(
                    "SELECT checksum FROM explorer.nuls_service_api_schema_migrations WHERE id = $1",
                    &[&migration.id],
                )
                .map_err(|_| {
                    "PostgreSQL query-store migration history could not be read".to_owned()
                })?;
            let checksum = migration.checksum();
            if let Some(existing) = existing {
                let applied_checksum: String = existing.get("checksum");
                if applied_checksum != checksum {
                    return Err(
                        "PostgreSQL query-store migration checksum does not match".to_owned()
                    );
                }
                continue;
            }

            client
                .batch_execute("BEGIN")
                .map_err(|_| "PostgreSQL query-store migration could not begin".to_owned())?;
            let migration_result = (|| -> Result<(), String> {
                client
                    .batch_execute(migration.sql)
                    .map_err(|_| "PostgreSQL query-store migration failed".to_owned())?;
                client
                    .execute(
                        "INSERT INTO explorer.nuls_service_api_schema_migrations (id, name, checksum) VALUES ($1, $2, $3)",
                        &[&migration.id, &migration.name, &checksum],
                    )
                    .map_err(|_| {
                        "PostgreSQL query-store migration history could not be written".to_owned()
                    })?;
                client
                    .batch_execute("COMMIT")
                    .map_err(|_| "PostgreSQL query-store migration could not commit".to_owned())?;
                Ok(())
            })();
            if migration_result.is_err() {
                let _ = client.batch_execute("ROLLBACK");
            }
            migration_result?;
        }
        Ok(())
    })();

    let _ = client.query_one(
        "SELECT pg_advisory_unlock(hashtext($1), $2)",
        &[&MIGRATION_LOCK_KEY, &MIGRATION_LOCK_NAMESPACE],
    );
    outcome
}

const CANONICAL_QUERY_STORE_SQL: &str = r#"
CREATE TABLE explorer.nuls_service_api_chains (
  deployment_namespace TEXT NOT NULL CHECK (octet_length(deployment_namespace) BETWEEN 1 AND 96),
  chain_key TEXT NOT NULL,
  manifest_fingerprint TEXT NOT NULL,
  adapter_id TEXT NOT NULL,
  expected_chain_id INTEGER NOT NULL CHECK (expected_chain_id BETWEEN 0 AND 65535),
  finality_policy JSONB NOT NULL,
  capabilities JSONB NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'paused')),
  registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_namespace, chain_key),
  UNIQUE (deployment_namespace, expected_chain_id)
);

CREATE TABLE explorer.nuls_service_api_chain_sync_state (
  deployment_namespace TEXT NOT NULL,
  chain_key TEXT NOT NULL,
  canonical_head_height NUMERIC(20, 0),
  canonical_head_hash TEXT,
  source_tip_height NUMERIC(20, 0),
  source_tip_hash TEXT,
  safe_height NUMERIC(20, 0),
  finalized_height NUMERIC(20, 0),
  earliest_indexed_height NUMERIC(20, 0),
  publication_state TEXT NOT NULL CHECK (publication_state IN ('recovering', 'ready', 'halted')),
  publication_generation BIGINT NOT NULL DEFAULT 0 CHECK (publication_generation >= 0),
  reconciled_at TIMESTAMPTZ,
  writer_epoch BIGINT NOT NULL DEFAULT 0 CHECK (writer_epoch >= 0),
  writer_heartbeat_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_namespace, chain_key),
  CHECK ((canonical_head_height IS NULL) = (canonical_head_hash IS NULL)),
  CHECK ((source_tip_height IS NULL) = (source_tip_hash IS NULL)),
  FOREIGN KEY (deployment_namespace, chain_key)
    REFERENCES explorer.nuls_service_api_chains(deployment_namespace, chain_key)
);

CREATE TABLE explorer.nuls_service_api_ingest_leases (
  deployment_namespace TEXT NOT NULL,
  chain_key TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  fencing_epoch BIGINT NOT NULL CHECK (fencing_epoch > 0),
  heartbeat_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (deployment_namespace, chain_key),
  FOREIGN KEY (deployment_namespace, chain_key)
    REFERENCES explorer.nuls_service_api_chains(deployment_namespace, chain_key)
);

CREATE TABLE explorer.nuls_service_api_blocks (
  deployment_namespace TEXT NOT NULL,
  chain_key TEXT NOT NULL,
  hash TEXT NOT NULL,
  height NUMERIC(20, 0) NOT NULL CHECK (height >= 0),
  parent_hash TEXT NOT NULL,
  state_root TEXT NOT NULL,
  merkle_root TEXT NOT NULL,
  block_time NUMERIC(20, 0) NOT NULL CHECK (block_time >= 0),
  transaction_count INTEGER NOT NULL CHECK (transaction_count >= 0),
  canonical BOOLEAN NOT NULL DEFAULT TRUE,
  finality TEXT NOT NULL CHECK (finality IN ('observed', 'safe', 'finalized')),
  body_available BOOLEAN NOT NULL DEFAULT FALSE,
  source_api_version TEXT NOT NULL,
  source_observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  indexed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_namespace, chain_key, hash),
  FOREIGN KEY (deployment_namespace, chain_key)
    REFERENCES explorer.nuls_service_api_chains(deployment_namespace, chain_key)
);
CREATE UNIQUE INDEX nuls_service_api_blocks_one_canonical_height
  ON explorer.nuls_service_api_blocks(deployment_namespace, chain_key, height)
  WHERE canonical;
CREATE INDEX nuls_service_api_blocks_canonical_desc
  ON explorer.nuls_service_api_blocks(deployment_namespace, chain_key, height DESC, hash DESC)
  WHERE canonical;

CREATE TABLE explorer.nuls_service_api_transactions (
  deployment_namespace TEXT NOT NULL,
  chain_key TEXT NOT NULL,
  hash TEXT NOT NULL,
  transaction_type INTEGER NOT NULL CHECK (transaction_type >= 0),
  transaction_time NUMERIC(20, 0) NOT NULL CHECK (transaction_time >= 0),
  size_bytes NUMERIC(20, 0) NOT NULL CHECK (size_bytes >= 0),
  source_api_version TEXT NOT NULL,
  source_observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_namespace, chain_key, hash),
  FOREIGN KEY (deployment_namespace, chain_key)
    REFERENCES explorer.nuls_service_api_chains(deployment_namespace, chain_key)
);

CREATE TABLE explorer.nuls_service_api_transaction_inclusions (
  deployment_namespace TEXT NOT NULL,
  chain_key TEXT NOT NULL,
  block_hash TEXT NOT NULL,
  transaction_hash TEXT NOT NULL,
  transaction_index INTEGER NOT NULL CHECK (transaction_index >= 0),
  canonical BOOLEAN NOT NULL DEFAULT TRUE,
  availability TEXT NOT NULL CHECK (availability IN ('available', 'pruned')),
  PRIMARY KEY (deployment_namespace, chain_key, block_hash, transaction_hash),
  FOREIGN KEY (deployment_namespace, chain_key, block_hash)
    REFERENCES explorer.nuls_service_api_blocks(deployment_namespace, chain_key, hash),
  FOREIGN KEY (deployment_namespace, chain_key, transaction_hash)
    REFERENCES explorer.nuls_service_api_transactions(deployment_namespace, chain_key, hash)
);
CREATE UNIQUE INDEX nuls_service_api_inclusions_one_canonical_transaction
  ON explorer.nuls_service_api_transaction_inclusions(deployment_namespace, chain_key, transaction_hash)
  WHERE canonical;
CREATE INDEX nuls_service_api_inclusions_canonical_desc
  ON explorer.nuls_service_api_transaction_inclusions(deployment_namespace, chain_key, block_hash, transaction_index)
  WHERE canonical;

CREATE TABLE explorer.nuls_service_api_receipts (
  deployment_namespace TEXT NOT NULL,
  chain_key TEXT NOT NULL,
  block_hash TEXT NOT NULL,
  transaction_hash TEXT NOT NULL,
  success BOOLEAN NOT NULL,
  gas_used NUMERIC(20, 0) NOT NULL CHECK (gas_used >= 0),
  effective_gas_price TEXT NOT NULL,
  contract_address TEXT,
  log_count INTEGER NOT NULL CHECK (log_count >= 0),
  availability TEXT NOT NULL CHECK (availability IN ('available', 'pruned')),
  source_api_version TEXT NOT NULL,
  indexed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_namespace, chain_key, block_hash, transaction_hash),
  FOREIGN KEY (deployment_namespace, chain_key, block_hash, transaction_hash)
    REFERENCES explorer.nuls_service_api_transaction_inclusions(
      deployment_namespace, chain_key, block_hash, transaction_hash
    )
);

CREATE TABLE explorer.nuls_service_api_receipt_logs (
  deployment_namespace TEXT NOT NULL,
  chain_key TEXT NOT NULL,
  block_hash TEXT NOT NULL,
  transaction_hash TEXT NOT NULL,
  log_index NUMERIC(20, 0) NOT NULL CHECK (log_index >= 0),
  address TEXT NOT NULL,
  topics TEXT[] NOT NULL,
  data_hex TEXT NOT NULL,
  PRIMARY KEY (deployment_namespace, chain_key, block_hash, transaction_hash, log_index),
  FOREIGN KEY (deployment_namespace, chain_key, block_hash, transaction_hash)
    REFERENCES explorer.nuls_service_api_receipts(
      deployment_namespace, chain_key, block_hash, transaction_hash
    )
);

CREATE TABLE explorer.nuls_service_api_reorg_events (
  event_id BIGSERIAL PRIMARY KEY,
  deployment_namespace TEXT NOT NULL,
  chain_key TEXT NOT NULL,
  common_ancestor_height NUMERIC(20, 0) NOT NULL CHECK (common_ancestor_height >= 0),
  old_tip_hash TEXT NOT NULL,
  new_tip_hash TEXT NOT NULL,
  depth INTEGER NOT NULL CHECK (depth > 0),
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (deployment_namespace, chain_key)
    REFERENCES explorer.nuls_service_api_chains(deployment_namespace, chain_key)
);
CREATE INDEX nuls_service_api_reorg_events_recent
  ON explorer.nuls_service_api_reorg_events(deployment_namespace, chain_key, occurred_at DESC);
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_plan_is_immutable_and_models_fork_safe_multitenant_rows() {
        let migration = migration_plan()[0];
        assert_eq!(migration.id, "001");
        assert_eq!(migration.name, "canonical_block_query_store");
        assert_eq!(migration.checksum().len(), 64);
        for table in [
            "nuls_service_api_chains",
            "nuls_service_api_chain_sync_state",
            "nuls_service_api_ingest_leases",
            "nuls_service_api_blocks",
            "nuls_service_api_transactions",
            "nuls_service_api_transaction_inclusions",
            "nuls_service_api_receipts",
            "nuls_service_api_receipt_logs",
            "nuls_service_api_reorg_events",
        ] {
            assert!(migration.sql.contains(table), "missing {table}");
        }
        assert!(migration.sql.contains("deployment_namespace"));
        assert!(migration.sql.contains("publication_generation"));
        assert!(migration.sql.contains("WHERE canonical"));
        assert!(migration
            .sql
            .contains("UNIQUE (deployment_namespace, expected_chain_id)"));
        assert!(!migration.sql.contains("account_snapshots"));
        assert!(!migration.sql.contains("source JSONB"));
    }
}
