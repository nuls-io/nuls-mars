
CREATE TABLE explorer.nuls_service_api_assets (
 deployment_namespace TEXT NOT NULL, chain_key TEXT NOT NULL, asset_id TEXT NOT NULL,
 kind TEXT NOT NULL, standard TEXT NOT NULL, contract TEXT, token_id TEXT,
 metadata_payload TEXT NOT NULL,
 effect_count NUMERIC(20,0) NOT NULL DEFAULT 0 CHECK(effect_count>=0),
 transfer_count NUMERIC(20,0) NOT NULL DEFAULT 0 CHECK(transfer_count>=0),
 holder_count NUMERIC(20,0) NOT NULL DEFAULT 0 CHECK(holder_count>=0),
 supply NUMERIC(78,0) NOT NULL DEFAULT 0, coverage_partial BOOLEAN NOT NULL DEFAULT TRUE,
 nft_owner TEXT, nft_mint_hash TEXT,
 PRIMARY KEY(deployment_namespace,chain_key,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key)
 REFERENCES explorer.nuls_service_api_chains(deployment_namespace,chain_key)
);
CREATE TABLE explorer.nuls_service_api_asset_effects (
 deployment_namespace TEXT NOT NULL, chain_key TEXT NOT NULL, block_hash TEXT NOT NULL,
 transaction_hash TEXT NOT NULL, effect_index NUMERIC(20,0) NOT NULL CHECK(effect_index>=0),
 asset_id TEXT NOT NULL, height NUMERIC(20,0) NOT NULL CHECK(height>=0),
 transaction_index INTEGER NOT NULL CHECK(transaction_index>=0),
 log_index NUMERIC(20,0) NOT NULL CHECK(log_index>=0),
 source TEXT NOT NULL CHECK(source IN ('Native_coin','receipt_log','verifiedfixture')),
 kind TEXT NOT NULL CHECK(kind IN ('mint','transfer','burn','native_debit','native_credit')),
 amount NUMERIC(78,0) NOT NULL CHECK(amount>=0), from_address TEXT, to_address TEXT,
 canonical BOOLEAN NOT NULL DEFAULT TRUE, applied BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key,asset_id)
 REFERENCES explorer.nuls_service_api_assets(deployment_namespace,chain_key,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key,block_hash,transaction_hash)
 REFERENCES explorer.nuls_service_api_transaction_inclusions
 (deployment_namespace,chain_key,block_hash,transaction_hash)
);
CREATE TABLE explorer.nuls_service_api_asset_balances (
 deployment_namespace TEXT NOT NULL, chain_key TEXT NOT NULL, asset_id TEXT NOT NULL,
 address TEXT NOT NULL, amount NUMERIC(78,0) NOT NULL, incomplete BOOLEAN NOT NULL,
 deficit NUMERIC(78,0) GENERATED ALWAYS AS (GREATEST(-amount,0)) STORED,
 PRIMARY KEY(deployment_namespace,chain_key,asset_id,address),
 FOREIGN KEY(deployment_namespace,chain_key,asset_id)
 REFERENCES explorer.nuls_service_api_assets(deployment_namespace,chain_key,asset_id)
);
CREATE TABLE explorer.nuls_service_api_asset_reconciliations (
 deployment_namespace TEXT NOT NULL, chain_key TEXT NOT NULL, block_hash TEXT NOT NULL,
 transaction_hash TEXT NOT NULL, effect_index NUMERIC(20,0) NOT NULL, asset_id TEXT NOT NULL,
 undo_payload TEXT NOT NULL, reason TEXT,
 PRIMARY KEY(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id)
 REFERENCES explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id)
);
CREATE INDEX nuls_service_api_assets_kind ON explorer.nuls_service_api_assets
 (deployment_namespace,chain_key,kind,asset_id);
CREATE INDEX nuls_service_api_asset_effects_order ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,asset_id,height,transaction_index,effect_index,block_hash,transaction_hash);
CREATE INDEX nuls_service_api_asset_effects_block ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,block_hash,height,transaction_index,effect_index,asset_id,transaction_hash);
CREATE INDEX nuls_service_api_asset_effects_from ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,from_address,height,transaction_index,effect_index,asset_id,block_hash,transaction_hash)
 WHERE canonical;
CREATE INDEX nuls_service_api_asset_effects_to ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,to_address,height,transaction_index,effect_index,asset_id,block_hash,transaction_hash)
 WHERE canonical;
CREATE INDEX nuls_service_api_asset_balances_account ON explorer.nuls_service_api_asset_balances
 (deployment_namespace,chain_key,address,asset_id);
CREATE INDEX nuls_service_api_asset_effects_vm_order ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,height,transaction_index,effect_index,asset_id,block_hash,transaction_hash)
 WHERE canonical AND source<>'Native_coin';
CREATE INDEX nuls_service_api_asset_balances_holders ON explorer.nuls_service_api_asset_balances
 (deployment_namespace,chain_key,asset_id,address) WHERE amount>0;
