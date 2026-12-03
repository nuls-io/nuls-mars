ALTER TABLE explorer.nuls_service_api_blocks ADD COLUMN block_payload TEXT;
ALTER TABLE explorer.nuls_service_api_blocks ADD CONSTRAINT nuls_service_api_blocks_payload_bound CHECK (octet_length(block_payload) <= 16777216);
ALTER TABLE explorer.nuls_service_api_blocks ADD CONSTRAINT nuls_service_api_blocks_hash_height UNIQUE (deployment_namespace,chain_key,hash,height);
ALTER TABLE explorer.nuls_service_api_transaction_inclusions
 ADD COLUMN block_height NUMERIC(20,0),
 ADD COLUMN transaction_payload TEXT,
 ADD COLUMN contract_address TEXT,
 ADD COLUMN vm_type TEXT,
 ADD COLUMN creator_address TEXT,
 ADD COLUMN transaction_type INTEGER,
 ADD COLUMN transaction_time NUMERIC(20,0);
ALTER TABLE explorer.nuls_service_api_transaction_inclusions
 ADD CONSTRAINT nuls_service_api_inclusions_payload_bound CHECK (octet_length(transaction_payload) <= 16777216),
 ADD CONSTRAINT nuls_service_api_inclusions_height_fk FOREIGN KEY(deployment_namespace,chain_key,block_hash,block_height)
 REFERENCES explorer.nuls_service_api_blocks(deployment_namespace,chain_key,hash,height),
 ADD CONSTRAINT nuls_service_api_inclusions_position UNIQUE(deployment_namespace,chain_key,block_hash,transaction_index);
ALTER TABLE explorer.nuls_service_api_receipts ADD COLUMN receipt_payload TEXT;
ALTER TABLE explorer.nuls_service_api_receipts ADD CONSTRAINT nuls_service_api_receipts_payload_bound CHECK (octet_length(receipt_payload) <= 16777216);
ALTER TABLE explorer.nuls_service_api_chain_sync_state
 ADD COLUMN canonical_block_count NUMERIC(20,0) NOT NULL DEFAULT 0 CHECK(canonical_block_count>=0),
 ADD COLUMN canonical_transaction_count NUMERIC(20,0) NOT NULL DEFAULT 0 CHECK(canonical_transaction_count>=0),
 ADD COLUMN branch_generation BIGINT NOT NULL DEFAULT 0 CHECK(branch_generation>=0);
CREATE INDEX nuls_service_api_transactions_history ON explorer.nuls_service_api_transaction_inclusions
 (deployment_namespace,chain_key,block_height DESC,transaction_hash DESC) WHERE canonical;
CREATE INDEX nuls_service_api_transactions_contract ON explorer.nuls_service_api_transaction_inclusions
 (deployment_namespace,chain_key,contract_address,block_height DESC,transaction_hash DESC) WHERE canonical;
CREATE INDEX nuls_service_api_blocks_safe ON explorer.nuls_service_api_blocks
 (deployment_namespace,chain_key,height DESC) WHERE canonical AND finality IN ('safe','finalized');
CREATE INDEX nuls_service_api_blocks_finalized ON explorer.nuls_service_api_blocks
 (deployment_namespace,chain_key,height DESC) WHERE canonical AND finality='finalized';
CREATE TABLE explorer.nuls_service_api_address_activity (
 deployment_namespace TEXT NOT NULL,chain_key TEXT NOT NULL,block_hash TEXT NOT NULL,
 transaction_hash TEXT NOT NULL,address TEXT NOT NULL,block_height NUMERIC(20,0) NOT NULL,
 PRIMARY KEY(deployment_namespace,chain_key,block_hash,transaction_hash,address),
 FOREIGN KEY(deployment_namespace,chain_key,block_hash,transaction_hash)
 REFERENCES explorer.nuls_service_api_transaction_inclusions(deployment_namespace,chain_key,block_hash,transaction_hash)
);
CREATE INDEX nuls_service_api_address_activity_page ON explorer.nuls_service_api_address_activity
 (deployment_namespace,chain_key,address,block_height DESC,transaction_hash DESC);
CREATE TABLE explorer.nuls_service_api_accounts (
 deployment_namespace TEXT NOT NULL,chain_key TEXT NOT NULL,address TEXT NOT NULL,
 account_payload TEXT NOT NULL CHECK(octet_length(account_payload)<=1048576),
 observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(deployment_namespace,chain_key,address),
 FOREIGN KEY(deployment_namespace,chain_key) REFERENCES explorer.nuls_service_api_chains(deployment_namespace,chain_key)
);
CREATE TABLE explorer.nuls_service_api_contract_code (
 deployment_namespace TEXT NOT NULL,chain_key TEXT NOT NULL,address TEXT NOT NULL,
 code_payload TEXT NOT NULL CHECK(octet_length(code_payload)<=16777216),
 observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(deployment_namespace,chain_key,address),
 FOREIGN KEY(deployment_namespace,chain_key) REFERENCES explorer.nuls_service_api_chains(deployment_namespace,chain_key)
);
CREATE TABLE explorer.nuls_service_api_contract_storage (
 deployment_namespace TEXT NOT NULL,chain_key TEXT NOT NULL,address TEXT NOT NULL,slot TEXT NOT NULL,
 storage_payload TEXT NOT NULL CHECK(octet_length(storage_payload)<=1048576),
 observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(deployment_namespace,chain_key,address,slot),
 FOREIGN KEY(deployment_namespace,chain_key) REFERENCES explorer.nuls_service_api_chains(deployment_namespace,chain_key)
);
CREATE TABLE explorer.nuls_service_api_asset_implementations (
 deployment_namespace TEXT NOT NULL,chain_key TEXT NOT NULL,asset_id TEXT NOT NULL,
 canonical_address TEXT NOT NULL,execution_address TEXT NOT NULL,vm_type TEXT NOT NULL,
 implementation_id TEXT NOT NULL,code_sha256 TEXT NOT NULL CHECK(length(code_sha256)=64),
 first_height NUMERIC(20,0) NOT NULL,last_height NUMERIC(20,0),
 historical_code_verified BOOLEAN NOT NULL DEFAULT FALSE,
 capabilities_payload TEXT NOT NULL CHECK(octet_length(capabilities_payload)<=16384),
 observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(deployment_namespace,chain_key,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key) REFERENCES explorer.nuls_service_api_chains(deployment_namespace,chain_key)
);
CREATE TABLE explorer.nuls_service_api_asset_verifications (
 deployment_namespace TEXT NOT NULL,chain_key TEXT NOT NULL,asset_id TEXT NOT NULL,
 block_height NUMERIC(20,0) NOT NULL,block_hash TEXT NOT NULL,
 verification_payload TEXT NOT NULL CHECK(octet_length(verification_payload)<=1048576),
 observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(deployment_namespace,chain_key,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key) REFERENCES explorer.nuls_service_api_chains(deployment_namespace,chain_key)
);
