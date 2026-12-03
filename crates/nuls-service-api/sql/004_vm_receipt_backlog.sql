-- Existing checksummed migrations are immutable. Keep historical VM receipt
-- repair off the canonical-tip hot path, with a small indexed candidate set.
CREATE INDEX nuls_service_api_vm_receipt_backlog
 ON explorer.nuls_service_api_transaction_inclusions
 (deployment_namespace,chain_key,block_height,transaction_index,transaction_hash)
 INCLUDE (block_hash)
 WHERE canonical AND vm_type IS NOT NULL;
