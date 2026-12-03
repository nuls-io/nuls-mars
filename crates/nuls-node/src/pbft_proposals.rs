//! Bounded, durable proposal availability before PBFT voting. This application
//! rule is committed by PBFT_APPLICATION_RULES_MARKER and requires a fresh
//! genesis or an explicitly versioned migration from the older blind-vote rule.
use super::*;
use nuls_transaction::TxType;

const BODY_CF: &str = "node_pbft_pending_body_v1";
const MESSAGE_CF: &str = "node_pbft_pending_message_v1";
const RULES_KEY: &[u8] = b"pbft_application_rules";
const MAX_BODIES: usize = 8;
const MAX_MESSAGES: usize = 4096;
const MAX_PENDING_BYTES: usize = 32 * 1024 * 1024;

fn invalid(message: impl ToString) -> NetworkError {
    NetworkError::InvalidCommand(message.to_string())
}

pub(super) fn validate_pbft_system_transactions(block: &Block) -> NetworkResult<()> {
    if block.header.height > 0
        && block
            .transactions
            .iter()
            .any(|tx| tx.tx_type == TxType::CoinBase)
    {
        return Err(invalid("PBFT non-genesis blocks cannot issue CoinBase"));
    }
    for transaction in &block.transactions {
        validate_transaction_consensus_kind(transaction, ConsensusProfileKind::Pbft)
            .map_err(invalid)?;
    }
    Ok(())
}

impl NodeChainStore {
    pub(super) fn ensure_pbft_application_rules(&self) -> NodeResult<()> {
        let marker = nuls_consensus::PBFT_APPLICATION_RULES_MARKER;
        match self.engine.get(NODE_CHAIN_META_CF, RULES_KEY)
            .map_err(|err| NodeError::Storage(err.to_string()))? {
            Some(value) if value == marker => Ok(()),
            Some(_) => Err(NodeError::Storage("incompatible PBFT application rules; explicit migration/new genesis required".to_owned())),
            None if self.load_tip()?.is_some() => Err(NodeError::Storage(
                "existing PBFT history has no validated-proposal rules commitment; explicit migration/new genesis required".to_owned(),
            )),
            None => self.engine.put(NODE_CHAIN_META_CF, RULES_KEY, marker)
                .map_err(|err| NodeError::Storage(err.to_string())),
        }
    }
}

impl NodeBlockMessageHandler {
    pub(super) fn fetch_available_pbft_body(
        &self,
        source: Option<PeerId>,
        hash: NulsHash,
    ) -> NetworkResult<Option<Vec<u8>>> {
        #[cfg(test)]
        if let Some(fetch) = self
            .test_pbft_body_fetch
            .lock()
            .map_err(|_| invalid("PBFT fetch test lock poisoned"))?
            .clone()
        {
            return fetch(hash);
        }
        self.block_relay.request_block_from_peer(source, hash)
    }

    fn pending_body(&self, hash: NulsHash) -> NetworkResult<Option<Block>> {
        let bytes = self
            .chain_store
            .engine
            .get(BODY_CF, hash.as_bytes())
            .map_err(invalid)?;
        bytes
            .map(|bytes| {
                if bytes.len() > nuls_network::MAX_PAYLOAD_SIZE {
                    return Err(invalid("oversized durable PBFT body"));
                }
                let block = Block::from_bytes(&bytes).map_err(invalid)?;
                if block.hash() != hash {
                    return Err(invalid("durable PBFT body hash mismatch"));
                }
                Ok(block)
            })
            .transpose()
    }

    pub(super) fn pbft_body_bytes(&self, hash: NulsHash) -> NetworkResult<Option<Vec<u8>>> {
        let durable = self.pending_body(hash)?;
        let body = durable.or_else(|| self.pbft_available_bodies.lock().ok()?.get(&hash).cloned());
        Ok(body.map(|block| block.to_bytes()))
    }

    pub(super) fn defer_pbft_message(&self, message: PbftProtocolMessage) -> NetworkResult<()> {
        let active = self
            .engine
            .lock()
            .map_err(|_| invalid("PBFT engine lock poisoned"))?
            .pbft_protocol_context(message.height)
            .map_err(invalid)?
            .1;
        let mut pending = self
            .pbft_deferred_messages
            .lock()
            .map_err(|_| invalid("PBFT deferred lock poisoned"))?;
        pending.retain(|(height, view, _, _), _| *height == message.height && *view >= active);
        if message.view > active {
            if pending.values().any(|prior| {
                prior.sender_index == message.sender_index
                    && prior.phase == message.phase
                    && prior.view > message.view
            }) {
                return Ok(());
            }
            pending.retain(|_, prior| {
                prior.sender_index != message.sender_index
                    || prior.phase != message.phase
                    || prior.view <= active
                    || prior.view == message.view
            });
        }
        let slot = (
            message.height,
            message.view,
            message.phase,
            message.sender_index,
        );
        if let Some(existing) = pending.get(&slot) {
            if existing.signing_preimage() == message.signing_preimage() {
                return Ok(());
            }
            return Err(invalid("conflicting deferred PBFT sender slot"));
        }
        let bytes = pending
            .values()
            .map(|msg| msg.to_bytes().len())
            .sum::<usize>();
        if pending.len() >= MAX_MESSAGES
            || bytes.saturating_add(message.to_bytes().len()) > MAX_PENDING_BYTES
        {
            return Err(invalid("PBFT deferred message bound reached"));
        }
        pending.insert(slot, message);
        Ok(())
    }

    pub(super) fn receive_available_pbft_body(&self, block: &Block) -> NetworkResult<()> {
        self.validate_available_witnesses(block)?;
        let state = self
            .chain_state
            .lock()
            .map_err(|_| invalid("chain state lock poisoned"))?;
        if block.header.height != state.best_height.saturating_add(1)
            || block.header.parent_hash != state.best_hash
        {
            return Err(invalid("PBFT body no longer extends current tip"));
        }
        let mut bodies = self
            .pbft_available_bodies
            .lock()
            .map_err(|_| invalid("PBFT availability lock poisoned"))?;
        bodies.retain(|_, value| {
            value.header.parent_hash == state.best_hash
                && value.header.height == block.header.height
        });
        if !bodies.contains_key(&block.hash()) && bodies.len() >= MAX_BODIES {
            let pending = self
                .pbft_deferred_messages
                .lock()
                .map_err(|_| invalid("PBFT deferred lock poisoned"))?;
            let pinned = pending
                .values()
                .filter(|message| message.phase == PbftPhase::PrePrepare)
                .map(|message| message.block_hash)
                .collect::<HashSet<_>>();
            let victim = bodies
                .keys()
                .find(|hash| !pinned.contains(hash))
                .copied()
                .ok_or_else(|| invalid("PBFT availability cache pinned"))?;
            bodies.remove(&victim);
        }
        bodies.entry(block.hash()).or_insert_with(|| block.clone());
        Ok(())
    }

    pub(super) fn activate_pbft_deferred(&self, height: u64, view: u64) -> NetworkResult<()> {
        let hashes = self
            .pbft_deferred_messages
            .lock()
            .map_err(|_| invalid("PBFT deferred lock poisoned"))?
            .values()
            .filter(|message| {
                message.height == height
                    && message.view == view
                    && message.phase == PbftPhase::PrePrepare
            })
            .map(|message| message.block_hash)
            .collect::<Vec<_>>();
        for hash in hashes {
            if self.pbft_body_bytes(hash)?.is_none() {
                if let Some(bytes) = self.fetch_available_pbft_body(None, hash)? {
                    self.receive_block_from(None, &bytes)?;
                }
            } else {
                self.replay_pbft_body_messages(hash)?;
            }
        }
        Ok(())
    }

    fn trim_pending(&self, next_height: u64) -> NetworkResult<()> {
        let mut batch = WriteBatch::new();
        let active_view = self
            .engine
            .lock()
            .map_err(|_| invalid("PBFT engine lock poisoned"))?
            .pbft_protocol_context(next_height)
            .ok()
            .map(|context| context.1)
            .unwrap_or(0);
        let mut latest_future = HashMap::new();
        for (_, value) in self.chain_store.engine.iterator(MESSAGE_CF, b"") {
            let message = PbftProtocolMessage::decode(&value).map_err(invalid)?;
            if message.height == next_height && message.view > active_view {
                let latest = latest_future
                    .entry((message.sender_index, message.phase))
                    .or_insert(0u64);
                *latest = (*latest).max(message.view);
            }
        }
        for cf in [BODY_CF, MESSAGE_CF] {
            for (key, value) in self.chain_store.engine.iterator(cf, b"") {
                let height = if cf == BODY_CF {
                    Block::from_bytes(&value).map_err(invalid)?.header.height
                } else {
                    let message = PbftProtocolMessage::decode(&value).map_err(invalid)?;
                    if message.view < active_view
                        || (message.view > active_view
                            && latest_future
                                .get(&(message.sender_index, message.phase))
                                .is_some_and(|latest| message.view < *latest))
                    {
                        batch.delete(cf, key.clone());
                    }
                    message.height
                };
                if height != next_height {
                    batch.delete(cf, key);
                }
            }
        }
        self.chain_store.engine.write_batch(batch).map_err(invalid)
    }

    fn put_pending(
        &self,
        cf: &str,
        key: Vec<u8>,
        value: Vec<u8>,
        count_limit: usize,
    ) -> NetworkResult<()> {
        let mut count = 0usize;
        let mut size = value.len();
        for (existing_key, existing_value) in self.chain_store.engine.iterator(cf, b"") {
            if existing_key == key {
                return Ok(());
            }
            count += 1;
            size = size
                .checked_add(existing_value.len())
                .ok_or_else(|| invalid("PBFT pending byte overflow"))?;
        }
        if count >= count_limit || size > MAX_PENDING_BYTES {
            return Err(invalid("PBFT pending proposal/evidence capacity reached"));
        }
        self.chain_store
            .engine
            .put(cf, &key, &value)
            .map_err(invalid)
    }

    /// All context, transaction, execution and origin-header checks happen
    /// before a hash becomes eligible for a local Prepare or Commit.
    fn validate_body(&self, block: &Block, voting_view: u64) -> NetworkResult<()> {
        let state = self
            .chain_state
            .lock()
            .map_err(|_| invalid("chain state lock poisoned"))?;
        if block.header.height != state.best_height.saturating_add(1)
            || block.header.parent_hash != state.best_hash
        {
            return Err(invalid("PBFT proposal does not extend the canonical tip"));
        }
        let engine = self
            .engine
            .lock()
            .map_err(|_| invalid("PBFT engine lock poisoned"))?
            .clone();
        engine
            .pbft_at(block.header.height)
            .map_err(invalid)?
            .verify_proposal_header(&block.header, voting_view)
            .map_err(invalid)?;
        block.validate_merkle_root().map_err(invalid)?;
        validate_pbft_system_transactions(block)?;
        // A signed candidate is available before voting, including on debug
        // PBFT networks. Do not turn production.enabled into a blind-vote bypass.
        engine
            .verify_block_proposer(&self.block_signing_context, &block.header)
            .map_err(invalid)?;
        if self.protocol_enabled {
            self.protocol
                .validate_block_extension(block.header.height, &block.header.extension)
                .map_err(invalid)?;
        }
        if self
            .pbft_validated_bodies
            .lock()
            .map_err(|_| invalid("PBFT validation cache lock poisoned"))?
            .get(&block.hash())
            == Some(&(block.header.parent_hash, NulsHash::digest(block.to_bytes())))
        {
            return Ok(());
        }
        let vm_mask = self
            .protocol
            .profile_at_height(block.header.height)
            .map_err(invalid)?
            .vm_mask;
        for transaction in &block.transactions {
            validate_supported_transaction_for_node_v1_with_privacy_and_vm_mask(
                transaction,
                self.production_enabled,
                self.testnet_enable_privacy_transactions,
                vm_mask,
            )
            .map_err(invalid)?;
            if !transaction.is_system_generated() {
                transaction
                    .verify_authorization_with_registry_and_privacy_policy(
                        &self.crypto_registry,
                        &node_privacy_proof_policy_for_config(
                            self.production_enabled,
                            self.testnet_enable_privacy_transactions,
                        ),
                    )
                    .map_err(invalid)?;
            }
        }
        let fees = self
            .chain_store
            .evm_block_fee_context(block.header.parent_hash, &block.transactions)
            .map_err(invalid)?;
        validate_evm_block_fee_extension(block, fees.base_fee_per_gas).map_err(invalid)?;
        let preview = self
            .chain_store
            .prepare_block_state_indexed_with_finality(
                block.header.parent_hash,
                block.header.height,
                block.header.time,
                &block.transactions,
                &self.crypto_registry,
                state.best_height,
            )
            .map_err(|error| invalid(error.into_node_error()))?;
        validate_evm_block_gas_used(block, preview.evm_gas_used).map_err(invalid)?;
        if preview.state_root != block.header.state_root {
            return Err(invalid("PBFT proposal execution state root mismatch"));
        }
        let mut verified = self
            .pbft_validated_bodies
            .lock()
            .map_err(|_| invalid("PBFT validation cache lock poisoned"))?;
        verified.retain(|_, (parent, _)| *parent == block.header.parent_hash);
        if verified.len() >= MAX_BODIES {
            verified.clear();
        }
        verified.insert(
            block.hash(),
            (block.header.parent_hash, NulsHash::digest(block.to_bytes())),
        );
        Ok(())
    }

    fn validate_available_witnesses(&self, block: &Block) -> NetworkResult<()> {
        if block.to_bytes().len() > nuls_network::MAX_PAYLOAD_SIZE {
            return Err(invalid("PBFT proposal body exceeds payload limit"));
        }
        // Availability caching is deliberately cheaper than executing an
        // unauthenticated peer's candidate. Full state/VM validation occurs
        // only after an authorized PrePrepare and again before local voting.
        block.validate_merkle_root().map_err(invalid)?;
        validate_pbft_system_transactions(block)?;
        {
            let engine = self
                .engine
                .lock()
                .map_err(|_| invalid("PBFT engine lock poisoned"))?;
            engine
                .pbft_at(block.header.height)
                .map_err(invalid)?
                .verify_proposal_header(&block.header, u64::MAX)
                .map_err(invalid)?;
            engine
                .verify_block_proposer(&self.block_signing_context, &block.header)
                .map_err(invalid)?;
        }
        let vm_mask = self
            .protocol
            .profile_at_height(block.header.height)
            .map_err(invalid)?
            .vm_mask;
        for transaction in &block.transactions {
            validate_supported_transaction_for_node_v1_with_privacy_and_vm_mask(
                transaction,
                self.production_enabled,
                self.testnet_enable_privacy_transactions,
                vm_mask,
            )
            .map_err(invalid)?;
            if !transaction.is_system_generated() {
                transaction
                    .verify_authorization_with_registry_and_privacy_policy(
                        &self.crypto_registry,
                        &node_privacy_proof_policy_for_config(
                            self.production_enabled,
                            self.testnet_enable_privacy_transactions,
                        ),
                    )
                    .map_err(invalid)?;
            }
        }
        Ok(())
    }

    pub(super) fn cache_pbft_body(&self, block: &Block) -> NetworkResult<()> {
        self.validate_available_witnesses(block)?;
        self.validate_body(block, u64::MAX)?;
        let state = self
            .chain_state
            .lock()
            .map_err(|_| invalid("chain state lock poisoned"))?;
        if block.header.height != state.best_height.saturating_add(1)
            || block.header.parent_hash != state.best_hash
        {
            return Err(invalid("PBFT proposal tip changed during validation"));
        }
        let _pending = self
            .pbft_pending_lock
            .lock()
            .map_err(|_| invalid("PBFT pending lock poisoned"))?;
        self.trim_pending(block.header.height)?;
        if self.pending_body(block.hash())?.is_none()
            && self.chain_store.engine.iterator(BODY_CF, b"").count() >= MAX_BODIES
        {
            let active_view = self
                .engine
                .lock()
                .map_err(|_| invalid("PBFT engine lock poisoned"))?
                .pbft_protocol_context(block.header.height)
                .map_err(invalid)?
                .1;
            let mut pinned = HashSet::new();
            for (_, bytes) in self.chain_store.engine.iterator(MESSAGE_CF, b"") {
                let message = PbftProtocolMessage::decode(&bytes).map_err(invalid)?;
                if message.phase == PbftPhase::PrePrepare && message.view >= active_view {
                    pinned.insert(message.block_hash);
                }
                if let Some(proof) = message.prepared_certificate() {
                    pinned.insert(proof.block_hash);
                }
                for vote in message.new_view_change_proof() {
                    if let Some(proof) = vote.prepared_certificate() {
                        pinned.insert(proof.block_hash);
                    }
                }
            }
            let victim = self
                .chain_store
                .engine
                .iterator(BODY_CF, b"")
                .find(|(_, bytes)| {
                    Block::from_bytes(bytes).is_ok_and(|body| !pinned.contains(&body.hash()))
                })
                .map(|(key, _)| key)
                .ok_or_else(|| invalid("PBFT proposal cache contains only pinned values"))?;
            self.chain_store
                .engine
                .delete(BODY_CF, &victim)
                .map_err(invalid)?;
        }
        self.put_pending(
            BODY_CF,
            block.hash().as_bytes().to_vec(),
            block.to_bytes(),
            MAX_BODIES,
        )
    }

    pub(super) fn require_pbft_body(
        &self,
        height: u64,
        view: u64,
        hash: NulsHash,
    ) -> NetworkResult<()> {
        let bytes = self
            .pbft_body_bytes(hash)?
            .ok_or_else(|| invalid("PBFT vote requires an available verified proposal body"))?;
        let block = Block::from_bytes(&bytes).map_err(invalid)?;
        if block.header.height != height {
            return Err(invalid("PBFT proposal body height mismatch"));
        }
        self.validate_body(&block, view)?;
        self.cache_pbft_body(&block)
    }

    pub(super) fn persist_pbft_message(&self, message: &PbftProtocolMessage) -> NetworkResult<()> {
        let state = self
            .chain_state
            .lock()
            .map_err(|_| invalid("chain state lock poisoned"))?;
        if message.height != state.best_height.saturating_add(1) {
            return Err(invalid("PBFT message tip changed before durable recording"));
        }
        let _pending = self
            .pbft_pending_lock
            .lock()
            .map_err(|_| invalid("PBFT pending lock poisoned"))?;
        self.trim_pending(message.height)?;
        for (_, bytes) in self.chain_store.engine.iterator(MESSAGE_CF, b"") {
            let existing = PbftProtocolMessage::decode(&bytes).map_err(invalid)?;
            if (
                existing.height,
                existing.view,
                existing.phase,
                existing.sender_index,
            ) == (
                message.height,
                message.view,
                message.phase,
                message.sender_index,
            ) {
                if existing.signing_preimage() == message.signing_preimage() {
                    return Ok(());
                }
                return Err(invalid(
                    "conflicting durable PBFT message in the same sender slot",
                ));
            }
        }
        let bytes = message.to_bytes();
        self.put_pending(
            MESSAGE_CF,
            NulsHash::digest(&bytes).as_bytes().to_vec(),
            bytes,
            MAX_MESSAGES,
        )
    }

    pub(super) fn replay_pbft_body_messages(&self, hash: NulsHash) -> NetworkResult<()> {
        let height = self
            .chain_state
            .lock()
            .map_err(|_| invalid("chain state lock poisoned"))?
            .best_height
            .saturating_add(1);
        let active_view = self
            .engine
            .lock()
            .map_err(|_| invalid("PBFT engine lock poisoned"))?
            .pbft_protocol_context(height)
            .map_err(invalid)?
            .1;
        let mut messages = Vec::new();
        for (_, bytes) in self.chain_store.engine.iterator(MESSAGE_CF, b"") {
            let message = PbftProtocolMessage::decode(&bytes).map_err(invalid)?;
            if message.height == height
                && message.view >= active_view
                && message.block_hash == hash
                && matches!(
                    message.phase,
                    PbftPhase::PrePrepare | PbftPhase::Prepare | PbftPhase::Commit
                )
            {
                messages.push((message, true));
            }
        }
        {
            let mut deferred = self
                .pbft_deferred_messages
                .lock()
                .map_err(|_| invalid("PBFT deferred lock poisoned"))?;
            let slots = deferred
                .iter()
                .filter(|(_, message)| message.block_hash == hash)
                .map(|(slot, _)| *slot)
                .collect::<Vec<_>>();
            for slot in slots {
                if let Some(message) = deferred.remove(&slot) {
                    if message.height == height && message.view >= active_view {
                        messages.push((message, false));
                    }
                }
            }
        }
        messages.sort_by_key(|(message, _)| {
            (
                message.view,
                match message.phase {
                    PbftPhase::PrePrepare => 0,
                    PbftPhase::Prepare => 1,
                    _ => 2,
                },
            )
        });
        for (message, durable) in messages {
            if let Err(error) = self.process_pbft_protocol_message(None, message, true) {
                if durable {
                    return Err(error);
                }
                // Unvalidated peer traffic is never a startup dependency.
                log::warn!(target: "nuls-node", "discard invalid deferred PBFT proposal vote: {error}");
            }
        }
        Ok(())
    }

    pub(super) fn restore_pbft_pending(&self) -> NetworkResult<()> {
        let height = self
            .chain_state
            .lock()
            .map_err(|_| invalid("chain state lock poisoned"))?
            .best_height
            .saturating_add(1);
        {
            let _pending = self
                .pbft_pending_lock
                .lock()
                .map_err(|_| invalid("PBFT pending lock poisoned"))?;
            self.trim_pending(height)?;
        }
        let bodies = self
            .chain_store
            .engine
            .iterator(BODY_CF, b"")
            .map(|(_, bytes)| bytes)
            .collect::<Vec<_>>();
        let mut controls = self
            .chain_store
            .engine
            .iterator(MESSAGE_CF, b"")
            .map(|(_, bytes)| PbftProtocolMessage::decode(&bytes).map_err(invalid))
            .collect::<NetworkResult<Vec<_>>>()?;
        controls
            .retain(|message| matches!(message.phase, PbftPhase::ViewChange | PbftPhase::NewView));
        controls.sort_by_key(|message| (message.view, message.phase == PbftPhase::NewView));
        for message in controls {
            self.process_pbft_protocol_message(None, message, true)?;
        }
        for bytes in bodies {
            self.receive_block_from(None, &bytes)?;
        }
        Ok(())
    }

    pub(super) fn locked_pbft_body(&self, height: u64) -> NetworkResult<Option<Block>> {
        let hash = {
            let engine = self
                .engine
                .lock()
                .map_err(|_| invalid("PBFT engine lock poisoned"))?;
            let pbft = engine.pbft_at(height).map_err(invalid)?;
            pbft.new_view_safe_value(height, pbft.current_view())
                .filter(|hash| *hash != NulsHash::default())
        };
        let Some(hash) = hash else {
            return Ok(None);
        };
        if self.pbft_body_bytes(hash)?.is_none() {
            match self.fetch_available_pbft_body(None, hash) {
                Ok(Some(bytes)) => {
                    if let Err(error) = self.receive_block_from(None, &bytes) {
                        log::warn!(target: "nuls-node", "waiting for a valid locked PBFT body: {error}");
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    log::warn!(target: "nuls-node", "locked PBFT body fetch deferred: {error}")
                }
            }
        }
        if self.pbft_body_bytes(hash)?.is_none() {
            return Ok(None);
        }
        let view = self
            .engine
            .lock()
            .map_err(|_| invalid("PBFT engine lock poisoned"))?
            .pbft_protocol_context(height)
            .map_err(invalid)?
            .1;
        self.require_pbft_body(height, view, hash)?;
        self.pending_body(hash)
    }
}
