//! Explicit application-rule identities for independent AIPOW and PoC chains.
//! PBFT keeps its proposal-availability marker with its durable proposal store.
use super::*;

pub(super) const AIPOW_RULES_KEY: &[u8] = b"aipow_application_rules";
pub(super) const POC_RULES_KEY: &[u8] = b"poc_application_rules";

impl NodeChainStore {
    pub(super) fn ensure_independent_consensus_rules(
        &self,
        kind: &ConsensusType,
    ) -> NodeResult<()> {
        let (key, marker) = match kind {
            ConsensusType::Aipow => (
                AIPOW_RULES_KEY,
                nuls_consensus::AIPOW_APPLICATION_RULES_MARKER,
            ),
            ConsensusType::Poc => (POC_RULES_KEY, nuls_consensus::POC_APPLICATION_RULES_MARKER),
            _ => return Ok(()),
        };
        match self.engine.get(NODE_CHAIN_META_CF, key).map_err(|error| NodeError::Storage(error.to_string()))? {
            Some(value) if value == marker => Ok(()),
            Some(_) => Err(NodeError::Storage(format!("incompatible {kind} application rules; explicit migration/new genesis required"))),
            None if self.load_tip()?.is_some() => Err(NodeError::Storage(format!(
                "existing {kind} history has no current application-rules identity; explicit migration/new genesis required"
            ))),
            None => self.engine.put(NODE_CHAIN_META_CF, key, marker)
                .map_err(|error| NodeError::Storage(error.to_string())),
        }
    }
}
