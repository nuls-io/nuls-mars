//! Bounded read-only views of the independently replayed PoC engine.
use super::*;
use nuls_api_bridge::{PageRequest, PocAgentPage, PocDelegationPage, PocRoundView};

fn with_engine<T>(
    service: &NodeService,
    operation: impl FnOnce(&PocEngine) -> NativeResult<T>,
) -> NativeResult<T> {
    let guard = service
        .block_message_handler
        .engine
        .lock()
        .map_err(|_| NativeServiceError::internal("PoC engine lock poisoned"))?;
    let engine = match &*guard {
        NodeConsensusEngine::Poc(engine) => engine.as_ref(),
        NodeConsensusEngine::ProtocolProfiles(profiles) => match profiles
            .active_engine()
            .map_err(|error| NativeServiceError::internal(error.to_string()))?
        {
            NodeProfileEngine::Poc(engine) => engine.as_ref(),
            _ => {
                return Err(NativeServiceError::unavailable(
                    "this chain does not use PoC",
                ))
            }
        },
        _ => {
            return Err(NativeServiceError::unavailable(
                "this chain does not use PoC",
            ))
        }
    };
    operation(engine)
}

fn cursor_after(page: &PageRequest, height: u64) -> NativeResult<Option<String>> {
    page.validate_poc()?;
    let Some(cursor) = &page.cursor else {
        return Ok(None);
    };
    let (anchor, key) = cursor
        .split_once(':')
        .ok_or_else(|| NativeServiceError::invalid_params("invalid PoC cursor"))?;
    if anchor.parse::<u64>().ok() != Some(height) {
        return Err(NativeServiceError::unavailable(
            "PoC state changed; restart pagination",
        ));
    }
    let hash = native_hash(key, "PoC cursor")?;
    if hex_lower(hash.as_bytes()) != key {
        return Err(NativeServiceError::invalid_params(
            "PoC cursor must be canonical lowercase hex",
        ));
    }
    Ok(Some(key.to_owned()))
}

pub(super) fn agents(service: &NodeService, page: PageRequest) -> NativeResult<PocAgentPage> {
    with_engine(service, |engine| {
        let height = engine
            .get_consensus_status()
            .map_err(|e| NativeServiceError::internal(e.to_string()))?
            .last_confirmed_height;
        let after = cursor_after(&page, height)?;
        let mut items = engine
            .agents()
            .into_iter()
            .map(|agent| nuls_api_bridge::PocAgentView {
                agent_hash: hex_lower(agent.agent_hash.as_bytes()),
                owner: hex_lower(agent.owner.as_bytes()),
                packing_address: hex_lower(agent.packing_address.as_bytes()),
                reward_address: hex_lower(agent.reward_address.as_bytes()),
                deposit: agent.deposit.to_string(),
                commission_bps: agent.commission_bps,
                total_delegation: agent.total_delegation.to_string(),
                status: agent.status.as_str().to_owned(),
                credit_ppm: agent.credit_ppm,
                yellow_count: agent.yellow_count,
                register_height: agent.register_height,
                stop_height: agent.stop_height,
            })
            .filter(|agent| after.as_ref().is_none_or(|after| agent.agent_hash > *after))
            .collect::<Vec<_>>();
        items.sort_by(|a, b| a.agent_hash.cmp(&b.agent_hash));
        let more = items.len() > page.limit as usize;
        items.truncate(page.limit as usize);
        let next_cursor = more.then(|| format!("{height}:{}", items.last().unwrap().agent_hash));
        Ok(PocAgentPage {
            height,
            items,
            next_cursor,
        })
    })
}

pub(super) fn delegations(
    service: &NodeService,
    agent_hash: Option<&str>,
    page: PageRequest,
) -> NativeResult<PocDelegationPage> {
    let filter = agent_hash
        .map(|hash| native_hash(hash, "agent hash"))
        .transpose()?;
    with_engine(service, |engine| {
        let height = engine
            .get_consensus_status()
            .map_err(|e| NativeServiceError::internal(e.to_string()))?
            .last_confirmed_height;
        let after = cursor_after(&page, height)?;
        let mut items = engine
            .delegations()
            .into_iter()
            .filter(|entry| filter.is_none_or(|hash| entry.agent_hash == hash))
            .map(|entry| nuls_api_bridge::PocDelegationView {
                delegation_hash: hex_lower(entry.delegation_hash.as_bytes()),
                agent_hash: hex_lower(entry.agent_hash.as_bytes()),
                owner: hex_lower(entry.owner.as_bytes()),
                amount: entry.amount.to_string(),
                register_height: entry.register_height,
                unlock_height: entry.unlock_height,
            })
            .filter(|entry| {
                after
                    .as_ref()
                    .is_none_or(|after| entry.delegation_hash > *after)
            })
            .collect::<Vec<_>>();
        items.sort_by(|a, b| a.delegation_hash.cmp(&b.delegation_hash));
        let more = items.len() > page.limit as usize;
        items.truncate(page.limit as usize);
        let next_cursor =
            more.then(|| format!("{height}:{}", items.last().unwrap().delegation_hash));
        Ok(PocDelegationPage {
            height,
            items,
            next_cursor,
        })
    })
}

pub(super) fn round(service: &NodeService) -> NativeResult<PocRoundView> {
    with_engine(service, |engine| {
        let height = engine
            .get_consensus_status()
            .map_err(|e| NativeServiceError::internal(e.to_string()))?
            .last_confirmed_height;
        let Some(round) = engine.round_snapshot() else {
            return Err(NativeServiceError::unavailable(
                "PoC has not opened a round",
            ));
        };
        Ok(PocRoundView {
            height,
            round_index: round.round_index,
            start_time: round.start_time,
            end_time: round.end_time,
            degraded: round.degraded,
            members: round
                .members
                .into_iter()
                .map(|member| nuls_api_bridge::PocRoundMemberView {
                    agent_hash: member.agent_hash.map(|hash| hex_lower(hash.as_bytes())),
                    packing_address: hex_lower(member.packing_address.as_bytes()),
                    reward_address: hex_lower(member.reward_address.as_bytes()),
                    credit_ppm: member.credit_ppm,
                    weight: member.weight.to_string(),
                    packing_index: member.packing_index,
                    pack_start_time: member.pack_start_time,
                    pack_end_time: member.pack_end_time,
                    genesis: member.genesis,
                    disabled: member.disabled,
                })
                .collect(),
        })
    })
}

pub(super) fn page_param(value: Option<&JsonValue>) -> NativeResult<PageRequest> {
    let page: PageRequest = match value {
        None | Some(JsonValue::Null) => PageRequest::default(),
        Some(value) => serde_json::from_value(value.clone()).map_err(|error| {
            NativeServiceError::invalid_params(format!("invalid PoC page: {error}"))
        })?,
    };
    page.validate_poc()?;
    Ok(page)
}

pub(super) fn submit_evidence(service: &NodeService, evidence_hex: &str) -> NativeResult<NulsHash> {
    if service.chain_store.consensus_kind != ConsensusProfileKind::Poc {
        return Err(NativeServiceError::unavailable(
            "fork evidence requires a PoC chain",
        ));
    }
    if evidence_hex.len() > nuls_transaction::poc::MAX_POC_EVIDENCE_BYTES * 2 {
        return Err(NativeServiceError::invalid_params(
            "PoC fork evidence exceeds 64 KiB",
        ));
    }
    let bytes = decode_hex(evidence_hex).map_err(NativeServiceError::invalid_params)?;
    service
        .block_message_handler
        .queue_poc_fork_proof(&bytes)
        .map_err(native_error)
}
