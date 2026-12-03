//! Canonical protocol constants shared by all NULS-Mars crates.

/// V3 addresses commit to a full SHA3-512 public-key digest.  The final four
/// bytes are a domain-separated SHA3-512 checksum; they are not a security
/// boundary, but make transcription errors substantially less likely than
/// the former one-byte XOR check.
pub const ADDRESS_PAYLOAD_LENGTH: usize = 68;
pub const ADDRESS_CHECKSUM_LENGTH: usize = 4;
pub const ADDRESS_LENGTH: usize = ADDRESS_PAYLOAD_LENGTH + ADDRESS_CHECKSUM_LENGTH;

/// Domain-separated transaction authorization preimage for the quantum-safe
/// v3 chain.  It intentionally cannot be confused with v1/v2 signatures.
pub const TX_SIGNING_DOMAIN: &[u8] = b"NULS-TX-SIGN-V3-SHA3-512";

pub const MAX_REMARK_LEN: usize = 1024;
pub const MAX_TX_DATA_LEN: usize = 64 * 1024;
pub const MAX_COIN_INPUTS: usize = 2048;
pub const MAX_COIN_OUTPUTS: usize = 4096;
pub const MAX_COIN_DATA_LEN: usize = 512 * 1024;
pub const MAX_ACCESS_LIST_ITEMS: usize = 4096;
pub const MAX_ACCESS_LIST_PAYLOAD_LEN: usize = 512 * 1024;
pub const MAX_STATE_SLOT_LEN: usize = 1024;
pub const MAX_SPONSOR_PAYLOAD_LEN: usize = 32 * 1024;
pub const MAX_PAYMASTER_DATA_LEN: usize = 16 * 1024;
pub const MAX_TRANSACTION_SIGNATURES: usize = 64;
pub const MAX_SHIELDED_INPUTS: usize = 16;
pub const MAX_SHIELDED_OUTPUTS: usize = 16;
pub const MAX_ENCRYPTED_NOTE_LEN: usize = 4096;
pub const MAX_PRIVACY_PROOF_LEN: usize = 16 * 1024;

pub mod tx_type {
    pub const COIN_BASE: u16 = 1;
    pub const TRANSFER: u16 = 2;
    pub const REGISTER_AGENT: u16 = 4;
    pub const DELEGATE: u16 = 5;
    pub const CANCEL_DELEGATE: u16 = 6;
    pub const YELLOW_CARD_PENALTY: u16 = 7;
    pub const RED_CARD_PENALTY: u16 = 8;
    pub const STOP_AGENT: u16 = 9;
    pub const CROSS_CHAIN: u16 = 10;
    pub const REGISTER_CHAIN_AND_ASSET: u16 = 11;
    pub const DESTROY_CHAIN_AND_ASSET: u16 = 12;
    pub const ADD_ASSET_TO_CHAIN: u16 = 13;
    pub const REMOVE_ASSET_FROM_CHAIN: u16 = 14;
    pub const CREATE_CONTRACT: u16 = 15;
    pub const CALL_CONTRACT: u16 = 16;
    pub const DELETE_CONTRACT: u16 = 17;
    pub const CONTRACT_TRANSFER: u16 = 18;
    pub const CONTRACT_RETURN_GAS: u16 = 19;
    pub const CONTRACT_CREATE_AGENT: u16 = 20;
    pub const CONTRACT_DELEGATE: u16 = 21;
    pub const CONTRACT_CANCEL_DELEGATE: u16 = 22;
    pub const CONTRACT_STOP_AGENT: u16 = 23;
    pub const VERIFIER_CHANGE: u16 = 24;
    pub const VERIFIER_INIT: u16 = 25;
    pub const CONTRACT_TOKEN_CROSS_TRANSFER: u16 = 26;
    pub const LEDGER_ASSET_REG_TRANSFER: u16 = 27;
    pub const APPEND_AGENT_DEPOSIT: u16 = 28;
    pub const REDUCE_AGENT_DEPOSIT: u16 = 29;
    pub const REGISTER_PAYMASTER: u16 = 30;
    pub const DEPOSIT_PAYMASTER_FUND: u16 = 31;
    pub const WITHDRAW_PAYMASTER_FUND: u16 = 32;

    pub const REGISTER_AI_MINER: u16 = 100;
    pub const STOP_AI_MINER: u16 = 101;
    pub const SUBMIT_COMPUTE_PROOF: u16 = 104;
    pub const EPOCH_TRANSITION: u16 = 105;
    pub const SLASH_MINER: u16 = 109;

    pub const PBFT_SUBMIT_PROPOSAL: u16 = 120;
    pub const PBFT_CAST_VOTE: u16 = 121;
    pub const PBFT_EXECUTE_PROPOSAL: u16 = 122;
    pub const PBFT_NODE_JOIN: u16 = 123;
    pub const PBFT_NODE_EXIT: u16 = 124;
    pub const PBFT_NODE_SUSPEND: u16 = 125;
    pub const PBFT_NODE_RESUME: u16 = 126;
    pub const PBFT_VIEW_CHANGE: u16 = 127;
    pub const PBFT_EMERGENCY_STOP: u16 = 128;
    pub const PBFT_PARAM_CHANGE: u16 = 129;
    pub const PBFT_CHECKPOINT: u16 = 130;

    pub const SHIELD_TRANSFER: u16 = 140;
    pub const SHIELDED_TRANSFER: u16 = 141;
    pub const UNSHIELD_TRANSFER: u16 = 142;
    pub const SHIELDED_MULTI_ASSET: u16 = 143;

    pub const REGISTER_MODEL: u16 = 200;
    pub const UNREGISTER_MODEL: u16 = 201;
    pub const STAKE_FOR_ENERGY: u16 = 202;
    pub const UNSTAKE_ENERGY: u16 = 203;
    pub const BURN_FOR_ENERGY: u16 = 204;
    pub const CLAIM_ENERGY: u16 = 205;
    pub const ENERGY_CONSUMPTION: u16 = 206;
    pub const DELEGATE_ENERGY: u16 = 207;
    pub const PLACE_RENTAL_ORDER: u16 = 208;
    pub const CANCEL_RENTAL_ORDER: u16 = 209;
    pub const MATCH_RENTAL_ORDER: u16 = 210;
    pub const SETTLE_ENERGY_RENTAL: u16 = 211;
    pub const SERVICE_EPOCH_TRANSITION: u16 = 212;
    /// Funded rental v3 only: signed recovery of a matured ordinary delegation.
    pub const RECLAIM_ENERGY_DELEGATION: u16 = 215;
    /// Deprecated and deliberately unroutable. Reserved to avoid reusing a
    /// published numeric identifier after AI service penalties were removed.
    pub const INFERENCE_SERVICE_PENALTY: u16 = 213;
    /// Deprecated and deliberately unroutable. Reserved to avoid reusing a
    /// published numeric identifier after AI service penalties were removed.
    pub const SERVICE_RESTORATION: u16 = 214;
}
/// Fixed block gas ceiling for the versioned native EVM execution profile.
pub const EVM_BLOCK_GAS_LIMIT: u64 = 16_000_000;
/// Maximum reversible ledger/consensus history retained by this profile.
pub const MAX_REORG_HORIZON_BLOCKS: u64 = 4_096;
pub const MAX_AIPOW_EPOCH_SCORE_ROWS: usize = 4_096;
