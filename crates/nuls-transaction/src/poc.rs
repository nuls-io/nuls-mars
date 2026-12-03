//! Versioned native Proof-of-Credit transaction data.
use super::*;

pub const POC_TX_DATA_VERSION: u8 = 1;
pub const MAX_POC_EVIDENCE_BYTES: usize = 64 * 1024;
pub const MAX_POC_PENDING_BOND_UNLOCKS: usize = 1024;
pub const MAX_POC_UNRELEASED_DELEGATIONS_PER_AGENT: usize = 4096;
pub const MAX_POC_TOTAL_PENDING_BOND_UNLOCKS: usize = 65_536;
pub const MAX_POC_ACTIVE_DELEGATIONS_PER_AGENT: usize = nuls_core::protocol::MAX_COIN_OUTPUTS - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PocTxDataV1 {
    RegisterAgent {
        packing_address: Address,
        reward_address: Address,
        deposit: Amount,
        commission_bps: u16,
    },
    Delegate {
        agent_hash: NulsHash,
        amount: Amount,
    },
    CancelDelegate {
        delegation_hash: NulsHash,
    },
    StopAgent {
        agent_hash: NulsHash,
    },
    AppendDeposit {
        agent_hash: NulsHash,
        amount: Amount,
    },
    ReduceDeposit {
        agent_hash: NulsHash,
        amount: Amount,
    },
    YellowCard {
        agent_hash: NulsHash,
        round_index: u64,
        slot_start: u64,
        reference_height: u64,
        evidence: Vec<u8>,
    },
    RedCard {
        agent_hash: NulsHash,
        reason: u8,
        reference_height: u64,
        deposit: Amount,
        delegation_unlock_height: u64,
        destination: Option<Address>,
        evidence: Vec<u8>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_crypto::{KeyPair, PqHighEngine};
    #[test]
    fn poc_user_payloads_sign_round_trip_and_system_cards_are_not_poolable() {
        let chain = ChainId::new(1).unwrap();
        let key = KeyPair::from_pq_high_seed([9; 32]);
        let owner = key.address(chain);
        let hash = NulsHash::digest(b"agent");
        let routes = InMemoryTxTypeRegistry::with_canonical_types().unwrap();
        for kind in [
            TxType::RegisterAgent,
            TxType::Delegate,
            TxType::CancelDelegate,
            TxType::StopAgent,
            TxType::AppendDeposit,
            TxType::ReduceDeposit,
            TxType::YellowCard,
            TxType::RedCard,
        ] {
            assert_eq!(
                routes.route(kind as u16),
                Some(TxRoute::Consensus(ModuleId::ConsensusPoc))
            );
        }
        for data in [
            PocTxDataV1::RegisterAgent {
                packing_address: owner,
                reward_address: owner,
                deposit: 100,
                commission_bps: 1000,
            },
            PocTxDataV1::Delegate {
                agent_hash: hash,
                amount: 10,
            },
            PocTxDataV1::CancelDelegate {
                delegation_hash: hash,
            },
            PocTxDataV1::StopAgent { agent_hash: hash },
            PocTxDataV1::AppendDeposit {
                agent_hash: hash,
                amount: 1,
            },
            PocTxDataV1::ReduceDeposit {
                agent_hash: hash,
                amount: 1,
            },
        ] {
            let mut tx = Transaction::poc(chain, owner, data.clone(), 0, 1).unwrap();
            tx.sign(&PqHighEngine, &key).unwrap();
            tx.verify_authorization_with_registry(&CryptoRegistry::new())
                .unwrap();
            assert_eq!(PocTxDataV1::decode_from_transaction(&tx).unwrap(), data);
            assert_eq!(Transaction::from_bytes(&tx.to_bytes()).unwrap(), tx);
            assert!(!tx.is_system_generated());
            assert_eq!(tx.fee().unwrap(), 0);
        }
        for data in [
            PocTxDataV1::YellowCard {
                agent_hash: hash,
                round_index: 1,
                slot_start: 1,
                reference_height: 1,
                evidence: Vec::new(),
            },
            PocTxDataV1::RedCard {
                agent_hash: hash,
                reason: 1,
                reference_height: 1,
                deposit: 100,
                delegation_unlock_height: 3,
                destination: None,
                evidence: Vec::new(),
            },
        ] {
            let tx = Transaction::poc_system(chain, data.clone(), 1).unwrap();
            assert!(tx.is_system_generated());
            assert_eq!(tx.poc_data().unwrap(), data);
            let mut pool = TransactionPool::new(2).unwrap();
            assert!(pool.add(tx).is_err());
        }
    }
    #[test]
    fn poc_rejects_fractional_commission_and_noncanonical_or_mismatched_payloads() {
        let chain = ChainId::new(1).unwrap();
        let key = KeyPair::from_pq_high_seed([8; 32]);
        let owner = key.address(chain);
        assert!(Transaction::poc(
            chain,
            owner,
            PocTxDataV1::RegisterAgent {
                packing_address: owner,
                reward_address: owner,
                deposit: 100,
                commission_bps: 1001
            },
            0,
            1
        )
        .is_err());
        let mut tx = Transaction::poc(
            chain,
            owner,
            PocTxDataV1::Delegate {
                agent_hash: NulsHash::digest(b"a"),
                amount: 100,
            },
            0,
            1,
        )
        .unwrap();
        tx.coin_data.to[0].amount = 101;
        assert!(tx.validate_basic().is_err());
        tx.coin_data.to[0].amount = 100;
        tx.tx_data.push(0);
        assert!(tx.validate_basic().is_err());
    }
}

pub type PocTxData = PocTxDataV1;

impl PocTxDataV1 {
    pub fn tx_type(&self) -> TxType {
        match self {
            Self::RegisterAgent { .. } => TxType::RegisterAgent,
            Self::Delegate { .. } => TxType::Delegate,
            Self::CancelDelegate { .. } => TxType::CancelDelegate,
            Self::StopAgent { .. } => TxType::StopAgent,
            Self::AppendDeposit { .. } => TxType::AppendDeposit,
            Self::ReduceDeposit { .. } => TxType::ReduceDeposit,
            Self::YellowCard { .. } => TxType::YellowCard,
            Self::RedCard { .. } => TxType::RedCard,
        }
    }

    pub fn mirror_amount(&self) -> Amount {
        match self {
            Self::RegisterAgent { deposit, .. } => *deposit,
            Self::Delegate { amount, .. }
            | Self::AppendDeposit { amount, .. }
            | Self::ReduceDeposit { amount, .. } => *amount,
            _ => 0,
        }
    }

    pub fn decode_from_transaction(tx: &Transaction) -> Result<Self> {
        let mut r = NulsReader::new(&tx.tx_data);
        if u8::decode(&mut r)? != POC_TX_DATA_VERSION {
            return Err(poc_error("unsupported PoC payload version"));
        }
        let value = match tx.tx_type {
            TxType::RegisterAgent => Self::RegisterAgent {
                packing_address: Address::decode(&mut r)?,
                reward_address: Address::decode(&mut r)?,
                deposit: Amount::decode(&mut r)?,
                commission_bps: u16::decode(&mut r)?,
            },
            TxType::Delegate => Self::Delegate {
                agent_hash: NulsHash::decode(&mut r)?,
                amount: Amount::decode(&mut r)?,
            },
            TxType::CancelDelegate => Self::CancelDelegate {
                delegation_hash: NulsHash::decode(&mut r)?,
            },
            TxType::StopAgent => Self::StopAgent {
                agent_hash: NulsHash::decode(&mut r)?,
            },
            TxType::AppendDeposit => Self::AppendDeposit {
                agent_hash: NulsHash::decode(&mut r)?,
                amount: Amount::decode(&mut r)?,
            },
            TxType::ReduceDeposit => Self::ReduceDeposit {
                agent_hash: NulsHash::decode(&mut r)?,
                amount: Amount::decode(&mut r)?,
            },
            TxType::YellowCard => Self::YellowCard {
                agent_hash: NulsHash::decode(&mut r)?,
                round_index: u64::decode(&mut r)?,
                slot_start: u64::decode(&mut r)?,
                reference_height: u64::decode(&mut r)?,
                evidence: r.read_var_bytes(MAX_POC_EVIDENCE_BYTES)?,
            },
            TxType::RedCard => Self::RedCard {
                agent_hash: NulsHash::decode(&mut r)?,
                reason: u8::decode(&mut r)?,
                reference_height: u64::decode(&mut r)?,
                deposit: Amount::decode(&mut r)?,
                delegation_unlock_height: u64::decode(&mut r)?,
                destination: match u8::decode(&mut r)? {
                    0 => None,
                    1 => Some(Address::decode(&mut r)?),
                    _ => return Err(poc_error("invalid PoC slash destination flag")),
                },
                evidence: r.read_var_bytes(MAX_POC_EVIDENCE_BYTES)?,
            },
            _ => return Err(poc_error("not a PoC transaction")),
        };
        if !r.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(value)
    }
}

impl NulsEncode for PocTxDataV1 {
    fn encode(&self, out: &mut Vec<u8>) {
        POC_TX_DATA_VERSION.encode(out);
        match self {
            Self::RegisterAgent {
                packing_address,
                reward_address,
                deposit,
                commission_bps,
            } => {
                packing_address.encode(out);
                reward_address.encode(out);
                deposit.encode(out);
                commission_bps.encode(out);
            }
            Self::Delegate { agent_hash, amount }
            | Self::AppendDeposit { agent_hash, amount }
            | Self::ReduceDeposit { agent_hash, amount } => {
                agent_hash.encode(out);
                amount.encode(out);
            }
            Self::CancelDelegate { delegation_hash } => delegation_hash.encode(out),
            Self::StopAgent { agent_hash } => agent_hash.encode(out),
            Self::YellowCard {
                agent_hash,
                round_index,
                slot_start,
                reference_height,
                evidence,
            } => {
                agent_hash.encode(out);
                round_index.encode(out);
                slot_start.encode(out);
                reference_height.encode(out);
                write_var_bytes(out, evidence);
            }
            Self::RedCard {
                agent_hash,
                reason,
                reference_height,
                deposit,
                delegation_unlock_height,
                destination,
                evidence,
            } => {
                agent_hash.encode(out);
                reason.encode(out);
                reference_height.encode(out);
                deposit.encode(out);
                delegation_unlock_height.encode(out);
                if let Some(address) = destination {
                    1u8.encode(out);
                    address.encode(out);
                } else {
                    0u8.encode(out);
                }
                write_var_bytes(out, evidence);
            }
        }
    }
}

fn poc_error(message: &str) -> TransactionError {
    TransactionError::InvalidPoc(message.to_owned())
}

impl Transaction {
    pub fn poc(
        chain_id: ChainId,
        owner: Address,
        data: PocTxDataV1,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Self> {
        if matches!(
            data,
            PocTxDataV1::YellowCard { .. } | PocTxDataV1::RedCard { .. }
        ) {
            return Err(poc_error("system PoC transaction requires system builder"));
        }
        let amount = data.mirror_amount();
        let tx = Self {
            chain_id,
            tx_type: data.tx_type(),
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: data.to_bytes(),
            coin_data: CoinData {
                from: vec![CoinFrom {
                    address: owner,
                    amount,
                }],
                to: vec![CoinTo {
                    address: owner,
                    amount,
                }],
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        tx.validate_basic()?;
        Ok(tx)
    }

    pub fn poc_user(
        chain_id: ChainId,
        owner: Address,
        data: PocTxDataV1,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Self> {
        Self::poc(chain_id, owner, data, nonce, timestamp)
    }

    pub fn poc_system(chain_id: ChainId, data: PocTxDataV1, timestamp: u64) -> Result<Self> {
        if !matches!(
            data,
            PocTxDataV1::YellowCard { .. } | PocTxDataV1::RedCard { .. }
        ) {
            return Err(poc_error("not a system PoC transaction"));
        }
        let tx = Self {
            chain_id,
            tx_type: data.tx_type(),
            nonce: 0,
            timestamp,
            remark: Vec::new(),
            tx_data: data.to_bytes(),
            coin_data: CoinData {
                from: Vec::new(),
                to: Vec::new(),
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        tx.validate_basic()?;
        Ok(tx)
    }

    pub fn is_poc_consensus(&self) -> bool {
        matches!(
            self.tx_type,
            TxType::RegisterAgent
                | TxType::Delegate
                | TxType::CancelDelegate
                | TxType::StopAgent
                | TxType::AppendDeposit
                | TxType::ReduceDeposit
                | TxType::YellowCard
                | TxType::RedCard
        )
    }

    pub fn poc_data(&self) -> Result<PocTxDataV1> {
        PocTxDataV1::decode_from_transaction(self)
    }

    pub(crate) fn validate_poc(&self) -> Result<()> {
        let data = self.poc_data()?;
        if self.access_list.is_some() || self.sponsor_data.is_some() || !self.remark.is_empty() {
            return Err(poc_error(
                "PoC transactions require a canonical empty envelope",
            ));
        }
        if matches!(
            data,
            PocTxDataV1::YellowCard { .. } | PocTxDataV1::RedCard { .. }
        ) {
            if self.nonce != 0
                || !self.signatures.is_empty()
                || !self.coin_data.from.is_empty()
                || !self.coin_data.to.is_empty()
            {
                return Err(poc_error(
                    "PoC system transaction must not carry a sender, nonce or coin data",
                ));
            }
        } else {
            if self.coin_data.from.len() != 1 || self.coin_data.to.len() != 1 {
                return Err(poc_error("PoC owner input/output mirror required"));
            }
            let from = &self.coin_data.from[0];
            let to = &self.coin_data.to[0];
            if from.address.address_type() != AddressType::External
                || from.address != to.address
                || from.amount != data.mirror_amount()
                || to.amount != from.amount
            {
                return Err(poc_error("invalid PoC owner or mirrored amount"));
            }
        }
        match data {
            PocTxDataV1::RegisterAgent {
                packing_address,
                reward_address,
                deposit,
                commission_bps,
            } => {
                if deposit == 0
                    || commission_bps > 10_000
                    || commission_bps % 100 != 0
                    || packing_address.chain_id() != self.chain_id
                    || reward_address.chain_id() != self.chain_id
                    || packing_address.address_type() != AddressType::External
                    || reward_address.address_type() != AddressType::External
                {
                    return Err(poc_error("invalid PoC registration values"));
                }
            }
            PocTxDataV1::Delegate { agent_hash, amount }
            | PocTxDataV1::AppendDeposit { agent_hash, amount }
            | PocTxDataV1::ReduceDeposit { agent_hash, amount } => {
                if amount == 0 || agent_hash == NulsHash::default() {
                    return Err(poc_error("invalid PoC allocation reference or amount"));
                }
            }
            PocTxDataV1::CancelDelegate { delegation_hash } => {
                if delegation_hash == NulsHash::default() {
                    return Err(poc_error("empty PoC delegation reference"));
                }
            }
            PocTxDataV1::StopAgent { agent_hash } => {
                if agent_hash == NulsHash::default() {
                    return Err(poc_error("empty PoC agent reference"));
                }
            }
            PocTxDataV1::YellowCard {
                agent_hash,
                evidence,
                ..
            } => {
                if agent_hash == NulsHash::default() || evidence.len() > MAX_POC_EVIDENCE_BYTES {
                    return Err(poc_error("invalid PoC yellow-card data"));
                }
            }
            PocTxDataV1::RedCard {
                agent_hash,
                reason,
                deposit,
                destination,
                evidence,
                ..
            } => {
                if agent_hash == NulsHash::default()
                    || !(1..=3).contains(&reason)
                    || deposit == 0
                    || evidence.len() > MAX_POC_EVIDENCE_BYTES
                    || destination.is_some_and(|address| address.chain_id() != self.chain_id)
                {
                    return Err(poc_error("invalid PoC red-card values"));
                }
            }
        }
        Ok(())
    }
}
