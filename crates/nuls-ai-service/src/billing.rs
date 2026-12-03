//! Provider-local billing. Never replayed as canonical energy or native funds.
use std::collections::{BTreeMap, HashMap};

use nuls_core::{Address, NulsEncode};
use serde::Serialize;

use crate::{AiServiceError, EnergyManager, Result};

pub(crate) const PREFIX: &[u8] = b"billing:v1:request:";
pub(crate) const SCHEMA_KEY: &[u8] = b"meta:inference-billing";
pub(crate) const SCHEMA: &[u8] = b"NULS-MARS-INFERENCE-BILLING-V1";
const MAX_REQUESTS: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Reserved,
    Settled,
    Released,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    pub id: [u8; 32],
    pub owner: Address,
    pub authorized: u64,
    pub reserved_epoch: u64,
    pub charged_epoch: u64,
    pub used: u64,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct OwnerIndex {
    held: u64,
    spent: BTreeMap<u64, u64>,
}

#[derive(Debug, Default)]
pub(crate) struct BillingLedger {
    records: HashMap<[u8; 32], Record>,
    owners: HashMap<Address, OwnerIndex>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InferenceBillingSnapshot {
    pub epoch: u64,
    pub settled_energy: u64,
    pub reserved_energy: u64,
    pub available_energy: u64,
    pub debt_energy: u64,
    pub recorded_requests: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InferenceBillingRequest {
    pub request_id: String,
    pub owner: String,
    pub authorized_energy: u64,
    pub used_energy: u64,
    pub reservation_epoch: u64,
    pub charged_epoch: u64,
    pub status: &'static str,
}

fn invalid(message: &str) -> AiServiceError {
    AiServiceError::StorageFailure(message.into())
}
fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| invalid("inference billing amount overflow"))
}

impl Record {
    pub fn key(&self) -> Vec<u8> {
        [PREFIX, &self.id].concat()
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = b"AIB1".to_vec();
        bytes.extend_from_slice(&self.id);
        self.owner.encode(&mut bytes);
        for value in [
            self.authorized,
            self.reserved_epoch,
            self.charged_epoch,
            self.used,
        ] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.push(match self.outcome {
            Outcome::Reserved => 0,
            Outcome::Settled => 1,
            Outcome::Released => 2,
        });
        bytes
    }
    pub fn decode(key: &[u8], bytes: &[u8]) -> Result<Self> {
        let base = 36 + nuls_core::ADDRESS_LENGTH;
        if bytes.len() != base + 33 || &bytes[..4] != b"AIB1" {
            return Err(invalid("unknown or truncated inference billing record"));
        }
        let id = bytes[4..36].try_into().expect("checked record length");
        let owner = Address::try_from_slice(&bytes[36..base])
            .map_err(|error| invalid(&format!("billing owner: {error}")))?;
        let field = |n: usize| {
            u64::from_be_bytes(
                bytes[base + n * 8..base + (n + 1) * 8]
                    .try_into()
                    .expect("checked record length"),
            )
        };
        let outcome = match bytes[base + 32] {
            0 => Outcome::Reserved,
            1 => Outcome::Settled,
            2 => Outcome::Released,
            _ => return Err(invalid("unknown inference billing outcome")),
        };
        let result = Self {
            id,
            owner,
            authorized: field(0),
            reserved_epoch: field(1),
            charged_epoch: field(2),
            used: field(3),
            outcome,
        };
        if result.key() != key
            || result.bytes() != bytes
            || result.authorized == 0
            || result.used > result.authorized
            || (result.outcome == Outcome::Settled && result.used == 0)
            || (result.outcome != Outcome::Settled && result.used != 0)
        {
            return Err(invalid("noncanonical inference billing record"));
        }
        Ok(result)
    }
    pub fn view(&self) -> InferenceBillingRequest {
        InferenceBillingRequest {
            request_id: hex::encode(self.id),
            owner: hex::encode(self.owner.as_bytes()),
            authorized_energy: self.authorized,
            used_energy: self.used,
            reservation_epoch: self.reserved_epoch,
            charged_epoch: self.charged_epoch,
            status: match self.outcome {
                Outcome::Reserved => "reserved",
                Outcome::Settled => "settled",
                Outcome::Released => "released",
            },
        }
    }
}

impl BillingLedger {
    pub fn get(&self, id: &[u8; 32]) -> Option<&Record> {
        self.records.get(id)
    }
    pub fn prepare(&self, next: &Record) -> Result<OwnerIndex> {
        if !self.records.contains_key(&next.id) && self.records.len() >= MAX_REQUESTS {
            return Err(AiServiceError::ResourceLimitExceeded {
                resource: "durable inference billing requests",
                limit: MAX_REQUESTS,
            });
        }
        let mut index = self.owners.get(&next.owner).cloned().unwrap_or_default();
        if let Some(prior) = self.records.get(&next.id) {
            if prior.owner != next.owner
                || prior.authorized != next.authorized
                || prior.reserved_epoch != next.reserved_epoch
            {
                return Err(invalid("inference billing request identity mismatch"));
            }
            match prior.outcome {
                Outcome::Reserved => {
                    index.held = index
                        .held
                        .checked_sub(prior.authorized)
                        .ok_or_else(|| invalid("billing hold underflow"))?
                }
                Outcome::Settled => {
                    let amount = index
                        .spent
                        .get_mut(&prior.charged_epoch)
                        .ok_or_else(|| invalid("billing spend index missing"))?;
                    *amount = amount
                        .checked_sub(prior.used)
                        .ok_or_else(|| invalid("billing spend underflow"))?;
                }
                Outcome::Released => {}
            }
        }
        match next.outcome {
            Outcome::Reserved => index.held = add(index.held, next.authorized)?,
            Outcome::Settled => {
                let amount = index.spent.entry(next.charged_epoch).or_default();
                *amount = add(*amount, next.used)?;
            }
            Outcome::Released => {}
        }
        Ok(index)
    }
    pub fn install(&mut self, next: Record, index: OwnerIndex) {
        self.owners.insert(next.owner, index);
        self.records.insert(next.id, next);
    }
    pub fn hydrate(&mut self, record: Record) -> Result<()> {
        if self.records.contains_key(&record.id) {
            return Err(invalid("duplicate billing request"));
        }
        let index = self.prepare(&record)?;
        self.install(record, index);
        Ok(())
    }
    pub fn amounts(&self, address: &Address, epoch: u64) -> Result<(u64, u64)> {
        let Some(index) = self.owners.get(address) else {
            return Ok((0, 0));
        };
        // Rewinding canonical epochs cannot refund already served work. Future
        // observed-epoch debits remain debt until those epochs naturally expire.
        let spent = index
            .spent
            .range(epoch..)
            .try_fold(0, |sum, (_, used)| add(sum, *used))?;
        Ok((spent, index.held))
    }
    pub fn snapshot(
        &self,
        energy: &EnergyManager,
        address: &Address,
    ) -> Result<InferenceBillingSnapshot> {
        let epoch = energy.current_epoch_index();
        let (settled_energy, reserved_energy) = self.amounts(address, epoch)?;
        let charged = add(settled_energy, reserved_energy)?;
        let base = energy.get_available_energy(address);
        Ok(InferenceBillingSnapshot {
            epoch,
            settled_energy,
            reserved_energy,
            available_energy: base.saturating_sub(charged),
            debt_energy: charged.saturating_sub(base),
            recorded_requests: self.records.len(),
        })
    }
    pub fn validate_reservation(
        &self,
        energy: &EnergyManager,
        owner: &Address,
        amount: u64,
    ) -> Result<()> {
        let (spent, held) = self.amounts(owner, energy.current_epoch_index())?;
        let debit = add(add(spent, held)?, amount)?;
        // Simulate only this canonical account, including its burn cap. Local
        // usage must never mutate the chain-derived energy projection.
        let account = energy
            .get_account(owner)
            .cloned()
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        let mut preview = EnergyManager::new(energy.tier_config.clone());
        preview.restore_current_epoch(energy.current_epoch_index());
        preview.restore_account(account);
        preview.consume_energy(owner, debit)
    }
}
