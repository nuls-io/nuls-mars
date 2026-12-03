//! Funded rental application v3. Consensus state never reads the AI provider.
use super::*;
use nuls_core::ChainId;

pub const AI_RENTAL_APPLICATION_RULES: &str = "funded-rental-v3-per-epoch";
pub const AI_RENTAL_PROFILE_KEY: &[u8] = b"ai:rental:profile:v3";
const ORDER: &[u8] = b"ai:rental:order:v3:";
const RENTAL: &[u8] = b"ai:rental:position:v3:";
const DELEGATION: &[u8] = b"ai:rental:delegation:v3:";
const BONUS: &[u8] = b"ai:rental:grants:v3:";
const EPOCH: &[u8] = b"ai:rental:epoch:v3";
const CLAIM: &[u8] = b"ai:rental:claim:v3:";
const UNDO: &[u8] = b"ai:rental:undo:v3:";
const MAX_ORDERS: usize = 8192;
const MAX_RENTALS: usize = 32768;
pub const AI_RENTAL_EPOCH_BLOCKS: u64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiRentalLedgerPolicy {
    pub chain_id: u16,
    /// The independent consensus kind, included in the application identity.
    pub consensus_kind: String,
    pub genesis_commitment: NulsHash,
}
impl AiRentalLedgerPolicy {
    pub fn marker(&self) -> Vec<u8> {
        let mut out = AI_RENTAL_APPLICATION_RULES.as_bytes().to_vec();
        self.chain_id.encode(&mut out);
        write_var_bytes(&mut out, self.consensus_kind.as_bytes());
        self.genesis_commitment.encode(&mut out);
        out
    }
}
fn invalid(message: &str) -> LedgerError {
    LedgerError::AiEnergy(message.into())
}
fn key(prefix: &[u8], hash: &NulsHash) -> Vec<u8> {
    [prefix, hash.as_bytes()].concat()
}
fn finish(r: &NulsReader<'_>) -> Result<()> {
    if r.is_finished() {
        Ok(())
    } else {
        Err(invalid("trailing rental state bytes"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRentalOrder {
    pub order_id: NulsHash,
    pub seller: Address,
    pub energy_amount: u64,
    pub remaining_energy: u64,
    pub price_per_energy: Amount,
    pub duration_epochs: u16,
    pub cancelled: bool,
}
impl CanonicalRentalOrder {
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![3];
        self.order_id.encode(&mut b);
        self.seller.encode(&mut b);
        self.energy_amount.encode(&mut b);
        self.remaining_energy.encode(&mut b);
        self.price_per_energy.encode(&mut b);
        self.duration_epochs.encode(&mut b);
        (self.cancelled as u8).encode(&mut b);
        b
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = NulsReader::new(b);
        if u8::decode(&mut r)? != 3 {
            return Err(invalid("incompatible unfunded rental order"));
        }
        let v = Self {
            order_id: NulsHash::decode(&mut r)?,
            seller: Address::decode(&mut r)?,
            energy_amount: u64::decode(&mut r)?,
            remaining_energy: u64::decode(&mut r)?,
            price_per_energy: Amount::decode(&mut r)?,
            duration_epochs: u16::decode(&mut r)?,
            cancelled: match u8::decode(&mut r)? {
                0 => false,
                1 => true,
                _ => return Err(invalid("invalid rental status")),
            },
        };
        finish(&r)?;
        Ok(v)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalEnergyRental {
    pub rental_id: NulsHash,
    pub order_id: NulsHash,
    pub seller: Address,
    pub buyer: Address,
    pub energy_amount: u64,
    pub price_per_energy: Amount,
    pub start_epoch: u64,
    pub end_epoch: u64,
    pub paid_until_epoch: u64,
    /// Native escrow lives here, never in an account's general frozen balance.
    pub escrow_remaining: Amount,
}
impl CanonicalEnergyRental {
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![3];
        self.rental_id.encode(&mut b);
        self.order_id.encode(&mut b);
        self.seller.encode(&mut b);
        self.buyer.encode(&mut b);
        self.energy_amount.encode(&mut b);
        self.price_per_energy.encode(&mut b);
        self.start_epoch.encode(&mut b);
        self.end_epoch.encode(&mut b);
        self.paid_until_epoch.encode(&mut b);
        self.escrow_remaining.encode(&mut b);
        b
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = NulsReader::new(b);
        if u8::decode(&mut r)? != 3 {
            return Err(invalid("incompatible unfunded rental position"));
        }
        let v = Self {
            rental_id: NulsHash::decode(&mut r)?,
            order_id: NulsHash::decode(&mut r)?,
            seller: Address::decode(&mut r)?,
            buyer: Address::decode(&mut r)?,
            energy_amount: u64::decode(&mut r)?,
            price_per_energy: Amount::decode(&mut r)?,
            start_epoch: u64::decode(&mut r)?,
            end_epoch: u64::decode(&mut r)?,
            paid_until_epoch: u64::decode(&mut r)?,
            escrow_remaining: Amount::decode(&mut r)?,
        };
        finish(&r)?;
        Ok(v)
    }
}
#[derive(Clone)]
struct CanonicalDelegation {
    owner: Address,
    receiver: Address,
    amount: u64,
    lock_until: u64,
    active: bool,
}
impl CanonicalDelegation {
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![3];
        self.owner.encode(&mut b);
        self.receiver.encode(&mut b);
        self.amount.encode(&mut b);
        self.lock_until.encode(&mut b);
        (self.active as u8).encode(&mut b);
        b
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = NulsReader::new(bytes);
        if u8::decode(&mut r)? != 3 {
            return Err(invalid("unsupported canonical delegation"));
        }
        let v = Self {
            owner: Address::decode(&mut r)?,
            receiver: Address::decode(&mut r)?,
            amount: u64::decode(&mut r)?,
            lock_until: u64::decode(&mut r)?,
            active: match u8::decode(&mut r)? {
                0 => false,
                1 => true,
                _ => return Err(invalid("invalid delegation status")),
            },
        };
        finish(&r)?;
        Ok(v)
    }
}
// All reads consult pending mutations, including multiple matches in one block.
struct Mutation<'a, E: ?Sized, C> {
    ledger: &'a Ledger<E, C>,
    states: &'a mut BTreeMap<Vec<u8>, AccountState>,
    updates: &'a mut PrivacyStateUpdates,
    records: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    accounts: BTreeMap<Vec<u8>, Vec<u8>>,
}
impl<'a, E: StorageEngine + ?Sized, C: StateCommitment> Mutation<'a, E, C> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.updates.deletes.iter().any(|v| v == k) {
            return Ok(None);
        }
        if let Some(v) = self.updates.puts.get(k) {
            return Ok(Some(v.clone()));
        }
        self.ledger
            .engine
            .get(LEDGER_STATE_CF, k)
            .map_err(storage_error_to_ledger)
    }
    fn put(&mut self, k: Vec<u8>, v: Vec<u8>) -> Result<()> {
        if !self.records.contains_key(&k) {
            self.records.insert(k.clone(), self.get(&k)?);
        }
        self.updates.put(k, v);
        Ok(())
    }
    fn scan(&self, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut values = self
            .ledger
            .engine
            .iterator(LEDGER_STATE_CF, prefix)
            .collect::<BTreeMap<_, _>>();
        for k in &self.updates.deletes {
            values.remove(k);
        }
        for (k, v) in self.updates.puts.range(prefix.to_vec()..) {
            if !k.starts_with(prefix) {
                break;
            }
            values.insert(k.clone(), v.clone());
        }
        values.into_iter().collect()
    }
    fn account(&mut self, address: Address) -> Result<&mut AccountState> {
        let k = account_key(&address);
        if !self.states.contains_key(&k) {
            self.states.insert(
                k.clone(),
                self.ledger
                    .load_account(&address)?
                    .ok_or(LedgerError::AccountNotFound)?,
            );
        }
        self.accounts
            .entry(k.clone())
            .or_insert_with(|| self.states[&k].encode_value());
        Ok(self.states.get_mut(&k).expect("loaded rental account"))
    }
    fn edges(&self) -> Result<Vec<nuls_transaction::EnergyDelegationEdge>> {
        let mut edges = Vec::new();
        for (_, bytes) in self.scan(RENTAL) {
            let r = CanonicalEnergyRental::decode(&bytes)?;
            if r.paid_until_epoch < r.end_epoch {
                edges.push(nuls_transaction::EnergyDelegationEdge {
                    from: r.seller,
                    to: r.buyer,
                    gross: r.energy_amount,
                });
            }
        }
        for (_, bytes) in self.scan(DELEGATION) {
            let d = CanonicalDelegation::decode(&bytes)?;
            if d.active {
                edges.push(nuls_transaction::EnergyDelegationEdge {
                    from: d.owner,
                    to: d.receiver,
                    gross: d.amount,
                });
            }
        }
        Ok(edges)
    }
    fn require_epoch(&self, epoch: u64) -> Result<()> {
        let current = match self.get(EPOCH)? {
            None => 0,
            Some(bytes) => {
                let mut r = NulsReader::new(&bytes);
                let value = u64::decode(&mut r)?;
                finish(&r)?;
                value
            }
        };
        if epoch > current {
            return Err(invalid(
                "canonical service epoch transition is required before energy transactions",
            ));
        }
        Ok(())
    }
    fn bonus(&self, owner: Address) -> Result<(u64, u64)> {
        match self.get(&[BONUS, owner.as_bytes()].concat())? {
            None => Ok((0, 0)),
            Some(bytes) => {
                let mut r = NulsReader::new(&bytes);
                let v = (u64::decode(&mut r)?, u64::decode(&mut r)?);
                finish(&r)?;
                Ok(v)
            }
        }
    }
    fn granted(&self, owner: Address) -> Result<u64> {
        let stake = nuls_transaction::stake_energy_v3(
            self.ledger
                .energy_stake_with_updates(&owner, self.updates)?,
        )
        .ok_or(LedgerError::AmountOverflow)?;
        let (burn, service) = self.bonus(owner)?;
        stake
            .checked_add(burn)
            .and_then(|v| v.checked_add(service))
            .ok_or(LedgerError::AmountOverflow)
    }
    fn validate_edge(&self, owner: Address, receiver: Address, amount: u64) -> Result<()> {
        let edges = self.edges()?;
        let stake = nuls_transaction::stake_energy_v3(
            self.ledger
                .energy_stake_with_updates(&owner, self.updates)?,
        )
        .ok_or(LedgerError::AmountOverflow)?;
        nuls_transaction::validate_energy_delegation_v3(
            &edges,
            owner,
            receiver,
            amount,
            stake,
            self.granted(owner)?,
            self.granted(receiver)?,
        )
        .map_err(invalid)
    }
    fn reserved(&self, seller: Address, _epoch: u64) -> Result<u64> {
        let mut total = self
            .edges()?
            .iter()
            .filter(|e| e.from == seller)
            .try_fold(0u64, |sum, e| sum.checked_add(e.gross))
            .ok_or(LedgerError::AmountOverflow)?;
        for (_, bytes) in self.scan(ORDER) {
            let o = CanonicalRentalOrder::decode(&bytes)?;
            if o.seller == seller && !o.cancelled {
                total = total
                    .checked_add(o.remaining_energy)
                    .ok_or(LedgerError::AmountOverflow)?;
            }
        }
        Ok(total)
    }
    fn active_count(&self, seller: Address, _epoch: u64) -> Result<usize> {
        Ok(self.edges()?.iter().filter(|e| e.from == seller).count())
    }
    fn finish(self, tx: &Transaction, height: u64) -> Result<()> {
        let mut out = vec![3];
        height.encode(&mut out);
        write_var_u64(&mut out, self.records.len() as u64);
        for (k, before) in &self.records {
            write_var_bytes(&mut out, k);
            match before {
                Some(v) => {
                    1u8.encode(&mut out);
                    write_var_bytes(&mut out, v);
                }
                None => 0u8.encode(&mut out),
            }
            write_var_bytes(
                &mut out,
                &self
                    .get(k)?
                    .ok_or_else(|| invalid("missing rental after state"))?,
            );
        }
        write_var_u64(&mut out, self.accounts.len() as u64);
        for (k, before) in &self.accounts {
            write_var_bytes(&mut out, k);
            write_var_bytes(&mut out, before);
            write_var_bytes(&mut out, &self.states[k].encode_value());
        }
        self.updates.put(key(UNDO, &tx.hash()), out);
        Ok(())
    }
}
fn stake_capacity(amount: Amount) -> Result<u64> {
    nuls_transaction::stake_energy_v3(amount)
        .map(|energy| energy / 2)
        .ok_or(LedgerError::AmountOverflow)
}

impl<E: StorageEngine + ?Sized, C: StateCommitment> Ledger<E, C> {
    pub fn with_ai_rental_policy(mut self, policy: AiRentalLedgerPolicy) -> Self {
        self.rental_policy = Some(Arc::new(policy));
        self
    }
    /// Explicit genesis builder operation. Existing state cannot silently acquire funded semantics.
    pub fn initialize_ai_rental_genesis(&self) -> Result<NulsHash>
    where
        C: Clone,
    {
        let p = self
            .rental_policy
            .as_ref()
            .ok_or_else(|| invalid("rental application is disabled"))?;
        if let Some(marker) = self
            .engine
            .get(LEDGER_STATE_CF, AI_RENTAL_PROFILE_KEY)
            .map_err(storage_error_to_ledger)?
        {
            if marker != p.marker() {
                return Err(invalid(
                    "incompatible rental application identity; new genesis required",
                ));
            }
            return self.state_root();
        }
        if self.engine.iterator(LEDGER_STATE_CF, b"").next().is_some() {
            return Err(invalid(
                "legacy history cannot activate funded rentals; new genesis required",
            ));
        }
        self.write_mutations_and_commit(vec![(AI_RENTAL_PROFILE_KEY.to_vec(), Some(p.marker()))])
    }
    fn rental_policy_for(&self, chain: u16) -> Result<&AiRentalLedgerPolicy> {
        let p = self
            .rental_policy
            .as_deref()
            .ok_or_else(|| invalid("rental application is disabled by default"))?;
        if p.chain_id != chain
            || self
                .engine
                .get(LEDGER_STATE_CF, AI_RENTAL_PROFILE_KEY)
                .map_err(storage_error_to_ledger)?
                .as_deref()
                != Some(p.marker().as_slice())
        {
            return Err(invalid(
                "rental application requires the committed same-chain funded-v3 identity",
            ));
        }
        Ok(p)
    }
    pub fn canonical_rentals(&self) -> Result<Vec<CanonicalEnergyRental>> {
        self.engine
            .iterator(LEDGER_STATE_CF, RENTAL)
            .map(|(_, bytes)| CanonicalEnergyRental::decode(&bytes))
            .collect()
    }
    pub fn canonical_rental_orders(&self) -> Result<Vec<CanonicalRentalOrder>> {
        self.engine
            .iterator(LEDGER_STATE_CF, ORDER)
            .map(|(_, bytes)| CanonicalRentalOrder::decode(&bytes))
            .collect()
    }
    pub fn canonical_rental(&self, id: &NulsHash) -> Result<Option<CanonicalEnergyRental>> {
        self.engine
            .get(LEDGER_STATE_CF, &key(RENTAL, id))
            .map_err(storage_error_to_ledger)?
            .map(|b| CanonicalEnergyRental::decode(&b))
            .transpose()
    }
    pub fn due_ai_rental_settlements(
        &self,
        height: u64,
        timestamp: u64,
    ) -> Result<Vec<Transaction>> {
        let Some(p) = self.rental_policy.as_ref() else {
            return Ok(vec![]);
        };
        self.rental_policy_for(p.chain_id)?;
        let mut result = Vec::new();
        let epoch = height / AI_RENTAL_EPOCH_BLOCKS;
        let previous = match self
            .engine
            .get(LEDGER_STATE_CF, EPOCH)
            .map_err(storage_error_to_ledger)?
        {
            None => 0,
            Some(bytes) => {
                let mut r = NulsReader::new(&bytes);
                u64::decode(&mut r)?
            }
        };
        if epoch > previous {
            result.push(Transaction::ai_service_v1(
                ChainId::new(p.chain_id)?,
                AiServiceTxDataV1::ServiceEpochTransition { height },
                0,
                timestamp,
            ));
        }
        for (_, b) in self.engine.iterator(LEDGER_STATE_CF, RENTAL) {
            let r = CanonicalEnergyRental::decode(&b)?;
            if r.paid_until_epoch < (height / AI_RENTAL_EPOCH_BLOCKS).min(r.end_epoch) {
                result.push(Transaction::ai_service_v1(
                    ChainId::new(p.chain_id)?,
                    AiServiceTxDataV1::SettleEnergyRental {
                        rental_id: r.rental_id,
                    },
                    0,
                    timestamp,
                ));
            }
        }
        Ok(result)
    }
    pub(super) fn update_ai_rental_grants(
        &self,
        tx: &Transaction,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        if self.rental_policy.is_none() {
            return Ok(());
        }
        self.rental_policy_for(tx.chain_id.get())?;
        let data = AiServiceTxDataV1::decode_from_transaction(tx)
            .map_err(|e| LedgerError::Transaction(e.to_string()))?;
        let mut m = Mutation {
            ledger: self,
            states,
            updates,
            records: BTreeMap::new(),
            accounts: BTreeMap::new(),
        };
        if !matches!(data, AiServiceTxDataV1::ServiceEpochTransition { .. }) {
            m.require_epoch(height / AI_RENTAL_EPOCH_BLOCKS)?;
        }
        let owner = match data {
            AiServiceTxDataV1::StakeForEnergy { owner, .. }
            | AiServiceTxDataV1::UnstakeEnergy { owner, .. } => Some(owner),
            AiServiceTxDataV1::BurnForEnergy(ref burn) => {
                let (old, service) = m.bonus(burn.owner)?;
                let acquired = burn_energy_v1(burn.amount_na)
                    .map_err(|e| LedgerError::Transaction(e.to_string()))?;
                let mut bytes = Vec::new();
                old.checked_add(acquired)
                    .ok_or(LedgerError::AmountOverflow)?
                    .encode(&mut bytes);
                service.encode(&mut bytes);
                m.put([BONUS, burn.owner.as_bytes()].concat(), bytes)?;
                Some(burn.owner)
            }
            AiServiceTxDataV1::ClaimEnergy {
                provider,
                reward_id,
                energy_amount,
            } => {
                if m.get(&key(CLAIM, &reward_id))?.is_some() {
                    return Err(invalid("duplicate canonical service energy reward"));
                }
                let (burn, old) = m.bonus(provider)?;
                let mut bytes = Vec::new();
                burn.encode(&mut bytes);
                old.checked_add(energy_amount)
                    .ok_or(LedgerError::AmountOverflow)?
                    .encode(&mut bytes);
                m.put([BONUS, provider.as_bytes()].concat(), bytes)?;
                m.put(key(CLAIM, &reward_id), provider.to_bytes())?;
                Some(provider)
            }
            AiServiceTxDataV1::ServiceEpochTransition {
                height: transition_height,
            } => {
                if transition_height != height {
                    return Err(invalid("service epoch transition height mismatch"));
                }
                let previous = match m.get(EPOCH)? {
                    None => 0,
                    Some(bytes) => {
                        let mut r = NulsReader::new(&bytes);
                        u64::decode(&mut r)?
                    }
                };
                let next = height / AI_RENTAL_EPOCH_BLOCKS;
                if next > previous {
                    for (key, bytes) in m.scan(BONUS) {
                        let mut r = NulsReader::new(&bytes);
                        let burn = u64::decode(&mut r)?;
                        let service = u64::decode(&mut r)?;
                        finish(&r)?;
                        let mut value = Vec::new();
                        ((u128::from(burn)
                            * u128::from(100 - nuls_transaction::ENERGY_BURN_DECAY_PERCENT)
                            / 100) as u64)
                            .encode(&mut value);
                        service.encode(&mut value);
                        m.put(key, value)?;
                    }
                    m.put(EPOCH.to_vec(), next.to_bytes())?;
                }
                None
            }
            _ => return Ok(()),
        };
        if let Some(owner) = owner {
            let stake = self.energy_stake_with_updates(&owner, m.updates)?;
            if stake != 0 && stake < 10 * nuls_core::NA_PER_NULS {
                return Err(invalid("canonical energy stake below minimum"));
            }
            if nuls_transaction::energy_total_v3(&m.edges()?, owner, m.granted(owner)?)
                .map_err(invalid)?
                > nuls_transaction::ENERGY_ADDRESS_LIMIT
            {
                return Err(invalid("canonical energy address limit exceeded"));
            }
        }
        m.finish(tx, height)
    }
    pub(super) fn rollback_ai_rental_grants(
        &self,
        tx: &Transaction,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        deletes: &mut BTreeMap<Vec<u8>, ()>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        if self.rental_policy.is_some()
            && matches!(
                tx.tx_type,
                TxType::StakeForEnergy
                    | TxType::UnstakeEnergy
                    | TxType::BurnForEnergy
                    | TxType::ClaimEnergy
                    | TxType::ServiceEpochTransition
            )
        {
            self.rollback_ai_rental(tx, height, states, deletes, updates)?;
        }
        Ok(())
    }
    pub(super) fn check_rental_energy_capacity(
        &self,
        data: &AiServiceTxDataV1,
        height: u64,
        updates: &PrivacyStateUpdates,
    ) -> Result<()> {
        if self.rental_policy.is_none() {
            return Ok(());
        }
        if let AiServiceTxDataV1::UnstakeEnergy { owner, amount_na } = data {
            self.rental_policy_for(owner.chain_id().get())?;
            let remaining = self
                .energy_stake_with_updates(owner, updates)?
                .checked_sub(*amount_na)
                .ok_or_else(|| invalid("energy stake scope underflow"))?;
            let mut states = BTreeMap::new();
            let mut copy = updates.clone();
            let m = Mutation {
                ledger: self,
                states: &mut states,
                updates: &mut copy,
                records: BTreeMap::new(),
                accounts: BTreeMap::new(),
            };
            if m.reserved(*owner, height / AI_RENTAL_EPOCH_BLOCKS)? > stake_capacity(remaining)? {
                return Err(invalid(
                    "energy stake is reserved by canonical orders or delegations",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn apply_ai_rental(
        &self,
        tx: &Transaction,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        self.rental_policy_for(tx.chain_id.get())?;
        if height == 0 {
            return Err(invalid(
                "rental execution requires a canonical block height",
            ));
        }
        let epoch = height / AI_RENTAL_EPOCH_BLOCKS;
        let data = AiServiceTxDataV1::decode_from_transaction(tx)
            .map_err(|e| LedgerError::Transaction(e.to_string()))?;
        let mut m = Mutation {
            ledger: self,
            states,
            updates,
            records: BTreeMap::new(),
            accounts: BTreeMap::new(),
        };
        m.require_epoch(epoch)?;
        if m.get(&key(UNDO, &tx.hash()))?.is_some() {
            return Err(invalid("duplicate rental transaction"));
        }
        if let Some(owner) = data.owner() {
            let a = m.account(owner)?;
            if a.nonce != tx.nonce {
                return Err(LedgerError::InvalidNonce {
                    expected: a.nonce,
                    actual: tx.nonce,
                });
            }
            Self::advance_nonce(a)?;
        }
        match data {
            AiServiceTxDataV1::PlaceRentalOrder {
                seller,
                order_id,
                energy_amount,
                price_per_energy,
                duration_epochs,
            } => {
                if duration_epochs > 30
                    || m.scan(ORDER).len() >= MAX_ORDERS
                    || m.get(&key(ORDER, &order_id))?.is_some()
                {
                    return Err(invalid("rental order exists or limit exceeded"));
                }
                let open_supply = m.scan(ORDER).iter().try_fold(0u64, |sum, (_, bytes)| {
                    let order = CanonicalRentalOrder::decode(bytes)?;
                    if order.seller == seller && !order.cancelled {
                        sum.checked_add(order.remaining_energy)
                            .ok_or(LedgerError::AmountOverflow)
                    } else {
                        Ok(sum)
                    }
                })?;
                if open_supply
                    .checked_add(energy_amount)
                    .ok_or(LedgerError::AmountOverflow)?
                    > 100_000_000
                {
                    return Err(invalid("seller rental order capacity exceeded"));
                }
                let supply = m
                    .reserved(seller, epoch)?
                    .checked_add(energy_amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                let stake = self.energy_stake_with_updates(&seller, m.updates)?;
                if supply > stake_capacity(stake)? {
                    return Err(invalid("rental supply exceeds canonical stake energy"));
                }
                let o = CanonicalRentalOrder {
                    order_id,
                    seller,
                    energy_amount,
                    remaining_energy: energy_amount,
                    price_per_energy,
                    duration_epochs,
                    cancelled: false,
                };
                m.put(key(ORDER, &order_id), o.encode())?;
            }
            AiServiceTxDataV1::CancelRentalOrder { seller, order_id } => {
                let mut o = CanonicalRentalOrder::decode(
                    &m.get(&key(ORDER, &order_id))?
                        .ok_or_else(|| invalid("unknown rental order"))?,
                )?;
                if o.seller != seller || o.cancelled || o.remaining_energy != o.energy_amount {
                    return Err(invalid("only an unfilled seller order may be cancelled"));
                }
                o.cancelled = true;
                m.put(key(ORDER, &order_id), o.encode())?;
            }
            AiServiceTxDataV1::MatchRentalOrder {
                buyer,
                order_id,
                energy_amount,
                lock_epochs,
            } => {
                let mut o = CanonicalRentalOrder::decode(
                    &m.get(&key(ORDER, &order_id))?
                        .ok_or_else(|| invalid("unknown rental order"))?,
                )?;
                if o.cancelled
                    || o.seller == buyer
                    || energy_amount > o.remaining_energy
                    || lock_epochs != o.duration_epochs
                    || m.scan(RENTAL).len() >= MAX_RENTALS
                {
                    return Err(invalid("invalid canonical rental terms"));
                }
                if m.active_count(o.seller, epoch)? >= 10 {
                    return Err(invalid("canonical seller delegation limit reached"));
                }
                m.validate_edge(o.seller, buyer, energy_amount)?;
                let rent = o
                    .price_per_energy
                    .checked_mul(u128::from(energy_amount))
                    .and_then(|v| v.checked_mul(u128::from(lock_epochs)))
                    .ok_or(LedgerError::AmountOverflow)?;
                if tx.coin_data.from[0].amount != rent {
                    return Err(invalid(
                        "rental prepayment must equal price * energy * epochs",
                    ));
                }
                let a = m.account(buyer)?;
                if a.balance < rent {
                    return Err(LedgerError::InsufficientBalance {
                        available: a.balance,
                        required: rent,
                    });
                }
                a.balance -= rent;
                // Seller must be present in canonical state; provider state is irrelevant.
                m.account(o.seller)?;
                o.remaining_energy -= energy_amount;
                let r = CanonicalEnergyRental {
                    rental_id: tx.hash(),
                    order_id,
                    seller: o.seller,
                    buyer,
                    energy_amount,
                    price_per_energy: o.price_per_energy,
                    start_epoch: epoch,
                    end_epoch: epoch
                        .checked_add(u64::from(lock_epochs))
                        .ok_or(LedgerError::AmountOverflow)?,
                    paid_until_epoch: epoch,
                    escrow_remaining: rent,
                };
                m.put(key(ORDER, &order_id), o.encode())?;
                m.put(key(RENTAL, &r.rental_id), r.encode())?;
            }
            AiServiceTxDataV1::SettleEnergyRental { rental_id } => {
                let mut r = CanonicalEnergyRental::decode(
                    &m.get(&key(RENTAL, &rental_id))?
                        .ok_or_else(|| invalid("unknown funded rental"))?,
                )?;
                let until = epoch.min(r.end_epoch);
                if until <= r.paid_until_epoch {
                    return Err(invalid(
                        "rental settlement is early or already paid for this epoch",
                    ));
                }
                let payout = r
                    .price_per_energy
                    .checked_mul(u128::from(r.energy_amount))
                    .and_then(|v| v.checked_mul(u128::from(until - r.paid_until_epoch)))
                    .ok_or(LedgerError::AmountOverflow)?;
                r.escrow_remaining = r
                    .escrow_remaining
                    .checked_sub(payout)
                    .ok_or_else(|| invalid("rental escrow scope underflow"))?;
                let seller = m.account(r.seller)?;
                seller.balance = seller
                    .balance
                    .checked_add(payout)
                    .ok_or(LedgerError::AmountOverflow)?;
                r.paid_until_epoch = until;
                if until == r.end_epoch && r.escrow_remaining != 0 {
                    return Err(invalid("rental final escrow mismatch"));
                }
                m.put(key(RENTAL, &rental_id), r.encode())?;
            }
            AiServiceTxDataV1::DelegateEnergy {
                delegator,
                receiver,
                amount,
                lock_epochs,
            } => {
                if m.scan(DELEGATION).len() >= MAX_RENTALS {
                    return Err(invalid("canonical delegation capacity exceeded"));
                }
                m.validate_edge(delegator, receiver, amount)?;
                if m.reserved(delegator, epoch)?
                    .checked_add(amount)
                    .ok_or(LedgerError::AmountOverflow)?
                    > stake_capacity(self.energy_stake_with_updates(&delegator, m.updates)?)?
                {
                    return Err(invalid("delegation overlaps canonical rental allocation"));
                }
                let d = CanonicalDelegation {
                    owner: delegator,
                    receiver,
                    amount,
                    lock_until: if lock_epochs == 0 {
                        0
                    } else {
                        epoch
                            .checked_add(u64::from(lock_epochs))
                            .ok_or(LedgerError::AmountOverflow)?
                    },
                    active: true,
                };
                m.put(key(DELEGATION, &tx.hash()), d.encode())?;
            }
            AiServiceTxDataV1::ReclaimEnergyDelegation {
                delegator,
                delegation_hash,
            } => {
                let mut d = CanonicalDelegation::decode(
                    &m.get(&key(DELEGATION, &delegation_hash))?
                        .ok_or_else(|| invalid("unknown canonical delegation"))?,
                )?;
                if d.owner != delegator || !d.active || epoch < d.lock_until {
                    return Err(invalid(
                        "delegation reclaim unauthorized, early, or repeated",
                    ));
                }
                // Releasing outgoing supply can increase the owner's total energy.
                d.active = false;
                m.put(key(DELEGATION, &delegation_hash), d.encode())?;
                if nuls_transaction::energy_total_v3(&m.edges()?, delegator, m.granted(delegator)?)
                    .map_err(invalid)?
                    > nuls_transaction::ENERGY_ADDRESS_LIMIT
                {
                    return Err(invalid("reclaim exceeds owner energy limit"));
                }
            }
            _ => return Err(invalid("unexpected rental application transaction")),
        }
        m.finish(tx, height)
    }
    pub(super) fn rollback_ai_rental(
        &self,
        tx: &Transaction,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        _deletes: &mut BTreeMap<Vec<u8>, ()>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        self.rental_policy_for(tx.chain_id.get())?;
        let undo_key = key(UNDO, &tx.hash());
        let m = Mutation {
            ledger: self,
            states,
            updates,
            records: BTreeMap::new(),
            accounts: BTreeMap::new(),
        };
        let b = m
            .get(&undo_key)?
            .ok_or_else(|| invalid("rental rollback undo missing"))?;
        let mut r = NulsReader::new(&b);
        if u8::decode(&mut r)? != 3 || u64::decode(&mut r)? != height {
            return Err(invalid("rental rollback height or version mismatch"));
        }
        let n = r.read_var_u64()?;
        if n > MAX_RENTALS as u64 + 1 {
            return Err(invalid("invalid rental undo record count"));
        }
        let mut records = Vec::new();
        for _ in 0..n {
            let k = r.read_var_bytes(256)?;
            let before = match u8::decode(&mut r)? {
                0 => None,
                1 => Some(r.read_var_bytes(4096)?),
                _ => return Err(invalid("invalid rental undo optional")),
            };
            let after = r.read_var_bytes(4096)?;
            if m.get(&k)?.as_deref() != Some(after.as_slice()) {
                return Err(invalid("rental rollback record order mismatch"));
            }
            records.push((k, before));
        }
        let n = r.read_var_u64()?;
        if n > 2 {
            return Err(invalid("invalid rental undo account count"));
        }
        let mut accounts = Vec::new();
        for _ in 0..n {
            let k = r.read_var_bytes(256)?;
            let before = AccountState::decode_value(&r.read_var_bytes(8 * 1024 * 1024)?)?;
            let after = r.read_var_bytes(8 * 1024 * 1024)?;
            let current = match m.states.get(&k) {
                Some(a) => Some(a.encode_value()),
                None => self
                    .engine
                    .get(LEDGER_STATE_CF, &k)
                    .map_err(storage_error_to_ledger)?,
            };
            if current.as_deref() != Some(after.as_slice()) {
                return Err(invalid("rental rollback account order mismatch"));
            }
            accounts.push((k, before));
        }
        finish(&r)?;
        for (k, before) in records {
            match before {
                Some(v) => m.updates.put(k, v),
                None => m.updates.delete(k),
            }
        }
        for (k, before) in accounts {
            m.states.insert(k, before);
        }
        m.updates.delete(undo_key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_crypto::{KeyPair, PqHighEngine};
    use nuls_storage::{DeterministicStateCommitment, MemoryEngine};
    type TestLedger = Ledger<MemoryEngine, DeterministicStateCommitment>;
    const STAKE: Amount = 100 * nuls_core::NA_PER_NULS;
    fn policy() -> AiRentalLedgerPolicy {
        AiRentalLedgerPolicy {
            chain_id: 1,
            consensus_kind: "pbft".into(),
            genesis_commitment: NulsHash::digest(b"rental-test-genesis"),
        }
    }
    fn chain() -> ChainId {
        ChainId::new(1).unwrap()
    }
    fn fixture() -> (TestLedger, KeyPair, KeyPair) {
        let ledger = Ledger::new(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        )
        .with_ai_rental_policy(policy());
        ledger.initialize_ai_rental_genesis().unwrap();
        let seller = KeyPair::from_pq_high_seed([81; 32]);
        let buyer = KeyPair::from_pq_high_seed([82; 32]);
        for key in [&seller, &buyer] {
            ledger.create_account(key.address(chain())).unwrap();
            ledger.credit(key.address(chain()), STAKE * 2).unwrap();
        }
        let stake = user(
            &seller,
            AiServiceTxDataV1::StakeForEnergy {
                owner: seller.address(chain()),
                amount_na: STAKE,
            },
            0,
            None,
        );
        commit(&ledger, 1, &[stake]).unwrap();
        (ledger, seller, buyer)
    }
    fn user(
        k: &KeyPair,
        data: AiServiceTxDataV1,
        nonce: u64,
        payment: Option<Amount>,
    ) -> Transaction {
        let mut tx = Transaction::ai_service_v1(chain(), data, nonce, 1);
        if let Some(amount) = payment {
            tx.coin_data.from[0].amount = amount.max(1);
        }
        tx.sign(&PqHighEngine, k).unwrap();
        if payment == Some(0) {
            tx.coin_data.from[0].amount = 0;
        }
        tx
    }
    fn order(seller: &KeyPair, id: u8, energy: u64) -> Transaction {
        user(
            seller,
            AiServiceTxDataV1::PlaceRentalOrder {
                seller: seller.address(chain()),
                order_id: NulsHash::from_bytes([id; 64]),
                energy_amount: energy,
                price_per_energy: 7,
                duration_epochs: 3,
            },
            1,
            None,
        )
    }
    fn matched(buyer: &KeyPair, id: u8, energy: u64, payment: Amount) -> Transaction {
        user(
            buyer,
            AiServiceTxDataV1::MatchRentalOrder {
                buyer: buyer.address(chain()),
                order_id: NulsHash::from_bytes([id; 64]),
                energy_amount: energy,
                lock_epochs: 3,
            },
            0,
            Some(payment),
        )
    }
    fn epoch_tick(height: u64) -> Transaction {
        Transaction::ai_service_v1(
            chain(),
            AiServiceTxDataV1::ServiceEpochTransition { height },
            0,
            height,
        )
    }
    fn settle(id: NulsHash, time: u64) -> Transaction {
        Transaction::ai_service_v1(
            chain(),
            AiServiceTxDataV1::SettleEnergyRental { rental_id: id },
            0,
            time,
        )
    }
    fn commit(l: &TestLedger, h: u64, t: &[Transaction]) -> Result<NulsHash> {
        l.commit_block_txs_at_height_with_registry(h, t, &CryptoRegistry::new())
    }
    fn rollback(l: &TestLedger, h: u64, t: &[Transaction]) -> NulsHash {
        l.rollback_block_txs_at_height_with_registry(h, t, &CryptoRegistry::new())
            .unwrap()
    }
    fn balance(l: &TestLedger, k: &KeyPair) -> AccountState {
        l.load_account(&k.address(chain())).unwrap().unwrap()
    }
    #[test]
    fn funded_rental_exact_payment_epoch_payout_replay_and_reversal() {
        let (l, s, b) = fixture();
        let initial = l.state_root().unwrap();
        let o = order(&s, 1, 100);
        let root_o = commit(&l, 2, &[o.clone()]).unwrap();
        let t = matched(&b, 1, 100, 2100);
        let root_match = commit(&l, 3, &[t.clone()]).unwrap();
        assert_eq!(balance(&l, &b).balance, STAKE * 2 - 2100);
        assert_eq!(balance(&l, &b).locked_balance, 0);
        assert_eq!(balance(&l, &s).locked_balance, STAKE);
        assert_eq!(l.energy_stake_locked(&s.address(chain())).unwrap(), STAKE);
        let first = settle(t.hash(), 5);
        let first_transactions = vec![epoch_tick(AI_RENTAL_EPOCH_BLOCKS), first.clone()];
        let root_first = commit(&l, AI_RENTAL_EPOCH_BLOCKS, &first_transactions).unwrap();
        assert_eq!(balance(&l, &s).balance, STAKE + 700);
        assert_eq!(
            l.canonical_rental(&t.hash())
                .unwrap()
                .unwrap()
                .escrow_remaining,
            1400
        );
        assert!(commit(&l, AI_RENTAL_EPOCH_BLOCKS, &[settle(t.hash(), 6)]).is_err());
        assert_eq!(l.state_root().unwrap(), root_first);
        let last = settle(t.hash(), 9);
        let last_transactions = vec![epoch_tick(3 * AI_RENTAL_EPOCH_BLOCKS), last.clone()];
        let root_last = commit(&l, 3 * AI_RENTAL_EPOCH_BLOCKS, &last_transactions).unwrap();
        assert_eq!(balance(&l, &s).balance, STAKE + 2100);
        assert_eq!(
            l.canonical_rental(&t.hash())
                .unwrap()
                .unwrap()
                .escrow_remaining,
            0
        );
        assert!(commit(&l, 4 * AI_RENTAL_EPOCH_BLOCKS, &[settle(t.hash(), 10)]).is_err());
        let mut c = DeterministicStateCommitment::new();
        for (k, v) in l.engine.iterator(LEDGER_STATE_CF, b"") {
            c.update(&k, &v).unwrap();
        }
        c.commit().unwrap();
        let reopened =
            Ledger::new(l.engine.clone(), Arc::new(Mutex::new(c))).with_ai_rental_policy(policy());
        assert_eq!(reopened.state_root().unwrap(), root_last);
        assert_eq!(
            rollback(&reopened, 3 * AI_RENTAL_EPOCH_BLOCKS, &last_transactions),
            root_first
        );
        assert_eq!(
            commit(&reopened, 3 * AI_RENTAL_EPOCH_BLOCKS, &last_transactions).unwrap(),
            root_last
        );
        rollback(&reopened, 3 * AI_RENTAL_EPOCH_BLOCKS, &last_transactions);
        assert_eq!(
            rollback(&reopened, AI_RENTAL_EPOCH_BLOCKS, &first_transactions),
            root_match
        );
        assert_eq!(rollback(&reopened, 3, &[t]), root_o);
        assert_eq!(rollback(&reopened, 2, &[o]), initial);
    }
    #[test]
    fn malicious_matches_unknown_early_forged_and_duplicate_settlement_are_atomic() {
        let (l, s, b) = fixture();
        commit(&l, 2, &[order(&s, 2, 100)]).unwrap();
        let before = l.state_root().unwrap();
        let buyer_before = balance(&l, &b);
        for payment in [0, 700, 2099, 2101, u128::MAX] {
            assert!(commit(&l, 3, &[matched(&b, 2, 100, payment)]).is_err());
            assert_eq!(l.state_root().unwrap(), before);
            assert_eq!(balance(&l, &b), buyer_before);
        }
        let t = matched(&b, 2, 100, 2100);
        commit(&l, 3, &[t.clone()]).unwrap();
        let funded = l.state_root().unwrap();
        for tx in [settle(NulsHash::digest(b"unknown"), 1), settle(t.hash(), 1)] {
            assert!(commit(&l, 4, &[tx]).is_err());
            assert_eq!(l.state_root().unwrap(), funded);
        }
        let mut forged = settle(t.hash(), 1);
        forged.nonce = 1;
        assert!(commit(&l, AI_RENTAL_EPOCH_BLOCKS, &[forged]).is_err());
        assert_eq!(l.state_root().unwrap(), funded);
        let cancel = user(
            &s,
            AiServiceTxDataV1::CancelRentalOrder {
                seller: s.address(chain()),
                order_id: NulsHash::from_bytes([2; 64]),
            },
            2,
            None,
        );
        assert!(commit(&l, 4, &[cancel]).is_err());
        assert_eq!(l.state_root().unwrap(), funded);
    }
    #[test]
    fn disabled_markerless_wrong_chain_and_legacy_payload_cannot_execute() {
        let (l, s, _) = fixture();
        let tx = order(&s, 3, 100);
        let before = l.state_root().unwrap();
        let disabled = Ledger::new(l.engine.clone(), l.commitment.clone());
        assert!(commit(&disabled, 2, &[tx.clone()]).is_err());
        assert!(disabled.verify_coin_data(&tx).is_err());
        let mut wrong = policy();
        wrong.chain_id = 2;
        let wrong =
            Ledger::new(l.engine.clone(), l.commitment.clone()).with_ai_rental_policy(wrong);
        assert!(commit(&wrong, 2, &[tx.clone()]).is_err());
        let mut legacy = tx.clone();
        legacy.tx_data[0] = 2;
        assert!(commit(&l, 2, &[legacy]).is_err());
        assert_eq!(l.state_root().unwrap(), before);
        let missing = Ledger::new(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        )
        .with_ai_rental_policy(policy());
        missing.create_account(s.address(chain())).unwrap();
        assert!(missing.initialize_ai_rental_genesis().is_err());
        assert!(commit(&missing, 2, &[tx]).is_err());
    }
    #[test]
    fn allocation_reservations_prevent_overbooking_unstake_and_cross_scope_unlocks() {
        let (l, s, b) = fixture();
        commit(&l, 2, &[order(&s, 4, 49_900)]).unwrap();
        let before = l.state_root().unwrap();
        let mut second = order(&s, 5, 101);
        second.nonce = 2;
        second.signatures.clear();
        second.sign(&PqHighEngine, &s).unwrap();
        let unstake = user(
            &s,
            AiServiceTxDataV1::UnstakeEnergy {
                owner: s.address(chain()),
                amount_na: STAKE,
            },
            2,
            None,
        );
        let delegation = user(
            &s,
            AiServiceTxDataV1::DelegateEnergy {
                delegator: s.address(chain()),
                receiver: b.address(chain()),
                amount: 101,
                lock_epochs: 3,
            },
            2,
            None,
        );
        for tx in [second, unstake, delegation] {
            assert!(commit(&l, 3, &[tx]).is_err());
            assert_eq!(l.state_root().unwrap(), before);
        }
        let t = matched(&b, 4, 100, 2100);
        commit(&l, 3, &[t]).unwrap();
        assert_eq!(balance(&l, &s).locked_balance, STAKE);
    }
    #[test]
    fn competing_matches_and_multi_transaction_failure_cannot_double_spend() {
        let (l, s, b) = fixture();
        commit(&l, 2, &[order(&s, 6, 100)]).unwrap();
        let before = l.state_root().unwrap();
        let tx = matched(&b, 6, 100, 2100);
        assert!(commit(&l, 3, &[tx.clone(), tx.clone()]).is_err());
        assert_eq!(l.state_root().unwrap(), before);
        let l = Arc::new(l);
        let handles = (0..2)
            .map(|_| {
                let l = Ledger::new(l.engine.clone(), l.commitment.clone())
                    .with_ai_rental_policy(policy());
                let tx = tx.clone();
                std::thread::spawn(move || commit(&l, 3, &[tx]))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|r| r.is_ok())
                .count(),
            1
        );
        assert_eq!(balance(&l, &b).balance, STAKE * 2 - 2100);
    }
    #[test]
    fn unfilled_cancel_releases_only_order_reservation_and_rolls_back() {
        let (l, s, _) = fixture();
        commit(&l, 2, &[order(&s, 7, 100)]).unwrap();
        let before = l.state_root().unwrap();
        let cancel = user(
            &s,
            AiServiceTxDataV1::CancelRentalOrder {
                seller: s.address(chain()),
                order_id: NulsHash::from_bytes([7; 64]),
            },
            2,
            None,
        );
        commit(&l, 3, &[cancel.clone()]).unwrap();
        assert_eq!(balance(&l, &s).locked_balance, STAKE);
        assert_eq!(rollback(&l, 3, &[cancel]), before);
    }
    #[test]
    fn real_decimals_graph_cycles_receiver_limit_and_signed_reclaim_are_canonical() {
        let (l, a, b) = fixture();
        assert_eq!(nuls_transaction::stake_energy_v3(STAKE), Some(100_000));
        let b_stake = user(
            &b,
            AiServiceTxDataV1::StakeForEnergy {
                owner: b.address(chain()),
                amount_na: STAKE,
            },
            0,
            None,
        );
        commit(&l, 2, &[b_stake]).unwrap();
        let grant = user(
            &a,
            AiServiceTxDataV1::DelegateEnergy {
                delegator: a.address(chain()),
                receiver: b.address(chain()),
                amount: 1000,
                lock_epochs: 1,
            },
            1,
            None,
        );
        let prior = l.state_root().unwrap();
        let granted = commit(&l, 3, &[grant.clone()]).unwrap();
        let reciprocal = user(
            &b,
            AiServiceTxDataV1::DelegateEnergy {
                delegator: b.address(chain()),
                receiver: a.address(chain()),
                amount: 100,
                lock_epochs: 1,
            },
            1,
            None,
        );
        assert!(commit(&l, 4, &[reciprocal.clone()]).is_err());
        assert_eq!(l.state_root().unwrap(), granted);
        let early = user(
            &a,
            AiServiceTxDataV1::ReclaimEnergyDelegation {
                delegator: a.address(chain()),
                delegation_hash: grant.hash(),
            },
            2,
            None,
        );
        assert!(commit(&l, 4, &[early.clone()]).is_err());
        let unauthorized = user(
            &b,
            AiServiceTxDataV1::ReclaimEnergyDelegation {
                delegator: b.address(chain()),
                delegation_hash: grant.hash(),
            },
            1,
            None,
        );
        assert!(commit(&l, AI_RENTAL_EPOCH_BLOCKS, &[unauthorized]).is_err());
        assert_eq!(l.state_root().unwrap(), granted);
        let recovery = vec![epoch_tick(AI_RENTAL_EPOCH_BLOCKS), early.clone()];
        let recovered = commit(&l, AI_RENTAL_EPOCH_BLOCKS, &recovery).unwrap();
        let duplicate = user(
            &a,
            AiServiceTxDataV1::ReclaimEnergyDelegation {
                delegator: a.address(chain()),
                delegation_hash: grant.hash(),
            },
            3,
            None,
        );
        assert!(commit(&l, AI_RENTAL_EPOCH_BLOCKS, &[duplicate]).is_err());
        assert_eq!(l.state_root().unwrap(), recovered);
        commit(&l, AI_RENTAL_EPOCH_BLOCKS, &[reciprocal.clone()]).unwrap();
        rollback(&l, AI_RENTAL_EPOCH_BLOCKS, &[reciprocal]);
        assert_eq!(rollback(&l, AI_RENTAL_EPOCH_BLOCKS, &recovery), granted);
        assert_eq!(rollback(&l, 3, &[grant]), prior);
        let cap = user(
            &b,
            AiServiceTxDataV1::ClaimEnergy {
                provider: b.address(chain()),
                reward_id: NulsHash::digest(b"receiver-cap"),
                energy_amount: 499_900_000,
            },
            1,
            None,
        );
        commit(&l, 3, &[cap]).unwrap();
        let before = l.state_root().unwrap();
        let over = user(
            &a,
            AiServiceTxDataV1::DelegateEnergy {
                delegator: a.address(chain()),
                receiver: b.address(chain()),
                amount: 1000,
                lock_epochs: 0,
            },
            1,
            None,
        );
        assert!(commit(&l, 4, &[over]).is_err());
        assert_eq!(l.state_root().unwrap(), before);
    }
    #[test]
    fn unlocked_delegation_reclaims_immediately_and_default_profile_rejects_215() {
        let (l, a, b) = fixture();
        let delegation = user(
            &a,
            AiServiceTxDataV1::DelegateEnergy {
                delegator: a.address(chain()),
                receiver: b.address(chain()),
                amount: 100,
                lock_epochs: 0,
            },
            1,
            None,
        );
        commit(&l, 2, &[delegation.clone()]).unwrap();
        let before = l.state_root().unwrap();
        let reclaim = user(
            &a,
            AiServiceTxDataV1::ReclaimEnergyDelegation {
                delegator: a.address(chain()),
                delegation_hash: delegation.hash(),
            },
            2,
            None,
        );
        let disabled = Ledger::new(l.engine.clone(), l.commitment.clone());
        assert!(commit(&disabled, 3, &[reclaim.clone()]).is_err());
        assert_eq!(l.state_root().unwrap(), before);
        commit(&l, 3, &[reclaim.clone()]).unwrap();
        assert_eq!(rollback(&l, 3, &[reclaim]), before);
    }
}
