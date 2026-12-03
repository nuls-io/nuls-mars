use std::collections::HashMap;

use nuls_core::serialize::{NulsDecode, NulsReader};
use nuls_core::{Address, Amount, NulsEncode, NulsHash};
use sha3::{Digest, Sha3_512};

use crate::{AiServiceError, Result};

const RENTAL_ORDER_VERSION_V1: u8 = 3;
const RENTAL_VERSION_V1: u8 = 3;
const RENTAL_ID_DOMAIN: &[u8] = b"NULS-MARS:AI-RENTAL-ID:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RentalOrderStatus {
    Open,
    PartiallyFilled,
    Filled,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RentalStatus {
    Active,
    Settled,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RentalOrder {
    pub order_id: NulsHash,
    pub seller: Address,
    pub energy_amount: u64,
    pub remaining_energy: u64,
    pub price_per_energy: Amount,
    pub duration_epochs: u16,
    pub created_epoch: u64,
    pub status: RentalOrderStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergyRental {
    pub rental_id: NulsHash,
    pub order_id: NulsHash,
    pub seller: Address,
    pub buyer: Address,
    pub energy_amount: u64,
    pub price_per_energy: Amount,
    pub price_total: Amount,
    pub start_epoch: u64,
    pub end_epoch: u64,
    pub paid_until_epoch: u64,
    pub status: RentalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RentalConfig {
    pub max_orders: usize,
    pub max_rentals: usize,
    pub max_supply_per_seller: u64,
    pub min_duration_epochs: u16,
    pub max_duration_epochs: u16,
}

impl Default for RentalConfig {
    fn default() -> Self {
        Self {
            max_orders: 8_192,
            max_rentals: 32_768,
            max_supply_per_seller: 100_000_000,
            min_duration_epochs: 1,
            max_duration_epochs: 30,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RentalMarket {
    orders: HashMap<NulsHash, RentalOrder>,
    rentals: HashMap<NulsHash, EnergyRental>,
    config: RentalConfig,
}

impl Default for RentalMarket {
    fn default() -> Self {
        Self::new(RentalConfig::default())
    }
}

impl RentalMarket {
    pub fn new(config: RentalConfig) -> Self {
        Self {
            orders: HashMap::new(),
            rentals: HashMap::new(),
            config,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.orders.clear();
        self.rentals.clear();
    }

    pub fn config(&self) -> &RentalConfig {
        &self.config
    }

    pub fn order(&self, order_id: &NulsHash) -> Option<&RentalOrder> {
        self.orders.get(order_id)
    }

    pub fn rental(&self, rental_id: &NulsHash) -> Option<&EnergyRental> {
        self.rentals.get(rental_id)
    }

    pub fn orders(&self) -> impl Iterator<Item = &RentalOrder> {
        self.orders.values()
    }

    pub fn rentals(&self) -> impl Iterator<Item = &EnergyRental> {
        self.rentals.values()
    }

    pub fn open_orders(&self) -> Vec<RentalOrder> {
        self.orders
            .values()
            .filter(|order| {
                matches!(
                    order.status,
                    RentalOrderStatus::Open | RentalOrderStatus::PartiallyFilled
                )
            })
            .cloned()
            .collect()
    }

    pub fn active_rentals(&self) -> Vec<EnergyRental> {
        self.rentals
            .values()
            .filter(|rental| rental.status == RentalStatus::Active)
            .cloned()
            .collect()
    }

    pub fn place_order(
        &mut self,
        seller: Address,
        order_id: NulsHash,
        energy_amount: u64,
        price_per_energy: Amount,
        duration_epochs: u16,
        current_epoch: u64,
    ) -> Result<()> {
        if order_id == NulsHash::default()
            || energy_amount == 0
            || price_per_energy == 0
            || duration_epochs < self.config.min_duration_epochs
            || duration_epochs > self.config.max_duration_epochs
        {
            return Err(AiServiceError::RentalDurationInvalid);
        }
        if self.orders.contains_key(&order_id) {
            return Err(AiServiceError::RentalOrderAlreadyExists);
        }
        if self.orders.len() >= self.config.max_orders {
            return Err(AiServiceError::RentalCapacityExceeded);
        }
        let seller_supply = self
            .orders
            .values()
            .filter(|order| {
                order.seller == seller
                    && matches!(
                        order.status,
                        RentalOrderStatus::Open | RentalOrderStatus::PartiallyFilled
                    )
            })
            .try_fold(0u64, |total, order| {
                total.checked_add(order.remaining_energy)
            })
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "summing seller rental supply",
            })?;
        if seller_supply
            .checked_add(energy_amount)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "checking seller rental supply",
            })?
            > self.config.max_supply_per_seller
        {
            return Err(AiServiceError::RentalCapacityExceeded);
        }
        self.orders.insert(
            order_id,
            RentalOrder {
                order_id,
                seller,
                energy_amount,
                remaining_energy: energy_amount,
                price_per_energy,
                duration_epochs,
                created_epoch: current_epoch,
                status: RentalOrderStatus::Open,
            },
        );
        Ok(())
    }

    pub fn cancel_order(&mut self, seller: Address, order_id: &NulsHash) -> Result<()> {
        let order = self
            .orders
            .get_mut(order_id)
            .ok_or(AiServiceError::RentalOrderNotFound)?;
        if order.seller != seller {
            return Err(AiServiceError::RentalSellerMismatch);
        }
        if order.status != RentalOrderStatus::Open || order.remaining_energy != order.energy_amount
        {
            return Err(AiServiceError::RentalOrderClosed);
        }
        order.status = RentalOrderStatus::Cancelled;
        Ok(())
    }

    pub fn match_order(
        &mut self,
        buyer: Address,
        order_id: &NulsHash,
        energy_amount: u64,
        lock_epochs: u16,
        current_epoch: u64,
    ) -> Result<EnergyRental> {
        let id = rental_id(order_id, &buyer, current_epoch, self.rentals.len() as u64);
        self.match_order_with_id(
            id,
            buyer,
            order_id,
            energy_amount,
            lock_epochs,
            current_epoch,
        )
    }

    pub fn match_order_with_id(
        &mut self,
        rental_id: NulsHash,
        buyer: Address,
        order_id: &NulsHash,
        energy_amount: u64,
        lock_epochs: u16,
        current_epoch: u64,
    ) -> Result<EnergyRental> {
        if energy_amount == 0 || self.rentals.contains_key(&rental_id) {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        let order = self
            .orders
            .get_mut(order_id)
            .ok_or(AiServiceError::RentalOrderNotFound)?;
        if order.seller == buyer {
            return Err(AiServiceError::RentalSellerMismatch);
        }
        if !matches!(
            order.status,
            RentalOrderStatus::Open | RentalOrderStatus::PartiallyFilled
        ) {
            return Err(AiServiceError::RentalOrderClosed);
        }
        if energy_amount > order.remaining_energy {
            return Err(AiServiceError::RentalAmountExceeded);
        }
        if self.rentals.len() >= self.config.max_rentals {
            return Err(AiServiceError::RentalCapacityExceeded);
        }
        if lock_epochs == 0 || lock_epochs != order.duration_epochs {
            return Err(AiServiceError::RentalDurationInvalid);
        }
        let duration = lock_epochs;
        let end_epoch = current_epoch.checked_add(u64::from(duration)).ok_or(
            AiServiceError::ArithmeticOverflow {
                operation: "calculating rental end epoch",
            },
        )?;
        let price_total = order
            .price_per_energy
            .checked_mul(u128::from(energy_amount))
            .and_then(|v| v.checked_mul(u128::from(duration)))
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "calculating rental price",
            })?;
        let rental = EnergyRental {
            rental_id,
            order_id: *order_id,
            seller: order.seller,
            buyer,
            energy_amount,
            price_per_energy: order.price_per_energy,
            price_total,
            start_epoch: current_epoch,
            end_epoch,
            paid_until_epoch: current_epoch,
            status: RentalStatus::Active,
        };
        order.remaining_energy -= energy_amount;
        order.status = if order.remaining_energy == 0 {
            RentalOrderStatus::Filled
        } else {
            RentalOrderStatus::PartiallyFilled
        };
        self.rentals.insert(rental_id, rental.clone());
        Ok(rental)
    }

    pub fn settle(&mut self, rental_id: &NulsHash, current_epoch: u64) -> Result<EnergyRental> {
        let rental = self
            .rentals
            .get_mut(rental_id)
            .ok_or(AiServiceError::RentalNotFound)?;
        if rental.status != RentalStatus::Active {
            return Err(AiServiceError::RentalAlreadySettled);
        }
        let until = current_epoch.min(rental.end_epoch);
        if until <= rental.paid_until_epoch {
            return Err(AiServiceError::RentalNotMature);
        }
        rental.paid_until_epoch = until;
        if until == rental.end_epoch {
            rental.status = RentalStatus::Settled;
        }
        Ok(rental.clone())
    }

    pub fn restore_order(&mut self, order: RentalOrder) {
        self.orders.insert(order.order_id, order);
    }

    pub fn restore_rental(&mut self, rental: EnergyRental) {
        self.rentals.insert(rental.rental_id, rental);
    }
}

pub fn encode_rental_order(order: &RentalOrder, out: &mut Vec<u8>) {
    RENTAL_ORDER_VERSION_V1.encode(out);
    order.order_id.encode(out);
    order.seller.encode(out);
    order.energy_amount.encode(out);
    order.remaining_energy.encode(out);
    order.price_per_energy.encode(out);
    order.duration_epochs.encode(out);
    order.created_epoch.encode(out);
    encode_order_status(order.status).encode(out);
}

pub fn decode_rental_order(input: &[u8]) -> Result<RentalOrder> {
    let mut reader = NulsReader::new(input);
    let version = u8::decode(&mut reader).map_err(decode_core)?;
    if version != RENTAL_ORDER_VERSION_V1 {
        return Err(AiServiceError::StorageFailure(format!(
            "unsupported rental order version {version}"
        )));
    }
    let order = RentalOrder {
        order_id: NulsHash::decode(&mut reader).map_err(decode_core)?,
        seller: Address::decode(&mut reader).map_err(decode_core)?,
        energy_amount: u64::decode(&mut reader).map_err(decode_core)?,
        remaining_energy: u64::decode(&mut reader).map_err(decode_core)?,
        price_per_energy: Amount::decode(&mut reader).map_err(decode_core)?,
        duration_epochs: u16::decode(&mut reader).map_err(decode_core)?,
        created_epoch: u64::decode(&mut reader).map_err(decode_core)?,
        status: decode_order_status(u8::decode(&mut reader).map_err(decode_core)?)?,
    };
    ensure_finished(&reader)?;
    Ok(order)
}

pub fn encode_rental(rental: &EnergyRental, out: &mut Vec<u8>) {
    RENTAL_VERSION_V1.encode(out);
    rental.rental_id.encode(out);
    rental.order_id.encode(out);
    rental.seller.encode(out);
    rental.buyer.encode(out);
    rental.energy_amount.encode(out);
    rental.price_per_energy.encode(out);
    rental.price_total.encode(out);
    rental.start_epoch.encode(out);
    rental.end_epoch.encode(out);
    rental.paid_until_epoch.encode(out);
    encode_rental_status(rental.status).encode(out);
}

pub fn decode_rental(input: &[u8]) -> Result<EnergyRental> {
    let mut reader = NulsReader::new(input);
    let version = u8::decode(&mut reader).map_err(decode_core)?;
    if version != RENTAL_VERSION_V1 {
        return Err(AiServiceError::StorageFailure(format!(
            "unsupported rental version {version}"
        )));
    }
    let rental = EnergyRental {
        rental_id: NulsHash::decode(&mut reader).map_err(decode_core)?,
        order_id: NulsHash::decode(&mut reader).map_err(decode_core)?,
        seller: Address::decode(&mut reader).map_err(decode_core)?,
        buyer: Address::decode(&mut reader).map_err(decode_core)?,
        energy_amount: u64::decode(&mut reader).map_err(decode_core)?,
        price_per_energy: Amount::decode(&mut reader).map_err(decode_core)?,
        price_total: Amount::decode(&mut reader).map_err(decode_core)?,
        start_epoch: u64::decode(&mut reader).map_err(decode_core)?,
        end_epoch: u64::decode(&mut reader).map_err(decode_core)?,
        paid_until_epoch: u64::decode(&mut reader).map_err(decode_core)?,
        status: decode_rental_status(u8::decode(&mut reader).map_err(decode_core)?)?,
    };
    ensure_finished(&reader)?;
    Ok(rental)
}

fn rental_id(order_id: &NulsHash, buyer: &Address, epoch: u64, ordinal: u64) -> NulsHash {
    let mut hasher = Sha3_512::new();
    hasher.update(RENTAL_ID_DOMAIN);
    hasher.update(order_id.as_bytes());
    hasher.update(buyer.as_bytes());
    hasher.update(epoch.to_be_bytes());
    hasher.update(ordinal.to_be_bytes());
    let digest: [u8; 64] = hasher.finalize().into();
    NulsHash::from_bytes(digest)
}

fn encode_order_status(status: RentalOrderStatus) -> u8 {
    match status {
        RentalOrderStatus::Open => 1,
        RentalOrderStatus::PartiallyFilled => 2,
        RentalOrderStatus::Filled => 3,
        RentalOrderStatus::Cancelled => 4,
    }
}

fn decode_order_status(status: u8) -> Result<RentalOrderStatus> {
    match status {
        1 => Ok(RentalOrderStatus::Open),
        2 => Ok(RentalOrderStatus::PartiallyFilled),
        3 => Ok(RentalOrderStatus::Filled),
        4 => Ok(RentalOrderStatus::Cancelled),
        other => Err(AiServiceError::StorageFailure(format!(
            "unknown rental order status {other}"
        ))),
    }
}

fn encode_rental_status(status: RentalStatus) -> u8 {
    match status {
        RentalStatus::Active => 1,
        RentalStatus::Settled => 2,
        RentalStatus::Cancelled => 3,
    }
}

fn decode_rental_status(status: u8) -> Result<RentalStatus> {
    match status {
        1 => Ok(RentalStatus::Active),
        2 => Ok(RentalStatus::Settled),
        3 => Ok(RentalStatus::Cancelled),
        other => Err(AiServiceError::StorageFailure(format!(
            "unknown rental status {other}"
        ))),
    }
}

fn ensure_finished(reader: &NulsReader<'_>) -> Result<()> {
    if reader.is_finished() {
        Ok(())
    } else {
        Err(AiServiceError::StorageFailure(
            "trailing bytes in rental record".to_owned(),
        ))
    }
}

fn decode_core(error: nuls_core::CoreError) -> AiServiceError {
    AiServiceError::StorageFailure(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(seed: u8) -> Address {
        Address::from_public_key_hash(
            nuls_core::ChainId::new(1).unwrap(),
            nuls_core::AddressType::External,
            nuls_core::CryptoSuite::Ed25519,
            [seed; nuls_core::NulsHash::LENGTH],
        )
    }

    #[test]
    fn rental_order_match_and_settlement_are_bounded_and_reversible() {
        let seller = address(1);
        let buyer = address(2);
        let order_id = NulsHash::from_bytes([3; 64]);
        let mut market = RentalMarket::default();
        market.place_order(seller, order_id, 100, 7, 2, 10).unwrap();
        let rental = market.match_order(buyer, &order_id, 40, 2, 10).unwrap();
        assert_eq!(market.order(&order_id).unwrap().remaining_energy, 60);
        assert_eq!(rental.price_total, 560);
        assert!(matches!(
            market.settle(&rental.rental_id, 10),
            Err(AiServiceError::RentalNotMature)
        ));
        let settled = market.settle(&rental.rental_id, 12).unwrap();
        assert_eq!(settled.status, RentalStatus::Settled);
    }

    #[test]
    fn rental_records_round_trip() {
        let order = RentalOrder {
            order_id: NulsHash::from_bytes([3; 64]),
            seller: address(1),
            energy_amount: 10,
            remaining_energy: 5,
            price_per_energy: 9,
            duration_epochs: 2,
            created_epoch: 4,
            status: RentalOrderStatus::PartiallyFilled,
        };
        let mut encoded = Vec::new();
        encode_rental_order(&order, &mut encoded);
        assert_eq!(decode_rental_order(&encoded).unwrap(), order);
    }
}
