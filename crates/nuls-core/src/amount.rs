use crate::error::{CoreError, Result};

pub type Amount = u128;

pub const NAI_PER_NULS: Amount = 10_000;
pub const NA_PER_NAI: Amount = 100_000_000;
pub const NA_PER_NULS: Amount = NAI_PER_NULS * NA_PER_NAI;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CheckedAmount(Amount);

impl CheckedAmount {
    pub const ZERO: Self = Self(0);

    pub const fn from_na(value: Amount) -> Self {
        Self(value)
    }

    pub fn from_nai(value: Amount) -> Result<Self> {
        value
            .checked_mul(NA_PER_NAI)
            .map(Self)
            .ok_or(CoreError::AmountOverflow)
    }

    pub fn from_nuls(value: Amount) -> Result<Self> {
        value
            .checked_mul(NA_PER_NULS)
            .map(Self)
            .ok_or(CoreError::AmountOverflow)
    }

    pub const fn as_na(self) -> Amount {
        self.0
    }

    pub fn checked_add(self, other: Self) -> Result<Self> {
        self.0
            .checked_add(other.0)
            .map(Self)
            .ok_or(CoreError::AmountOverflow)
    }

    pub fn checked_sub(self, other: Self) -> Result<Self> {
        self.0
            .checked_sub(other.0)
            .map(Self)
            .ok_or(CoreError::AmountUnderflow)
    }
}

impl From<Amount> for CheckedAmount {
    fn from(value: Amount) -> Self {
        Self::from_na(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_constants_are_canonical() {
        assert_eq!(NAI_PER_NULS, 10_000);
        assert_eq!(NA_PER_NAI, 100_000_000);
        assert_eq!(NA_PER_NULS, 1_000_000_000_000);
        assert_eq!(CheckedAmount::from_nuls(1).unwrap().as_na(), NA_PER_NULS);
    }

    #[test]
    fn checked_amount_rejects_overflow_and_underflow() {
        assert_eq!(
            CheckedAmount::from_na(Amount::MAX)
                .checked_add(CheckedAmount::from_na(1))
                .unwrap_err(),
            CoreError::AmountOverflow
        );
        assert_eq!(
            CheckedAmount::from_na(0)
                .checked_sub(CheckedAmount::from_na(1))
                .unwrap_err(),
            CoreError::AmountUnderflow
        );
    }
}
