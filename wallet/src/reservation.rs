//! Coins held for an owner, a trade id (ADR-0003 D4 (e)). Each outpoint has at most one owner, a
//! hold is taken by compare-and-set and ends only by the owner's release. An outpoint may be held
//! before its coin exists, such as the Redirect reserve, an output of a Deposit Tx not yet signed.

use std::collections::BTreeMap;

use bdk_wallet::bitcoin::OutPoint;

use crate::error::{Result, WalletErrorKind};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoinReservations(BTreeMap<OutPoint, String>);

impl CoinReservations {
    /// The outpoints of `outpoints` that `owner` does not hold yet, each once, or
    /// [`WalletErrorKind::AlreadyReserved`] for the first one another owner holds. Changes nothing,
    /// so that a caller can persist the new holds before it takes them with [`Self::insert`].
    pub fn new_holds(&self, owner: &str, outpoints: &[OutPoint]) -> Result<Vec<OutPoint>> {
        let mut new = Vec::new();
        for outpoint in outpoints {
            match self.0.get(outpoint) {
                Some(holder) if holder == owner => {}
                Some(_) => return Err(WalletErrorKind::AlreadyReserved(*outpoint)),
                None if !new.contains(outpoint) => new.push(*outpoint),
                None => {}
            }
        }
        Ok(new)
    }

    /// Holds `outpoints` for `owner`, as [`Self::new_holds`] returned them.
    pub fn insert(&mut self, owner: &str, outpoints: &[OutPoint]) {
        for outpoint in outpoints {
            self.0.insert(*outpoint, owner.to_owned());
        }
    }

    /// Holds `outpoints` for `owner`: all or, on error, none. Returns the ones it did not hold yet.
    pub fn reserve(&mut self, owner: &str, outpoints: &[OutPoint]) -> Result<Vec<OutPoint>> {
        let new = self.new_holds(owner, outpoints)?;
        self.insert(owner, &new);
        Ok(new)
    }

    /// The outpoints `owner` holds.
    pub fn held_by(&self, owner: &str) -> Vec<OutPoint> {
        self.0
            .iter()
            .filter(|(_, holder)| *holder == owner)
            .map(|(outpoint, _)| *outpoint)
            .collect()
    }

    /// Ends every hold of `owner` and returns its outpoints.
    pub fn release(&mut self, owner: &str) -> Vec<OutPoint> {
        let held = self.held_by(owner);
        for outpoint in &held {
            self.0.remove(outpoint);
        }
        held
    }

    pub fn owner_of(&self, outpoint: OutPoint) -> Option<&str> {
        self.0.get(&outpoint).map(String::as_str)
    }

    /// Every hold, as `(outpoint, owner)`.
    pub fn to_vec(&self) -> Vec<(OutPoint, String)> {
        self.0
            .iter()
            .map(|(outpoint, owner)| (*outpoint, owner.clone()))
            .collect()
    }
}

impl FromIterator<(OutPoint, String)> for CoinReservations {
    fn from_iter<I: IntoIterator<Item = (OutPoint, String)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::Txid;
    use bdk_wallet::bitcoin::hashes::Hash as _;

    use super::*;

    fn outpoint(vout: u32) -> OutPoint {
        OutPoint::new(Txid::all_zeros(), vout)
    }

    #[test]
    fn a_hold_is_taken_once_and_kept_from_another_owner() {
        let mut holds = CoinReservations::default();
        assert_eq!(
            holds
                .reserve("a", &[outpoint(0), outpoint(1), outpoint(0)])
                .unwrap(),
            vec![outpoint(0), outpoint(1)]
        );
        // Idempotent for the owner, compare-and-set for anyone else.
        assert_eq!(holds.reserve("a", &[outpoint(1)]).unwrap(), vec![]);
        assert!(matches!(
            holds.reserve("b", &[outpoint(2), outpoint(1)]),
            Err(WalletErrorKind::AlreadyReserved(o)) if o == outpoint(1)
        ));
        assert_eq!(holds.owner_of(outpoint(2)), None, "all or nothing");
        assert_eq!(holds.owner_of(outpoint(1)), Some("a"));
    }

    #[test]
    fn a_release_ends_the_owners_holds_only() {
        let mut holds = CoinReservations::default();
        holds.reserve("a", &[outpoint(0)]).unwrap();
        holds.reserve("b", &[outpoint(1)]).unwrap();
        assert_eq!(holds.release("a"), vec![outpoint(0)]);
        assert_eq!(
            holds.release("a"),
            vec![],
            "a second release changes nothing"
        );
        assert_eq!(holds.to_vec(), vec![(outpoint(1), "b".to_owned())]);
        assert_eq!(
            holds.reserve("b", &[outpoint(0)]).unwrap(),
            vec![outpoint(0)]
        );
    }
}
