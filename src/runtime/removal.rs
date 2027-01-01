//! When a PTLC entry that left the contract's account pool counts as gone.
//!
//! `getById` reads the account pool, so an entry disappears as soon as a
//! receive that removes it is in the pool, before any momentum holds that
//! receive. The contract's blocks are confirmed in height order, and the
//! receive is at or below the contract's frontier when the entry is first
//! seen missing. So the removal is deep enough once the block that was the
//! frontier then is. An account block's hash commits to the blocks below
//! it, so that block still being at its height means the chain below it,
//! and with it the receive, is unchanged. If another block has taken its
//! place, the receive may have moved higher, and the check starts again
//! from the new frontier.
//!
//! A node that is still syncing, or that lost its data, misses the entry as
//! well, although nothing removed it: it has not reached the Create. So has
//! a node whose chain dropped the Create. An entry counts as gone only on a
//! chain where the contract has received its Create.

use super::json;
use crate::nom::{
    Hash, PTLC_CONTRACT,
    client::{Confirmation, NomClient, NomError, ObservedBlock},
};

/// The reads the removal check needs from a NoM node.
pub(crate) trait ContractChain {
    /// The newest block of the contract's account chain.
    fn contract_frontier(&self) -> Result<Option<ObservedBlock>, NomError>;
    /// The contract's account block at `height`.
    fn contract_block(&self, height: u64) -> Result<Option<ObservedBlock>, NomError>;
    /// Whether a momentum holds the contract's receive of the Create that
    /// makes entry `id`.
    fn received_create(&self, id: &Hash) -> Result<bool, NomError>;
}

impl ContractChain for NomClient {
    fn contract_frontier(&self) -> Result<Option<ObservedBlock>, NomError> {
        self.frontier_account_block(&PTLC_CONTRACT)
    }

    fn contract_block(&self, height: u64) -> Result<Option<ObservedBlock>, NomError> {
        Ok(self
            .account_blocks_by_height(&PTLC_CONTRACT, height, 1)?
            .into_iter()
            .next())
    }

    fn received_create(&self, id: &Hash) -> Result<bool, NomError> {
        let create = self.account_block(id)?;
        Ok(create
            .as_ref()
            .and_then(json)
            .is_some_and(|create| !create["pairedAccountBlock"].is_null()))
    }
}

/// For each watched entry missing from the account pool, the contract's
/// frontier block, by height and hash, when that was first seen.
#[derive(Debug, Default)]
pub(crate) struct Removals(Vec<(Hash, u64, Hash)>);

impl Removals {
    /// The entry is in the pool again, for instance because a
    /// reorganization dropped the receive that removed it.
    pub(crate) fn present(&mut self, id: &Hash) {
        self.0.retain(|(gone, ..)| gone != id);
    }

    /// The confirmation of a block at or above the receive that removed entry `id`
    /// from the account pool, once it has `required` of them.
    pub(crate) fn deep_enough(
        &mut self,
        chain: &impl ContractChain,
        id: &Hash,
        required: u64,
    ) -> Result<Option<Confirmation>, NomError> {
        let deep = |block: &ObservedBlock| {
            let taken = block.confirmation;
            taken.filter(|taken| taken.confirmations >= required)
        };
        if !chain.received_create(id)? {
            self.present(id);
            return Ok(None);
        }
        if let Some(index) = self.0.iter().position(|(gone, ..)| gone == id) {
            let (_, height, hash) = self.0[index];
            match chain.contract_block(height)? {
                Some(block) if block.hash == hash => {
                    return Ok(deep(&block));
                }
                _ => {
                    self.0.remove(index);
                }
            }
        }
        let Some(frontier) = chain.contract_frontier()? else {
            return Ok(None);
        };
        self.0.push((*id, frontier.height, frontier.hash));
        Ok(deep(&frontier))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::value::RawValue;

    use super::*;

    const ID: Hash = [7; 32];

    /// What a receive of the contract does to entry `ID`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Does {
        /// It receives the Create.
        Make,
        Remove,
        Nothing,
    }

    struct Block {
        hash: Hash,
        does: Does,
        /// The momentum height that confirmed it.
        confirmed: Option<u64>,
    }

    /// The contract's account chain as the node holds it, momentums
    /// included. Only reorganizations shallower than the agreement's
    /// confirmations happen.
    #[derive(Default)]
    struct Chain {
        blocks: Vec<Block>,
        momentum: u64,
        next_hash: u8,
    }

    impl Chain {
        fn confirmations(&self, block: &Block) -> u64 {
            block.confirmed.map_or(0, |at| self.momentum - at + 1)
        }

        fn observed(&self, index: usize) -> ObservedBlock {
            let block = &self.blocks[index];
            ObservedBlock {
                hash: block.hash,
                height: index as u64 + 1,
                confirmation: block.confirmed.map(|at| Confirmation {
                    confirmations: self.confirmations(block),
                    momentum_height: at,
                    momentum_hash: [0; 32],
                    momentum_timestamp: 0,
                }),
                json: RawValue::from_string("{}".into()).unwrap(),
            }
        }

        fn append(&mut self, does: Does) {
            self.next_hash = self.next_hash.wrapping_add(1);
            self.blocks.push(Block {
                hash: [self.next_hash; 32],
                does,
                confirmed: None,
            });
        }

        /// A new momentum confirms the first `count` unconfirmed blocks.
        fn momentum(&mut self, count: usize) {
            self.momentum += 1;
            let momentum = self.momentum;
            for block in self
                .blocks
                .iter_mut()
                .filter(|block| block.confirmed.is_none())
                .take(count)
            {
                block.confirmed = Some(momentum);
            }
        }

        /// Drop up to `count` blocks from the top, stopping at one with
        /// `required` confirmations.
        fn reorganize(&mut self, count: usize, required: u64) {
            for _ in 0..count {
                match self.blocks.last() {
                    Some(block) if self.confirmations(block) < required => {
                        self.blocks.pop();
                    }
                    _ => break,
                }
            }
        }

        fn block(&self, does: Does) -> Option<&Block> {
            self.blocks.iter().find(|block| block.does == does)
        }

        /// Whether `getById` finds the entry.
        fn present(&self) -> bool {
            self.block(Does::Make).is_some() && self.block(Does::Remove).is_none()
        }

        /// How deep the receive that removed the entry is, if there is one.
        fn removal_depth(&self) -> Option<u64> {
            self.block(Does::Remove)
                .map(|block| self.confirmations(block))
        }
    }

    impl ContractChain for Chain {
        fn contract_frontier(&self) -> Result<Option<ObservedBlock>, NomError> {
            Ok(self
                .blocks
                .len()
                .checked_sub(1)
                .map(|top| self.observed(top)))
        }

        fn contract_block(&self, height: u64) -> Result<Option<ObservedBlock>, NomError> {
            let index = usize::try_from(height).unwrap().checked_sub(1);
            Ok(index
                .filter(|index| *index < self.blocks.len())
                .map(|index| self.observed(index)))
        }

        fn received_create(&self, _: &Hash) -> Result<bool, NomError> {
            Ok(self
                .block(Does::Make)
                .is_some_and(|block| block.confirmed.is_some()))
        }
    }

    /// One round of the Entry watch: whether it reports the entry gone.
    fn gone(removals: &mut Removals, chain: &Chain, required: u64) -> bool {
        if chain.present() {
            removals.present(&ID);
            return false;
        }
        let deep = removals.deep_enough(chain, &ID, required).unwrap();
        deep.is_some()
    }

    /// The receive that removed the entry is dropped and a new one lands a
    /// block higher, all between two rounds. The block that was the
    /// frontier when the entry was first seen missing reaches the required
    /// depth one momentum before the new receive does; the entry is not
    /// gone until the receive itself is deep.
    #[test]
    fn a_removal_that_moves_higher_is_not_taken_for_the_old_one() {
        let required = 2;
        let mut chain = Chain::default();
        let mut removals = Removals::default();
        chain.append(Does::Make);
        chain.momentum(1);
        chain.append(Does::Remove);
        assert!(!gone(&mut removals, &chain, required));

        chain.reorganize(1, required);
        assert!(chain.present());
        chain.append(Does::Nothing);
        chain.momentum(1);
        chain.append(Does::Remove);
        chain.momentum(1);
        // The block at the old frontier height has two confirmations, the
        // receive one.
        assert_eq!(chain.removal_depth(), Some(1));
        assert!(!gone(&mut removals, &chain, required));
        chain.momentum(0);
        assert_eq!(chain.removal_depth(), Some(2));
        assert!(gone(&mut removals, &chain, required));
    }

    /// A removed entry that comes back is watched afresh.
    #[test]
    fn a_removed_entry_that_comes_back_is_watched_afresh() {
        let required = 1;
        let mut chain = Chain::default();
        let mut removals = Removals::default();
        chain.append(Does::Make);
        chain.momentum(1);
        chain.append(Does::Remove);
        assert!(!gone(&mut removals, &chain, required));
        chain.reorganize(1, required);
        assert!(!gone(&mut removals, &chain, required));
        assert!(removals.0.is_empty());
        chain.append(Does::Nothing);
        chain.append(Does::Remove);
        chain.momentum(2);
        assert!(gone(&mut removals, &chain, required));
    }

    /// A reorganization drops the contract's receive of the Create, or the
    /// node is syncing and has not reached it. Nothing removed the entry,
    /// however deep the contract's newest block is.
    #[test]
    fn an_entry_whose_create_the_contract_has_not_received_is_not_gone() {
        let mut chain = Chain::default();
        let mut removals = Removals::default();
        assert!(!gone(&mut removals, &chain, 1));
        chain.append(Does::Nothing);
        chain.momentum(1);
        assert!(!gone(&mut removals, &chain, 1));
        chain.append(Does::Make);
        assert!(!gone(&mut removals, &chain, 1));
        chain.append(Does::Remove);
        assert!(!gone(&mut removals, &chain, 1));
        chain.momentum(2);
        assert!(gone(&mut removals, &chain, 1));
    }

    /// Random schedules of contract blocks, momentums that confirm them in
    /// height order, reorganizations shallower than the agreement's
    /// confirmations, and watch rounds. The watch reports the entry gone
    /// only once the receive that removed it has the required
    /// confirmations, and it does report it once the receive is deep.
    #[test]
    fn the_entry_watch_reports_a_removal_only_at_depth() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = |bound: u64| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d) % bound
        };
        let mut reports = 0;
        for run in 0..3000 {
            let required = 1 + next(3);
            let mut chain = Chain::default();
            let mut removals = Removals::default();
            let mut reported = false;
            for _ in 0..60 {
                match next(4) {
                    0 => {
                        let made = chain.block(Does::Make).is_some();
                        chain.append(match next(3) {
                            0 if chain.present() => Does::Remove,
                            0 | 1 if !made => Does::Make,
                            _ => Does::Nothing,
                        });
                    }
                    1 => chain.momentum(1 + next(3) as usize),
                    2 => chain.reorganize(1 + next(3) as usize, required),
                    _ => {
                        if gone(&mut removals, &chain, required) {
                            let depth = chain.removal_depth();
                            assert!(
                                depth.is_some_and(|depth| depth >= required),
                                "run {run}: reported gone at depth {depth:?}, {required} required"
                            );
                            reported = true;
                            break;
                        }
                    }
                }
            }
            if reported {
                reports += 1;
                continue;
            }
            // Settle: every block confirmed and deep. A removed entry must
            // then be reported within two rounds.
            for _ in 0..required {
                chain.momentum(usize::MAX);
            }
            let removed = chain.removal_depth().is_some();
            let seen =
                gone(&mut removals, &chain, required) || gone(&mut removals, &chain, required);
            assert_eq!(seen, removed, "run {run}");
            reports += usize::from(seen);
        }
        assert!(reports > 500, "only {reports} runs saw a removal");
    }
}
