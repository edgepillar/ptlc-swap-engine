//! Proof of work for an account block that fused plasma cannot pay for.
//!
//! go-zenon accepts a block whose `difficulty` and `nonce` meet this rule
//! ([`pow.go` at e4d3b59](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/pow/pow.go)):
//!
//! - The data hash is SHA3-256 of the issuer address followed by the previous
//!   block hash. The work therefore binds one position in one account chain
//!   and pays for any block body at that position.
//! - The digest is SHA3-256 of the 8-byte nonce followed by the data hash.
//! - The digest's first 8 bytes, read little-endian, must reach
//!   `2^64 - floor(2^64 / difficulty)`.
//!
//! One unit of plasma costs [`DIFFICULTY_PER_PLASMA`] difficulty, and a search
//! takes about `difficulty` attempts on average.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Instant,
};

use sha3::{Digest, Sha3_256};

use super::{Address, Hash};

/// The difficulty that buys one unit of plasma.
pub const DIFFICULTY_PER_PLASMA: u64 = 1500;

/// The most work the engine asks for in one block, about 667,000 plasma. On
/// one core that is several minutes; the runtime spreads the search over all
/// cores. An Unlock whose `t` is out may ask for more, and any block for the
/// little more that takes the place of one that asked for this much.
pub const MAX_DIFFICULTY: u64 = 1_000_000_000;

/// The most difficulty that a go-zenon node takes in one block
/// ([`dp.go` at e4d3b59](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/dp/dp.go)).
/// No search comes near it.
pub const NODE_LIMIT: u64 = 210_000_000_000 * DIFFICULTY_PER_PLASMA;

/// What a block keeps back of its nonce's worth, enough for 16 more blocks at
/// its place ([`Work::named`]).
const KEPT_BACK: u64 = 16 * DIFFICULTY_PER_PLASMA;

/// The hash the work commits to: the issuer and its previous block.
pub fn data_hash(address: &Address, previous: &Hash) -> Hash {
    Sha3_256::new()
        .chain_update(address)
        .chain_update(previous)
        .finalize()
        .into()
}

/// The least digest prefix a nonce must reach: `2^64 - floor(2^64 /
/// difficulty)`. Difficulty 0 accepts every nonce.
pub fn threshold(difficulty: u64) -> u64 {
    if difficulty == 0 {
        return 0;
    }
    let whole = 1u128 << 64;
    u64::try_from(whole - whole / u128::from(difficulty)).expect("below 2^64 for difficulty >= 1")
}

/// Whether `nonce` is valid work on `data` at `difficulty`.
pub fn meets(nonce: &[u8; 8], data: &Hash, difficulty: u64) -> bool {
    prefix(nonce, data) >= threshold(difficulty)
}

/// A nonce, and the most difficulty that it meets.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct Work {
    pub difficulty: u64,
    pub nonce: [u8; 8],
}

impl Work {
    /// What `nonce` is worth on `data`.
    pub fn on(nonce: [u8; 8], data: &Hash) -> Self {
        let difficulty = most(prefix(&nonce, data));
        Self { difficulty, nonce }
    }

    /// The same work as a block names it, in whole units of plasma. A nonce is
    /// often worth more than its search asked for, and that costs nothing.
    /// [`KEPT_BACK`] stays unnamed, unless the block needs it to reach `least`:
    /// the next blocks at the same place can then each pay a little more
    /// without another search.
    pub fn named(self, least: u64) -> Self {
        let most = self.difficulty.saturating_sub(KEPT_BACK).min(NODE_LIMIT);
        let whole = most - most % DIFFICULTY_PER_PLASMA;
        let difficulty = whole.max(least);
        Self { difficulty, ..self }
    }
}

/// The most difficulty that a digest with this prefix meets, the inverse of
/// [`threshold`].
fn most(prefix: u64) -> u64 {
    let whole = 1u128 << 64;
    u64::try_from(whole / (whole - u128::from(prefix))).unwrap_or(u64::MAX)
}

fn prefix(nonce: &[u8; 8], data: &Hash) -> u64 {
    #[cfg(test)]
    if let Some(prefix) = crate::simulated::prefix(nonce, data) {
        return prefix;
    }
    let digest = Sha3_256::new()
        .chain_update(nonce)
        .chain_update(data)
        .finalize();
    let mut first = [0; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(first)
}

/// Counts a thread tries between two readings of the clock: a reading costs
/// far less than a hash, and a thread sees its deadline within about a
/// millisecond in a release build, and well within a second in a debug one.
const CLOCK_EVERY: u64 = 1 << 10;

/// Search for a nonce that meets `difficulty` on `data`, until one is found
/// or `deadline` passes. The result is the best nonce tried, which in the
/// second case meets less. The search counts up from `start` on `threads`
/// threads, at least one, and encodes each count little-endian as the nonce.
/// Each count succeeds with the same chance whatever came before, so a search
/// that starts again elsewhere, from a fresh random `start`, expects to take
/// no longer than one that went on.
pub fn solve(data: &Hash, difficulty: u64, start: u64, threads: usize, deadline: Instant) -> Work {
    let lanes = u64::try_from(threads.max(1)).unwrap_or(1);
    let target = threshold(difficulty);
    // Set once a thread finds a nonce or sees the deadline pass.
    let stop = AtomicBool::new(false);
    let (_, count) = thread::scope(|scope| {
        let workers: Vec<_> = (0..lanes)
            .map(|lane| {
                let stop = &stop;
                scope.spawn(move || {
                    let mut count = start.wrapping_add(lane);
                    let mut best = (0, count);
                    let mut tried = 0u64;
                    loop {
                        let reached = prefix(&count.to_le_bytes(), data);
                        best = best.max((reached, count));
                        tried += 1;
                        if reached >= target
                            || tried.is_multiple_of(CLOCK_EVERY) && Instant::now() >= deadline
                        {
                            stop.store(true, Ordering::Relaxed);
                        }
                        if stop.load(Ordering::Relaxed) {
                            return best;
                        }
                        count = count.wrapping_add(lanes);
                    }
                })
            })
            .collect();
        let best = workers
            .into_iter()
            .map(|worker| worker.join().expect("a work thread does not panic"));
        best.max().expect("there is at least one thread")
    });
    Work::on(count.to_le_bytes(), data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_threshold_is_two_to_the_64_less_its_share() {
        assert_eq!(threshold(0), 0);
        assert_eq!(threshold(1), 0);
        assert_eq!(threshold(2), 1 << 63);
        assert_eq!(threshold(4), 3 << 62);
        assert_eq!(threshold(3), 12_297_829_382_473_034_411);
        // A plain send's 21,000 plasma.
        assert_eq!(
            threshold(21_000 * DIFFICULTY_PER_PLASMA),
            18_446_743_488_098_628_642
        );
        assert_eq!(threshold(u64::MAX), u64::MAX);
    }

    #[test]
    fn the_data_hash_binds_address_and_previous_block() {
        let address = [1; 20];
        let previous = [2; 32];
        let mut joined = address.to_vec();
        joined.extend(previous);
        let expected: Hash = Sha3_256::digest(&joined).into();
        assert_eq!(data_hash(&address, &previous), expected);
        assert_ne!(data_hash(&address, &[3; 32]), expected);
        assert_ne!(data_hash(&[4; 20], &previous), expected);
    }

    /// Nonces that go-zenon's `pow.GetPoWNonce` at e4d3b59 found for
    /// synthetic positions, checked here and by its `pow.CheckPoWNonce`.
    #[test]
    fn go_zenon_work_meets_its_difficulty_only_at_its_position() {
        let hash = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
                .collect()
        };
        let address: Address = [1; 20];
        let previous: Hash = [2; 32];
        let nonce: [u8; 8] = hash("5587b225ac450f04").try_into().unwrap();
        let send = 21_000 * DIFFICULTY_PER_PLASMA;
        assert!(meets(&nonce, &data_hash(&address, &previous), send));
        // go-zenon refuses both changes too.
        assert!(!meets(&nonce, &data_hash(&address, &[3; 32]), send));
        let mut changed = nonce;
        changed[7] = 0x05;
        assert!(!meets(&changed, &data_hash(&address, &previous), send));

        let address: Address = hash("cbe6f9ba4371f700ba7bfdd26347990488ed30ee")
            .try_into()
            .unwrap();
        let previous: Hash =
            hash("9d0432a857ad7852ce151ba19c55b7a67d39d54afc65c3e47d6171697db7c6ef")
                .try_into()
                .unwrap();
        let nonce: [u8; 8] = hash("3053f20dcfc20258").try_into().unwrap();
        assert!(meets(&nonce, &data_hash(&address, &previous), 1 << 20));
    }

    #[test]
    fn found_work_meets_its_difficulty_and_binds_its_data() {
        let data = data_hash(&[7; 20], &[9; 32]);
        let later = || Instant::now() + std::time::Duration::from_secs(600);
        for threads in [1, 3] {
            let nonce = solve(&data, 50_000, 0, threads, later()).nonce;
            assert!(meets(&nonce, &data, 50_000), "{threads} threads");
            assert!(meets(&nonce, &data, 0));
        }
        let nonce = solve(&data, 1 << 20, 0, 4, later()).nonce;
        assert!(meets(&nonce, &data, 1 << 20));
        let mut nonces = (0..64u64).map(|count| count.to_le_bytes());
        assert!(nonces.any(|nonce| !meets(&nonce, &data, 1 << 20)));
    }

    /// The difficulty that a nonce is worth, and not one more.
    #[test]
    fn work_is_worth_the_most_difficulty_that_it_meets() {
        assert_eq!([0, 1, 1 << 63, 3 << 62].map(most), [1, 1, 2, 4]);
        assert_eq!([(3 << 62) - 1, u64::MAX - 1].map(most), [3, 1 << 63]);
        assert_eq!(most(u64::MAX), u64::MAX);
        let data = data_hash(&[7; 20], &[9; 32]);
        for count in 0..64u64 {
            let Work { difficulty, nonce } = Work::on(count.to_le_bytes(), &data);
            assert!(meets(&nonce, &data, difficulty));
            assert!(!meets(&nonce, &data, difficulty + 1));
        }
    }

    /// A block names whole units of plasma, not quite all that its nonce is
    /// worth, and no more than a node takes. The rest is there for a block
    /// that needs it.
    #[test]
    fn work_is_named_in_whole_units_of_plasma() {
        let named = |difficulty, least| {
            let nonce = [7; 8];
            let work = Work { difficulty, nonce }.named(least);
            assert_eq!(work.nonce, nonce);
            work.difficulty
        };
        assert_eq!(
            [0, 24_000, 25_499, 25_500].map(|worth| named(worth, 0)),
            [0, 0, 0, 1_500]
        );
        assert_eq!(named(30_000_000, 0), 29_976_000);
        assert_eq!(named(30_000_000, 29_000_000), 29_976_000);
        assert_eq!(named(30_000_000, 29_998_500), 29_998_500);
        assert_eq!(named(u64::MAX, 0), NODE_LIMIT);
    }

    /// A search stops at its deadline: work a block cannot get in time
    /// does not hold up the round. What it found by then is the best of all
    /// that it tried.
    #[test]
    fn a_search_stops_at_its_deadline() {
        let data = data_hash(&[7; 20], &[9; 32]);
        let started = Instant::now();
        let search = |threads| solve(&data, u64::MAX, 5, threads, started);
        let tried = (5..5 + CLOCK_EVERY).map(|count| Work::on(count.to_le_bytes(), &data));
        assert_eq!(search(1), tried.max().unwrap());
        assert!(search(3).difficulty >= CLOCK_EVERY / 16);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// A search that finds nothing in time has the best of what it tried, not
    /// the last. One thread looks at the clock after so many nonces.
    #[test]
    fn a_search_that_ends_early_has_its_best_nonce() {
        for tag in 0..20 {
            let (data, start) = ([tag; 32], u64::MAX - 100);
            let found = solve(&data, NODE_LIMIT, start, 1, Instant::now());
            let tried = (0..CLOCK_EVERY).map(|count| start.wrapping_add(count).to_le_bytes());
            let best = tried.map(|nonce| Work::on(nonce, &data)).max().unwrap();
            assert_eq!(found, best);
        }
    }
}
