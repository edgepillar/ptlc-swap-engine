//! What a simulated world puts in the place of the host, for the thread that
//! runs it: the clock, the random source, the network and the hash rate.
//!
//! `runtime::tests::world` runs whole swaps between two real runtimes on
//! models of both networks. Nothing there may come from the host, so that
//! every run follows from its seed and one that fails can be repeated. Only
//! tests have this module. A thread without a world uses the host.
//!
//! The fake nodes of `runtime::tests::fake_node` are here too ([`serve`]). They
//! belong to no world and no thread, and need no port of the host.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    io,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

use crate::{
    http::{HttpError, Limits, Response},
    nom::{Hash, pow::Work},
};

/// Answers a request to a host of the world.
type Network = Rc<dyn Fn(&str, &[u8], &Limits) -> Result<Response, HttpError>>;

/// The hosts of a world end in this.
pub(crate) const DOMAIN: &str = ".model";

thread_local! {
    static CLOCK: Cell<Option<Instant>> = const { Cell::new(None) };
    static RANDOM: RefCell<Option<Hash>> = const { RefCell::new(None) };
    static NETWORK: RefCell<Option<Network>> = const { RefCell::new(None) };
    /// Hashes a second.
    static HASH_RATE: Cell<u64> = const { Cell::new(1) };
    static DISK_IS_FULL: Cell<bool> = const { Cell::new(false) };
    static DISK_HOLDS: Cell<bool> = const { Cell::new(false) };
}

/// This thread is in a world until this is dropped.
pub(crate) struct Stay(());

impl Drop for Stay {
    fn drop(&mut self) {
        CLOCK.set(None);
        RANDOM.take();
        NETWORK.take();
        DISK_IS_FULL.set(false);
    }
}

/// Put this thread into the world of `seed`, whose hosts `network` answers for.
pub(crate) fn enter(seed: u64, network: Network) -> Stay {
    CLOCK.set(Some(Instant::now()));
    RANDOM.replace(Some(Sha256::digest(seed.to_be_bytes()).into()));
    NETWORK.replace(Some(network));
    Stay(())
}

pub(crate) fn now() -> Instant {
    CLOCK.get().unwrap_or_else(Instant::now)
}

/// Time passes in the world.
pub(crate) fn advance(by: Duration) {
    CLOCK.set(CLOCK.get().map(|now| now + by));
}

pub(crate) fn random() -> Option<Hash> {
    RANDOM.with_borrow_mut(|state| {
        let next: Hash = Sha256::digest((*state)?).into();
        *state = Some(next);
        Some(Sha256::digest([&next[..], b"out"].concat()).into())
    })
}

/// The answer of the world's network, if `host` is one of its hosts.
pub(crate) fn answer(
    host: &str,
    body: &[u8],
    limits: &Limits,
) -> Option<Result<Response, HttpError>> {
    // The call can unwind, so nothing stays borrowed for it.
    let network = NETWORK.with_borrow(Clone::clone)?;
    host.ends_with(DOMAIN).then(|| network(host, body, limits))
}

/// A fake node: the bytes of the HTTP answer that it gives to the body of a
/// request, or nothing if it hangs up.
type Served = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

/// The hosts of fake nodes end in this.
const FAKE: &str = ".fake";

static SERVED: Mutex<BTreeMap<String, Served>> = Mutex::new(BTreeMap::new());

/// Serve a fake `node`, and return its URL. A test can ask its node thousands of
/// times, and a connection for each of these would use up the ports of the host.
/// The answer still goes through the reader of real ones.
pub(crate) fn serve(node: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let host = format!("{}{FAKE}", NEXT.fetch_add(1, Ordering::Relaxed));
    let url = format!("http://{host}");
    SERVED.lock().unwrap().insert(host, Arc::new(node));
    url
}

/// From now on, nothing listens at `url`.
pub(crate) fn stop(url: &str) {
    let host = url.strip_prefix("http://").unwrap();
    assert!(SERVED.lock().unwrap().remove(host).is_some(), "{url}");
}

/// The bytes that the fake node at `host` sends back, if `host` is one.
pub(crate) fn served(host: &str, body: &[u8]) -> Option<Result<Vec<u8>, HttpError>> {
    if !host.ends_with(FAKE) {
        return None;
    }
    // The node can take its time, and panic.
    let node = SERVED.lock().unwrap().get(host).cloned();
    Some(match node {
        Some(node) => Ok(node(body).unwrap_or_default()),
        None => Err(HttpError::Connect(io::ErrorKind::ConnectionRefused.into())),
    })
}

/// How many hashes a second this party finds from now on.
pub(crate) fn hash_rate(hashes: u64) {
    HASH_RATE.set(hashes.max(1));
}

/// Whether the disk of this party is full from now on.
pub(crate) fn fill_the_disk(is_full: bool) {
    DISK_IS_FULL.set(is_full);
}

/// Whether the disk of this thread keeps from now on what a failed write has left.
pub(crate) fn hold_what_is_written(holds: bool) {
    DISK_HOLDS.set(holds);
}

pub(crate) fn holds_what_is_written() -> bool {
    DISK_HOLDS.get()
}

/// How much of `bytes` a full disk takes before something fails: nothing, all,
/// or something between. `None` if it has room.
pub(crate) fn written_of(bytes: &[u8]) -> Option<&[u8]> {
    let share = usize::from(Sha256::digest(bytes)[0] % 5);
    DISK_IS_FULL
        .get()
        .then(|| &bytes[..bytes.len() * share / 4])
}

/// What takes the place of a digest's first bytes in proof of work. The
/// search takes the time of the world, and nearly none here.
pub(crate) fn prefix(nonce: &[u8; 8], data: &Hash) -> Option<u64> {
    CLOCK.get()?;
    let half = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap());
    // The finalizer of splitmix64.
    let mut mixed = half(nonce) ^ half(&data[..8]);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    Some(mixed ^ (mixed >> 31))
}

/// Search as `pow::solve` does for at most `limit` of the world's time.
pub(crate) fn solve(data: &Hash, difficulty: u64, start: u64, limit: Duration) -> Option<Work> {
    CLOCK.get()?;
    let rate = HASH_RATE.get();
    let most = (limit.as_millis() as u64).saturating_mul(rate) / 1_000;
    let (mut best, mut tried) = (Work::default(), 0);
    while tried < most.max(1) && best.difficulty < difficulty {
        let nonce = start.wrapping_add(tried).to_le_bytes();
        best = best.max(Work::on(nonce, data));
        tried += 1;
    }
    advance(Duration::from_millis(tried * 1_000 / rate).min(limit));
    Some(best)
}
