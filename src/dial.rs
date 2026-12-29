//! Looking up a host and connecting to it by a deadline.
//!
//! The system resolver has no time limit of its own, and one address that
//! never answers can use up the time meant for the others. Both the node
//! client and the peer transport connect inside a round, so neither may
//! hold it open.

use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{LazyLock, Mutex, MutexGuard, PoisonError, mpsc},
    thread,
    time::{Duration, Instant},
};

fn left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

/// For how long the addresses of a name are used before it is looked up again.
const RESOLVED_FOR: Duration = Duration::from_secs(60);
/// How long a call waits for a lookup of a name whose last addresses it has.
const WAITS_FOR_NEW: Duration = Duration::from_secs(1);

/// What the resolver last said of a name.
#[derive(Default)]
struct Known {
    addresses: Vec<SocketAddr>,
    asked: Option<Instant>,
    /// A lookup of it still runs.
    is_asked: bool,
}

/// The addresses of the names that this process connects to.
///
/// A resolver that does not answer keeps a lookup, and the thread that it takes,
/// for up to a minute. So there is one for each name at a time. While the
/// resolver fails, the last addresses are used on: a node can be reached although
/// its name cannot be looked up. A name that is gone looks the same.
#[derive(Default)]
struct Names(Mutex<BTreeMap<String, Known>>);

static NAMES: LazyLock<Names> = LazyLock::new(Names::default);

/// Connect to `host`, a `name:port` or an address with its port, by `deadline`. If
/// none of its addresses takes the connection, it may have moved, and the next call
/// looks it up again.
pub(crate) fn connect_to(host: &str, deadline: Instant) -> io::Result<TcpStream> {
    let stream = connect(&addresses(host, deadline)?, deadline);
    if stream.is_err() {
        NAMES.look_again(host);
    }
    stream
}

/// The addresses of `host`. One that is an address needs no lookup.
fn addresses(host: &str, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<SocketAddr>() {
        return Ok(vec![address]);
    }
    let look_up = |name: &str| Ok(name.to_socket_addrs()?.collect());
    NAMES.find(host, deadline, look_up)
}

impl Names {
    fn known(&self) -> MutexGuard<'_, BTreeMap<String, Known>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn look_again(&self, name: &str) {
        if let Some(known) = self.known().get_mut(name) {
            known.asked = None;
        }
    }

    /// The addresses of `name`. It is looked up on another thread, so a slow
    /// resolver costs at most the time left before `deadline`. The thread ends
    /// when the resolver gives up, and what it finds late is there for the next
    /// call.
    fn find(
        &'static self,
        name: &str,
        deadline: Instant,
        look_up: impl FnOnce(&str) -> io::Result<Vec<SocketAddr>> + Send + 'static,
    ) -> io::Result<Vec<SocketAddr>> {
        let late = || io::Error::new(io::ErrorKind::TimedOut, "looking up the host");
        let last = {
            let mut names = self.known();
            let known = names.entry(name.to_owned()).or_default();
            let is_new = known.asked.is_some_and(|at| at.elapsed() < RESOLVED_FOR);
            if !known.addresses.is_empty() && (is_new || known.is_asked) {
                return Ok(known.addresses.clone());
            }
            if known.is_asked {
                return Err(late());
            }
            (known.asked, known.is_asked) = (Some(Instant::now()), true);
            known.addresses.clone()
        };
        let (sender, receiver) = mpsc::channel();
        let asked = name.to_owned();
        let thread = thread::Builder::new().spawn(move || {
            let found = look_up(&asked);
            let mut names = self.known();
            let known = names.entry(asked).or_default();
            known.is_asked = false;
            if let Ok(found) = &found
                && !found.is_empty()
            {
                known.addresses.clone_from(found);
            }
            drop(names);
            let _ = sender.send(found);
        });
        if let Err(error) = thread {
            self.known().entry(name.to_owned()).or_default().is_asked = false;
            return Err(error);
        }
        let most = match last.is_empty() {
            true => Duration::MAX,
            false => WAITS_FOR_NEW,
        };
        match receiver.recv_timeout(left(deadline)?.min(most)) {
            Ok(Ok(found)) if !found.is_empty() => Ok(found),
            _ if !last.is_empty() => Ok(last),
            Ok(Ok(_)) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no address for host",
            )),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(late()),
        }
    }
}

/// Connect to the first of `addresses` that answers, by `deadline`.
fn connect(addresses: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    first_answer(addresses, deadline, TcpStream::connect_timeout)
}

/// Try each address in turn. Each may use an equal share of the time that
/// is left, so an address that never answers leaves time for the next.
fn first_answer<T>(
    addresses: &[SocketAddr],
    deadline: Instant,
    mut attempt: impl FnMut(&SocketAddr, Duration) -> io::Result<T>,
) -> io::Result<T> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address for host");
    for (tried, address) in addresses.iter().enumerate() {
        let waiting = u32::try_from(addresses.len() - tried).unwrap_or(u32::MAX);
        let share = left(deadline)? / waiting;
        match attempt(address, share) {
            Ok(answer) => return Ok(answer),
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(port: u16) -> SocketAddr {
        ([127, 0, 0, 1], port).into()
    }

    fn names() -> &'static Names {
        Box::leak(Box::default())
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    /// Make the last lookup of `name` older than [`RESOLVED_FOR`].
    fn age(names: &Names, name: &str) {
        let long_ago = Instant::now().checked_sub(RESOLVED_FOR);
        names.known().get_mut(name).unwrap().asked = long_ago;
    }

    /// Wait until no lookup of `name` runs any more.
    fn wait_for_the_lookup(names: &Names, name: &str) {
        let start = Instant::now();
        while names.known()[name].is_asked {
            assert!(start.elapsed() < Duration::from_secs(20), "it never ends");
            thread::yield_now();
        }
    }

    #[test]
    fn a_slow_lookup_ends_at_the_deadline() {
        let names = names();
        let (go, goes) = mpsc::channel::<()>();
        let start = Instant::now();
        let slow = move |_: &str| {
            let _ = goes.recv();
            Ok(vec![address(1)])
        };
        let error = names
            .find("a:1", start + Duration::from_millis(100), slow)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(10));
        // While that one runs, there is no other, and nobody waits for it.
        let start = Instant::now();
        let none = |_: &str| Ok(vec![address(2)]);
        let error = names.find("a:1", soon(), none).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(10));
        // What it finds late is there for the next call.
        go.send(()).unwrap();
        wait_for_the_lookup(names, "a:1");
        assert_eq!(names.find("a:1", soon(), none).unwrap(), [address(1)]);
    }

    #[test]
    fn a_name_without_an_address_is_not_found() {
        let error = names().find("a:1", soon(), |_| Ok(vec![])).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(addresses("127.0.0.1:1", soon()).unwrap(), [address(1)]);
    }

    /// A name is looked up once a minute. While that fails, or takes long, the
    /// last addresses are used on.
    #[test]
    fn the_last_addresses_are_used_while_the_resolver_fails() {
        let names = names();
        let find = |answer: io::Result<Vec<SocketAddr>>| {
            let found = names.find("a:1", soon(), move |name| {
                assert_eq!(name, "a:1");
                answer
            });
            found.map_err(|error| error.kind())
        };
        let refused = || Err(io::ErrorKind::ConnectionRefused.into());
        assert_eq!(find(refused()), Err(io::ErrorKind::ConnectionRefused));
        // It knows no address, so it asks again at once.
        assert_eq!(find(Ok(vec![address(1)])), Ok(vec![address(1)]));
        assert_eq!(find(Ok(vec![address(2)])), Ok(vec![address(1)]));
        for answer in [refused(), Ok(vec![])] {
            age(names, "a:1");
            assert_eq!(find(answer), Ok(vec![address(1)]));
            // That counts as asked, so the next call does not wait for it.
            assert_eq!(find(Ok(vec![address(2)])), Ok(vec![address(1)]));
        }
        age(names, "a:1");
        assert_eq!(find(Ok(vec![address(2)])), Ok(vec![address(2)]));
        // Nothing answered there, so it may have moved.
        names.look_again("a:1");
        assert_eq!(find(refused()), Ok(vec![address(2)]));
        names.look_again("a:1");
        assert_eq!(find(Ok(vec![address(5)])), Ok(vec![address(5)]));

        // One that takes long costs a call a second, and the others nothing.
        age(names, "a:1");
        let (go, goes) = mpsc::channel::<()>();
        let start = Instant::now();
        let slow = names.find("a:1", start + Duration::from_secs(60), move |_| {
            let _ = goes.recv();
            Ok(vec![address(3)])
        });
        assert_eq!(slow.unwrap(), [address(5)]);
        assert!(start.elapsed() < Duration::from_secs(30));
        age(names, "a:1");
        assert_eq!(find(Ok(vec![address(4)])), Ok(vec![address(5)]));
        go.send(()).unwrap();
        wait_for_the_lookup(names, "a:1");
        age(names, "a:1");
        assert_eq!(find(refused()), Ok(vec![address(3)]));
    }

    #[test]
    fn a_silent_address_leaves_time_for_the_next() {
        let budget = Duration::from_secs(30);
        let start = Instant::now();
        let mut shares = Vec::new();
        let answer = first_answer(
            &[address(1), address(2), address(3)],
            start + budget,
            |address, share| {
                shares.push(share);
                match address.port() {
                    // Refuses at once, which leaves its share to the others.
                    1 => Err(io::ErrorKind::ConnectionRefused.into()),
                    // Never answers. The clock is not needed to show it.
                    2 => Err(io::ErrorKind::TimedOut.into()),
                    port => Ok(port),
                }
            },
        )
        .unwrap();
        assert_eq!(answer, 3);
        assert!(shares[0] <= budget / 3);
        assert!(shares[1] <= budget / 2 && shares[1] > budget / 3);
        assert!(shares[2] <= budget && shares[2] > budget / 2);
    }

    #[test]
    fn the_attempts_together_end_at_the_deadline() {
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut tried = 0;
        let error = first_answer(
            &[address(1), address(2)],
            deadline,
            |_, _| -> io::Result<()> {
                tried += 1;
                thread::sleep(deadline.saturating_duration_since(Instant::now()));
                Err(io::ErrorKind::ConnectionRefused.into())
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(tried, 1);
    }
}
