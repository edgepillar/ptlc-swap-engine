//! Looking up a host and connecting to it by a deadline.
//!
//! The system resolver has no time limit of its own, and one address that
//! never answers can use up the time meant for the others. Both the node
//! client and the peer transport connect inside a round, so neither may
//! hold it open.

use std::{
    io,
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::mpsc,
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

/// The addresses of `name`, looked up on another thread, so a slow resolver
/// costs at most the time left before `deadline`. The thread ends when the
/// resolver gives up.
pub(crate) fn look_up<N>(name: N, deadline: Instant) -> io::Result<Vec<SocketAddr>>
where
    N: ToSocketAddrs + Send + 'static,
{
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let _ = sender.send(name.to_socket_addrs().map(Iterator::collect::<Vec<_>>));
    })?;
    let addresses = receiver
        .recv_timeout(left(deadline)?)
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "looking up the host"))??;
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no address for host",
        ));
    }
    Ok(addresses)
}

/// Connect to the first of `addresses` that answers, by `deadline`.
pub(crate) fn connect(addresses: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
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
    use std::vec;

    use super::*;

    /// A name whose lookup takes a while.
    struct Slow(Duration);

    impl ToSocketAddrs for Slow {
        type Iter = vec::IntoIter<SocketAddr>;

        fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
            thread::sleep(self.0);
            Ok(vec![address(1)].into_iter())
        }
    }

    fn address(port: u16) -> SocketAddr {
        ([127, 0, 0, 1], port).into()
    }

    #[test]
    fn a_slow_lookup_ends_at_the_deadline() {
        let start = Instant::now();
        let error = look_up(
            Slow(Duration::from_secs(20)),
            start + Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(10));

        // One that answers in time is used.
        let found = look_up(Slow(Duration::ZERO), start + Duration::from_secs(20)).unwrap();
        assert_eq!(found, [address(1)]);
    }

    #[test]
    fn a_name_without_an_address_is_not_found() {
        let none: &'static [SocketAddr] = &[];
        let error = look_up(none, Instant::now() + Duration::from_secs(20)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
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
