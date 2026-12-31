//! The mark that `refund --to` leaves in the directory. The journal does not learn of a
//! refund by hand. With one to the address of her keys, that does no harm: `run` would send
//! the same. But the wallet of that address may be lost, and if the node of `run` does not
//! have the refund to the other one, `run` sends its own, and the bitcoin is gone.

use std::{
    fs,
    io::{self, ErrorKind, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use super::{Failure, one_line};

pub const MARK: &str = "refunded-to";

/// Note that the bitcoin of this directory's swap goes to `address`.
pub fn mark(directory: &Path, address: &str) -> io::Result<()> {
    let mut new = fs::OpenOptions::new();
    let new = new.write(true).create(true).truncate(true).mode(0o600);
    let mut file = new.open(directory.join(MARK))?;
    file.write_all(address.as_bytes())?;
    file.sync_all()
}

/// Where the bitcoin has gone, if there is a mark. One that nobody can read is one too.
pub fn marked(directory: &Path) -> Option<String> {
    match fs::read(directory.join(MARK)) {
        Ok(address) => Some(one_line(&String::from_utf8_lossy(&address))),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(_) => Some("another address".to_owned()),
    }
}

/// `run` begins with this, before it opens anything.
pub fn may_run(directory: &Path) -> Result<(), Failure> {
    let Some(address) = marked(directory) else {
        return Ok(());
    };
    Err(format!(
        "the bitcoin of this swap has gone to {address}, by `ptlc-swap refund --to`. `run` does \
         not know of that, and could send it to the address that you gave `keygen`. So it does not \
         start here, and must not start from a copy either. Look at your wallet. If the refund \
         waits too long, repeat it with a higher --fee-sat. What you may have of the peer's, \
         `ptlc-swap receive` takes in"
    ))
}

/// The report of `status`, without its call to start `run`.
pub fn told(report: &str, address: &str) -> String {
    let mut lines: Vec<_> = report.lines().map(str::to_owned).collect();
    lines.retain(|line| !line.starts_with("  run:  "));
    let run = format!(
        "  run:  never start it again: you have sent the bitcoin to {address} with `refund --to`, \
         and what follows does not know of that. Look at your wallet"
    );
    lines.insert(lines.len().min(1), run);
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_does_not_call_for_run_once_the_bitcoin_has_gone_elsewhere() {
        let stopped = "Alice: long open\n  run:  STOPPED\n  next: refunds\n";
        let over = "Alice: long redeemed, done\n  loss: the peer took it\n";
        for (report, last) in [
            (stopped, "  next: refunds"),
            (over, "  loss: the peer took it"),
        ] {
            let told = told(report, "bcrt1pnew");
            let lines: Vec<_> = told.lines().collect();
            assert_eq!(lines.len(), 3, "{told}");
            assert_eq!(lines[0], report.lines().next().unwrap());
            assert!(
                lines[1].starts_with("  run:  never start it again"),
                "{told}"
            );
            assert!(lines[1].contains("bcrt1pnew"), "{told}");
            assert_eq!(lines[2], last);
        }
    }
}
