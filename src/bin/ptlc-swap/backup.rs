//! A copy of a session directory, for the case that the directory is lost.
//!
//! `cp` does as well. But it puts a second copy into the first if the name is
//! taken, copies a directory in which no swap has begun, and says nothing. What a
//! person finds in an emergency is then another swap, or keys without an
//! agreement.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, ErrorKind},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

use ptlc_swap_engine::session::journal::SessionJournal;

use super::{Failure, unreadable, words::recalled};

/// Copy the files of `from` to the new directory `to`, and say what is in it.
pub fn backup(from: &Path, to: &Path) -> Result<String, Failure> {
    // Nothing is worth a copy before a swap has begun, and a damaged journal is
    // better repaired first.
    SessionJournal::view(from).map_err(|error| unreadable(from, error))?;
    let above = to.parent().filter(|above| !above.as_os_str().is_empty());
    let above = above.unwrap_or(Path::new("."));
    let failed = |error: io::Error| format!("copy to {}: {error}", to.display());
    DirBuilder::new()
        .mode(0o700)
        .create(to)
        .map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => format!(
                "{} is there already, and may be the copy of another swap: take another name. \
                 Nothing was copied",
                to.display()
            ),
            ErrorKind::NotFound => format!(
                "there is no folder {}. Nothing was copied: make it, or look whether the path is \
                 right and the disk is there",
                above.display()
            ),
            _ => failed(error),
        })?;
    copy_files(from, to, above).map_err(|error| {
        format!(
            "{}. The copy is not whole: delete it, and make another one",
            failed(error)
        )
    })?;
    // What counts is that the copy can be read.
    let copy = SessionJournal::view(to).map_err(|error| unreadable(to, error))?;
    let (terms, role) = (copy.session.terms(), copy.session.role());
    Ok(format!(
        "{}\nIts directory is copied to {}. The copy is as secret as the directory, and only for \
         the case that you lose that: never start `run` from it otherwise.",
        recalled(&terms, role),
        to.display()
    ))
}

fn copy_files(from: &Path, to: &Path, above: &Path) -> io::Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let mut source = File::open(entry.path())?;
        let mut copy = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(to.join(entry.file_name()))?;
        io::copy(&mut source, &mut copy)?;
        copy.sync_all()?;
    }
    File::open(to)?.sync_all()?;
    // The name of the new directory is an entry of the one above it.
    File::open(above)?.sync_all()
}
