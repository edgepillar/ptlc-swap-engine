use std::{collections::BTreeSet, fs, io, os::unix::fs::MetadataExt, path::Path};

use ptlc_swap_engine::{
    Error, PreparedTerms, RecoveryJournal, Status,
    view::ProducerPins,
    view_history::{self, AnchorPin, ViewHistory},
};
use serde_json::{Value, json};

use super::config::{Directories, hex, journal_error};

fn check_directories(paths: &Directories) -> Result<(), &'static str> {
    let mut seen = BTreeSet::new();
    for path in [
        &paths.journal,
        &paths.view_history,
        &paths.captures,
        &paths.rpc,
    ] {
        let metadata = fs::symlink_metadata(path).map_err(|_| "initialization_directories")?;
        if !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
            || !seen.insert((metadata.dev(), metadata.ino()))
        {
            return Err("initialization_directories");
        }
    }
    Ok(())
}

fn empty(path: &Path) -> Result<bool, &'static str> {
    let first = fs::read_dir(path)
        .map_err(|_| "initialization_directories")?
        .next();
    Ok(first
        .transpose()
        .map_err(|_| "initialization_directories")?
        .is_none())
}

pub(super) fn initialize(
    paths: &Directories,
    terms: &PreparedTerms,
    anchor: AnchorPin,
    producers: ProducerPins,
    required: Option<[u8; 32]>,
    required_journal: Option<[u8; 32]>,
) -> Result<Value, &'static str> {
    check_directories(paths)?;
    let producer_selection = producers.digest();
    let journal = match RecoveryJournal::open_for_review_with_checkpoint(
        &paths.journal,
        terms,
        required_journal,
    ) {
        Ok(journal) => Some(journal),
        Err(Error::Storage(error))
            if required_journal.is_none() && error.kind() == io::ErrorKind::NotFound =>
        {
            None
        }
        Err(error) => return Err(journal_error(error)),
    };
    let history = match ViewHistory::open_pinned_for_review(
        &paths.view_history,
        anchor,
        producers.clone(),
        required,
    ) {
        Ok(history) => Some(history),
        Err(view_history::Error::Storage(error)) if error.kind() == io::ErrorKind::NotFound => None,
        Err(view_history::Error::MissingCheckpoint) => return Err("required_checkpoint"),
        Err(_) => return Err("view_history"),
    };
    let state = if history.is_some() {
        if journal.is_none() {
            return Err("initialization_conflict");
        }
        "existing"
    } else {
        if required.is_some() {
            return Err("required_checkpoint");
        }
        for path in [&paths.view_history, &paths.captures, &paths.rpc] {
            if !empty(path)? {
                return Err("initialization_conflict");
            }
        }
        let _created_journal = match &journal {
            Some(journal) if journal.status().map_err(|_| "recovery_journal")? == Status::Empty => {
                None
            }
            Some(_) => return Err("initialization_conflict"),
            None => {
                if !empty(&paths.journal)? {
                    return Err("initialization_conflict");
                }
                Some(RecoveryJournal::create(&paths.journal, terms).map_err(|_| "journal_create")?)
            }
        };
        let _history = ViewHistory::create_pinned(&paths.view_history, anchor, producers)
            .map_err(|_| "history_create")?;
        "initialized"
    };
    Ok(
        json!({"schema":"ptlc-nom-observation-setup-v1","state":state,
        "source_id":hex(&anchor.source_id),"producer_selection":hex(&producer_selection)}),
    )
}
