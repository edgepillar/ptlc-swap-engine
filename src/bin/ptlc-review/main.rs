use std::{env, io::{self, Write}, path::Path, process::ExitCode};

use ptlc_swap_engine::{PreparedTerms, RecoveryJournal, archive::ExchangeArchive, exchange::CaptureArchive,
    view::{ProducerPins, Selection}, view_history::ViewHistory};
use serde_json::{Value, json};

mod config;
mod report;

fn run(path: &Path) -> Result<Value, &'static str> {
    let inputs = config::read(path)?;
    let terms = PreparedTerms::new(&inputs.terms).map_err(|_| "terms")?;
    let anchor = inputs.anchor;
    let selection = Selection { source_id: anchor.source_id, chain_id: anchor.chain_id, anchor: anchor.anchor, first_request_id: 1 };
    let producers = ProducerPins::new(selection, &inputs.producers).map_err(|_| "producer_pins")?;
    if producers.digest() != inputs.policy.producer_selection {
        return Err("producer_selection");
    }
    let directories = inputs.directories;
    let journal = RecoveryJournal::open_for_review(&directories.journal, &terms).map_err(|_| "recovery_journal")?;
    let history = ViewHistory::open_pinned_for_review(&directories.view_history, anchor, producers, None).map_err(|_| "view_history")?;
    let captures = CaptureArchive::open(&directories.captures).map_err(|_| "capture_archive")?;
    let rpc = ExchangeArchive::open(&directories.rpc).map_err(|_| "rpc_archive")?;
    let evaluated = captures.review_read_only(&rpc, &journal, &history, &inputs.capture_manifest, inputs.policy,
        &inputs.funding, &inputs.assets).map_err(report::error)?;
    Ok(report::review(&evaluated))
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let outcome = match (args.next(), args.next()) {
        (Some(arg), None) if arg == "--help" => {
            let _ = writeln!(io::stdout().lock(), "Usage: ptlc-review REVIEW_CONFIG.json");
            return ExitCode::SUCCESS;
        }
        (Some(path), None) => run(Path::new(&path)),
        _ => Err("usage"),
    };
    match outcome {
        Ok(value) => match writeln!(io::stdout().lock(), "{value}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(code) => {
            let _ = writeln!(io::stderr().lock(), "{}", json!({"schema":"ptlc-nom-resolution-error-v1", "code":code}));
            if code == "usage" { ExitCode::from(2) } else { ExitCode::FAILURE }
        }
    }
}
