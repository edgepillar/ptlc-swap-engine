//! Collection transport for a caller-pinned, complete recording of RPC reads.

use std::{io, vec::IntoIter};

use ptlc_swap_engine::{
    archive::ExchangeArchive,
    scan::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES, ObservationSource, Receipt},
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    collection_config::{ArchiveTransport, FilePin},
    config::{self, Hex},
};

// A collection reads at most two frontiers, one momentum page and
// fourteen distinct account blocks.
const MAX_READS: usize = 17;
const MAX_TRANSCRIPT_BYTES: usize = 32 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadPin {
    request: FilePin,
    reply: FilePin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transcript {
    schema: String,
    source_id: Hex<32>,
    reads: Vec<ReadPin>,
}

struct Exchange {
    request: Vec<u8>,
    reply: Vec<u8>,
}

pub(super) struct Source<'a> {
    source_id: [u8; 32],
    closing: Vec<u8>,
    reads: IntoIter<Exchange>,
    archive: &'a ExchangeArchive,
}

fn pinned(input: &FilePin, cap: usize) -> Result<Vec<u8>, &'static str> {
    let bytes = config::read_bounded(&input.path, cap).map_err(|_| "archived_read")?;
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != input.sha256.0 {
        return Err("archived_digest");
    }
    Ok(bytes)
}

impl<'a> Source<'a> {
    pub(super) fn new(
        input: &ArchiveTransport,
        archive: &'a ExchangeArchive,
        closing_id: u64,
    ) -> Result<Self, &'static str> {
        let manifest = pinned(&input.transcript, MAX_TRANSCRIPT_BYTES)?;
        let transcript: Transcript =
            serde_json::from_slice(&manifest).map_err(|_| "archived_transcript")?;
        if transcript.schema != "ptlc-nom-observation-transcript-v1"
            || transcript.source_id.0 != input.source_id.0
            || !(3..=MAX_READS).contains(&transcript.reads.len())
        {
            return Err("archived_transcript");
        }
        let closing = json!({"jsonrpc":"2.0", "id":closing_id, "method":"ledger.getFrontierMomentum", "params":[]})
            .to_string().into_bytes();
        let reads = transcript
            .reads
            .iter()
            .map(|read| {
                Ok(Exchange {
                    request: pinned(&read.request, MAX_REQUEST_BYTES)?,
                    reply: pinned(&read.reply, MAX_REPLY_BYTES)?,
                })
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        if reads.last().is_none_or(|read| read.request != closing) {
            return Err("archived_transcript_end");
        }
        Ok(Self {
            source_id: transcript.source_id.0,
            closing,
            reads: reads.into_iter(),
            archive,
        })
    }
}

impl ObservationSource for Source<'_> {
    fn source_id(&self) -> [u8; 32] {
        self.source_id
    }

    fn read(&mut self, exact_request: &[u8], reply_limit: usize) -> io::Result<Vec<u8>> {
        let read = self.reads.next().ok_or(io::ErrorKind::InvalidData)?;
        if read.request != exact_request
            || read.reply.len() > reply_limit
            || (read.request == self.closing && self.reads.len() != 0)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(read.reply)
    }

    fn retain_match(&mut self, receipt: &Receipt, request: &[u8], reply: &[u8]) -> io::Result<()> {
        self.archive.retain(receipt, request, reply)
    }
}
