//! Session adapter for the shared CheckTx codec.
use super::Session;
use crate::transport::read_frame;
use std::io::{Read, Write};
include!("../../src/consensus/check_tx.rs");

impl Session<'_> {
    /// Caller must discard the connection after any framing or I/O error.
    /// A well-framed invalid transaction receives code 1 and leaves it usable.
    pub fn respond_mempool(
        &self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<()> {
        let raw = read_frame(input)?;
        let (bytes, flush) = answer(&raw, |tx| {
            self.check_tx(tx)
                .map_err(|_| io::Error::other("CheckTx unavailable"))
        })?;
        output.write_all(&bytes)?;
        if flush {
            output.flush()?;
        }
        Ok(())
    }
}

#[path = "check_tx_tests.rs"]
mod check_tx_tests;
