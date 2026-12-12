//! Session lifecycle around the node's shared InitChain codec.
use super::{Labels, Phase, Pins, Session};
use crate::transport::read_frame;
use std::io::{Read, Write};

include!("../../src/consensus/init_chain.rs");

impl Session<'_> {
    /// Only call on the lab consensus path. Entries originate in local
    /// configuration. The request cannot enroll slots, role keys or validators.
    pub fn respond_init_chain(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
        entries: &[(Pins<'_>, Labels)],
    ) -> io::Result<()> {
        let result = self.init_exchange(input, output, entries);
        if result.is_err() {
            self.phase = Phase::Halted;
        }
        result
    }

    fn init_exchange(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
        entries: &[(Pins<'_>, Labels)],
    ) -> io::Result<()> {
        if self.durable.height != 0 || !matches!(self.phase, Phase::NeedInit | Phase::Ready) {
            return Err(invalid());
        }
        let raw = read_frame(input)?;
        let reply = answer(&raw, self.durable.app_hash, |chain, validators| {
            self.init_chain(chain, 1, validators, entries)
                .map(|_| ())
                .map_err(|_| invalid())
        })?;
        output.write_all(&reply)
    }
}

#[path = "init_chain_tests.rs"]
mod init_chain_tests;
