//! Only a ready session may make proposal decisions.
use super::super::super::{Machine, MAX_TXS};
use super::{Phase, Session};
use crate::transport::{invalid, read_bounded};
use std::io::{Read, Write};
include!("../../src/consensus/proposal_wire.rs");

impl Session<'_> {
    pub fn respond_proposal(
        &self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<()> {
        let raw = read_bounded(input, MAX_FRAME)?;
        if !matches!(self.phase, Phase::Ready) {
            return Err(invalid());
        }
        output.write_all(&answer(&raw, self.store.view())?)
    }
}
#[path = "proposal_wire_tests.rs"]
mod proposal_wire_tests;
