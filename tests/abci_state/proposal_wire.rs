//! Only a ready session may make proposal decisions.
use super::super::super::{Machine, MAX_TXS};
use super::Session;
use std::io::Write;
include!("../../src/consensus/proposal_wire.rs");

#[path = "proposal_wire_tests.rs"]
mod proposal_wire_tests;
