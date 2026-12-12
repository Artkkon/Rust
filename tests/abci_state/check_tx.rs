//! Session adapter for the shared CheckTx codec.
use super::Session;
use std::io::{Read, Write};
include!("../../src/consensus/check_tx.rs");

#[path = "check_tx_tests.rs"]
mod check_tx_tests;
