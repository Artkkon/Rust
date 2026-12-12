//! Attach test-only checkpoint and ABCI handlers to the shared machine.
include!("../../src/consensus/machine.rs");

#[path = "checkpoint.rs"]
pub mod checkpoint;
