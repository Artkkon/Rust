//! Attach the checkpoint wrapper and test-only ABCI handlers to the shared machine.
include!("../../src/consensus/machine.rs");

#[path = "checkpoint.rs"]
pub mod checkpoint;
