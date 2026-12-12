//! Attach the test-only ABCI session to the shared checkpoint implementation.
include!("../../src/consensus/machine/checkpoint.rs");

#[path = "session.rs"]
pub mod session;
