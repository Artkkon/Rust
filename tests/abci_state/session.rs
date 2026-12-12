//! Local ABCI lifecycle model. The only path from pending to durable is Commit.
#[path = "check_tx.rs"]
mod check_tx;
#[path = "execution_wire.rs"]
mod execution_wire;
#[path = "init_chain.rs"]
mod init_chain;
#[path = "proposal_wire.rs"]
mod proposal_wire;
#[path = "proposals.rs"]
mod proposals;

#[path = "server.rs"]
pub mod server;

use crate::transport;
include!("../../src/consensus/session.rs");
