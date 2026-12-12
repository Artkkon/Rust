//! Session lifecycle around the node's shared InitChain codec.
use super::{Labels, Pins, Session};
use crate::transport::read_frame;
use std::io::{Read, Write};

include!("../../src/consensus/init_chain.rs");

#[path = "init_chain_tests.rs"]
mod init_chain_tests;
