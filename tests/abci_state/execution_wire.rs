//! Dedicated, serialized execution path for the synthetic lab only.
use super::{Phase, Session};
use crate::transport::{invalid, read_bounded};
use prost::Message;
use std::io::{self, Read, Write};

const MAX_FRAME: usize = 64 * 1024;

#[derive(Clone, PartialEq, Message)]
struct Request {
    #[prost(oneof = "Call", tags = "11, 20")]
    call: Option<Call>,
}
#[derive(Clone, PartialEq, prost::Oneof)]
enum Call {
    #[prost(message, tag = "11")]
    Commit(Empty),
    #[prost(message, tag = "20")]
    Finalize(Finalize),
}

#[derive(Clone, PartialEq, Message)]
struct Empty {}

// Preserve embedded engine fields as opaque bytes, including an empty commit.
// Only the trusted engine can establish consensus; this is not a block proof.
#[derive(Clone, PartialEq, Message)]
struct Finalize {
    #[prost(bytes = "vec", repeated, tag = "1")]
    txs: Vec<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    commit: Option<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    evidence: Vec<Vec<u8>>,
    #[prost(bytes = "vec", tag = "4")]
    hash: Vec<u8>,
    #[prost(int64, tag = "5")]
    height: i64,
    #[prost(bytes = "vec", optional, tag = "6")]
    time: Option<Vec<u8>>,
    #[prost(bytes = "vec", tag = "7")]
    next: Vec<u8>,
    #[prost(bytes = "vec", tag = "8")]
    proposer: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct Response {
    #[prost(oneof = "Reply", tags = "12, 21")]
    reply: Option<Reply>,
}
#[derive(Clone, PartialEq, prost::Oneof)]
enum Reply {
    #[prost(message, tag = "12")]
    Commit(Committed),
    #[prost(message, tag = "21")]
    Finalize(Results),
}
#[derive(Clone, PartialEq, Message)]
struct Committed {
    #[prost(int64, tag = "3")]
    retain_height: i64,
}
#[derive(Clone, PartialEq, Message)]
struct Results {
    #[prost(message, repeated, tag = "2")]
    tx_results: Vec<TxResult>,
    #[prost(bytes = "vec", tag = "5")]
    app_hash: Vec<u8>,
}
#[derive(Clone, PartialEq, Message)]
struct TxResult {
    #[prost(uint32, tag = "1")]
    code: u32,
}

impl Session<'_> {
    /// Any failed exchange is ambiguous to the caller. Never issue another
    /// execution request on this handle or infer rollback from a lost reply.
    pub fn respond_execution(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<()> {
        let result = self.execute_frame(input, output);
        if result.is_err() {
            self.phase = Phase::Halted;
        }
        result
    }

    fn execute_frame(&mut self, input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
        let raw = read_bounded(input, MAX_FRAME)?;
        let req = Request::decode(raw.as_slice()).map_err(|_| invalid())?;
        if req.encode_to_vec() != raw {
            return Err(invalid());
        }
        let reply = match req.call.ok_or_else(invalid)? {
            Call::Finalize(f) => {
                if f.commit.is_none()
                    || f.time.is_none()
                    || f.next.len() != 32
                    || f.proposer.len() != 20
                    || f.txs.len() > super::super::super::MAX_TXS
                {
                    return Err(invalid());
                }
                let txs: Vec<_> = f.txs.iter().map(Vec::as_slice).collect();
                let staged = self
                    .finalize_block(f.height, &f.hash, &txs)
                    .map_err(|_| invalid())?;
                Reply::Finalize(Results {
                    tx_results: staged
                        .codes
                        .into_iter()
                        .map(|code| TxResult { code })
                        .collect(),
                    app_hash: staged.app_hash.to_vec(),
                })
            }
            Call::Commit(_) => {
                let retain_height = self
                    .commit()
                    .map_err(|_| io::Error::other("ABCI commit unavailable"))?;
                Reply::Commit(Committed { retain_height })
            }
        };
        let res = Response { reply: Some(reply) };
        output.write_all(&res.encode_length_delimited_to_vec())?;
        // Drain this response now so a buffered write failure also halts us.
        // The separate ABCI Flush request still needs its own reply.
        output.flush()
    }
}

#[path = "execution_wire_tests.rs"]
mod execution_wire_tests;
