//! Single proposal exchange, with no pending-state or commit capability.
use super::Session;
use crate::transport::{invalid, read_bounded};
use prost::Message;
use std::io::{self, Read, Write};

const MAX_FRAME: usize = 64 * 1024;

#[derive(Clone, PartialEq, Message)]
struct Request {
    #[prost(oneof = "Call", tags = "16, 17")]
    call: Option<Call>,
}
#[derive(Clone, PartialEq, prost::Oneof)]
enum Call {
    #[prost(message, tag = "16")]
    Prepare(Prepare),
    #[prost(message, tag = "17")]
    Process(Process),
}

// Commit, evidence and time are engine metadata. Preserve the embedded
// bytes including an explicitly present empty commit. Never use them as
// transaction authority, freshness or proof of consensus.
#[derive(Clone, PartialEq, Message)]
struct Prepare {
    #[prost(int64, tag = "1")]
    budget: i64,
    #[prost(bytes = "vec", repeated, tag = "2")]
    txs: Vec<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    commit: Option<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "4")]
    evidence: Vec<Vec<u8>>,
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
struct Process {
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
    #[prost(oneof = "Reply", tags = "17, 18")]
    reply: Option<Reply>,
}
#[derive(Clone, PartialEq, prost::Oneof)]
enum Reply {
    #[prost(message, tag = "17")]
    Prepared(Prepared),
    #[prost(message, tag = "18")]
    Processed(Processed),
}
#[derive(Clone, PartialEq, Message)]
struct Prepared {
    #[prost(bytes = "vec", repeated, tag = "1")]
    txs: Vec<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
struct Processed {
    #[prost(int32, tag = "1")]
    status: i32,
}

impl Session<'_> {
    pub fn respond_proposal(
        &self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<()> {
        let raw = read_bounded(input, MAX_FRAME)?;
        let req = Request::decode(raw.as_slice()).map_err(|_| invalid())?;
        if req.encode_to_vec() != raw {
            return Err(invalid());
        }
        let reply = match req.call.ok_or_else(invalid)? {
            Call::Prepare(p) => {
                if p.commit.is_none()
                    || p.time.is_none()
                    || p.next.len() != 32
                    || p.proposer.len() != 20
                {
                    return Err(invalid());
                }
                let txs: Vec<_> = p
                    .txs
                    .iter()
                    .take(super::super::super::MAX_TXS)
                    .map(Vec::as_slice)
                    .collect();
                let selected = self
                    .prepare_proposal(p.height, p.budget, &txs)
                    .map_err(|_| invalid())?;
                Reply::Prepared(Prepared {
                    txs: selected.into_iter().map(<[u8]>::to_vec).collect(),
                })
            }
            Call::Process(p) => {
                if p.commit.is_none()
                    || p.time.is_none()
                    || p.next.len() != 32
                    || p.proposer.len() != 20
                    || p.hash.len() != 32
                {
                    return Err(invalid());
                }
                // One extra entry guarantees rejection rather than truncated acceptance.
                let txs: Vec<_> = p
                    .txs
                    .iter()
                    .take(super::super::super::MAX_TXS + 1)
                    .map(Vec::as_slice)
                    .collect();
                let accept = self
                    .process_proposal(p.height, &txs)
                    .map_err(|_| invalid())?;
                Reply::Processed(Processed {
                    status: if accept { 1 } else { 2 },
                })
            }
        };
        let res = Response { reply: Some(reply) };
        if res.encoded_len() > MAX_FRAME {
            return Err(invalid());
        }
        output.write_all(&res.encode_length_delimited_to_vec())
    }
}
#[path = "proposal_wire_tests.rs"]
mod proposal_wire_tests;
