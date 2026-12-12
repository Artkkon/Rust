// Shared canonical PrepareProposal and ProcessProposal codec.
use prost::Message;
use std::io;

pub(super) const MAX_FRAME: usize = 64 * 1024;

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

pub(super) fn answer(raw: &[u8], machine: &Machine<'_>) -> io::Result<Vec<u8>> {
    answer_with_plan(raw, machine, None)
}

pub(super) fn answer_with_plan(
    raw: &[u8],
    machine: &Machine<'_>,
    plan: Option<&[&[u8]]>,
) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let req = Request::decode(raw).map_err(|_| invalid())?;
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
            let txs: Vec<_> = p.txs.iter().take(MAX_TXS).map(Vec::as_slice).collect();
            let selected = machine
                .select(p.height, p.budget, plan.unwrap_or(&txs))
                .map_err(|_| invalid())?;
            if plan.is_some_and(|required| selected != required) {
                return Err(invalid());
            }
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
            let txs: Vec<_> = p.txs.iter().take(MAX_TXS + 1).map(Vec::as_slice).collect();
            let accept = plan.is_none_or(|required| txs == required)
                && u64::try_from(p.height).is_ok_and(|h| machine.accepts_proposal(h, &txs));
            Reply::Processed(Processed {
                status: if accept { 1 } else { 2 },
            })
        }
    };
    let res = Response { reply: Some(reply) };
    if res.encoded_len() > MAX_FRAME {
        return Err(invalid());
    }
    Ok(res.encode_length_delimited_to_vec())
}
