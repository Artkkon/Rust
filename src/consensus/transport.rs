use prost::Message;
use std::io::{self, Read, Write};

pub(crate) const LIMIT: usize = 4096;

// Selected variants from the v0.38.27 ABCI schema.
// Request and response oneof field numbers differ.
#[derive(Clone, PartialEq, Message)]
struct Echo {
    #[prost(string, tag = "1")]
    message: String,
}
#[derive(Clone, PartialEq, Message)]
struct Flush {}
#[derive(Clone, PartialEq, Message)]
struct RequestInfo {
    #[prost(string, tag = "1")]
    version: String,
    #[prost(uint64, tag = "2")]
    block_version: u64,
    #[prost(uint64, tag = "3")]
    p2p_version: u64,
    #[prost(string, tag = "4")]
    abci_version: String,
}

#[derive(Clone, PartialEq, Message)]
struct ResponseInfo {
    #[prost(uint64, tag = "3")]
    app_version: u64,
    #[prost(int64, tag = "4")]
    last_block_height: i64,
    #[prost(bytes = "vec", tag = "5")]
    last_block_app_hash: Vec<u8>,
}
#[derive(Clone, PartialEq, Message)]
struct Request {
    #[prost(oneof = "Call", tags = "1, 2, 3")]
    value: Option<Call>,
}
#[derive(Clone, PartialEq, prost::Oneof)]
enum Call {
    #[prost(message, tag = "1")]
    Echo(Echo),
    #[prost(message, tag = "2")]
    Flush(Flush),
    #[prost(message, tag = "3")]
    Info(RequestInfo),
}
#[derive(Clone, PartialEq, Message)]
struct Response {
    #[prost(oneof = "Reply", tags = "2, 3, 4")]
    value: Option<Reply>,
}
#[derive(Clone, PartialEq, prost::Oneof)]
enum Reply {
    #[prost(message, tag = "2")]
    Echo(Echo),
    #[prost(message, tag = "3")]
    Flush(Flush),
    #[prost(message, tag = "4")]
    Info(ResponseInfo),
}

pub(crate) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or unsupported ABCI probe frame",
    )
}

pub(crate) fn read_frame(input: &mut impl Read) -> io::Result<Vec<u8>> {
    read_bounded(input, LIMIT)
}

// Unsigned base-128 length. Reject redundant encodings and lengths that
// cannot fit this endpoint before allocating the payload.
pub(crate) fn read_bounded(input: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    if !(1..=65536).contains(&limit) {
        return Err(invalid());
    }
    let mut size = 0usize;
    let mut shift = 0;
    loop {
        let mut b = [0u8; 1];
        input.read_exact(&mut b)?;
        let digit = usize::from(b[0] & 127);
        size |= digit << shift;
        if size > limit {
            return Err(invalid());
        }
        if b[0] & 128 == 0 {
            if digit == 0 {
                return Err(invalid());
            }
            break;
        }
        shift += 7;
        if (1usize << shift) > limit {
            return Err(invalid());
        }
    }
    let mut data = vec![0; size];
    input.read_exact(&mut data)?;
    Ok(data)
}

#[derive(PartialEq, Eq)]
pub(crate) enum Kind {
    Echo,
    Flush,
    Info,
}

pub(crate) fn respond_frame(
    input: &mut impl Read,
    output: &mut impl Write,
    info: impl FnOnce() -> io::Result<(u64, [u8; 32])>,
) -> io::Result<Kind> {
    let raw = read_frame(input)?;
    respond_raw(&raw, output, info)
}

pub(crate) fn respond_raw(
    raw: &[u8],
    output: &mut impl Write,
    info: impl FnOnce() -> io::Result<(u64, [u8; 32])>,
) -> io::Result<Kind> {
    let req = Request::decode(raw).map_err(|_| invalid())?;
    // Deliberately narrow probe policy: no ignored fields or duplicate oneofs.
    if req.encode_to_vec() != raw {
        return Err(invalid());
    }
    let reply = match req.value.ok_or_else(invalid)? {
        Call::Echo(e) => Reply::Echo(e),
        Call::Flush(f) => Reply::Flush(f),
        Call::Info(req) => {
            if req.abci_version != "2.0.0" || req.block_version != 11 || req.p2p_version != 8 {
                return Err(invalid());
            }
            let (height, hash) = info()?;
            Reply::Info(ResponseInfo {
                app_version: 1,
                last_block_height: i64::try_from(height).map_err(|_| invalid())?,
                last_block_app_hash: hash.to_vec(),
            })
        }
    };
    let response = Response { value: Some(reply) };
    if response.encoded_len() > LIMIT {
        return Err(invalid());
    }
    output.write_all(&response.encode_length_delimited_to_vec())?;
    match response.value {
        Some(Reply::Flush(_)) => {
            output.flush()?;
            Ok(Kind::Flush)
        }
        Some(Reply::Echo(_)) => Ok(Kind::Echo),
        Some(Reply::Info(_)) => Ok(Kind::Info),
        None => Err(invalid()),
    }
}

pub(crate) fn respond(
    input: &mut impl Read,
    output: &mut impl Write,
    info: impl FnOnce() -> io::Result<(u64, [u8; 32])>,
) -> io::Result<()> {
    respond_frame(input, output, info).map(drop)
}
