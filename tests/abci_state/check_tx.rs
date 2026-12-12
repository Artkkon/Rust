//! One bounded CometBFT v0.38.27 mempool frame. No state mutation or queue.
use super::Session;
use crate::transport::{invalid, read_frame};
use prost::Message;
use std::io::{self, Read, Write};

#[derive(Clone, PartialEq, Message)]
struct Request {
    #[prost(oneof = "Call", tags = "2, 8")]
    call: Option<Call>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum Call {
    #[prost(message, tag = "2")]
    Flush(Flush),
    #[prost(message, tag = "8")]
    Check(Check),
}

#[derive(Clone, PartialEq, Message)]
struct Flush {}

#[derive(Clone, PartialEq, Message)]
struct Check {
    #[prost(bytes = "vec", tag = "1")]
    tx: Vec<u8>,
    #[prost(enumeration = "Mode", tag = "2")]
    mode: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
enum Mode {
    New = 0,
    Recheck = 1,
}

#[derive(Clone, PartialEq, Message)]
struct Response {
    #[prost(oneof = "Reply", tags = "3, 9")]
    reply: Option<Reply>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum Reply {
    #[prost(message, tag = "3")]
    Flush(Flush),
    #[prost(message, tag = "9")]
    Check(ResultCode),
}

#[derive(Clone, PartialEq, Message)]
struct ResultCode {
    #[prost(uint32, tag = "1")]
    code: u32,
}

impl Session<'_> {
    /// Caller must discard the connection after any framing or I/O error.
    /// A well-framed invalid transaction receives code 1 and leaves it usable.
    pub fn respond_mempool(
        &self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<()> {
        let raw = read_frame(input)?;
        let request = Request::decode(raw.as_slice()).map_err(|_| invalid())?;
        if request.encode_to_vec() != raw {
            return Err(invalid());
        }
        let reply = match request.call.ok_or_else(invalid)? {
            Call::Flush(f) => Reply::Flush(f),
            Call::Check(check) => {
                // Read the raw discriminant. Prost accessors default unknown values to NEW.
                Mode::try_from(check.mode).map_err(|_| invalid())?;
                let code = self
                    .check_tx(&check.tx)
                    .map_err(|_| io::Error::other("CheckTx unavailable"))?;
                Reply::Check(ResultCode { code })
            }
        };
        let flush = matches!(reply, Reply::Flush(_));
        let response = Response { reply: Some(reply) };
        output.write_all(&response.encode_length_delimited_to_vec())?;
        if flush {
            output.flush()?;
        }
        Ok(())
    }
}

#[path = "check_tx_tests.rs"]
mod check_tx_tests;
