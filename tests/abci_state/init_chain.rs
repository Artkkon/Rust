//! Strict InitChain endpoint for one disposable CometBFT v0.38.27 lab profile.
use super::{Labels, Phase, Pins, Session};
use crate::transport::{invalid, read_frame};
use prost::Message;
use std::io::{self, Read, Write};

// Exact embedded messages. No local clock, JSON normalization or defaults
// supplied by a caller. The fixture uses Unix 1700000000 and upstream
// DefaultConsensusParams().ToProto() for the pinned engine version.
const TIME: &[u8] = &[0x08, 0x80, 0xe2, 0xcf, 0xaa, 0x06];
const PARAMS: &[u8] = &[
    0x0a, 0x10, 0x08, 0x80, 0x80, 0xc0, 0x0a, 0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0x01, 0x12, 0x0e, 0x08, 0xa0, 0x8d, 0x06, 0x12, 0x04, 0x08, 0x80, 0xc6, 0x0a, 0x18, 0x80,
    0x80, 0x40, 0x1a, 0x09, 0x0a, 0x07, 0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x22, 0x00, 0x2a,
    0x00,
];

#[derive(Clone, PartialEq, Message)]
struct Request {
    #[prost(message, optional, tag = "5")]
    init: Option<Init>,
}
#[derive(Clone, PartialEq, Message)]
struct Init {
    #[prost(bytes = "vec", tag = "1")]
    time: Vec<u8>,
    #[prost(string, tag = "2")]
    chain: String,
    #[prost(bytes = "vec", tag = "3")]
    params: Vec<u8>,
    #[prost(message, repeated, tag = "4")]
    validators: Vec<Validator>,
    #[prost(bytes = "vec", tag = "5")]
    state: Vec<u8>,
    #[prost(int64, tag = "6")]
    height: i64,
}
#[derive(Clone, PartialEq, Message)]
struct Validator {
    #[prost(message, optional, tag = "1")]
    public: Option<PublicKey>,
    #[prost(int64, tag = "2")]
    power: i64,
}
#[derive(Clone, PartialEq, Message)]
struct PublicKey {
    #[prost(bytes = "vec", tag = "1")]
    ed25519: Vec<u8>,
}
#[derive(Clone, PartialEq, Message)]
struct Response {
    #[prost(message, optional, tag = "6")]
    init: Option<Reply>,
}
#[derive(Clone, PartialEq, Message)]
struct Reply {
    #[prost(bytes = "vec", tag = "3")]
    app_hash: Vec<u8>,
}

impl Session<'_> {
    /// Only call on the lab consensus path. Entries originate in local
    /// configuration. The request cannot enroll slots, role keys or validators.
    pub fn respond_init_chain(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
        entries: &[(Pins<'_>, Labels)],
    ) -> io::Result<()> {
        let result = self.init_exchange(input, output, entries);
        if result.is_err() {
            self.phase = Phase::Halted;
        }
        result
    }

    fn init_exchange(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
        entries: &[(Pins<'_>, Labels)],
    ) -> io::Result<()> {
        if self.durable.height != 0 || !matches!(self.phase, Phase::NeedInit | Phase::Ready) {
            return Err(invalid());
        }
        let raw = read_frame(input)?;
        let envelope = Request::decode(raw.as_slice()).map_err(|_| invalid())?;
        // Reject unknown tags, alternate key types and duplicate fields.
        if envelope.encode_to_vec() != raw {
            return Err(invalid());
        }
        let req = envelope.init.ok_or_else(invalid)?;
        let digest: String = self
            .durable
            .app_hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let state = format!(r#"{{"dhas_v1":"{digest}"}}"#);
        if req.time != TIME
            || req.params != PARAMS
            || req.state != state.as_bytes()
            || req.validators.len() != 5
        {
            return Err(invalid());
        }
        let mut validators = [([0; 32], 0); 5];
        for (dst, v) in validators.iter_mut().zip(req.validators) {
            let bytes = v.public.ok_or_else(invalid)?.ed25519;
            *dst = (bytes.try_into().map_err(|_| invalid())?, v.power);
        }
        // Recompute the fixture hash using the supplied group members and the
        // locally trusted slot pins. init_chain checks it against durable genesis.
        let hash = self
            .init_chain(req.chain.as_bytes(), req.height, &validators, entries)
            .map_err(|_| invalid())?;
        let reply = Response {
            init: Some(Reply {
                app_hash: hash.to_vec(),
            }),
        };
        output.write_all(&reply.encode_length_delimited_to_vec())
    }
}

#[path = "init_chain_tests.rs"]
mod init_chain_tests;
