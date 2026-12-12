// Strict CometBFT v0.38.27 lab profile. The caller supplies local trust.
use prost::Message;
use std::io;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid ABCI InitChain")
}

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

pub(super) fn answer(
    raw: &[u8],
    hash: [u8; 32],
    validate: impl FnOnce(&[u8], &[([u8; 32], i64); 5]) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let envelope = Request::decode(raw).map_err(|_| invalid())?;
    // Reject unknown tags, alternate key types and duplicate fields.
    if envelope.encode_to_vec() != raw {
        return Err(invalid());
    }
    let req = envelope.init.ok_or_else(invalid)?;
    let digest: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    let state = format!(r#"{{"dhas_v1":"{digest}"}}"#);
    if req.height != 1
        || req.time != TIME
        || req.params != PARAMS
        || req.state != state.as_bytes()
        || req.validators.len() != 5
    {
        return Err(invalid());
    }
    let mut validators = [([0; 32], 0); 5];
    for (dst, v) in validators.iter_mut().zip(req.validators) {
        if v.power != 1 {
            return Err(invalid());
        }
        let bytes = v.public.ok_or_else(invalid)?.ed25519;
        *dst = (bytes.try_into().map_err(|_| invalid())?, v.power);
    }
    validate(req.chain.as_bytes(), &validators)?;
    Ok(Response {
        init: Some(Reply {
            app_hash: hash.to_vec(),
        }),
    }
    .encode_length_delimited_to_vec())
}
