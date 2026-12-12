use super::*;
use crate::{machine::checkpoint::Store, pins, public, validators, LABELS, X, Y};
use std::fs;

// Serialized with abci/types.WriteMessage, types.NewValidatorSet and
// types.TM2PB.ValidatorUpdates from CometBFT v0.38.27. The expected
// response uses an independently calculated height-zero DHAS AppHash.
const REQUEST: &str = concat!(
    "e2022adf020a060880e2cfaa06120864682d73746174651a310a10088080c00a10ffffffffff",
    "ffffffff01120e08a08d0612040880c60a188080401a090a076564323535313922002a002226",
    "0a220a20eb2cf13bf7ae3a5f614168a1fb09272d39771ec4b8523727815e466caf8ee1631001",
    "22260a220a2068f4b6017d0f876a55c80a82b8388a54aad264d367269e2de8be079c935b5f96",
    "100122260a220a2017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e180",
    "80ce100122260a220a20a6d2455ea3a5771aba9fcb037924114c92f9f325049f6b4269e739d9",
    "048bb869100122260a220a205e212c0980e4b39fc09721134aa02109374edfd260c0d3d03cb5",
    "01c8d65457a910012a4e7b22646861735f7631223a2266343132306532643338333466616532",
    "3135363761363963633230626165653230653130333134653833393938376539616666643163",
    "31663038303936646434227d3001",
);
const RESPONSE: &str = "2432221a20f4120e2d3834fae21567a69cc20baee20e10314e839987e9affd1c1f08096dd4";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn entries() -> [(Pins<'static>, Labels); 2] {
    [(pins(X), LABELS), (pins(Y), LABELS)]
}
fn fresh() -> (tempfile::TempDir, Session<'static>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::create(&dir.path().join("lab"), &validators(), &entries()).unwrap();
    (dir, Session::new(store))
}
fn altered(change: impl FnOnce(&mut Init)) -> Vec<u8> {
    let mut req = Request::decode_length_delimited(hex(REQUEST).as_slice()).unwrap();
    change(req.init.as_mut().unwrap());
    req.encode_length_delimited_to_vec()
}
fn reject(bytes: &[u8]) {
    let (dir, mut s) = fresh();
    let file = dir.path().join("lab/state.dhac");
    let before = fs::read(&file).unwrap();
    let mut out = Vec::new();
    assert!(s
        .respond_init_chain(&mut &bytes[..], &mut out, &entries())
        .is_err());
    assert!(out.is_empty());
    assert!(s.info().is_err());
    assert_eq!(fs::read(file).unwrap(), before);
}

#[test]
fn go_request_over_tcp_and_exact_response() {
    let (_dir, mut s) = fresh();
    let (mut client, mut server) = crate::transport::pair().unwrap();
    client.write_all(&hex(REQUEST)).unwrap();
    client.write_all(&[2, 18, 0]).unwrap();
    let mut out = std::io::BufWriter::new(server.try_clone().unwrap());
    s.respond_init_chain(&mut server, &mut out, &entries())
        .unwrap();
    s.respond_read_only(&mut server, &mut out).unwrap();
    let mut bytes = vec![0; hex(RESPONSE).len()];
    client.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, hex(RESPONSE));
    assert_eq!(read_frame(&mut client).unwrap(), [26, 0]);
    assert_eq!(s.info().unwrap().height, 0);
    s.finalize_block(1, &[1; 32], &[]).unwrap();
    s.commit().unwrap();
    assert_eq!(s.info().unwrap().height, 1);
}

#[test]
fn validator_order_is_irrelevant_but_membership_is_pinned() {
    let (_dir, mut s) = fresh();
    for req in [hex(REQUEST), altered(|i| i.validators.reverse())] {
        let mut out = Vec::new();
        s.respond_init_chain(&mut req.as_slice(), &mut out, &entries())
            .unwrap();
        assert_eq!(out, hex(RESPONSE));
    }
    reject(&altered(|i| {
        i.validators[0].public.as_mut().unwrap().ed25519 = public(90).to_vec()
    }));
    reject(&altered(|i| i.validators[0] = i.validators[1].clone()));
}

#[test]
fn rejects_power_count_and_key_shape() {
    reject(&altered(|i| i.validators[0].power = 2));
    reject(&altered(|i| {
        i.validators.pop();
    }));
    reject(&altered(|i| i.validators.push(i.validators[0].clone())));
    reject(&altered(|i| i.validators[0].public = None));
    reject(&altered(|i| {
        i.validators[0]
            .public
            .as_mut()
            .unwrap()
            .ed25519
            .truncate(31)
    }));
}

#[test]
fn rejects_untrusted_chain_time_params_and_state() {
    reject(&altered(|i| i.chain = "foreign".into()));
    reject(&altered(|i| i.height = 2));
    reject(&altered(|i| i.time[1] ^= 1));
    reject(&altered(|i| i.params[3] ^= 1));
    reject(&altered(|i| i.state[16] ^= 1));
    reject(&altered(|i| i.state.clear()));
}

#[test]
fn local_role_pins_cannot_be_substituted() {
    let (_dir, mut s) = fresh();
    let mut other = entries();
    other[0].0.owner = public(90);
    let mut out = Vec::new();
    assert!(s
        .respond_init_chain(&mut hex(REQUEST).as_slice(), &mut out, &other)
        .is_err());
    assert!(out.is_empty());
}

#[test]
fn read_only_channel_rejects_init_and_consensus_rejects_mixed_frames() {
    let (_dir, s) = fresh();
    let mut out = Vec::new();
    assert!(s
        .respond_read_only(&mut hex(REQUEST).as_slice(), &mut out)
        .is_err());
    assert!(out.is_empty());
    let mut mixed = hex(REQUEST);
    mixed[0] += 2;
    mixed.extend([18, 0]);
    reject(&mixed);
    reject(&hex(REQUEST)[..100]);
    reject(&[2, 18, 0]);
}

#[test]
fn failed_write_requires_reopen() {
    let (_dir, mut s) = fresh();
    let mut empty = &mut [][..];
    assert!(s
        .respond_init_chain(&mut hex(REQUEST).as_slice(), &mut empty, &entries())
        .is_err());
    assert!(s.info().is_err());
}

#[test]
fn cannot_reinitialize_after_commit() {
    let (dir, mut s) = fresh();
    s.respond_init_chain(&mut hex(REQUEST).as_slice(), &mut Vec::new(), &entries())
        .unwrap();
    s.finalize_block(1, &[1; 32], &[]).unwrap();
    s.commit().unwrap();
    let file = dir.path().join("lab/state.dhac");
    let before = fs::read(&file).unwrap();
    let mut out = Vec::new();
    assert!(s
        .respond_init_chain(&mut hex(REQUEST).as_slice(), &mut out, &entries())
        .is_err());
    assert!(out.is_empty());
    assert_eq!(fs::read(file).unwrap(), before);
}
