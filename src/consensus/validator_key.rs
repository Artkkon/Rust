// Accept only the exact compact show-validator output of the pinned CLI.
// 32 bytes use 43 base64 digits, two zero padding bits and one '='.
fn public_key(json: &str) -> Option<Id> {
    let encoded = json
        .strip_prefix(r#"{"type":"tendermint/PubKeyEd25519","value":""#)?
        .strip_suffix(r#"="}"#)?;
    if encoded.len() != 43 {
        return None;
    }
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut key = [0; 32];
    let mut bits = 0u16;
    let mut remaining = 0;
    let mut index = 0;
    for digit in encoded.bytes() {
        let n = ALPHABET.iter().position(|b| *b == digit)?;
        bits = (bits << 6) | n as u16;
        remaining += 6;
        if remaining >= 8 {
            remaining -= 8;
            key[index] = (bits >> remaining) as u8;
            index += 1;
        }
    }
    (bits & 3 == 0).then_some(key)
}
