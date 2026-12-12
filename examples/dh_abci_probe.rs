//! Disposable loopback probe for CometBFT v0.38.27 Echo and Flush only.
//! No application state, command-line paths or external peers.
#![forbid(unsafe_code)]
#[path = "abci/transport.rs"]
mod transport;
use std::io::{self, Write};
#[cfg(test)]
use transport::LIMIT;
use transport::{invalid, read_frame};

fn respond(input: &mut impl io::Read, output: &mut impl Write) -> io::Result<()> {
    transport::respond(input, output, || Err(invalid()))
}

fn loopback() -> io::Result<()> {
    let (mut client, mut peer) = transport::pair()?;
    // A single, fixed batch. No accept loop or persistent listening port.
    client.write_all(&[6, 10, 4, 10, 2, b'D', b'H', 2, 18, 0])?;
    let mut output = io::BufWriter::new(peer.try_clone()?);
    respond(&mut peer, &mut output)?;
    respond(&mut peer, &mut output)?;
    if read_frame(&mut client)? != [18, 4, 10, 2, b'D', b'H'] || read_frame(&mut client)? != [26, 0]
    {
        return Err(invalid());
    }
    Ok(())
}

fn main() -> io::Result<()> {
    loopback()?;
    println!("PASS: ABCI Echo + Flush over local TCP (transport probe only)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_batch() {
        loopback().unwrap();
    }

    #[test]
    fn go_wire_vectors() {
        // Captured with abci/types.WriteMessage in CometBFT v0.38.27.
        // Echo "", "DH", 130 x bytes and "Привет", each followed by Flush.
        let mut input = vec![
            2, 10, 0, 2, 18, 0, 6, 10, 4, 10, 2, 68, 72, 2, 18, 0, 136, 1, 10, 133, 1, 10, 130, 1,
        ];
        let mut expected = vec![
            2, 18, 0, 2, 26, 0, 6, 18, 4, 10, 2, 68, 72, 2, 26, 0, 136, 1, 18, 133, 1, 10, 130, 1,
        ];
        input.extend([b'x'; 130]);
        expected.extend([b'x'; 130]);
        input.extend([2, 18, 0, 16, 10, 14, 10, 12]);
        expected.extend([2, 26, 0, 16, 18, 14, 10, 12]);
        input.extend("Привет".as_bytes());
        expected.extend("Привет".as_bytes());
        input.extend([2, 18, 0]);
        expected.extend([2, 26, 0]);
        let mut bytes = input.as_slice();
        let mut actual = Vec::new();
        for _ in 0..8 {
            respond(&mut bytes, &mut actual).unwrap();
        }
        assert!(bytes.is_empty());
        assert_eq!(actual, expected);
    }

    #[test]
    fn reject_unsupported_duplicate_and_noncanonical_requests() {
        for raw in [
            &[2, 26, 0][..],
            &[2, 90, 0],
            &[4, 10, 0, 18, 0],
            &[4, 18, 0, 18, 0],
            &[4, 18, 2, 8, 1],
            &[3, 10, 128, 0],
            &[5, 10, 3, 10, 1, 255],
        ] {
            let mut output = Vec::new();
            assert!(respond(&mut &raw[..], &mut output).is_err());
            assert!(output.is_empty());
        }
    }

    #[test]
    fn reject_every_truncation() {
        let raw = [6, 10, 4, 10, 2, b'D', b'H'];
        for n in 0..raw.len() {
            let mut output = Vec::new();
            assert_eq!(
                respond(&mut &raw[..n], &mut output).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert!(output.is_empty());
        }
    }

    #[test]
    fn frame_boundaries() {
        for size in [1, 127, 128, LIMIT] {
            let mut buf = Vec::new();
            prost::encode_length_delimiter(size, &mut buf).unwrap();
            buf.extend(vec![1; size]);
            assert_eq!(read_frame(&mut buf.as_slice()).unwrap().len(), size);
        }
        for raw in [
            [0, 0],
            [128, 0],
            [129, 0],
            [129, 32],
            [128, 128],
            [255, 127],
        ] {
            assert_eq!(
                read_frame(&mut raw.as_slice()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
