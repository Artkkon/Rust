//! The only interactive listener. Never uses the Desktop or VPN settings.
use super::{pins, Result};
use dh_relay_lab::supported_ip;
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use std::io::{self, BufRead, Read, Write};
use tokio::sync::oneshot;

pub(super) struct Setup {
    pub bind: Multiaddr,
    pub sender: PeerId,
    pub receiver: PeerId,
}

fn address(text: &str) -> Result<Multiaddr> {
    let addr: Multiaddr = text.parse().map_err(|_| "invalid bind address")?;
    let parts: Vec<_> = addr.iter().collect();
    match parts.as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port)]
            if supported_ip(*ip) && (*port >= 1024 || (*port == 0 && ip.is_loopback())) =>
        {
            Ok(addr)
        }
        _ => Err("bind requires one specific IPv4 interface and unprivileged TCP port"),
    }
}

fn line(input: &mut impl BufRead, prompt: &str) -> Result<String> {
    println!("{prompt}");
    io::stdout().flush().map_err(|_| "prompt")?;
    let mut line = String::new();
    input
        .take(128)
        .read_line(&mut line)
        .map_err(|_| "operator input")?;
    if !line.ends_with('\n') || !line.is_ascii() {
        return Err("missing or invalid operator input");
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn setup(input: &mut impl BufRead) -> Result<Setup> {
    let bind = address(&line(
        input,
        "Approved local /ip4/<interface>/tcp/<port> (no wildcard or port forwarding)",
    )?)?;
    let sender = line(input, "Verified temporary sender PeerId")?;
    let receiver = line(input, "Verified temporary receiver PeerId")?;
    let (sender, receiver) = pins(&format!("{sender} {receiver}\n"))?;
    if line(input, "Open one temporary TCP listener for up to 120 seconds? Type SERVE to confirm. Enter cancels.")? != "SERVE" {
        return Err("operator cancelled before bind");
    }
    Ok(Setup {
        bind,
        sender,
        receiver,
    })
}

pub(super) async fn operator() -> Result<(Setup, oneshot::Receiver<bool>)> {
    let (begin, start) = oneshot::channel();
    let (stop, end) = oneshot::channel();
    // Read on a separate thread so the network deadline can always end the process.
    std::thread::Builder::new()
        .spawn(move || {
            let mut input = io::stdin().lock();
            let config = setup(&mut input);
            let approved = config.is_ok();
            if begin.send(config).is_ok() && approved {
                let _ = input.read(&mut [0]);
                let _ = stop.send(false);
            }
        })
        .map_err(|_| "operator thread")?;
    Ok((start.await.map_err(|_| "operator unavailable")??, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_specific_interface_and_permitted_tcp_port() {
        for (text, expected) in [
            ("/ip4/127.0.0.1/tcp/9000", true),
            ("/ip4/127.0.0.1/tcp/80", false),
            ("/ip4/127.0.0.1/tcp/0", true),
            ("/ip4/0.0.0.0/tcp/9000", false),
            ("/ip4/127.0.0.1", false),
            ("127.0.0.1:9000", false),
            ("/ip4/127.0.0.1/tcp/65536", false),
            ("/ip4/127.0.0.1/tcp/9000/tcp/9001", false),
            ("/ip4/192.0.2.1/tcp/0", false),
            ("/ip4/192.0.2.1/tcp/1024", true),
            ("/ip4/127.0.0.1/udp/9000", false),
            ("/dns4/localhost/tcp/9000", false),
        ] {
            assert_eq!(address(text).is_ok(), expected, "case {text}");
        }
    }

    #[test]
    fn operator_input_requires_a_bounded_complete_line() {
        for text in ["SERVE", "", &"a".repeat(130), "é\n"] {
            assert!(line(&mut text.as_bytes(), "test").is_err());
        }
        assert_eq!(line(&mut "SERVE\r\n".as_bytes(), "test").unwrap(), "SERVE");
    }
}
