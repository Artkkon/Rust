# DecentralHost · Windows UDP handle lifetime

The root Cargo manifest patches `libp2p-quic 0.14.0` for
[issue 36](https://github.com/Artkkon/Rust/issues/36). The crate is MIT licensed.
Keep the upstream notices. Include `vendor/` when exporting a partial source tree.

The baseline is the crates.io archive `libp2p-quic-0.14.0.crate`, SHA-256
`4f78ca359466657b380e469fe8c04df2f4447d1430838e6c3cef4a1c51ccb2ee`.
The archive records [upstream commit 7171dce](https://github.com/libp2p/rust-libp2p/tree/7171dce2f90c05ba7892d4ba926abb1881db27c7/transports/quic).
To audit the patch, extract its `Cargo.toml`, `Cargo.toml.orig`, `src/` and
`tests/` into a separate directory and compare them with this directory.

* `src/transport.rs` wraps the listener once using the same Quinn runtime
  as `Endpoint::new`. On Windows the listener and puncher share that socket
  via `Arc`. The original socket is created by `socket2::Socket::new`.
* `src/hole_punching.rs` sends the same probes on Windows through Quinn's
  `AsyncUdpSocket` with a dedicated write-readiness poller. This avoids
  duplicating a handle on every send in the Tokio provider. The handshake
  timeout still bounds the entire attempt.
* Other platforms keep the upstream listener copy and provider send path.

Remove the patch and refresh the root lockfile once all three Windows paths
in the dependency stack prevent socket inheritance. Verify on Windows
with `cargo test --locked --bin rust --features demo-quic-fixture -- live_child_does_not_hold`,
then run the full fixture suite with 24 test threads and repeat on Linux.
Keep the child alive until the exact original port has been reclaimed.
