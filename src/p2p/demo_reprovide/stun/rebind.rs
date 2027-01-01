//! Standalone measurement against one STUN endpoint. No DH identity or contact.
use super::{candidate, initial_mapping, probe, transaction, Error, Service};
use std::{
    ffi::OsString,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    process::ExitCode,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};

// Only static labels can reach the console, including on socket and DNS errors.
type Check = Result<(), &'static str>;

pub(crate) fn run(args: Vec<OsString>) -> Result<ExitCode, Error> {
    if !matches!(args.as_slice(), [mode] if mode == "auto") {
        return Err("wan-rebind-check auto".into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "rebind runtime unavailable")?;
    let result = runtime.block_on(async {
        timeout(Duration::from_secs(45), async {
            let (socket, local, mapped) = candidate(Ipv4Addr::UNSPECIFIED)
                .await
                .map_err(|_| "control_unavailable")?;
            compare(&socket, local, mapped).await
        })
        .await
        .unwrap_or(Err("deadline"))
    });
    match result {
        Ok(()) => {
            println!("DH_STUN_REBIND:same_mapping");
            Ok(ExitCode::SUCCESS)
        }
        Err(label) => {
            println!("DH_STUN_REBIND:{label}");
            Ok(ExitCode::FAILURE)
        }
    }
}

async fn check_control(control: &UdpSocket, expected: SocketAddrV4) -> Check {
    if probe(control).await.map_err(|_| "control_unavailable")? != expected {
        return Err("control_changed");
    }
    Ok(())
}

async fn compare(control: &UdpSocket, local: SocketAddrV4, mapped: SocketAddrV4) -> Check {
    // Pin the exact service selected for the control. A second DNS lookup
    // could send the other socket to a different destination.
    let service = control.peer_addr().map_err(|_| "control_unavailable")?;
    let spare = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|_| "spare_bind_failed")?;
    spare
        .connect(service)
        .await
        .map_err(|_| "spare_unavailable")?;
    let Ok(SocketAddr::V4(bind)) = spare.local_addr() else {
        return Err("local_mismatch");
    };
    if bind.ip() != local.ip() || bind.port() < 1024 || bind.port() == local.port() {
        return Err("local_mismatch");
    }
    let before = initial_mapping(&spare)
        .await
        .map_err(|_| "spare_unavailable")?;
    if before.ip() != mapped.ip() || before.port() == mapped.port() {
        return Err("mapping_conflict");
    }

    // Match the live handoff's pause and final check on the connected socket.
    sleep(Duration::from_secs(1)).await;
    check_control(control, mapped).await?;
    if probe(&spare).await.map_err(|_| "spare_unavailable")? != before {
        return Err("changed_before_rebind");
    }
    drop(spare);
    // Like a QUIC listener, bind the selected address explicitly and leave
    // the socket unconnected. The only traffic here is still STUN.
    let rebound = UdpSocket::bind(bind).await.map_err(|_| "rebind_failed")?;
    if rebound.local_addr().ok() != Some(SocketAddr::V4(bind)) {
        return Err("local_mismatch");
    }
    for delay in [Duration::ZERO, Duration::from_secs(2)] {
        if !delay.is_zero() {
            sleep(delay).await;
        }
        let after = transaction(&rebound, Service::Rebound(service)).await;
        // A simultaneous change of the control makes this comparison inconclusive.
        check_control(control, mapped).await?;
        let after = after.ok().flatten().ok_or("rebound_unavailable")?;
        if after.ip() != before.ip() {
            return Err("address_changed");
        }
        if after.port() != before.port() {
            return Err("port_changed");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
