use super::*;
use crate::p2p::demo_reprovide::stun::tests::response;

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Stable,
    Conflict,
    Before,
    FirstPort,
    LaterPort,
    Address,
    BothChanged,
    Silent,
}

// Use real loopback sockets. The responder observes both source ports across
// the handoff and returns synthetic mappings only to the test process.
async fn scenario(case: Case, expected: Check, counts: (usize, usize)) {
    let bind = (Ipv4Addr::LOCALHOST, 0);
    let server = UdpSocket::bind(bind).await.unwrap();
    let other = UdpSocket::bind(bind).await.unwrap();
    let control = UdpSocket::bind(bind).await.unwrap();
    control.connect(server.local_addr().unwrap()).await.unwrap();
    let SocketAddr::V4(local) = control.local_addr().unwrap() else {
        unreachable!()
    };
    let mut controls = 0;
    let mut spares = 0;
    let mut spare_addr = None;
    let mut last_id = [0; 12];
    let serve = async {
        loop {
            let mut req = [0; 20];
            let (n, from) = server.recv_from(&mut req).await.unwrap();
            assert_eq!(n, 20);
            let mut msg = response(&req[8..]);
            if from == SocketAddr::V4(local) {
                controls += 1;
                if case == Case::BothChanged && controls == 3 {
                    msg[35] ^= 4;
                }
            } else {
                assert_eq!(*spare_addr.get_or_insert(from), from);
                spares += 1;
                if case == Case::Silent && spares >= 3 {
                    continue;
                }
                if case != Case::Conflict {
                    msg[35] ^= 1;
                }
                match (case, spares) {
                    (Case::Before, 2)
                    | (Case::FirstPort | Case::BothChanged, 3)
                    | (Case::LaterPort, 4) => msg[35] ^= 2,
                    (Case::Address, 3) => msg[39] ^= 2,
                    (Case::Stable, 3 | 4) => {
                        assert_ne!(last_id, req[8..]);
                        // Wrong source with current ID, then right source with stale ID.
                        other.send_to(&response(&req[8..]), from).await.unwrap();
                        server.send_to(&response(&last_id), from).await.unwrap();
                    }
                    _ => {}
                }
                last_id.copy_from_slice(&req[8..]);
            }
            server.send_to(&msg, from).await.unwrap();
        }
    };
    let measure = async {
        let mapped = initial_mapping(&control).await.unwrap();
        compare(&control, local, mapped).await
    };
    tokio::select! {
        result = measure => assert_eq!(result, expected),
        _ = serve => unreachable!(),
        _ = sleep(Duration::from_secs(12)) => panic!("unbounded rebind check"),
    }
    assert_eq!((controls, spares), counts);
}

#[tokio::test]
async fn same_ports_and_service_ignore_foreign_and_stale_answers() {
    scenario(Case::Stable, Ok(()), (4, 4)).await;
}

#[tokio::test]
async fn rejects_indistinguishable_mapping_or_early_change() {
    scenario(Case::Conflict, Err("mapping_conflict"), (1, 1)).await;
    scenario(Case::Before, Err("changed_before_rebind"), (2, 2)).await;
}

#[tokio::test]
async fn distinguishes_address_and_port_changes() {
    scenario(Case::Address, Err("address_changed"), (3, 3)).await;
    scenario(Case::FirstPort, Err("port_changed"), (3, 3)).await;
}

#[tokio::test]
async fn requires_the_delayed_measurement_too() {
    scenario(Case::LaterPort, Err("port_changed"), (4, 4)).await;
}

#[tokio::test]
async fn simultaneous_change_is_inconclusive() {
    scenario(Case::BothChanged, Err("control_changed"), (3, 3)).await;
}

#[tokio::test]
async fn missing_rebound_answer_is_bounded_and_inconclusive() {
    scenario(Case::Silent, Err("rebound_unavailable"), (3, 5)).await;
}
