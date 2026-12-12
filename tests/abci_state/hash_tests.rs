use super::{
    pins, public, request, setup, signed, validators, Action, Machine, Pins, LABELS, X, Y,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn independent_sha256_vector() {
    let mut m = setup();
    let p = signed(request(X, 6));
    let c = signed(request(Y, 9));
    assert_eq!(m.execute(10, &[&p, &c]).unwrap(), [0, 0]);
    let b = m.canonical_state();
    assert_eq!(b.len(), 584);
    assert_eq!(&b[..5], b"DHAS\x01");
    assert_eq!(
        hex(&b[5..37]),
        "4537ecf10630a711cc19ae37a5dfeb49e8c5aecb3541fb6e7c26da015ef68ad0"
    );
    assert_eq!(&b[37..46], &[0, 0, 0, 0, 0, 0, 0, 10, 2]);
    assert_eq!(
        hex(&m.app_hash()),
        "bf06b550b04ea90447219e3595f63014795d5d2ac2cba7a098b7f41bfdef4847"
    );
}

#[test]
fn same_state_despite_independent_transaction_order() {
    let mut a = setup();
    let mut b = setup();
    let p = signed(request(X, 6));
    let c = signed(request(Y, 9));
    a.execute(10, &[&p, &c]).unwrap();
    b.execute(10, &[&c, &p]).unwrap();
    assert_eq!(a.canonical_state(), b.canonical_state());
    assert_eq!(a.app_hash(), b.app_hash());
}

#[test]
fn preview_and_envelope_errors_preserve_hash() {
    let mut m = setup();
    let initial = m.app_hash();
    let p = signed(request(X, 6));
    assert!(m.accepts_proposal(10, &[&p]));
    assert!(!m.accepts_proposal(10, &[&p, &p]));
    assert!(m.execute(10, &[&p, &[0; 744]]).is_err());
    assert!(m.execute(11, &[&p]).is_err());
    assert_eq!(m.app_hash(), initial);
}

#[test]
fn height_bound_but_invalid_transactions_do_not_enter_state() {
    let mut a = setup();
    let mut b = setup();
    let initial = a.app_hash();
    a.execute(10, &[]).unwrap();
    assert_eq!(b.execute(10, &[b"malformed"]).unwrap(), [1]);
    assert_ne!(a.app_hash(), initial);
    assert_eq!(a.app_hash(), b.app_hash());
    let open = a.canonical_state();
    assert_eq!(&open[282..315], &[0; 33]);
}

#[test]
fn fixture_binds_roles_namespace_and_initial_labels() {
    let hash = |p, labels| {
        Machine::new(&validators(), &[(p, labels)])
            .unwrap()
            .app_hash()
    };
    let base = hash(pins(X), LABELS);
    for other in [
        Pins {
            chain: b"other",
            ..pins(X)
        },
        Pins {
            group: [4; 32],
            ..pins(X)
        },
        Pins {
            owner: public(61),
            ..pins(X)
        },
        Pins {
            current: public(61),
            ..pins(X)
        },
        Pins {
            next: public(61),
            ..pins(X)
        },
        Pins {
            cancel: public(61),
            ..pins(X)
        },
        Pins {
            owner: pins(X).cancel,
            cancel: pins(X).owner,
            ..pins(X)
        },
        Pins { slot: Y, ..pins(X) },
    ] {
        assert_ne!(hash(other, LABELS), base);
    }
    let mut labels = LABELS;
    labels[4] = [7; 32];
    assert_ne!(hash(pins(X), labels), base);
}

#[test]
fn validator_set_is_order_independent_but_bound() {
    let mut v = validators();
    let entries = [(pins(X), LABELS)];
    let base = Machine::new(&v, &entries).unwrap().app_hash();
    v.reverse();
    assert_eq!(Machine::new(&v, &entries).unwrap().app_hash(), base);
    v[0] = public(61);
    assert_ne!(Machine::new(&v, &entries).unwrap().app_hash(), base);
}

#[test]
fn roster_and_operation_are_bound_independently() {
    let commit = |label, operation| {
        let mut m = setup();
        let mut tx = request(X, 6);
        tx.operation = [operation; 32];
        if let Action::Replace { next, .. } = &mut tx.action {
            next.labels[4] = [label; 32];
        }
        assert_eq!(m.execute(10, &[&signed(tx)]).unwrap(), [0]);
        m.app_hash()
    };
    let base = commit(6, 6);
    assert_ne!(base, commit(7, 6));
    assert_ne!(base, commit(6, 7));
}

#[test]
fn multi_byte_height_and_single_slot_size() {
    let mut m = Machine::new(&validators(), &[(pins(X), LABELS)]).unwrap();
    for h in 1..=256 {
        m.execute(h, &[]).unwrap();
    }
    let bytes = m.canonical_state();
    assert_eq!(bytes.len(), 315);
    assert_eq!(&bytes[37..46], &[0, 0, 0, 0, 0, 0, 1, 0, 1]);
}
