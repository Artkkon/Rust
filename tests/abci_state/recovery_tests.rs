use super::{
    machine::checkpoint::{Head, Store},
    pins,
    recovery::{plan, Engine, Halt, LastBlock, Plan},
    request, signed, validators, LABELS, X,
};

fn head(h: u64) -> Head {
    Head {
        height: h,
        block: [h as u8; 32],
        app_hash: [(h as u8) ^ 0xaa; 32],
    }
}
fn engine(state: u64, stored: u64) -> Engine {
    Engine {
        base: u64::from(stored > 0),
        stored,
        tip_block: head(stored).block,
        state: head(state),
        saved_response: Some((stored, head(stored).app_hash)),
    }
}

#[test]
fn genesis_and_aligned_heads() {
    for h in [0, 1, 7] {
        assert_eq!(
            plan(head(h), engine(h, h)),
            Ok(Plan {
                init_chain: h == 0,
                historical: None,
                last: LastBlock::NoExtraBlock
            })
        );
    }
    let p = plan(head(0), engine(3, 4)).unwrap();
    assert!(p.init_chain);
    assert_eq!(p.historical, Some((1, 3)));
    assert_eq!(p.last, LastBlock::RealApplication);
}

#[test]
fn history_and_last_block_are_disjoint() {
    for state in 0..=12 {
        for stored in state..=state + 1 {
            for app in 0..=stored {
                let p = plan(head(app), engine(state, stored)).unwrap();
                let mut real = Vec::new();
                if let Some((first, last)) = p.historical {
                    real.extend(first..=last);
                }
                if p.last == LastBlock::RealApplication {
                    real.push(stored);
                }
                assert_eq!(real, (app + 1..=stored).collect::<Vec<_>>());
                assert_eq!(
                    p.last == LastBlock::SavedResponse,
                    stored > state && app == stored
                );
            }
        }
    }
}

#[test]
fn pruning_boundary() {
    let mut e = engine(7, 8);
    e.base = 5;
    assert_eq!(plan(head(4), e).unwrap().historical, Some((5, 7)));
    for h in [0, 1, 3] {
        assert_eq!(plan(head(h), e), Err(Halt::History));
    }
    e.base = 8;
    assert_eq!(plan(head(7), e).unwrap().last, LastBlock::RealApplication);
}

#[test]
fn impossible_heights_do_not_trigger_reset() {
    for (app, e) in [
        (head(6), engine(5, 5)),
        (head(3), engine(5, 4)),
        (head(3), engine(3, 5)),
        (
            head(0),
            Engine {
                base: 0,
                ..engine(1, 1)
            },
        ),
        (
            head(1),
            Engine {
                base: 2,
                ..engine(1, 1)
            },
        ),
        (head(1), engine(u64::MAX, u64::MAX)),
        (head(1), engine(0, 0)),
    ] {
        assert_eq!(plan(app, e), Err(Halt::Heights));
    }
}

#[test]
fn equal_height_requires_matching_hash_and_block() {
    for app in [
        Head {
            app_hash: [99; 32],
            ..head(4)
        },
        Head {
            block: [99; 32],
            ..head(4)
        },
    ] {
        assert_eq!(plan(app, engine(4, 4)), Err(Halt::Conflict));
        assert_eq!(plan(app, engine(4, 5)), Err(Halt::Conflict));
    }
    let e = Engine {
        tip_block: [88; 32],
        ..engine(4, 5)
    };
    assert_eq!(plan(head(5), e), Err(Halt::Conflict));
    assert_eq!(
        plan(
            head(3),
            Engine {
                tip_block: [0; 32],
                ..engine(4, 4)
            }
        ),
        Err(Halt::Conflict)
    );
}

#[test]
fn missing_or_conflicting_retained_response_halts() {
    for saved_response in [
        None,
        Some((4, head(5).app_hash)),
        Some((5, head(4).app_hash)),
    ] {
        let e = Engine {
            saved_response,
            ..engine(4, 5)
        };
        assert_eq!(plan(head(5), e), Err(Halt::Response));
        assert_eq!(plan(head(4), e).unwrap().last, LastBlock::RealApplication);
    }
}

#[test]
fn reopened_application_ahead_of_engine_state_is_not_called_twice() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let entries = [(pins(X), LABELS)];
    let store = Store::create(&root, &validators(), &entries).unwrap();
    let initial = store.head();
    let mut tx = request(X, 6);
    tx.first = 1;
    let bytes = signed(tx);
    let (store, codes) = store.commit(1, [7; 32], &[&bytes]).unwrap();
    assert_eq!(codes, [0]);
    let durable = store.head();
    drop(store);
    let store = Store::reopen(&root, &validators(), &entries, durable).unwrap();
    let e = Engine {
        base: 1,
        stored: 1,
        state: initial,
        tip_block: durable.block,
        saved_response: Some((1, durable.app_hash)),
    };
    assert_eq!(
        plan(store.head(), e),
        Ok(Plan {
            init_chain: false,
            historical: None,
            last: LastBlock::SavedResponse
        })
    );
    assert_eq!(
        plan(
            store.head(),
            Engine {
                state: durable,
                ..e
            }
        )
        .unwrap()
        .last,
        LastBlock::NoExtraBlock
    );
    assert_eq!(store.head(), durable);
    let (_, codes) = store.commit(2, [8; 32], &[&bytes]).unwrap();
    assert_eq!(codes, [1]);
}

#[test]
fn replay_range_near_signed_height_limit_is_constant_space() {
    let last = i64::MAX as u64;
    let p = plan(head(1), engine(last - 1, last)).unwrap();
    assert_eq!(p.historical, Some((2, last - 1)));
    assert_eq!(p.last, LastBlock::RealApplication);
}

#[test]
fn managed_aligned_rejoin_refuses_divergent_or_pending_engine() {
    let first = head(1);
    let aligned = engine(1, 1);
    assert!(aligned.aligned_with(first));
    assert!(Engine {
        saved_response: None,
        ..aligned
    }
    .aligned_with(first));
    assert!(!aligned.aligned_with(head(2)));
    assert!(!engine(2, 2).aligned_with(first));
    assert!(!engine(1, 2).aligned_with(first));
    assert!(!engine(1, 2).aligned_with(head(2)));
    for bad in [
        Engine { base: 0, ..aligned },
        Engine {
            tip_block: [33; 32],
            ..aligned
        },
        Engine {
            state: Head {
                app_hash: [33; 32],
                ..first
            },
            ..aligned
        },
        Engine {
            state: Head {
                block: [33; 32],
                ..first
            },
            ..aligned
        },
        Engine {
            saved_response: Some((1, [33; 32])),
            ..aligned
        },
        Engine {
            saved_response: Some((2, first.app_hash)),
            ..aligned
        },
    ] {
        assert!(!bad.aligned_with(first));
    }
}
