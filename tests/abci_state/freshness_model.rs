//! Finite model only. Each bit is one independently pinned operator.
//! Inputs represent observations after authentication and proof validation.
const ALL: u8 = 0b11111;
const QUORUM: u32 = 4;

fn quorum(mask: u8) -> bool {
    mask & !ALL == 0 && mask.count_ones() >= QUORUM
}

// A faulty operator may acknowledge storage and forget immediately.
// Honest operators retaining a higher floor cannot confirm the old head.
fn stale_possible(ack: u8, replies: u8, faulty: u8, lost: u8) -> bool {
    let retained = ack & !(faulty | lost);
    quorum(replies & !retained)
}

#[test]
fn completed_observation_blocks_a_later_stale_quorum() {
    let mut cases = 0;
    for ack in (0..=ALL).filter(|&m| quorum(m)) {
        for replies in 0..=ALL {
            for faulty in (0..=ALL).filter(|m| m.count_ones() <= 1) {
                for lost in (0..=ALL).filter(|m| m.count_ones() <= 1) {
                    assert!(!stale_possible(ack, replies, faulty, lost));
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 6 * 32 * 6 * 6);
}

#[test]
fn three_responses_can_be_stale_after_one_honest_rollback() {
    // A lies, B loses its floor and E missed the observation entirely.
    let retained = 0b01111 & !(0b00001 | 0b00010);
    let stale = ALL & !retained;
    assert_eq!(stale, 0b10011);
    assert!(!quorum(stale));
    // Losing C as well exceeds the model's bound.
    assert!(stale_possible(0b01111, ALL, 0b00001, 0b00110));
}

#[test]
fn votes_do_not_imply_retention_and_overlapping_reads_can_be_old() {
    let votes = 0b01111;
    assert!(quorum(votes));
    // The committed block has reached only one observer so far.
    assert!(stale_possible(0b00001, ALL, 0, 0));
    // A challenge answered before propagation cannot be made fresh by
    // delivering those same replies after the new floor is stored.
    let old_replies = ALL & !0b00001;
    assert!(quorum(old_replies));
    assert!(!stale_possible(votes, old_replies, 0, 0));
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Observation {
    challenge: u8,
    context: u8,
    height: u8,
    head: u8,
}

// Small symbolic values stand for the full signed fields in the proposal.
// This predicate is an additional gate after independent local checks.
fn confirms(want: Observation, replies: &[(u8, Observation)]) -> bool {
    let mut matching = 0u8;
    for &(operator, reply) in replies {
        if operator >= 5 || reply.challenge != want.challenge || reply.context != want.context {
            continue;
        }
        if reply.height > want.height || (reply.height == want.height && reply.head != want.head) {
            return false;
        }
        if reply == want {
            matching |= 1 << operator;
        }
    }
    quorum(matching)
}

#[test]
fn require_distinct_current_responses_and_check_late_conflicts() {
    let want = Observation {
        challenge: 9,
        context: 1,
        height: 2,
        head: 7,
    };
    let mut replies = vec![(0, want), (1, want), (2, want)];
    for extra in [
        (0, want),
        (5, want),
        (
            3,
            Observation {
                challenge: 8,
                ..want
            },
        ),
        (3, Observation { context: 2, ..want }),
        (3, Observation { height: 1, ..want }),
    ] {
        replies.push(extra);
        assert!(!confirms(want, &replies));
        replies.pop();
    }
    replies.push((3, want));
    assert!(confirms(want, &replies));
    for veto in [
        Observation { height: 3, ..want },
        Observation { head: 8, ..want },
    ] {
        for operator in [0, 4] {
            replies.push((operator, veto));
            assert!(!confirms(want, &replies));
            replies.reverse();
            assert!(!confirms(want, &replies));
            replies.reverse();
            replies.pop();
        }
    }
}
