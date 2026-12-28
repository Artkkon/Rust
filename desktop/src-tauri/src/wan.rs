//! Per-child status only. A WAN contact never enters the log or IPC snapshot.
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct WanState(Option<(&'static str, Instant)>);

impl WanState {
    pub(super) fn observe(&mut self, line: &str, now: Instant) {
        let name = match line {
            "waiting" => "waiting",
            "revoked" => "revoked",
            "connecting" => "connecting",
            "direct_retry" => "direct_retry",
            "changed" | "reconnecting" => "reconnecting",
            "verified" => "verified",
            "verified_lan" => "verified_lan",
            "verified_wan" => "verified_wan",
            "relaying" => "relaying",
            "relayed" => "relayed",
            "meeting" => "meeting",
            "standby" => "standby",
            "awaiting" => "awaiting",
            "stale" => "stale",
            "paired" => "paired",
            "paired_wait" => "paired_wait",
            "paired_limit" => "paired_limit",
            "rejected" => "rejected",
            _ => "unknown",
        };
        self.0 = Some((name, now));
    }

    pub(super) fn snapshot(&self, now: Instant) -> Option<&'static str> {
        let (name, at) = self.0?;
        let lifetime = match name {
            "verified" | "verified_lan" | "verified_wan" | "relayed" => 10,
            "paired" | "paired_wait" | "paired_limit" => 8,
            _ => return Some(name),
        };
        if now.saturating_duration_since(at) >= Duration::from_secs(lifetime) {
            return Some("stale");
        }
        Some(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_route_requires_a_fresh_exact_report_after_each_change() {
        let start = Instant::now();
        let mut state = WanState::default();
        for name in ["verified_lan", "verified_wan"] {
            state.observe(name, start);
            assert_eq!(state.snapshot(start), Some(name));
            assert_eq!(
                state.snapshot(start + Duration::from_secs(10)),
                Some("stale")
            );
            state.observe(name, start);
            state.observe("revoked", start);
            assert_eq!(state.snapshot(start), Some("revoked"));
            state.observe(&format!("{name} extra"), start);
            assert_eq!(state.snapshot(start), Some("unknown"));
        }
    }

    #[test]
    fn broker_setup_is_not_a_pair_proof_and_a_proof_expires() {
        let start = Instant::now();
        let mut state = WanState::default();
        state.observe("meeting", start);
        assert_eq!(state.snapshot(start), Some("meeting"));
        state.observe("standby", start);
        assert_eq!(state.snapshot(start), Some("standby"));
        state.observe("standby extra", start);
        assert_eq!(state.snapshot(start), Some("unknown"));
        state.observe("awaiting", start);
        assert_eq!(state.snapshot(start), Some("awaiting"));
        for phase in ["paired", "paired_wait", "paired_limit"] {
            state.observe(phase, start);
            assert_eq!(state.snapshot(start + Duration::from_secs(7)), Some(phase));
            assert_eq!(
                state.snapshot(start + Duration::from_secs(8)),
                Some("stale")
            );
        }
        state.observe("paired_wait extra", start);
        assert_eq!(state.snapshot(start), Some("unknown"));
        state.observe("stale", start + Duration::from_secs(8));
        assert_eq!(
            state.snapshot(start + Duration::from_secs(9)),
            Some("stale")
        );
        state.observe("paired", start + Duration::from_secs(10));
        assert_eq!(
            state.snapshot(start + Duration::from_secs(10)),
            Some("paired")
        );
        state.observe("changed", start + Duration::from_secs(11));
        assert_eq!(
            state.snapshot(start + Duration::from_secs(11)),
            Some("reconnecting")
        );
    }

    #[test]
    fn revocation_replaces_live_status_until_the_next_attempt() {
        let start = Instant::now();
        let mut state = WanState::default();
        for previous in ["verified", "relayed", "paired_wait", "direct_retry"] {
            state.observe(previous, start);
            state.observe("revoked", start);
            assert_eq!(
                state.snapshot(start + Duration::from_secs(60)),
                Some("revoked")
            );
        }
        state.observe("revoked extra", start);
        assert_eq!(state.snapshot(start), Some("unknown"));
        state.observe("connecting", start);
        assert_eq!(state.snapshot(start), Some("connecting"));
    }

    #[test]
    fn direct_retry_requires_a_new_reply_before_confirmation() {
        let start = Instant::now();
        let mut state = WanState::default();
        for previous in ["verified", "paired", "paired_wait", "paired_limit"] {
            state.observe(previous, start);
            state.observe("direct_retry", start);
            assert_eq!(state.snapshot(start), Some("direct_retry"));
        }
        state.observe("direct_retry extra", start);
        assert_eq!(state.snapshot(start), Some("unknown"));
        state.observe("verified", start);
        assert_eq!(state.snapshot(start), Some("verified"));
    }

    #[test]
    fn relay_setup_is_not_success_and_relay_proof_also_expires() {
        let start = Instant::now();
        let mut state = WanState::default();
        state.observe("relaying", start);
        assert_eq!(state.snapshot(start), Some("relaying"));
        state.observe("relayed", start);
        assert_eq!(state.snapshot(start), Some("relayed"));
        assert_eq!(
            state.snapshot(start + Duration::from_secs(10)),
            Some("stale")
        );
        state.observe("relayed extra", start);
        assert_eq!(state.snapshot(start), Some("unknown"));
    }

    #[test]
    fn only_a_recent_exact_heartbeat_confirms_the_current_child() {
        let mut state = WanState::default();
        let start = Instant::now();
        assert_eq!(state.snapshot(start), None);
        state.observe("verified", start);
        assert_eq!(
            state.snapshot(start + Duration::from_secs(9)),
            Some("verified")
        );
        assert_eq!(
            state.snapshot(start + Duration::from_secs(10)),
            Some("stale")
        );
        state.observe("verified", start + Duration::from_secs(11));
        assert_eq!(
            state.snapshot(start + Duration::from_secs(12)),
            Some("verified")
        );
        state.observe("changed", start);
        assert_eq!(state.snapshot(start), Some("reconnecting"));
        state.observe("verified extra", start);
        assert_eq!(state.snapshot(start), Some("unknown"));
        assert_eq!(WanState::default().snapshot(start), None);
    }
}
