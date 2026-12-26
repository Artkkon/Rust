//! Per-child status only. A WAN contact never enters the log or IPC snapshot.
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct WanState(Option<(&'static str, Instant)>);

impl WanState {
    pub(super) fn observe(&mut self, line: &str, now: Instant) {
        let name = match line {
            "waiting" => "waiting",
            "connecting" => "connecting",
            "changed" | "reconnecting" => "reconnecting",
            "verified" => "verified",
            "relaying" => "relaying",
            "relayed" => "relayed",
            "rejected" => "rejected",
            _ => "unknown",
        };
        self.0 = Some((name, now));
    }

    pub(super) fn snapshot(&self, now: Instant) -> Option<&'static str> {
        let (name, at) = self.0?;
        if matches!(name, "verified" | "relayed")
            && now.saturating_duration_since(at) >= Duration::from_secs(10)
        {
            return Some("stale");
        }
        Some(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
