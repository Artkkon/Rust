//! Own the complete optional neighbour future inside the local node loop.
//! A suspension lasts for this process. No control request can start a link.
use super::{LocalControlCommand, LocalControlResponse};
use std::future::{pending, Future};
use std::pin::Pin;

pub(super) enum Supervisor<F> {
    Unconfigured,
    Active(Pin<Box<F>>),
    Suspended,
}

impl<F: Future<Output = ()>> Supervisor<F> {
    pub(super) fn new(task: Option<F>) -> Self {
        match task {
            Some(task) => {
                println!("DH_WAN_CONTROL:suspend_v1");
                Self::Active(Box::pin(task))
            }
            None => Self::Unconfigured,
        }
    }

    pub(super) async fn run(&mut self) {
        match self {
            Self::Active(task) => task.await,
            Self::Unconfigured | Self::Suspended => pending().await,
        }
    }

    // Called after protocol, request ID and duplicate checks on local stdin.
    // No target, port, path or new approval is accepted from the caller.
    pub(super) fn suspend(&mut self, request: &LocalControlCommand) -> LocalControlResponse {
        let error = if !request.payload.query.is_empty() {
            Some("unexpected_neighbor_parameters")
        } else if matches!(self, Self::Unconfigured) {
            Some("neighbor_unavailable")
        } else {
            if matches!(self, Self::Active(_)) {
                // Drop both legs, their watchers, fallback and retry timers
                // before publishing confirmation. Hosting has its own swarm.
                *self = Self::Suspended;
                println!("DH_WAN_STATUS:suspended");
            }
            None
        };
        LocalControlResponse {
            command_id: request.command_id.clone(),
            status: if error.is_some() {
                "rejected"
            } else {
                "neighbor_suspended"
            }
            .to_owned(),
            error_code: error.map(str::to_owned),
            offer_version: None,
            peers_targeted: None,
        }
    }
}
