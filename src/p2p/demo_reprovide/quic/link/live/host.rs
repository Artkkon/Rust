//! A single opt-in attempt per approval on an ordinary fixed WAN link.
//! Diagnostic clients cannot advertise or consume this host protocol.
use super::super::{path, Error, Link, Local, NodeLink, Pin, Scope};
use super::{follow, move_port, CheckRequests, FileChecks, Outcome, Wire};
use libp2p::{identity::Keypair, swarm::ConnectionId, StreamProtocol, Swarm};
use std::{ffi::OsStr, time::Duration};
use tokio::{sync::mpsc, time::timeout};

pub(super) const PROTOCOL: StreamProtocol =
    StreamProtocol::new("/decentral-host/wan-host-port/1.0.0");

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Role {
    Move,
    Follow,
}

impl Role {
    pub(in super::super) fn parse(value: Option<&OsStr>, link: &NodeLink) -> Option<Option<Self>> {
        let Some(value) = value else {
            return Some(None);
        };
        if !matches!(link.scope, Scope::Wan) || link.roaming || link.backup.is_some() {
            return None;
        }
        match value.to_str()? {
            "move-once" => Some(Some(Self::Move)),
            "follow-once" => Some(Some(Self::Follow)),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub(in super::super) struct Plan {
    role: Role,
    checks: FileChecks,
}

pub(in super::super) struct Active {
    pub swarm: Box<Swarm<path::Endpoint<Link>>>,
    pub id: ConnectionId,
    pub status: &'static str,
}

impl Plan {
    pub(in super::super) fn new(role: Role) -> (Self, CheckRequests) {
        let (send, receive) = mpsc::channel(1);
        (
            Self {
                role,
                checks: FileChecks(Some(send)),
            },
            receive,
        )
    }

    pub(in super::super) fn enable(&self, control: &mut Link) {
        Wire::configure(control, self.role == Role::Move, true);
    }

    pub(in super::super) async fn run(
        self,
        key: &Keypair,
        here: Local,
        peer: &Pin,
        swarm: Box<Swarm<path::Endpoint<Link>>>,
        first: ConnectionId,
    ) -> Result<Active, Error> {
        let wire = Wire {
            swarm,
            peer: peer.peer,
            host: true,
        };
        let checks = &self.checks;
        timeout(Duration::from_secs(40), async {
            checks.check().await?;
            let kept = match self.role {
                Role::Move => move_port(key, here, peer, wire, first, checks).await?,
                Role::Follow => follow(here, peer, wire, first, checks).await?,
            };
            checks.check().await?;
            // These labels are published only by the ordinary heartbeat
            // handler after checking a new request ID, nonce and connection.
            let status = match kept.outcome {
                Outcome::Switched => "verified_new_port",
                Outcome::OriginalVerified => "verified_original",
                Outcome::Fixed => "verified_fixed",
            };
            Ok(Active {
                swarm: kept.wire.swarm,
                id: kept.id,
                status,
            })
        })
        .await?
    }
}
