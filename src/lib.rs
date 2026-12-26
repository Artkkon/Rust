//! Shared DecentralHost library.
//!
//! The node and owner binaries are thin entry points over this crate. Keeping
//! the modules here compiles and tests each implementation once instead of
//! producing separate copies for `rust` and `dh-owner`.

#[allow(dead_code)] // includes test-only recovery-lab helpers not yet wired into a product path
pub mod consensus;
pub mod dashboard;
pub mod demo_keys;
pub mod demo_payload_auth;
pub mod demo_payload_server;
pub mod demo_payload_session;
pub mod demo_payload_store;
pub mod demo_payload_transport;
pub mod demo_payload_wire;
pub mod dhdr_format;
#[cfg(all(test, any(windows, target_os = "linux")))]
#[allow(dead_code)]
#[path = "dhrp_physical/host.rs"]
pub mod dhrp_physical_host;
pub mod economy;
pub mod host_offer_store;
pub mod identity;
#[cfg(any(windows, target_os = "linux"))]
pub mod identity_backup;
#[cfg(windows)]
pub mod identity_dpapi;
#[cfg(any(windows, target_os = "linux"))]
pub mod identity_restore_intent;
#[cfg(target_os = "linux")]
pub mod identity_systemd;
#[cfg(target_os = "linux")]
pub mod identity_systemd_prepare;
pub mod local_consent;
pub mod manifest;
pub mod manifest_cli;
pub mod node_shutdown;
pub mod owner_file_access;
#[cfg(target_os = "linux")]
pub mod owner_file_linux;
#[cfg(windows)]
pub mod owner_file_windows;
pub mod p2p;
pub mod placement;
pub mod privacy_profile;
#[cfg(windows)]
pub mod private_file_windows;
pub mod process_lock;
pub mod replica_fetch_auth;
pub mod replica_fetch_server;
pub mod replica_fetch_session;
pub mod replica_grant;
pub mod replica_journal;
pub mod replica_lab;
#[cfg(any(windows, target_os = "linux"))]
pub mod replica_lab_identity;
pub mod replica_lab_node;
pub mod replica_membership;
pub mod replica_operation;
#[cfg(any(windows, target_os = "linux"))]
pub mod replica_readiness;
pub mod replica_receipt;
#[cfg(any(windows, target_os = "linux"))]
pub mod replica_repair_network;
#[cfg(any(windows, target_os = "linux"))]
pub mod replica_repair_vote;
pub mod replica_scheduler;
pub mod replica_server;
pub mod replica_session;
pub mod replica_set_store;
pub mod replica_transition;
#[cfg(any(windows, target_os = "linux"))]
pub mod replica_vote_lab_node;
pub mod runtime;
pub mod tee;
pub mod tee_provider;
pub mod telemetry;
#[cfg(windows)]
pub mod user_dpapi;
pub mod workload;
pub mod writer_fence;

// Owner-side modules; previously these were compiled a second time in the
// `dh-owner` binary.
pub mod demo_payload_owner;
#[cfg(all(test, any(windows, target_os = "linux")))]
#[allow(dead_code)]
#[path = "dhrp_physical/owner.rs"]
pub mod dhrp_physical_owner;
#[cfg(any(windows, target_os = "linux"))]
pub mod owner_consent;
pub mod owner_data;
#[cfg(any(windows, target_os = "linux"))]
pub mod owner_device;
pub mod owner_key_registry;
pub mod owner_readiness_quorum;
pub mod owner_rotation;
pub mod owner_rotation_decision;
pub mod owner_rotation_inventory;
pub mod owner_vault;
#[cfg(windows)]
pub mod owner_windows;
#[cfg(any(windows, target_os = "linux"))]
pub mod repair_device_state;
pub mod replica_batch;
pub mod signed_owner_envelope;
pub mod tenant_derivation;
pub mod tenant_identity;
pub mod tenant_identity_recovery;
pub mod tenant_recovery;
#[cfg(target_os = "linux")]
pub mod user_secret_service;
pub mod workload_envelope;
pub mod workload_keys;

pub mod node_cli;
pub mod owner_cli;

// Several owner-side modules historically called these two CLI helpers via
// `crate::...`. Preserve that internal path now that the CLI lives in a module.
#[cfg(test)]
pub(crate) use owner_cli::write_readiness_json;
pub(crate) use owner_cli::{ensure_destination_is_new, recovery_input};
