//! Kairos Rails foundation protocol library.
pub mod activation;
pub mod bootstrap;
pub mod capacity;
pub mod crypto;
pub mod discovery;
pub mod identity_exchange;
pub mod library;
pub mod peer;
pub mod peer_adaptive_audit;
pub mod peer_admission;
pub mod peer_admission_state;
pub mod peer_bandwidth;
pub mod peer_cgroup;
pub mod peer_chronos;
pub mod peer_contribution;
pub mod peer_contribution_meter;
pub mod peer_corpus_quarantine;
pub mod peer_device_binding;
pub mod peer_device_budget;
pub mod peer_directory;
pub mod peer_earning_guards;
pub mod peer_epoch_secret;
pub mod peer_governance;
pub mod peer_governance_signer;
pub mod peer_governance_state;
pub mod peer_library;
mod peer_network_filter;
pub mod peer_pool;
pub mod peer_prediction_calibration;
mod peer_private_file;
mod peer_process_lock;
pub mod peer_profiles;
pub mod peer_purpose_delegation;
mod peer_purpose_delivery;
pub mod peer_release;
pub mod peer_remote_work;
pub mod peer_research_compute;
pub mod peer_room_pipeline;
pub mod peer_segmented_library;
pub mod peer_service_job;
pub mod peer_service_time;
pub mod peer_staked_probation;
pub mod peer_time_policy;
pub mod peer_time_readiness;
pub mod peer_turns;
pub mod peer_usage;
pub mod peer_work;
pub mod search;
pub mod tracker;

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
pub fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}
pub fn valid_id(value: &str) -> bool {
    (8..=80).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

