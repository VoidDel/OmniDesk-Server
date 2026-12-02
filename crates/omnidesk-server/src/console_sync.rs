//! Automatic `--owner-id` enrollment and live configuration directive sync with `OmniDesk-Console`.

use omnidesk_proto::NodeLifecycle;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::ServerClusterState;

#[derive(Debug, Clone)]
pub struct ConsoleEnrollmentConfig {
    pub owner_id: String,
    pub console_url: String,
    pub public_addr: SocketAddr,
    pub hostname: String,
    pub alias: Option<String>,
    pub region_id: String,
    pub host_domain: String,
    pub stun_alt_port: u16,
    pub relay_port: u16,
    pub ws_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollServerHeartbeatRequest {
    pub owner_id: String,
    pub server_id: String,
    pub hostname: String,
    pub alias: Option<String>,
    pub region_id: Option<String>,
    pub host_domain: Option<String>,
    pub public_addr: String,
    pub stun_alt_port: Option<u16>,
    pub relay_port: Option<u16>,
    pub ws_port: Option<u16>,
    pub node_pubkey_hex: String,
    pub active_relays: Option<u32>,
    pub active_peers: Option<u32>,
    pub used_bandwidth_bps: Option<u64>,
    pub cpu_usage_ratio: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfigDirective {
    pub accepted: bool,
    pub server_id: String,
    pub owner_user_id: String,
    pub customer_uid: String,
    pub alias: String,
    pub region_id: String,
    pub relay_enabled: bool,
    pub max_relay_mbps: u32,
    pub weight: u32,
    pub status: NodeLifecycle,
    pub allowed_group_hash_hex: String,
}

pub async fn sync_once_with_console(
    client: &reqwest::Client,
    state: &ServerClusterState,
    cfg: &ConsoleEnrollmentConfig,
) -> Result<ServerConfigDirective, String> {
    let now = ServerClusterState::now_unix();
    let endpoint = format!(
        "{}/api/v1/user-servers/enroll-heartbeat",
        cfg.console_url.trim_end_matches('/')
    );
    let payload = EnrollServerHeartbeatRequest {
        owner_id: cfg.owner_id.clone(),
        server_id: state.node_id.clone(),
        hostname: cfg.hostname.clone(),
        alias: cfg.alias.clone(),
        region_id: Some(cfg.region_id.clone()),
        host_domain: Some(cfg.host_domain.clone()),
        public_addr: cfg.public_addr.to_string(),
        stun_alt_port: Some(cfg.stun_alt_port),
        relay_port: Some(cfg.relay_port),
        ws_port: Some(cfg.ws_port),
        node_pubkey_hex: hex::encode(state.root_vk.to_bytes()),
        active_relays: Some(state.relay.active_relay_count(now)),
        active_peers: Some(state.peers.len() as u32),
        used_bandwidth_bps: Some(state.relay.used_bandwidth_bps(now)),
        cpu_usage_ratio: Some(0.08),
    };

    let resp = client
        .post(&endpoint)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("failed to reach Console at {endpoint}: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("Console rejected heartbeat ({status}): {text}"));
    }

    let directive: ServerConfigDirective = resp
        .json()
        .await
        .map_err(|e| format!("invalid directive response from Console: {e}"))?;

    state.apply_console_directive(&directive);
    Ok(directive)
}

pub fn spawn_console_sync_loop(
    state: Arc<ServerClusterState>,
    cfg: ConsoleEnrollmentConfig,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        match sync_once_with_console(&client, &state, &cfg).await {
            Ok(dir) => {
                tracing::info!(
                    customer_uid = %dir.customer_uid,
                    alias = %dir.alias,
                    relay_enabled = dir.relay_enabled,
                    max_relay_mbps = dir.max_relay_mbps,
                    status = ?dir.status,
                    "Enrolled private OmniDesk-Server with Console"
                );
            }
            Err(err) => {
                tracing::warn!(error = %err, "Initial Console enrollment attempt failed; retrying every 15s");
            }
        }

        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if let Err(err) = sync_once_with_console(&client, &state, &cfg).await {
                tracing::warn!(error = %err, "Periodic Console heartbeat sync failed");
            }
        }
    })
}
