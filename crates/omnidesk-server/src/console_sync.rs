//! Automatic `--owner-id` enrollment, dynamic/random port reporting, and live configuration
//! directive sync (including zero-downtime `preferredPort` hot-rebind) with `OmniDesk-Console`.

use omnidesk_proto::NodeLifecycle;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::ServerClusterState;
use crate::endpoint::DynamicEndpointSupervisor;

#[derive(Debug, Clone)]
pub struct ConsoleEnrollmentConfig {
    pub owner_id: String,
    pub console_url: String,
    /// Optional explicit public IP (`0.0.0.0` lets Console auto-detect the server's public IP).
    pub advertised_ip: IpAddr,
    pub hostname: String,
    pub alias: Option<String>,
    pub region_id: String,
    pub host_domain: String,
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
    #[serde(default)]
    pub port_fixed: Option<bool>,
    #[serde(default)]
    pub last_port_error: Option<String>,
    pub node_pubkey_hex: String,
    pub active_relays: Option<u32>,
    pub active_peers: Option<u32>,
    pub used_bandwidth_bps: Option<u64>,
    pub cpu_usage_ratio: Option<f32>,
    #[serde(default)]
    pub server_egress_loss: Option<f32>,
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
    #[serde(default)]
    pub preferred_port: Option<u16>,
    pub relay_enabled: bool,
    pub max_relay_mbps: u32,
    pub weight: u32,
    pub status: NodeLifecycle,
    pub allowed_group_hash_hex: String,
}

async fn post_heartbeat_once(
    client: &reqwest::Client,
    state: &ServerClusterState,
    endpoint: &DynamicEndpointSupervisor,
    cfg: &ConsoleEnrollmentConfig,
) -> Result<ServerConfigDirective, String> {
    let now = ServerClusterState::now_unix();
    let url = format!(
        "{}/api/v1/user-servers/enroll-heartbeat",
        cfg.console_url.trim_end_matches('/')
    );
    let udp_port = endpoint.active_udp_port();
    let stun_alt_port = endpoint.active_stun_alt_port();
    let ws_port = endpoint.active_tcp_port();
    let public_addr = SocketAddr::new(cfg.advertised_ip, udp_port);

    let tel = state.current_telemetry();
    let payload = EnrollServerHeartbeatRequest {
        owner_id: cfg.owner_id.clone(),
        server_id: state.node_id.clone(),
        hostname: cfg.hostname.clone(),
        alias: cfg.alias.clone(),
        region_id: Some(cfg.region_id.clone()),
        host_domain: (!cfg.host_domain.is_empty() && cfg.host_domain != "localhost")
            .then(|| cfg.host_domain.clone()),
        public_addr: public_addr.to_string(),
        stun_alt_port: Some(if stun_alt_port > 0 {
            stun_alt_port
        } else {
            udp_port
        }),
        relay_port: Some(udp_port),
        ws_port: Some(ws_port),
        port_fixed: Some(endpoint.is_fixed()),
        last_port_error: endpoint.last_error(),
        node_pubkey_hex: hex::encode(state.root_vk.to_bytes()),
        active_relays: Some(state.relay.active_relay_count(now)),
        active_peers: Some(state.peers.len() as u32),
        used_bandwidth_bps: Some(tel.used_bandwidth_bps),
        cpu_usage_ratio: Some(tel.cpu_usage_ratio),
        server_egress_loss: Some(tel.server_egress_loss),
    };

    let resp = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("failed to reach Console at {url}: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("Console rejected heartbeat ({status}): {text}"));
    }

    resp.json()
        .await
        .map_err(|e| format!("invalid directive response from Console: {e}"))
}

pub async fn sync_once_with_console(
    client: &reqwest::Client,
    state: &Arc<ServerClusterState>,
    endpoint: &DynamicEndpointSupervisor,
    cfg: &ConsoleEnrollmentConfig,
) -> Result<ServerConfigDirective, String> {
    let directive = post_heartbeat_once(client, state, endpoint, cfg).await?;
    state.apply_console_directive(&directive);

    // If Console specifies a `preferredPort` and this server is in dynamic port mode, hot-rebind immediately!
    if let Some(target_port) = directive.preferred_port
        && target_port > 0
        && !endpoint.is_fixed()
        && target_port != endpoint.active_udp_port()
    {
        match endpoint.bind_or_rebind(state, target_port, None).await {
            Ok((new_udp, new_tcp)) => {
                tracing::info!(
                    new_udp_port = new_udp,
                    new_tcp_port = new_tcp,
                    "Hot-rebound server port per Console directive"
                );
            }
            Err(err) => {
                tracing::warn!(
                    requested_port = target_port,
                    error = %err,
                    "Hot-rebind failed; keeping existing port online"
                );
            }
        }
        // Immediately report the newly bound port (or lastPortError) back to Console!
        let followup = post_heartbeat_once(client, state, endpoint, cfg).await?;
        state.apply_console_directive(&followup);
        return Ok(followup);
    }

    Ok(directive)
}

pub fn spawn_console_sync_loop(
    state: Arc<ServerClusterState>,
    endpoint: Arc<DynamicEndpointSupervisor>,
    cfg: ConsoleEnrollmentConfig,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        match sync_once_with_console(&client, &state, &endpoint, &cfg).await {
            Ok(dir) => {
                tracing::info!(
                    customer_uid = %dir.customer_uid,
                    alias = %dir.alias,
                    active_port = endpoint.active_udp_port(),
                    relay_enabled = dir.relay_enabled,
                    max_relay_mbps = dir.max_relay_mbps,
                    "Enrolled single-port private OmniDesk-Server with Console"
                );
            }
            Err(err) => {
                tracing::warn!(error = %err, "Initial Console enrollment attempt failed; retrying every 15s");
            }
        }

        let mut ticker = tokio::time::interval(Duration::from_secs(3));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if let Err(err) = sync_once_with_console(&client, &state, &endpoint, &cfg).await {
                tracing::warn!(error = %err, "Periodic 3s Console telemetry sync failed");
            }
        }
    })
}
