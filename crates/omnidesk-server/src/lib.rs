//! Multi-node signaling, dual-port RFC 5780 STUN, dynamic Ed25519 `NetMap` coordinator,
//! and Syncthing-style `PeerRelay` matchmaker server.

use axum::{
    Json, Router,
    extract::{
        State,
        ws::{Message as WsMessage, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use dashmap::DashMap;
use ed25519_dalek::{SigningKey, VerifyingKey};
use omnidesk_crypto::{
    generate_identity_keypair, issue_host_certificate, sign_netmap, sign_peer_relay_grant,
};
use omnidesk_proto::{
    HostCertificateWire, NatMappingKind, NatProfile, NetMapPayload, NodeLifecycle, NodeTelemetry,
    PeerRelayGrantPayload, SignalEnvelope, SignalNodeInfo, SignedNetMap, decode_frame,
    encode_frame,
};
use parking_lot::RwLock;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::UdpSocket;
use tokio::sync::broadcast;
use uuid::Uuid;

pub const DEFAULT_SIGNAL_PORT: u16 = 21116;
pub const DEFAULT_STUN_ALT_PORT: u16 = 21115;
pub const DEFAULT_HTTP_WS_PORT: u16 = 21118;

/// Loads an existing cluster `Ed25519` root keypair from `key_dir/id_ed25519` (hex-encoded 32-byte seed),
/// or generates and persists a new keypair (`id_ed25519` + `id_ed25519.pub`) on first boot.
pub fn load_or_generate_root_keypair(
    key_dir: &Path,
) -> Result<(SigningKey, VerifyingKey), std::io::Error> {
    fs::create_dir_all(key_dir)?;
    let sk_path = key_dir.join("id_ed25519");
    let pk_path = key_dir.join("id_ed25519.pub");

    if sk_path.exists() {
        let raw_hex = fs::read_to_string(&sk_path)?;
        let decoded = hex::decode(raw_hex.trim())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let seed: [u8; 32] = decoded.try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "id_ed25519 must be a 32-byte hex seed",
            )
        })?;
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        if !pk_path.exists() {
            fs::write(&pk_path, format!("{}\n", hex::encode(vk.to_bytes())))?;
        }
        return Ok((sk, vk));
    }

    let (sk, vk) = generate_identity_keypair();
    fs::write(&sk_path, format!("{}\n", hex::encode(sk.to_bytes())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600));
    }
    fs::write(&pk_path, format!("{}\n", hex::encode(vk.to_bytes())))?;
    Ok((sk, vk))
}

#[derive(Debug, Clone)]
pub struct RegisteredPeer {
    pub device_id: String,
    pub observed_addr: SocketAddr,
    pub identity_pubkey: [u8; 32],
    pub host_cert: HostCertificateWire,
    pub nat_profile: NatProfile,
    pub peer_relay_assist: bool,
    pub max_relay_kbps: u32,
    pub group_hash: Option<[u8; 32]>,
    pub last_seen_unix: i64,
}

pub struct ServerClusterState {
    pub node_id: String,
    pub root_sk: SigningKey,
    pub root_vk: VerifyingKey,
    pub admin_token: Option<String>,
    pub peers: DashMap<String, RegisteredPeer>,
    revision: AtomicU64,
    signal_nodes: RwLock<Vec<SignalNodeInfo>>,
    netmap_tx: broadcast::Sender<SignedNetMap>,
}

impl ServerClusterState {
    pub fn new(node_id: impl Into<String>, initial_nodes: Vec<SignalNodeInfo>) -> Arc<Self> {
        let (root_sk, root_vk) = generate_identity_keypair();
        Self::with_keypair(node_id, root_sk, root_vk, None, initial_nodes)
    }

    pub fn with_keypair(
        node_id: impl Into<String>,
        root_sk: SigningKey,
        root_vk: VerifyingKey,
        admin_token: Option<String>,
        initial_nodes: Vec<SignalNodeInfo>,
    ) -> Arc<Self> {
        let (netmap_tx, _) = broadcast::channel(64);
        Arc::new(Self {
            node_id: node_id.into(),
            root_sk,
            root_vk,
            admin_token: admin_token.filter(|t| !t.trim().is_empty()),
            peers: DashMap::new(),
            revision: AtomicU64::new(1),
            signal_nodes: RwLock::new(initial_nodes),
            netmap_tx,
        })
    }

    pub fn now_unix() -> i64 {
        chrono::Utc::now().timestamp()
    }

    pub fn check_admin_auth(&self, headers: &HeaderMap) -> bool {
        let Some(expected) = &self.admin_token else {
            return true;
        };
        let Some(val) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        val.strip_prefix("Bearer ").map(str::trim) == Some(expected.as_str())
    }

    pub fn current_telemetry(&self) -> NodeTelemetry {
        NodeTelemetry {
            active_users: self.peers.len() as u32,
            max_users: 50_000,
            used_bandwidth_bps: (self.peers.len() as u64) * 32_000,
            max_bandwidth_bps: 10_000_000_000,
            cpu_usage_ratio: 0.12,
            server_egress_loss: 0.0,
        }
    }

    pub fn current_signed_netmap(&self) -> SignedNetMap {
        let now = Self::now_unix();
        let payload = NetMapPayload {
            revision: self.revision.load(Ordering::SeqCst),
            issued_at_unix: now,
            expires_at_unix: now + 86_400,
            signal_nodes: self.signal_nodes.read().clone(),
        };
        sign_netmap(&self.root_sk, payload).expect("NetMap signing should succeed")
    }

    /// Dynamically adds or updates a cluster node and broadcasts the new signed `NetMap` to all subscribers.
    pub fn upsert_node(&self, node: SignalNodeInfo) -> SignedNetMap {
        {
            let mut list = self.signal_nodes.write();
            if let Some(existing) = list.iter_mut().find(|n| n.node_id == node.node_id) {
                *existing = node;
            } else {
                list.push(node);
            }
        }
        self.revision.fetch_add(1, Ordering::SeqCst);
        let signed = self.current_signed_netmap();
        let _ = self.netmap_tx.send(signed.clone());
        signed
    }

    /// Marks a node as `Draining` or removes it (`Offline`), pushing the update in real time.
    pub fn set_node_lifecycle(&self, node_id: &str, status: NodeLifecycle) -> Option<SignedNetMap> {
        let mut found = false;
        {
            let mut list = self.signal_nodes.write();
            if let Some(node) = list.iter_mut().find(|n| n.node_id == node_id) {
                node.status = status;
                found = true;
            }
        }
        if !found {
            return None;
        }
        self.revision.fetch_add(1, Ordering::SeqCst);
        let signed = self.current_signed_netmap();
        let _ = self.netmap_tx.send(signed.clone());
        Some(signed)
    }

    /// Selects an eligible `PeerRelay` helper:
    /// Priority L1 = same `group_hash` (trusted self/team node), Priority L2 = opt-in idle EIM node.
    pub fn select_peer_relay(
        &self,
        exclude_a: &str,
        exclude_b: &str,
        requester_group: Option<[u8; 32]>,
    ) -> Option<RegisteredPeer> {
        let mut l2_fallback = None;
        for entry in self.peers.iter() {
            let p = entry.value();
            if p.device_id == exclude_a || p.device_id == exclude_b {
                continue;
            }
            let easy_nat = matches!(p.nat_profile.mapping, NatMappingKind::EndpointIndependent);
            if requester_group.is_some() && p.group_hash == requester_group && easy_nat {
                return Some(p.clone());
            }
            if l2_fallback.is_none() && p.peer_relay_assist && easy_nat {
                l2_fallback = Some(p.clone());
            }
        }
        l2_fallback
    }

    pub async fn handle_udp_packet(
        &self,
        socket: &UdpSocket,
        src: SocketAddr,
        raw: &[u8],
    ) -> Result<(), String> {
        let (env, _): (SignalEnvelope, usize) = decode_frame(raw).map_err(|e| e.to_string())?;
        let now = Self::now_unix();

        match env {
            SignalEnvelope::StunEchoRequest { tx_id, sent_at_us } => {
                let reply = SignalEnvelope::StunEchoResponse {
                    tx_id,
                    sent_at_us,
                    observed_addr: src,
                    telemetry: self.current_telemetry(),
                };
                let bytes = encode_frame(&reply).map_err(|e| e.to_string())?;
                let _ = socket.send_to(&bytes, src).await;
            }
            SignalEnvelope::RegisterPeer {
                device_id,
                identity_pubkey,
                mut nat_profile,
                peer_relay_assist,
                max_relay_kbps,
                group_hash,
            } => {
                if nat_profile.public_v4.is_none() && src.is_ipv4() {
                    nat_profile.public_v4 = Some(src);
                }
                let cert = issue_host_certificate(&self.root_sk, &device_id, identity_pubkey, now);
                self.peers.insert(
                    device_id.clone(),
                    RegisteredPeer {
                        device_id,
                        observed_addr: src,
                        identity_pubkey,
                        host_cert: cert.clone(),
                        nat_profile,
                        peer_relay_assist,
                        max_relay_kbps,
                        group_hash,
                        last_seen_unix: now,
                    },
                );
                let ack = SignalEnvelope::RegisterAck {
                    observed_addr: src,
                    host_cert: cert,
                    netmap_revision: self.revision.load(Ordering::SeqCst),
                };
                let bytes = encode_frame(&ack).map_err(|e| e.to_string())?;
                let _ = socket.send_to(&bytes, src).await;
            }
            SignalEnvelope::ConnectIntent {
                session_id,
                from_device_id,
                target_device_id,
                mode,
                controller_profile,
                ..
            } => {
                if let Some(target) = self.peers.get(&target_device_id) {
                    let wake = SignalEnvelope::WakeAndPunch {
                        session_id,
                        from_device_id,
                        mode,
                        controller_profile,
                    };
                    if let Ok(bytes) = encode_frame(&wake) {
                        let _ = socket.send_to(&bytes, target.observed_addr).await;
                    }
                    let host_ack = SignalEnvelope::HostCandidatesAck {
                        session_id,
                        target_device_id: target.device_id.clone(),
                        host_profile: target.nat_profile.clone(),
                        host_cert: target.host_cert.clone(),
                    };
                    if let Ok(bytes) = encode_frame(&host_ack) {
                        let _ = socket.send_to(&bytes, src).await;
                    }
                } else {
                    let err = SignalEnvelope::Error {
                        code: "PEER_OFFLINE".into(),
                        message: "Target device is offline".into(),
                    };
                    if let Ok(bytes) = encode_frame(&err) {
                        let _ = socket.send_to(&bytes, src).await;
                    }
                }
            }
            SignalEnvelope::PeerRelayRequest {
                session_id,
                target_device_id,
                group_hash,
            } => {
                if let Some(helper) = self.select_peer_relay("", &target_device_id, group_hash) {
                    let mut session_tag = [0u8; 16];
                    OsRng.fill_bytes(&mut session_tag);
                    let grant = sign_peer_relay_grant(
                        &self.root_sk,
                        PeerRelayGrantPayload {
                            grant_id: Uuid::new_v4(),
                            session_tag,
                            max_kbps: helper.max_relay_kbps.max(2048),
                            max_bytes: 512 * 1024 * 1024,
                            expires_at_unix: now + 3600,
                        },
                    )
                    .map_err(|e| e.to_string())?;

                    let prep = SignalEnvelope::PeerRelaySlotPrepare {
                        grant: grant.clone(),
                    };
                    if let Ok(bytes) = encode_frame(&prep) {
                        let _ = socket.send_to(&bytes, helper.observed_addr).await;
                    }

                    let ready = SignalEnvelope::PeerRelayReady {
                        session_id,
                        relay_addr: helper.observed_addr,
                        session_tag,
                        grant,
                    };
                    if let Ok(bytes) = encode_frame(&ready) {
                        let _ = socket.send_to(&bytes, src).await;
                        if let Some(target) = self.peers.get(&target_device_id) {
                            let _ = socket.send_to(&bytes, target.observed_addr).await;
                        }
                    }
                } else {
                    let err = SignalEnvelope::Error {
                        code: "NO_PEER_RELAY_AVAILABLE".into(),
                        message: "No eligible PeerRelay helper online".into(),
                    };
                    if let Ok(bytes) = encode_frame(&err) {
                        let _ = socket.send_to(&bytes, src).await;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub async fn run_udp_loop(state: Arc<ServerClusterState>, socket: Arc<UdpSocket>) {
    let mut buf = [0u8; 65535];
    while let Ok((n, src)) = socket.recv_from(&mut buf).await {
        let _ = state.handle_udp_packet(&socket, src, &buf[..n]).await;
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthStatus {
    pub status: &'static str,
    pub node_id: String,
    pub netmap_revision: u64,
    pub online_peers: usize,
    pub public_key_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct DrainRequest {
    pub node_id: String,
    pub status: NodeLifecycle,
}

async fn healthz_handler(State(state): State<Arc<ServerClusterState>>) -> Json<HealthStatus> {
    Json(HealthStatus {
        status: "ok",
        node_id: state.node_id.clone(),
        netmap_revision: state.revision.load(Ordering::SeqCst),
        online_peers: state.peers.len(),
        public_key_hex: hex::encode(state.root_vk.to_bytes()),
    })
}

async fn get_netmap_handler(State(state): State<Arc<ServerClusterState>>) -> Json<SignedNetMap> {
    Json(state.current_signed_netmap())
}

async fn upsert_node_handler(
    headers: HeaderMap,
    State(state): State<Arc<ServerClusterState>>,
    Json(node): Json<SignalNodeInfo>,
) -> impl IntoResponse {
    if !state.check_admin_auth(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(state.upsert_node(node)).into_response()
}

async fn drain_node_handler(
    headers: HeaderMap,
    State(state): State<Arc<ServerClusterState>>,
    Json(req): Json<DrainRequest>,
) -> impl IntoResponse {
    if !state.check_admin_auth(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(state.set_node_lifecycle(&req.node_id, req.status)).into_response()
}

async fn ws_netmap_stream(
    ws: WebSocketUpgrade,
    State(state): State<Arc<ServerClusterState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_client(socket, state))
}

async fn handle_ws_client(mut socket: WebSocket, state: Arc<ServerClusterState>) {
    let mut rx = state.netmap_tx.subscribe();
    let initial = SignalEnvelope::NetMapPush {
        netmap: state.current_signed_netmap(),
    };
    if let Ok(bytes) = encode_frame(&initial) {
        let _ = socket.send(WsMessage::Binary(bytes)).await;
    }
    while let Ok(updated) = rx.recv().await {
        let push = SignalEnvelope::NetMapPush { netmap: updated };
        if let Ok(bytes) = encode_frame(&push)
            && socket.send(WsMessage::Binary(bytes)).await.is_err()
        {
            break;
        }
    }
}

/// Builds the Axum HTTP + WebSocket router for `omnidesk-server`.
pub fn build_http_router(state: Arc<ServerClusterState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/api/v1/netmap", get(get_netmap_handler))
        .route("/api/v1/nodes/upsert", post(upsert_node_handler))
        .route("/api/v1/nodes/drain", post(drain_node_handler))
        .route("/ws", get(ws_netmap_stream))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_crypto::verify_netmap;

    #[test]
    fn default_ports_are_distinct() {
        assert_ne!(DEFAULT_SIGNAL_PORT, DEFAULT_STUN_ALT_PORT);
        assert_ne!(DEFAULT_SIGNAL_PORT, DEFAULT_HTTP_WS_PORT);
    }

    #[test]
    fn persistent_root_keypair_persists_and_reloads_deterministically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (sk1, vk1) = load_or_generate_root_keypair(dir.path()).expect("create keypair");
        let (sk2, vk2) = load_or_generate_root_keypair(dir.path()).expect("reload keypair");
        assert_eq!(sk1.to_bytes(), sk2.to_bytes());
        assert_eq!(vk1.to_bytes(), vk2.to_bytes());
    }

    #[test]
    fn admin_token_guard_enforces_bearer_header() {
        let (sk, vk) = generate_identity_keypair();
        let state = ServerClusterState::with_keypair(
            "sig-secure",
            sk,
            vk,
            Some("secret-cluster-token".to_owned()),
            vec![],
        );
        let mut headers = HeaderMap::new();
        assert!(!state.check_admin_auth(&headers));
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer secret-cluster-token".parse().unwrap(),
        );
        assert!(state.check_admin_auth(&headers));
    }

    #[tokio::test]
    async fn server_handles_stun_registration_dynamic_node_sync_and_peer_relay_matching() {
        let state = ServerClusterState::new("sig-primary", vec![]);
        let now = ServerClusterState::now_unix();

        let n1 = SignalNodeInfo {
            node_id: "sig-tokyo".into(),
            region_id: "ap-northeast".into(),
            host_domain: "tyo.omnidesk.org".into(),
            ipv4_addrs: vec!["127.0.0.1:21116".parse().unwrap()],
            ipv6_addrs: vec![],
            stun_alt_port: 21115,
            ws_port: 21118,
            node_pubkey: state.root_vk.to_bytes(),
            status: NodeLifecycle::Online,
            weight: 100,
            telemetry: NodeTelemetry::default(),
        };
        let pushed = state.upsert_node(n1);
        verify_netmap(&state.root_vk, &pushed, 0, now).expect("valid signature");
        assert_eq!(pushed.payload.signal_nodes.len(), 1);

        let drained = state
            .set_node_lifecycle("sig-tokyo", NodeLifecycle::Draining)
            .unwrap();
        verify_netmap(&state.root_vk, &drained, pushed.payload.revision, now)
            .expect("valid monotonic drain update");
        assert_eq!(
            drained.payload.signal_nodes[0].status,
            NodeLifecycle::Draining
        );

        // Spin up live UDP signaling listener and test RegisterPeer + PeerRelay matchmaking
        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let runner_state = Arc::clone(&state);
        let runner_sock = Arc::clone(&srv_sock);
        let srv_task = tokio::spawn(async move {
            run_udp_loop(runner_state, runner_sock).await;
        });

        let helper_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_, helper_vk) = generate_identity_keypair();
        let reg_helper = SignalEnvelope::RegisterPeer {
            device_id: "777000111".into(),
            identity_pubkey: helper_vk.to_bytes(),
            nat_profile: NatProfile {
                mapping: NatMappingKind::EndpointIndependent,
                ..Default::default()
            },
            peer_relay_assist: true,
            max_relay_kbps: 8192,
            group_hash: Some([0x55; 32]),
        };
        helper_sock
            .send_to(&encode_frame(&reg_helper).unwrap(), srv_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = helper_sock.recv_from(&mut buf).await.unwrap();
        let (ack, _): (SignalEnvelope, _) = decode_frame(&buf[..n]).unwrap();
        assert!(matches!(ack, SignalEnvelope::RegisterAck { .. }));

        // Controller requests a trusted L1 PeerRelay
        let ctrl_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req_relay = SignalEnvelope::PeerRelayRequest {
            session_id: Uuid::new_v4(),
            target_device_id: "888000222".into(),
            group_hash: Some([0x55; 32]),
        };
        ctrl_sock
            .send_to(&encode_frame(&req_relay).unwrap(), srv_addr)
            .await
            .unwrap();
        let (n2, _) = ctrl_sock.recv_from(&mut buf).await.unwrap();
        let (ready, _): (SignalEnvelope, _) = decode_frame(&buf[..n2]).unwrap();
        assert!(matches!(ready, SignalEnvelope::PeerRelayReady { .. }));

        srv_task.abort();
    }
}
