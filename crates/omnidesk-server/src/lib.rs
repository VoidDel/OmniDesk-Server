//! Multi-node signaling, dual-port RFC 5780 STUN, dynamic Ed25519 `NetMap` coordinator,
//! dedicated E2EE blind UDP relay (`36580/udp` single-port mux), and Syncthing-style `PeerRelay` matchmaker server.

pub mod console_sync;
pub mod endpoint;
pub mod relay;

pub use relay::DEFAULT_RELAY_PORT;

use axum::{
    Json, Router,
    extract::{
        Request, State,
        ws::{Message as WsMessage, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use dashmap::DashMap;
use ed25519_dalek::{SigningKey, VerifyingKey};
use omnidesk_crypto::{
    generate_identity_keypair, issue_host_certificate, sign_netmap, sign_peer_relay_grant,
    verify_connect_intent, verify_register_pop,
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
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use tokio::net::UdpSocket;
use tokio::sync::broadcast;
use uuid::Uuid;

pub const DEFAULT_SIGNAL_PORT: u16 = 36580;
pub const DEFAULT_STUN_ALT_PORT: u16 = 36581;
pub const DEFAULT_HTTP_WS_PORT: u16 = 36583;
/// Peers that have not refreshed `RegisterPeer` within this window are evicted from the live table.
pub const PEER_STALE_TTL_SECS: i64 = 120;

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
    pub relay: Arc<relay::DedicatedBlindRelay>,
    pub public_relay_addr: RwLock<Option<SocketAddr>>,
    pub allowed_group_hash: RwLock<Option<[u8; 32]>>,
    local_udp_port: AtomicU16,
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
            relay: Arc::new(relay::DedicatedBlindRelay::default()),
            public_relay_addr: RwLock::new(None),
            allowed_group_hash: RwLock::new(None),
            local_udp_port: AtomicU16::new(0),
            revision: AtomicU64::new(1),
            signal_nodes: RwLock::new(initial_nodes),
            netmap_tx,
        })
    }

    pub fn set_public_relay_addr(&self, addr: SocketAddr) {
        *self.public_relay_addr.write() = Some(addr);
    }

    pub fn local_udp_target(&self) -> SocketAddr {
        let port = self.local_udp_port.load(Ordering::Relaxed);
        if port != 0 {
            return SocketAddr::from(([127, 0, 0, 1], port));
        }
        if let Some(addr) = *self.public_relay_addr.read() {
            return addr;
        }
        SocketAddr::from(([127, 0, 0, 1], DEFAULT_SIGNAL_PORT))
    }

    pub fn update_bound_ports(&self, udp_port: u16, tcp_port: u16) {
        self.update_bound_ports_with_stun_alt(udp_port, udp_port, tcp_port);
    }

    pub fn update_bound_ports_with_stun_alt(
        &self,
        udp_port: u16,
        stun_alt_port: u16,
        tcp_port: u16,
    ) {
        self.local_udp_port.store(udp_port, Ordering::Relaxed);
        {
            let mut pub_relay = self.public_relay_addr.write();
            if let Some(ref mut addr) = *pub_relay {
                addr.set_port(udp_port);
            } else {
                *pub_relay = Some(SocketAddr::from(([127, 0, 0, 1], udp_port)));
            }
        }
        let mut netmap_mutated = false;
        {
            let mut list = self.signal_nodes.write();
            if let Some(node) = list.iter_mut().find(|n| n.node_id == self.node_id) {
                for a in &mut node.ipv4_addrs {
                    if a.port() != udp_port {
                        a.set_port(udp_port);
                        netmap_mutated = true;
                    }
                }
                for a in &mut node.ipv6_addrs {
                    if a.port() != udp_port {
                        a.set_port(udp_port);
                        netmap_mutated = true;
                    }
                }
                if node.stun_alt_port != stun_alt_port || node.ws_port != tcp_port {
                    node.stun_alt_port = stun_alt_port;
                    node.ws_port = tcp_port;
                    netmap_mutated = true;
                }
            }
        }
        if netmap_mutated {
            self.revision.fetch_add(1, Ordering::SeqCst);
            let _ = self.netmap_tx.send(self.current_signed_netmap());
        }
    }

    pub fn apply_console_directive(&self, dir: &console_sync::ServerConfigDirective) {
        self.relay.set_enabled(dir.relay_enabled);
        self.relay.set_max_mbps(dir.max_relay_mbps);
        if let Ok(bytes) = hex::decode(dir.allowed_group_hash_hex.trim())
            && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            *self.allowed_group_hash.write() = Some(arr);
        } else if dir.allowed_group_hash_hex.trim().is_empty() {
            *self.allowed_group_hash.write() = None;
        }

        let mut netmap_mutated = false;
        {
            let mut list = self.signal_nodes.write();
            if let Some(node) = list.iter_mut().find(|n| n.node_id == self.node_id)
                && (node.weight != dir.weight
                    || node.status != dir.status
                    || node.region_id != dir.region_id)
            {
                node.weight = dir.weight;
                node.status = dir.status;
                node.region_id = dir.region_id.clone();
                netmap_mutated = true;
            }
        }
        if netmap_mutated {
            self.revision.fetch_add(1, Ordering::SeqCst);
            let _ = self.netmap_tx.send(self.current_signed_netmap());
        }
    }

    pub fn now_unix() -> i64 {
        chrono::Utc::now().timestamp()
    }

    pub fn check_admin_auth(&self, headers: &HeaderMap) -> bool {
        // Fail-closed: if no `--admin-token` is configured, deny all admin mutations.
        let Some(expected) = &self.admin_token else {
            return false;
        };
        let Some(val) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        val.strip_prefix("Bearer ").map(str::trim) == Some(expected.as_str())
    }

    /// Removes stale peers that have not re-registered within `PEER_STALE_TTL_SECS`.
    pub fn evict_stale_peers(&self, now_unix: i64) -> usize {
        let before = self.peers.len();
        self.peers
            .retain(|_, p| now_unix.saturating_sub(p.last_seen_unix) <= PEER_STALE_TTL_SECS);
        before.saturating_sub(self.peers.len())
    }

    pub fn current_telemetry(&self) -> NodeTelemetry {
        let now = Self::now_unix();
        let relay_bps = self.relay.used_bandwidth_bps(now);
        NodeTelemetry {
            active_users: (self.peers.len() as u32)
                .saturating_add(self.relay.active_relay_count(now)),
            max_users: 50_000,
            used_bandwidth_bps: ((self.peers.len() as u64) * 32_000).saturating_add(relay_bps),
            max_bandwidth_bps: u64::from(self.relay.max_mbps()).saturating_mul(1_000_000),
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
        let now = Self::now_unix();
        self.evict_stale_peers(now);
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
        let now = Self::now_unix();
        // First-byte single-port demux: `0x52` ('R') = E2EE Blind Relay, `0x4F 0x44` ("OD") = Signal/STUN!
        if raw.first() == Some(&omnidesk_proto::PEER_RELAY_MAGIC) {
            if let Some(dst) = self.relay.resolve_forward_target(src, raw, now) {
                let _ = socket.send_to(raw, dst).await;
            }
            return Ok(());
        }

        let (env, _): (SignalEnvelope, usize) = decode_frame(raw).map_err(|e| e.to_string())?;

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
                issued_at_unix,
                pop_signature,
                mut nat_profile,
                peer_relay_assist,
                max_relay_kbps,
                group_hash,
            } => {
                if let Err(err) = verify_register_pop(
                    &device_id,
                    &identity_pubkey,
                    issued_at_unix,
                    &pop_signature,
                    now,
                ) {
                    let resp = SignalEnvelope::Error {
                        code: "INVALID_POP".into(),
                        message: format!("RegisterPeer proof-of-possession rejected: {err}"),
                    };
                    if let Ok(bytes) = encode_frame(&resp) {
                        let _ = socket.send_to(&bytes, src).await;
                    }
                    return Ok(());
                }
                // Loopback is the server-side `/ws/session` bridge, not the peer's
                // public address. Storing it made controllers punch 127.0.0.1.
                if nat_profile.public_v4.is_none() && src.is_ipv4() && !src.ip().is_loopback() {
                    nat_profile.public_v4 = Some(src);
                }
                if nat_profile.public_v6.is_none() && src.is_ipv6() && !src.ip().is_loopback() {
                    nat_profile.public_v6 = Some(src);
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
                from_pubkey,
                intent_signature,
                target_device_id,
                mode,
                controller_profile,
                ..
            } => {
                if let Err(err) = verify_connect_intent(
                    session_id,
                    &from_device_id,
                    &from_pubkey,
                    &target_device_id,
                    &intent_signature,
                ) {
                    let resp = SignalEnvelope::Error {
                        code: "INVALID_INTENT_SIG".into(),
                        message: format!("ConnectIntent signature rejected: {err}"),
                    };
                    if let Ok(bytes) = encode_frame(&resp) {
                        let _ = socket.send_to(&bytes, src).await;
                    }
                    return Ok(());
                }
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
                requester_device_id,
                target_device_id,
                group_hash,
            } => {
                // Loopback UDP sockets belong to `/ws/session` browser bridges, which forward
                // `0x52` datagrams to this server's local relay socket by default. Prefer the
                // server's own blind relay when enabled so an external L1 helper cannot hijack
                // the slot away from the local WS bridge.
                let prefer_local_relay = src.ip().is_loopback()
                    && self.relay.is_enabled()
                    && self.public_relay_addr.read().is_some();
                let helper_opt = if prefer_local_relay {
                    None
                } else {
                    self.select_peer_relay(&requester_device_id, &target_device_id, group_hash)
                };
                if let Some(helper) = helper_opt {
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
                    let allowed_group = *self.allowed_group_hash.read();
                    let public_relay_opt = *self.public_relay_addr.read();
                    let group_permitted = allowed_group.is_none() || group_hash == allowed_group;
                    if let Some(relay_addr) = public_relay_opt
                        && self.relay.is_enabled()
                        && group_permitted
                    {
                        let mut session_tag = [0u8; 16];
                        OsRng.fill_bytes(&mut session_tag);
                        let expires_at_unix = now + 3600;
                        self.relay.allocate_slot(session_tag, expires_at_unix, now);
                        let grant = sign_peer_relay_grant(
                            &self.root_sk,
                            PeerRelayGrantPayload {
                                grant_id: Uuid::new_v4(),
                                session_tag,
                                max_kbps: self.relay.max_mbps().saturating_mul(1000),
                                max_bytes: 10 * 1024 * 1024 * 1024,
                                expires_at_unix,
                            },
                        )
                        .map_err(|e| e.to_string())?;

                        let ready = SignalEnvelope::PeerRelayReady {
                            session_id,
                            relay_addr,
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
                            message:
                                "No eligible PeerRelay helper or permitted dedicated relay online"
                                    .into(),
                        };
                        if let Ok(bytes) = encode_frame(&err) {
                            let _ = socket.send_to(&bytes, src).await;
                        }
                    }
                }
            }
            SignalEnvelope::PeerRelayRelease {
                session_id,
                session_tag,
            } => {
                if self.relay.release_slot(&session_tag) {
                    tracing::debug!(
                        session_id = %session_id,
                        "Released blind relay slot after direct P2P upgrade"
                    );
                }
            }
            SignalEnvelope::DedicatedRelayRequest {
                session_id,
                target_device_id,
                group_hash,
                ..
            } => {
                let allowed_group = *self.allowed_group_hash.read();
                let public_relay_opt = *self.public_relay_addr.read();
                let group_permitted = allowed_group.is_none() || group_hash == allowed_group;
                if let Some(relay_addr) = public_relay_opt
                    && self.relay.is_enabled()
                    && group_permitted
                {
                    let mut session_tag = [0u8; 16];
                    OsRng.fill_bytes(&mut session_tag);
                    let expires_at_unix = now + 3600;
                    self.relay.allocate_slot(session_tag, expires_at_unix, now);
                    let grant = sign_peer_relay_grant(
                        &self.root_sk,
                        PeerRelayGrantPayload {
                            grant_id: Uuid::new_v4(),
                            session_tag,
                            max_kbps: self.relay.max_mbps().saturating_mul(1000),
                            max_bytes: 10 * 1024 * 1024 * 1024,
                            expires_at_unix,
                        },
                    )
                    .map_err(|e| e.to_string())?;

                    let ready = SignalEnvelope::PeerRelayReady {
                        session_id,
                        relay_addr,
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
                        code: "NO_DEDICATED_RELAY_AVAILABLE".into(),
                        message:
                            "Dedicated server relay is disabled or not permitted for this account"
                                .into(),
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
    if let Ok(local) = socket.local_addr() {
        state.local_udp_port.store(local.port(), Ordering::Relaxed);
    }
    let mut buf = [0u8; 65535];
    while let Ok((n, src)) = socket.recv_from(&mut buf).await {
        let _ = state.handle_udp_packet(&socket, src, &buf[..n]).await;
    }
}

/// Secondary UDP STUN-Alt listener for RFC 5780 multi-port NAT mapping classification.
/// Unlike `run_udp_loop`, it does not overwrite `state.local_udp_port`.
pub async fn run_stun_alt_loop(state: Arc<ServerClusterState>, socket: Arc<UdpSocket>) {
    let mut buf = [0u8; 2048];
    while let Ok((n, src)) = socket.recv_from(&mut buf).await {
        if let Ok((SignalEnvelope::StunEchoRequest { tx_id, sent_at_us }, _)) =
            decode_frame::<SignalEnvelope>(&buf[..n])
        {
            let reply = SignalEnvelope::StunEchoResponse {
                tx_id,
                sent_at_us,
                observed_addr: src,
                telemetry: state.current_telemetry(),
            };
            if let Ok(bytes) = encode_frame(&reply) {
                let _ = socket.send_to(&bytes, src).await;
            }
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthStatus {
    pub status: &'static str,
    pub node_id: String,
    pub netmap_revision: u64,
    pub online_peers: usize,
    pub relay_enabled: bool,
    pub max_relay_mbps: u32,
    pub active_relays: u32,
    pub public_key_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct DrainRequest {
    pub node_id: String,
    pub status: NodeLifecycle,
}

async fn healthz_handler(State(state): State<Arc<ServerClusterState>>) -> Json<HealthStatus> {
    let now = ServerClusterState::now_unix();
    Json(HealthStatus {
        status: "ok",
        node_id: state.node_id.clone(),
        netmap_revision: state.revision.load(Ordering::SeqCst),
        online_peers: state.peers.len(),
        relay_enabled: state.relay.is_enabled(),
        max_relay_mbps: state.relay.max_mbps(),
        active_relays: state.relay.active_relay_count(now),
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

async fn ws_session_bridge(
    ws: WebSocketUpgrade,
    State(state): State<Arc<ServerClusterState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_session_bridge(socket, state))
}

/// Zero-knowledge blind WebSocket <-> UDP datagram bridge for browser E2EE remote sessions.
/// Forwards opaque signaling envelopes and `0x52` ChaCha20-Poly1305 blind-relay datagrams without
/// terminating or inspecting end-to-end session keys or plaintext.
async fn handle_ws_session_bridge(mut socket: WebSocket, state: Arc<ServerClusterState>) {
    let target_udp = state.local_udp_target();
    let bind_addr: SocketAddr = if target_udp.is_ipv6() {
        ([0u16; 8], 0).into()
    } else {
        ([127, 0, 0, 1], 0).into()
    };
    let udp = match UdpSocket::bind(bind_addr).await {
        Ok(u) => u,
        Err(_) => {
            let Ok(fallback_udp) = UdpSocket::bind("0.0.0.0:0").await else {
                return;
            };
            fallback_udp
        }
    };
    pump_ws_udp(&mut socket, udp, target_udp).await;
}

async fn pump_ws_udp(socket: &mut WebSocket, udp: UdpSocket, target_udp: SocketAddr) {
    let mut udp_buf = vec![0u8; 65_535];
    let mut relay_target = target_udp;
    let idle = std::time::Duration::from_secs(90);
    loop {
        tokio::select! {
            ws_item = tokio::time::timeout(idle, socket.recv()) => {
                match ws_item {
                    Ok(Some(Ok(WsMessage::Binary(bin)))) => {
                        if !bin.is_empty() && bin.len() <= 65_507 {
                            let dest = if bin[0] == omnidesk_proto::PEER_RELAY_MAGIC {
                                relay_target
                            } else {
                                target_udp
                            };
                            let _ = udp.send_to(&bin, dest).await;
                        }
                    }
                    Ok(Some(Ok(WsMessage::Ping(p)))) => {
                        let _ = socket.send(WsMessage::Pong(p)).await;
                    }
                    Ok(Some(Ok(WsMessage::Pong(_)))) | Ok(Some(Ok(WsMessage::Text(_)))) => {}
                    _ => break,
                }
            }
            udp_res = udp.recv_from(&mut udp_buf) => {
                match udp_res {
                    Ok((n, _)) if n > 0 => {
                        // Track assigned external PeerRelay target if self.relay was disabled.
                        if n > 7
                            && let Ok((SignalEnvelope::PeerRelayReady { relay_addr, .. }, _)) =
                                decode_frame::<SignalEnvelope>(&udp_buf[..n])
                            && relay_addr.port() != target_udp.port()
                        {
                            relay_target = relay_addr;
                        }
                        if socket
                            .send(WsMessage::Binary(udp_buf[..n].to_vec().into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }
}

async fn cors_layer(req: Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        append_cors_headers(resp.headers_mut());
        return resp;
    }
    let mut resp = next.run(req).await;
    append_cors_headers(resp.headers_mut());
    resp
}

fn append_cors_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
}

/// Builds the Axum HTTP + WebSocket router for `omnidesk-server`.
pub fn build_http_router(state: Arc<ServerClusterState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/api/v1/netmap", get(get_netmap_handler))
        .route("/api/v1/nodes/upsert", post(upsert_node_handler))
        .route("/api/v1/nodes/drain", post(drain_node_handler))
        .route("/ws", get(ws_netmap_stream))
        .route("/ws/session", get(ws_session_bridge))
        .layer(middleware::from_fn(cors_layer))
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

        // Fail-closed when no admin token is configured
        let unconfigured = ServerClusterState::new("sig-no-token", vec![]);
        assert!(!unconfigured.check_admin_auth(&HeaderMap::new()));
        assert!(!unconfigured.check_admin_auth(&headers));
    }

    #[tokio::test]
    async fn server_handles_stun_registration_dynamic_node_sync_and_peer_relay_matching() {
        let state = ServerClusterState::new("sig-primary", vec![]);
        let now = ServerClusterState::now_unix();

        let n1 = SignalNodeInfo {
            node_id: "sig-tokyo".into(),
            region_id: "ap-northeast".into(),
            host_domain: "tyo.omnidesk.org".into(),
            ipv4_addrs: vec!["127.0.0.1:36580".parse().unwrap()],
            ipv6_addrs: vec![],
            stun_alt_port: 36581,
            ws_port: 36583,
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
        let (helper_sk, helper_vk) = generate_identity_keypair();
        let helper_id = omnidesk_crypto::derive_device_id(&helper_vk.to_bytes());
        let reg_helper = SignalEnvelope::RegisterPeer {
            device_id: helper_id.clone(),
            identity_pubkey: helper_vk.to_bytes(),
            issued_at_unix: now,
            pop_signature: omnidesk_crypto::sign_register_pop(&helper_sk, &helper_id, now),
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
            requester_device_id: "111000222".into(),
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

    #[tokio::test]
    async fn single_port_random_boot_console_hot_rebind_and_multiplexed_blind_relay_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = ServerClusterState::new("priv-node-01", vec![]);
        let endpoint = endpoint::DynamicEndpointSupervisor::new(
            "127.0.0.1".parse().unwrap(),
            false,
            Some(dir.path().to_path_buf()),
        );

        // 1. First boot binds random port (`0`) -> OS assigns ephemeral port and saves `port_state.json`!
        let (initial_udp_port, _) = endpoint
            .bind_or_rebind(&state, 0, None)
            .await
            .expect("random boot bind");
        assert!(initial_udp_port > 0);
        assert_eq!(
            endpoint::load_persisted_port(dir.path()),
            Some(initial_udp_port)
        );

        // Reserve and immediately release a distinct free port for Console to instruct hot-rebind!
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_rebind_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let seen_ports = Arc::new(RwLock::new(Vec::<u16>::new()));
        let seen_clone = Arc::clone(&seen_ports);
        let mock_console = Router::new().route(
            "/api/v1/user-servers/enroll-heartbeat",
            post(
                move |Json(req): Json<console_sync::EnrollServerHeartbeatRequest>| {
                    let seen_inner = Arc::clone(&seen_clone);
                    async move {
                        let reported: SocketAddr = req.public_addr.parse().unwrap();
                        seen_inner.write().push(reported.port());
                        Json(console_sync::ServerConfigDirective {
                            accepted: true,
                            server_id: req.server_id,
                            owner_user_id: "uid-owner".into(),
                            customer_uid: "U-88888888".into(),
                            alias: "Single-Port Fiber Relay".into(),
                            region_id: "cn-east".into(),
                            preferred_port: Some(target_rebind_port),
                            relay_enabled: true,
                            max_relay_mbps: 75,
                            weight: 300,
                            status: NodeLifecycle::Online,
                            allowed_group_hash_hex: "aa".repeat(32),
                        })
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let console_addr = listener.local_addr().unwrap();
        let console_task = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_console).await;
        });

        // 2. Sync with Console -> reports `initial_udp_port`, receives `preferredPort`, hot-rebinds to `target_rebind_port`, and reports new port!
        let client = reqwest::Client::new();
        let dir_res = console_sync::sync_once_with_console(
            &client,
            &state,
            &endpoint,
            &console_sync::ConsoleEnrollmentConfig {
                owner_id: "U-88888888.secret123".into(),
                console_url: format!("http://{console_addr}"),
                advertised_ip: "127.0.0.1".parse().unwrap(),
                hostname: "fiber-box".into(),
                alias: Some("Single-Port Fiber Relay".into()),
                region_id: "cn-east".into(),
                host_domain: "localhost".into(),
            },
        )
        .await
        .expect("sync with console");
        assert_eq!(dir_res.max_relay_mbps, 75);
        assert_eq!(endpoint.active_udp_port(), target_rebind_port);
        assert_eq!(
            endpoint::load_persisted_port(dir.path()),
            Some(target_rebind_port)
        );
        assert_eq!(
            *seen_ports.read(),
            vec![initial_udp_port, target_rebind_port]
        );

        // 3. Verify BOTH Signaling (`0x4F 0x44`) AND E2EE Blind Relay (`0x52`) work over the SINGLE rebound UDP port!
        let rebound_addr = SocketAddr::from(([127, 0, 0, 1], target_rebind_port));
        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 4096];

        // Outsider group_hash -> rejected!
        peer_a
            .send_to(
                &encode_frame(&SignalEnvelope::PeerRelayRequest {
                    session_id: Uuid::new_v4(),
                    requester_device_id: "111222333".into(),
                    target_device_id: "999111222".into(),
                    group_hash: Some([0xBB; 32]),
                })
                .unwrap(),
                rebound_addr,
            )
            .await
            .unwrap();
        let (n1, _) = peer_a.recv_from(&mut buf).await.unwrap();
        let (outsider_resp, _): (SignalEnvelope, _) = decode_frame(&buf[..n1]).unwrap();
        assert!(matches!(outsider_resp, SignalEnvelope::Error { .. }));

        // Owner group_hash -> granted single-port relay on `rebound_addr`!
        peer_a
            .send_to(
                &encode_frame(&SignalEnvelope::PeerRelayRequest {
                    session_id: Uuid::new_v4(),
                    requester_device_id: "111222333".into(),
                    target_device_id: "999111222".into(),
                    group_hash: Some([0xAA; 32]),
                })
                .unwrap(),
                rebound_addr,
            )
            .await
            .unwrap();
        let (n2, _) = peer_a.recv_from(&mut buf).await.unwrap();
        let (owner_resp, _): (SignalEnvelope, _) = decode_frame(&buf[..n2]).unwrap();
        let session_tag = match owner_resp {
            SignalEnvelope::PeerRelayReady {
                relay_addr,
                session_tag,
                ..
            } => {
                assert_eq!(relay_addr, rebound_addr);
                session_tag
            }
            other => panic!("expected PeerRelayReady, got {other:?}"),
        };

        // Splice E2EE `0x52` packets through the exact same single UDP port `rebound_addr`!
        let hello_a = omnidesk_proto::encode_blind_relay_packet(&session_tag, b"leg-a-ready");
        peer_a.send_to(&hello_a, rebound_addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;

        let e2ee_b =
            omnidesk_proto::encode_blind_relay_packet(&session_tag, b"single-port-e2ee-video");
        peer_b.send_to(&e2ee_b, rebound_addr).await.unwrap();
        let (n3, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peer_a.recv_from(&mut buf),
        )
        .await
        .expect("relay splice timeout")
        .expect("recv");
        assert_eq!(&buf[..n3], e2ee_b.as_ref());

        endpoint.shutdown();
        console_task.abort();
    }

    #[tokio::test]
    async fn ws_session_bridge_relays_stun_and_blind_e2ee_datagrams() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let state = ServerClusterState::new("sig-ws-bridge", vec![]);
        let endpoint = endpoint::DynamicEndpointSupervisor::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            true,
            None,
        );
        let (udp_port, tcp_port) = endpoint
            .bind_or_rebind(&state, 0, Some(0))
            .await
            .expect("bind");

        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", tcp_port))
            .await
            .expect("connect ws tcp");
        let req = format!(
            "GET /ws/session HTTP/1.1\r\n\
             Host: 127.0.0.1:{tcp_port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await.unwrap();

        let mut hdr = vec![0u8; 512];
        let hn = tcp.read(&mut hdr).await.unwrap();
        let hdr_str = String::from_utf8_lossy(&hdr[..hn]);
        assert!(
            hdr_str.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols, got: {hdr_str}"
        );

        // Send masked RFC 6455 binary frame carrying SignalEnvelope::StunEchoRequest
        let stun_req = encode_frame(&SignalEnvelope::StunEchoRequest {
            tx_id: [0x33; 12],
            sent_at_us: 99_000,
        })
        .unwrap();
        assert!(stun_req.len() < 126);
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut ws_frame = Vec::with_capacity(6 + stun_req.len());
        ws_frame.push(0x82); // FIN + Binary opcode (2)
        ws_frame.push(0x80 | (stun_req.len() as u8)); // MASK bit + payload len
        ws_frame.extend_from_slice(&mask);
        for (i, &b) in stun_req.iter().enumerate() {
            ws_frame.push(b ^ mask[i % 4]);
        }
        tcp.write_all(&ws_frame).await.unwrap();

        // Read unmasked binary WebSocket response frame -> StunEchoResponse!
        let mut head2 = [0u8; 2];
        tcp.read_exact(&mut head2).await.unwrap();
        assert_eq!(head2[0], 0x82);
        let resp_len = match head2[1] & 0x7F {
            126 => {
                let mut ext = [0u8; 2];
                tcp.read_exact(&mut ext).await.unwrap();
                u16::from_be_bytes(ext) as usize
            }
            n => n as usize,
        };
        let mut payload = vec![0u8; resp_len];
        tcp.read_exact(&mut payload).await.unwrap();
        let (env, _): (SignalEnvelope, _) = decode_frame(&payload).expect("decode stun echo");
        assert!(matches!(
            env,
            SignalEnvelope::StunEchoResponse { tx_id, .. } if tx_id == [0x33; 12]
        ));
        assert_ne!(udp_port, 0);

        endpoint.shutdown();
    }

    #[tokio::test]
    async fn dual_stun_alt_port_dedicated_relay_and_release_work() {
        let state = ServerClusterState::new(
            "dual-stun-01",
            vec![SignalNodeInfo {
                node_id: "dual-stun-01".into(),
                region_id: "local".into(),
                host_domain: "localhost".into(),
                ipv4_addrs: vec!["127.0.0.1:0".parse().unwrap()],
                ipv6_addrs: vec![],
                stun_alt_port: 0,
                ws_port: 0,
                node_pubkey: [0u8; 32],
                status: NodeLifecycle::Online,
                weight: 100,
                telemetry: NodeTelemetry::default(),
            }],
        );
        let ep = crate::endpoint::DynamicEndpointSupervisor::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            false,
            None,
        );
        let (udp_port, stun_alt_port, _tcp_port) = ep
            .bind_or_rebind_with_stun_alt(&state, 0, None, None)
            .await
            .expect("bind dual STUN");
        assert_ne!(udp_port, 0);
        assert_ne!(stun_alt_port, 0);
        assert_ne!(
            udp_port, stun_alt_port,
            "STUN alt port must be distinct from primary UDP port"
        );
        let nm = state.current_signed_netmap();
        assert_eq!(nm.payload.signal_nodes[0].stun_alt_port, stun_alt_port);
        assert_eq!(state.local_udp_target().port(), udp_port);

        // Probe both primary and secondary STUN ports from the same client socket
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (port, tag_byte) in [(udp_port, 0xA1u8), (stun_alt_port, 0xB2u8)] {
            let req = encode_frame(&SignalEnvelope::StunEchoRequest {
                tx_id: [tag_byte; 12],
                sent_at_us: 1234,
            })
            .unwrap();
            probe_sock
                .send_to(&req, SocketAddr::from(([127, 0, 0, 1], port)))
                .await
                .unwrap();
            let mut buf = [0u8; 2048];
            let (n, src) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                probe_sock.recv_from(&mut buf),
            )
            .await
            .expect("STUN reply")
            .unwrap();
            assert_eq!(src.port(), port);
            let (env, _): (SignalEnvelope, _) = decode_frame(&buf[..n]).unwrap();
            assert!(matches!(
                env,
                SignalEnvelope::StunEchoResponse { tx_id, observed_addr, .. }
                    if tx_id == [tag_byte; 12] && observed_addr.port() == probe_sock.local_addr().unwrap().port()
            ));
        }

        // Request DedicatedRelayRequest (ForceRelay) and then release it with PeerRelayRelease
        let sid = Uuid::new_v4();
        let req = encode_frame(&SignalEnvelope::DedicatedRelayRequest {
            session_id: sid,
            requester_device_id: "111222333".into(),
            target_device_id: "444555666".into(),
            group_hash: None,
        })
        .unwrap();
        let primary = SocketAddr::from(([127, 0, 0, 1], udp_port));
        probe_sock.send_to(&req, primary).await.unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            probe_sock.recv_from(&mut buf),
        )
        .await
        .expect("DedicatedRelayReady")
        .unwrap();
        let (env, _): (SignalEnvelope, _) = decode_frame(&buf[..n]).unwrap();
        let session_tag = match env {
            SignalEnvelope::PeerRelayReady {
                session_id,
                session_tag,
                ..
            } if session_id == sid => session_tag,
            other => panic!("unexpected envelope: {other:?}"),
        };

        let rel = encode_frame(&SignalEnvelope::PeerRelayRelease {
            session_id: sid,
            session_tag,
        })
        .unwrap();
        probe_sock.send_to(&rel, primary).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Slot is released so forwarding returns None
        let pkt = omnidesk_proto::encode_blind_relay_packet(&session_tag, b"test");
        assert!(
            state
                .relay
                .resolve_forward_target(
                    probe_sock.local_addr().unwrap(),
                    &pkt,
                    ServerClusterState::now_unix(),
                )
                .is_none()
        );

        ep.shutdown();
    }
}
