//! Wire protocol definitions, NetMap schema, blind PeerRelay framing, and session messages.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use thiserror::Error;
use uuid::Uuid;

/// Protocol frame magic (`"OD"`) and wire version.
pub const WIRE_MAGIC: [u8; 2] = [0x4F, 0x44];
pub const WIRE_VERSION: u8 = 1;
/// Hard ceiling on a single framed wire message (16 MiB) to prevent memory-exhaustion attacks.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
/// Magic byte (`'R'`) for outer blind `PeerRelay` UDP datagrams.
pub const PEER_RELAY_MAGIC: u8 = 0x52;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid frame magic or unsupported wire version")]
    BadHeader,
    #[error("frame length {0} exceeds maximum {MAX_FRAME_LEN}")]
    FrameTooLarge(usize),
    #[error("incomplete frame: need {needed} more bytes")]
    Incomplete { needed: usize },
    #[error("serialization error: {0}")]
    Codec(String),
}

/// Encodes any `Serialize` message into a length-prefixed binary wire frame:
/// `[WIRE_MAGIC(2B) | WIRE_VERSION(1B) | payload_len_u32_be(4B) | bincode_payload]`.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Bytes, ProtoError> {
    let payload = bincode::serialize(msg).map_err(|e| ProtoError::Codec(e.to_string()))?;
    if payload.len() > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge(payload.len()));
    }
    let mut buf = BytesMut::with_capacity(7 + payload.len());
    buf.put_slice(&WIRE_MAGIC);
    buf.put_u8(WIRE_VERSION);
    buf.put_u32(payload.len() as u32);
    buf.put_slice(&payload);
    Ok(buf.freeze())
}

/// Decodes a single length-prefixed frame from a byte slice, returning `(message, consumed_bytes)`.
pub fn decode_frame<T: for<'de> Deserialize<'de>>(
    mut src: &[u8],
) -> Result<(T, usize), ProtoError> {
    if src.len() < 7 {
        return Err(ProtoError::Incomplete {
            needed: 7 - src.len(),
        });
    }
    if src[0..2] != WIRE_MAGIC || src[2] != WIRE_VERSION {
        return Err(ProtoError::BadHeader);
    }
    src.advance(3);
    let len = src.get_u32() as usize;
    if len > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge(len));
    }
    if src.len() < len {
        return Err(ProtoError::Incomplete {
            needed: len - src.len(),
        });
    }
    let msg = bincode::deserialize(&src[..len]).map_err(|e| ProtoError::Codec(e.to_string()))?;
    Ok((msg, 7 + len))
}

/// Encodes an outer blind `PeerRelay` UDP packet: `[0x52 | session_tag(16B) | e2ee_ciphertext]`.
/// Contains zero plaintext peer IDs, account identifiers, or session metadata.
pub fn encode_blind_relay_packet(session_tag: &[u8; 16], ciphertext: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(1 + 16 + ciphertext.len());
    out.put_u8(PEER_RELAY_MAGIC);
    out.put_slice(session_tag);
    out.put_slice(ciphertext);
    out.freeze()
}

/// Decodes an outer blind `PeerRelay` UDP packet into `(session_tag, ciphertext_slice)`.
pub fn decode_blind_relay_packet(packet: &[u8]) -> Result<([u8; 16], &[u8]), ProtoError> {
    if packet.len() < 17 || packet[0] != PEER_RELAY_MAGIC {
        return Err(ProtoError::BadHeader);
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&packet[1..17]);
    Ok((tag, &packet[17..]))
}

/// Client route selection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    /// Prefer 5-stage UDP hole punching (800ms race), falling back to relay with background P2P upgrade.
    #[default]
    Auto,
    /// Strictly direct UDP hole punching only (never requests relay).
    ForceDirect,
    /// Route through end-to-end encrypted PeerRelay mesh (prefer L1/L2 client relay, fallback to server).
    PeerRelay,
    /// Strictly route through dedicated VIP/cloud server blind relay (skips P2P punching & client helpers).
    ForceRelay,
}

/// Lifecycle state of a server node in `NetMap` (enables zero-downtime graceful drain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NodeLifecycle {
    #[default]
    Online,
    Draining,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct NodeTelemetry {
    pub active_users: u32,
    pub max_users: u32,
    pub used_bandwidth_bps: u64,
    pub max_bandwidth_bps: u64,
    pub cpu_usage_ratio: f32,
    pub server_egress_loss: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalNodeInfo {
    pub node_id: String,
    pub region_id: String,
    pub host_domain: String,
    pub ipv4_addrs: Vec<SocketAddr>,
    pub ipv6_addrs: Vec<SocketAddr>,
    pub stun_alt_port: u16,
    pub ws_port: u16,
    pub node_pubkey: [u8; 32],
    pub status: NodeLifecycle,
    pub weight: u32,
    pub telemetry: NodeTelemetry,
}

/// Unsigned body of `NetMap` covered by the offline/control root Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetMapPayload {
    pub revision: u64,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub signal_nodes: Vec<SignalNodeInfo>,
}

/// Dynamically synchronized, Ed25519-signed server topology map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedNetMap {
    pub payload: NetMapPayload,
    pub signature: Vec<u8>,
}

/// RFC 5780 multi-node NAT mapping classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NatMappingKind {
    #[default]
    Unknown,
    /// Endpoint-Independent Mapping (Full/Restricted/Port-Restricted Cone — easy P2P).
    EndpointIndependent,
    /// Address-Dependent Mapping with predictable linear port step `delta`.
    AddressDependentLinear { delta: i16 },
    /// Random Symmetric NAT (requires Birthday Paradox or PeerRelay).
    RandomSymmetric,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NatProfile {
    pub mapping: NatMappingKind,
    pub public_v4: Option<SocketAddr>,
    pub public_v6: Option<SocketAddr>,
    pub upnp_mapped_v4: Option<SocketAddr>,
    pub lan_addrs: Vec<SocketAddr>,
}

/// Signed grant authorizing a `PeerRelay` client node to blindly splice two legs for `session_tag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRelayGrantPayload {
    pub grant_id: Uuid,
    pub session_tag: [u8; 16],
    pub max_kbps: u32,
    pub max_bytes: u64,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPeerRelayGrant {
    pub payload: PeerRelayGrantPayload,
    pub signature: Vec<u8>,
}

/// Signaling & STUN envelope exchanged with `omnidesk-server`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SignalEnvelope {
    RegisterPeer {
        device_id: String,
        identity_pubkey: [u8; 32],
        issued_at_unix: i64,
        pop_signature: Vec<u8>,
        nat_profile: NatProfile,
        peer_relay_assist: bool,
        max_relay_kbps: u32,
        group_hash: Option<[u8; 32]>,
    },
    RegisterAck {
        observed_addr: SocketAddr,
        host_cert: HostCertificateWire,
        netmap_revision: u64,
    },
    StunEchoRequest {
        tx_id: [u8; 12],
        sent_at_us: u64,
    },
    StunEchoResponse {
        tx_id: [u8; 12],
        sent_at_us: u64,
        observed_addr: SocketAddr,
        telemetry: NodeTelemetry,
    },
    ConnectIntent {
        session_id: Uuid,
        from_device_id: String,
        from_pubkey: [u8; 32],
        intent_signature: Vec<u8>,
        target_device_id: String,
        mode: ConnectionMode,
        controller_profile: NatProfile,
        group_hash: Option<[u8; 32]>,
    },
    WakeAndPunch {
        session_id: Uuid,
        from_device_id: String,
        mode: ConnectionMode,
        controller_profile: NatProfile,
    },
    HostCandidatesAck {
        session_id: Uuid,
        target_device_id: String,
        host_profile: NatProfile,
        host_cert: HostCertificateWire,
    },
    PeerRelayRequest {
        session_id: Uuid,
        requester_device_id: String,
        target_device_id: String,
        group_hash: Option<[u8; 32]>,
    },
    PeerRelaySlotPrepare {
        grant: SignedPeerRelayGrant,
    },
    PeerRelayReady {
        session_id: Uuid,
        relay_addr: SocketAddr,
        session_tag: [u8; 16],
        grant: SignedPeerRelayGrant,
    },
    NetMapPush {
        netmap: SignedNetMap,
    },
    Error {
        code: String,
        message: String,
    },
    /// Releases an active blind relay slot immediately after a background P2P upgrade succeeds.
    PeerRelayRelease {
        session_id: Uuid,
        session_tag: [u8; 16],
    },
    /// Explicitly requests a dedicated VIP/cloud relay slot (`ConnectionMode::ForceRelay`).
    DedicatedRelayRequest {
        session_id: Uuid,
        requester_device_id: String,
        target_device_id: String,
        group_hash: Option<[u8; 32]>,
    },
    /// Server-initiated graceful drain / overload notice prompting active QUIC relay sessions
    /// to perform Make-Before-Break migration to a healthy backup node.
    RelayMigrateNotice {
        session_id: Uuid,
        session_tag: [u8; 16],
        draining_node_id: String,
        reason: String,
    },
    /// PeerRelay Helper watchdog eviction notice (CPU/load/metered network), triggering < 300ms failover.
    PeerRelayEvict {
        session_tag: [u8; 16],
        reason: String,
    },
    /// VIP edge-verified blind relay allocation carrying a Console Ed25519-signed `SignedRelayTicket`.
    DedicatedRelayTicketRequest {
        session_id: Uuid,
        requester_device_id: String,
        target_device_id: String,
        ticket: SignedRelayTicket,
    },
    /// Instructs a PeerRelay Helper behind Restricted Cone NAT to send reverse pinhole UDP packets to peers.
    PeerRelayReversePunch {
        session_tag: [u8; 16],
        peer_candidates: Vec<SocketAddr>,
    },
    /// L3 self-bootstrap request from any live signaling node when `RegisterAck.netmap_revision > local_rev`.
    NetMapSyncRequest {
        current_revision: u64,
    },
    /// Back-to-back packet-pair bandwidth probe (typically 1200B padded) for `estimate_packet_pair_mbps`.
    StunPacketPairProbe {
        tx_id: [u8; 12],
        seq: u8,
        sent_at_us: u64,
        padding: Vec<u8>,
    },
    /// Echo for `StunPacketPairProbe` carrying server monotonic arrival time (`server_recv_us`) + telemetry.
    StunPacketPairReply {
        tx_id: [u8; 12],
        seq: u8,
        sent_at_us: u64,
        server_recv_us: u64,
        observed_addr: SocketAddr,
        telemetry: NodeTelemetry,
    },
}

/// Out-of-band `Disco` path discovery probes sent directly over UDP candidates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoPacket {
    Ping {
        tx_id: [u8; 12],
        session_id: Uuid,
        sender_device_id: String,
        sent_at_us: u64,
    },
    Pong {
        tx_id: [u8; 12],
        session_id: Uuid,
        observed_sender_addr: SocketAddr,
        sent_at_us: u64,
    },
}

/// Root-signed (or self-signed for LAN TOFU) attestation binding `device_id` to persistent `Ed25519` public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCertificateWire {
    pub device_id: String,
    pub host_pubkey: [u8; 32],
    pub issued_at_unix: i64,
    pub root_signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodecFormat {
    H265,
    Av1,
    H264,
    Vp9,
    TileLz4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ChromaSubsampling {
    #[default]
    Yuv420,
    Yuv444,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayInfoWire {
    pub id: u32,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale: f32,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoTileWire {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub lz4_rgba: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonWire {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDirEntryWire {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

/// End-to-end encrypted peer session messages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SessionMessage {
    SignedHello {
        cert: HostCertificateWire,
        host_ephemeral_pk: [u8; 32],
        transcript_nonce: [u8; 32],
        dtls_fingerprint: Option<[u8; 32]>,
        host_signature: Vec<u8>,
    },
    ClientKeyExchange {
        client_device_id: String,
        client_identity_pk: [u8; 32],
        client_ephemeral_pk: [u8; 32],
        client_signature: Vec<u8>,
    },
    AuthChallenge {
        salt: [u8; 16],
        challenge: [u8; 32],
        require_2fa: bool,
    },
    AuthResponse {
        proof: [u8; 32],
        use_permanent_password: bool,
        totp_code: Option<String>,
        trusted_device_token: Option<Vec<u8>>,
    },
    AuthResult {
        accepted: bool,
        reason: Option<String>,
        displays: Vec<DisplayInfoWire>,
        negotiated_codec: CodecFormat,
        new_trusted_device_token: Option<Vec<u8>>,
    },
    VideoFrame {
        seq: u64,
        pts_us: u64,
        display_id: u32,
        width: u32,
        height: u32,
        codec: CodecFormat,
        chroma: ChromaSubsampling,
        keyframe: bool,
        tiles: Vec<VideoTileWire>,
        bitstream: Vec<u8>,
    },
    FrameTimingProbe {
        probe_id: u64,
        sent_at_us: u64,
        target_bitrate_kbps: u32,
    },
    FrameTimingAck {
        probe_id: u64,
        sent_at_us: u64,
        host_to_client_oneway_us: u64,
    },
    CursorShape {
        cursor_id: u64,
        hot_x: u16,
        hot_y: u16,
        width: u16,
        height: u16,
        rgba: Vec<u8>,
    },
    CursorMove {
        cursor_id: u64,
        x: i32,
        y: i32,
    },
    KeyEvent {
        scancode: u32,
        keysym: Option<u32>,
        text: Option<String>,
        pressed: bool,
    },
    PointerMove {
        x: i32,
        y: i32,
        relative: bool,
    },
    PointerButton {
        button: MouseButtonWire,
        pressed: bool,
    },
    PointerWheel {
        delta_x: i32,
        delta_y: i32,
    },
    SelectDisplay {
        display_id: u32,
    },
    PrivacyModeToggle {
        enable: bool,
    },
    PrivacyModeStatus {
        enabled: bool,
        backend: String,
        detail: Option<String>,
    },
    ChatMessage {
        sender: String,
        text: String,
        sent_at_ms: i64,
    },
    ClipboardText {
        text: String,
    },
    DirectoryListRequest {
        request_id: u64,
        path: Option<String>,
    },
    DirectoryListResponse {
        request_id: u64,
        current_path: String,
        entries: Vec<RemoteDirEntryWire>,
        error: Option<String>,
    },
    FileDownloadRequest {
        request_id: u64,
        remote_path: String,
    },
    FileTransferOffer {
        transfer_id: String,
        relative_path: String,
        total_bytes: u64,
        chunk_size: u32,
        total_chunks: u32,
        mtime_unix: i64,
        file_blake3_hex: String,
        compressed: bool,
    },
    FileTransferChunk {
        transfer_id: String,
        chunk_index: u32,
        uncompressed_len: u32,
        chunk_blake3: [u8; 32],
        compressed: bool,
        payload: Vec<u8>,
    },
    FileTransferComplete {
        transfer_id: String,
        success: bool,
        message: Option<String>,
    },
    WhiteboardStroke {
        stroke_id: u64,
        color_rgba: u32,
        points_norm: Vec<(f32, f32)>,
        clear_all: bool,
    },
    RequestFrame {
        keyframe: bool,
    },
    SetDisplayResolution {
        width: u32,
        height: u32,
        scale: f32,
    },
    TunnelOpen {
        channel_id: u32,
        remote_port: u16,
    },
    TunnelData {
        channel_id: u32,
        seq: u32,
        payload: Vec<u8>,
    },
    TunnelAck {
        channel_id: u32,
        ack_seq: u32,
    },
    TunnelClose {
        channel_id: u32,
    },
    SetVideoCodec {
        codec: CodecFormat,
        chroma: ChromaSubsampling,
        target_bitrate_kbps: u32,
    },
    AudioFrame {
        seq: u64,
        pts_us: u64,
        sample_rate: u32,
        channels: u8,
        opus_packet: Vec<u8>,
    },
    AudioControl {
        enabled: bool,
        bitrate_kbps: u32,
    },
    PtyOpen {
        terminal_id: String,
        cols: u16,
        rows: u16,
        shell: Option<String>,
    },
    PtyOpened {
        terminal_id: String,
        shell: String,
        error: Option<String>,
    },
    PtyInput {
        terminal_id: String,
        data: Vec<u8>,
    },
    PtyRead {
        terminal_id: String,
        cursor: u64,
    },
    PtyOutput {
        terminal_id: String,
        data: Vec<u8>,
        next_cursor: u64,
        active: bool,
    },
    PtyResize {
        terminal_id: String,
        cols: u16,
        rows: u16,
    },
    PtyClose {
        terminal_id: String,
    },
    TunnelOpenHost {
        channel_id: u32,
        target_host: String,
        target_port: u16,
        initial_credits: u32,
    },
    TunnelOpenAck {
        channel_id: u32,
        accepted: bool,
        error: Option<String>,
    },
    BulkPlaneBind {
        bulk_token: [u8; 16],
        client_bulk_addr: Option<SocketAddr>,
    },
    BulkPlaneReady {
        bulk_token: [u8; 16],
        host_bulk_addr: SocketAddr,
    },
    SessionClose,
}

/// Short-lived VIP relay admission ticket claims issued by the Control Plane (`doc/03 §4.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayTicketClaims {
    pub ticket_id: Uuid,
    pub user_id: String,
    pub tier: String,
    pub session_tag: [u8; 16],
    pub max_rate_kbps: u32,
    pub max_bytes: u64,
    pub expires_at_unix: i64,
}

/// Ed25519-signed VIP relay ticket verified in memory (`< 10 us`) by edge `omnidesk-server` relays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRelayTicket {
    pub claims: RelayTicketClaims,
    pub signature: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_corruption_detection() {
        let msg = DiscoPacket::Ping {
            tx_id: [7u8; 12],
            session_id: Uuid::new_v4(),
            sender_device_id: "829401552".into(),
            sent_at_us: 42_000,
        };
        let bytes = encode_frame(&msg).expect("encode");
        let (decoded, used): (DiscoPacket, usize) = decode_frame(&bytes).expect("decode");
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, msg);

        assert!(matches!(
            decode_frame::<DiscoPacket>(&bytes[..4]),
            Err(ProtoError::Incomplete { .. })
        ));
    }

    #[test]
    fn blind_relay_packet_preserves_tag_and_ciphertext() {
        let tag = [0xAB; 16];
        let payload = b"opaque-chacha20poly1305-bytes";
        let pkt = encode_blind_relay_packet(&tag, payload);
        let (parsed_tag, parsed_body) = decode_blind_relay_packet(&pkt).expect("blind decode");
        assert_eq!(parsed_tag, tag);
        assert_eq!(parsed_body, payload);
    }
}
