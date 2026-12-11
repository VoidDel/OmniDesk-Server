//! Dedicated end-to-end encrypted (`E2EE`) blind UDP relay engine (`36580/udp` unified or `36582/udp` standalone) for `omnidesk-server`.
//!
//! Splices outer `[0x52 | session_tag(16B) | ChaCha20-Poly1305_ciphertext]` frames between paired
//! endpoints at line speed without inspecting or decrypting inner session payloads, while enforcing
//! dynamic remote configuration (`relay_enabled` and `max_relay_mbps` rate cap).

use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;
use omnidesk_crypto::verify_relay_ticket;
use omnidesk_proto::{SignedRelayTicket, decode_blind_relay_packet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use tokio::net::UdpSocket;
use uuid::Uuid;

pub const DEFAULT_RELAY_PORT: u16 = 36582;

/// Most one session is told to use without a ticket, the same as the smallest paid ticket. The
/// node's capacity is no guide: it is 200 Mbps until somebody sets it, also on a server whose
/// uplink carries far less, and clients that believed it would drown the screen in file data.
pub const DEFAULT_SESSION_MBPS: u32 = 24;

/// Clients take a larger grant for the capacity of the whole node, which is what servers used to
/// report, and fall back to their own limit.
pub const MAX_SESSION_MBPS: u32 = 100;

/// Both ends of a session send a heartbeat every 2 s and give up after 10 s of silence.
const IN_USE_SECS: i64 = 10;

#[derive(Debug, Clone)]
pub struct RelaySlot {
    pub session_id: Option<Uuid>,
    pub signal_peer_a: Option<SocketAddr>,
    pub signal_peer_b: Option<SocketAddr>,
    pub leg_a: Option<SocketAddr>,
    pub leg_b: Option<SocketAddr>,
    pub expires_at_unix: i64,
    pub bytes_forwarded: u64,
    pub last_packet_unix: i64,
    pub max_rate_kbps: Option<u32>,
    pub max_bytes: Option<u64>,
    pub slot_window_sec: i64,
    pub slot_window_bytes: u64,
}

pub struct DedicatedBlindRelay {
    slots: DashMap<[u8; 16], RelaySlot>,
    used_ticket_ids: DashMap<Uuid, i64>,
    relay_enabled: AtomicBool,
    max_relay_mbps: AtomicU32,
    session_mbps: AtomicU32,
    window_second: AtomicI64,
    window_bytes: AtomicU64,
    prev_window_bytes: AtomicU64,
    packets_forwarded: AtomicU64,
    packets_dropped: AtomicU64,
}

impl Default for DedicatedBlindRelay {
    fn default() -> Self {
        Self::new(true, 200)
    }
}

impl DedicatedBlindRelay {
    pub fn new(enabled: bool, max_mbps: u32) -> Self {
        Self {
            slots: DashMap::new(),
            used_ticket_ids: DashMap::new(),
            relay_enabled: AtomicBool::new(enabled),
            max_relay_mbps: AtomicU32::new(max_mbps.max(1)),
            session_mbps: AtomicU32::new(DEFAULT_SESSION_MBPS),
            window_second: AtomicI64::new(0),
            window_bytes: AtomicU64::new(0),
            prev_window_bytes: AtomicU64::new(0),
            packets_forwarded: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.relay_enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.relay_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn max_mbps(&self) -> u32 {
        self.max_relay_mbps.load(Ordering::Relaxed)
    }

    pub fn set_max_mbps(&self, mbps: u32) {
        self.max_relay_mbps
            .store(mbps.clamp(1, 100_000), Ordering::Relaxed);
    }

    /// Sets the most one session is granted without a ticket.
    pub fn set_session_mbps(&self, mbps: u32) {
        self.session_mbps
            .store(mbps.clamp(1, MAX_SESSION_MBPS), Ordering::Relaxed);
    }

    /// What to grant a session that starts now without a ticket: an equal share of the node among
    /// the sessions using it, up to the limit for one session.
    ///
    /// Clients keep to it on their own. The relay does not enforce it, because the share of a
    /// running session cannot be raised again when others leave; the node's capacity still holds.
    pub fn new_session_kbps(&self, now_unix: i64) -> u32 {
        let in_use = self
            .slots
            .iter()
            .filter(|slot| slot.leg_b.is_some() && slot.last_packet_unix >= now_unix - IN_USE_SECS)
            .count() as u32;
        let share = self.max_mbps().saturating_mul(1000) / (in_use + 1);
        share.min(self.session_mbps.load(Ordering::Relaxed) * 1000)
    }

    pub fn allocate_slot(&self, session_tag: [u8; 16], expires_at_unix: i64, now_unix: i64) {
        self.slots.insert(
            session_tag,
            RelaySlot {
                session_id: None,
                signal_peer_a: None,
                signal_peer_b: None,
                leg_a: None,
                leg_b: None,
                expires_at_unix,
                bytes_forwarded: 0,
                last_packet_unix: now_unix,
                max_rate_kbps: None,
                max_bytes: None,
                slot_window_sec: now_unix,
                slot_window_bytes: 0,
            },
        );
    }

    /// Associates the signaling addresses of both session peers with an allocated relay slot so
    /// server-initiated `Draining` notices can reach active sessions even before legs move.
    pub fn register_slot_signal_peers(
        &self,
        session_tag: &[u8; 16],
        session_id: Uuid,
        peer_a: SocketAddr,
        peer_b: Option<SocketAddr>,
    ) {
        if let Some(mut slot) = self.slots.get_mut(session_tag) {
            slot.session_id = Some(session_id);
            slot.signal_peer_a = Some(peer_a);
            if peer_b.is_some() {
                slot.signal_peer_b = peer_b;
            }
        }
    }

    /// Collects `(session_id, session_tag, peer_addrs)` for every non-expired active relay slot.
    pub fn active_drain_targets(&self, now_unix: i64) -> Vec<(Uuid, [u8; 16], Vec<SocketAddr>)> {
        self.slots
            .retain(|_, slot| slot.expires_at_unix >= now_unix);
        self.slots
            .iter()
            .filter_map(|entry| {
                let s = entry.value();
                let mut addrs = Vec::new();
                for candidate in [s.signal_peer_a, s.signal_peer_b, s.leg_a, s.leg_b]
                    .into_iter()
                    .flatten()
                {
                    if !addrs.contains(&candidate) {
                        addrs.push(candidate);
                    }
                }
                if addrs.is_empty() {
                    return None;
                }
                Some((
                    s.session_id.unwrap_or_else(Uuid::new_v4),
                    *entry.key(),
                    addrs,
                ))
            })
            .collect()
    }

    /// Releases an active relay slot immediately (e.g. after background P2P upgrade succeeds).
    pub fn release_slot(&self, session_tag: &[u8; 16]) -> bool {
        self.slots.remove(session_tag).is_some()
    }

    /// Verifies a Control-Plane Ed25519 `SignedRelayTicket` in memory (`< 10 us`), enforces
    /// one-time ticket anti-replay protection, and allocates a quota-capped VIP blind relay slot.
    pub fn allocate_vip_ticket_slot(
        &self,
        ticket: &SignedRelayTicket,
        root_vk: &VerifyingKey,
        now_unix: i64,
    ) -> Result<[u8; 16], String> {
        verify_relay_ticket(root_vk, ticket, now_unix)
            .map_err(|e| format!("VIP relay ticket rejected: {e}"))?;
        self.used_ticket_ids
            .retain(|_, expires_at| *expires_at >= now_unix);
        if self
            .used_ticket_ids
            .insert(ticket.claims.ticket_id, ticket.claims.expires_at_unix)
            .is_some()
        {
            return Err("VIP relay ticket already redeemed (replay rejected)".to_owned());
        }
        let tag = ticket.claims.session_tag;
        self.slots.insert(
            tag,
            RelaySlot {
                session_id: None,
                signal_peer_a: None,
                signal_peer_b: None,
                leg_a: None,
                leg_b: None,
                expires_at_unix: ticket.claims.expires_at_unix,
                bytes_forwarded: 0,
                last_packet_unix: now_unix,
                max_rate_kbps: Some(ticket.claims.max_rate_kbps.max(256)),
                max_bytes: Some(ticket.claims.max_bytes),
                slot_window_sec: now_unix,
                slot_window_bytes: 0,
            },
        );
        Ok(tag)
    }

    pub fn egress_loss_ratio(&self) -> f32 {
        let forwarded = self.packets_forwarded.load(Ordering::Relaxed);
        let dropped = self.packets_dropped.load(Ordering::Relaxed);
        let total = forwarded.saturating_add(dropped);
        if total == 0 {
            return 0.0;
        }
        (dropped as f64 / total as f64).clamp(0.0, 1.0) as f32
    }

    pub fn active_relay_count(&self, now_unix: i64) -> u32 {
        self.slots
            .retain(|_, slot| slot.expires_at_unix >= now_unix);
        self.slots
            .iter()
            .filter(|e| e.value().leg_a.is_some() || e.value().leg_b.is_some())
            .count() as u32
    }

    pub fn used_bandwidth_bps(&self, now_unix: i64) -> u64 {
        let cur_sec = self.window_second.load(Ordering::Relaxed);
        if cur_sec == now_unix {
            self.window_bytes
                .load(Ordering::Relaxed)
                .max(self.prev_window_bytes.load(Ordering::Relaxed))
                .saturating_mul(8)
        } else if cur_sec == now_unix - 1 {
            self.window_bytes.load(Ordering::Relaxed).saturating_mul(8)
        } else {
            0
        }
    }

    fn try_consume_bandwidth(&self, bytes: u64, now_unix: i64) -> bool {
        let max_bytes_per_sec =
            (u64::from(self.max_relay_mbps.load(Ordering::Relaxed)) * 1_000_000) / 8;
        let cur_sec = self.window_second.load(Ordering::Relaxed);
        if cur_sec != now_unix {
            let prev = if cur_sec == now_unix - 1 {
                self.window_bytes.load(Ordering::Relaxed)
            } else {
                0
            };
            self.prev_window_bytes.store(prev, Ordering::Relaxed);
            self.window_second.store(now_unix, Ordering::Relaxed);
            self.window_bytes.store(0, Ordering::Relaxed);
        }
        let used = self.window_bytes.fetch_add(bytes, Ordering::Relaxed) + bytes;
        used <= max_bytes_per_sec.max(1500)
    }

    /// Processes a single outer blind relay UDP datagram, returning the destination peer address
    /// if paired and permitted by rate/enablement policy.
    ///
    /// Only datagrams that are actually forwarded count against the slot and node budgets, so
    /// leg registrations, packets for unknown or expired tags and unpaired legs cannot use up the
    /// node-wide relay bandwidth that real sessions depend on.
    pub fn resolve_forward_target(
        &self,
        src: SocketAddr,
        raw: &[u8],
        now_unix: i64,
    ) -> Option<SocketAddr> {
        if !self.is_enabled() {
            return None;
        }
        let Ok((session_tag, _ciphertext)) = decode_blind_relay_packet(raw) else {
            return None;
        };

        let mut slot = self.slots.get_mut(&session_tag)?;
        if slot.expires_at_unix < now_unix {
            drop(slot);
            self.slots.remove(&session_tag);
            return None;
        }
        slot.last_packet_unix = now_unix;
        let forward_to = if slot.leg_a.is_none() || slot.leg_a == Some(src) {
            slot.leg_a = Some(src);
            slot.leg_b
        } else if slot.leg_b.is_none() || slot.leg_b == Some(src) {
            slot.leg_b = Some(src);
            slot.leg_a
        } else {
            None
        }?;

        let pkt_len = raw.len() as u64;
        if let Some(cap) = slot.max_bytes
            && slot.bytes_forwarded.saturating_add(pkt_len) > cap
        {
            self.packets_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if let Some(max_kbps) = slot.max_rate_kbps {
            if slot.slot_window_sec != now_unix {
                slot.slot_window_sec = now_unix;
                slot.slot_window_bytes = 0;
            }
            let slot_cap = (u64::from(max_kbps) * 1_000 / 8).max(1500);
            if slot.slot_window_bytes.saturating_add(pkt_len) > slot_cap {
                self.packets_dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }
        if !self.try_consume_bandwidth(pkt_len, now_unix) {
            self.packets_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if slot.max_rate_kbps.is_some() {
            slot.slot_window_bytes = slot.slot_window_bytes.saturating_add(pkt_len);
        }
        slot.bytes_forwarded = slot.bytes_forwarded.saturating_add(pkt_len);
        self.packets_forwarded.fetch_add(1, Ordering::Relaxed);
        self.packets_forwarded.fetch_add(1, Ordering::Relaxed);
        Some(forward_to)
    }
}

pub async fn run_blind_relay_loop(relay: Arc<DedicatedBlindRelay>, socket: Arc<UdpSocket>) {
    let mut buf = [0u8; 65535];
    while let Ok((n, src)) = socket.recv_from(&mut buf).await {
        let now = chrono::Utc::now().timestamp();
        if let Some(dst) = relay.resolve_forward_target(src, &buf[..n], now) {
            let _ = socket.send_to(&buf[..n], dst).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_proto::encode_blind_relay_packet;

    #[tokio::test]
    async fn dedicated_blind_relay_splices_ciphertext_and_respects_dynamic_toggle() {
        let relay = Arc::new(DedicatedBlindRelay::new(true, 100));
        let tag = [0xAB; 16];
        let now = chrono::Utc::now().timestamp();
        relay.allocate_slot(tag, now + 600, now);

        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();
        let runner_relay = Arc::clone(&relay);
        let runner_sock = Arc::clone(&relay_sock);
        let task = tokio::spawn(async move {
            run_blind_relay_loop(runner_relay, runner_sock).await;
        });

        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Leg A registers its NAT binding on the slot, then Leg B sends E2EE frame -> arrives at A!
        let hello_a = encode_blind_relay_packet(&tag, b"e2ee-handshake-a");
        peer_a.send_to(&hello_a, relay_addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;

        let frame_b = encode_blind_relay_packet(&tag, b"encrypted-video-keyframe-from-b");
        peer_b.send_to(&frame_b, relay_addr).await.unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peer_a.recv_from(&mut buf),
        )
        .await
        .expect("timeout waiting for spliced frame")
        .expect("recv");
        assert_eq!(&buf[..n], frame_b.as_ref());
        assert_eq!(relay.active_relay_count(now), 1);

        // Dynamically disabling relay immediately halts forwarding!
        relay.set_enabled(false);
        assert!(
            relay
                .resolve_forward_target(peer_a.local_addr().unwrap(), &hello_a, now)
                .is_none()
        );

        task.abort();
    }

    #[test]
    fn a_new_session_is_granted_its_share_of_the_node() {
        let relay = DedicatedBlindRelay::default();
        let now = 1_000;
        // The node's capacity is not one session's.
        assert_eq!(relay.new_session_kbps(now), 24_000);
        relay.set_session_mbps(60);
        assert_eq!(relay.new_session_kbps(now), 60_000);
        relay.set_session_mbps(500);
        assert_eq!(relay.new_session_kbps(now), 100_000);

        relay.set_max_mbps(40);
        assert_eq!(relay.new_session_kbps(now), 40_000);
        let a: SocketAddr = "198.51.100.1:4000".parse().unwrap();
        let b: SocketAddr = "198.51.100.2:4000".parse().unwrap();
        let tag = [0x11; 16];
        relay.allocate_slot(tag, now + 3600, now);
        let packet = encode_blind_relay_packet(&tag, b"x");
        relay.resolve_forward_target(a, &packet, now);
        // A slot with one end is not a session yet.
        assert_eq!(relay.new_session_kbps(now), 40_000);
        relay.resolve_forward_target(b, &packet, now);
        assert_eq!(relay.new_session_kbps(now), 20_000);
        // Slots stay for an hour after their session ended.
        assert_eq!(relay.new_session_kbps(now + 60), 40_000);
    }

    #[test]
    fn only_forwarded_datagrams_consume_node_bandwidth() {
        // 1 Mbps node cap = 125_000 bytes per second.
        let relay = DedicatedBlindRelay::new(true, 1);
        let now = 1_000;
        let tag = [0x11; 16];
        relay.allocate_slot(tag, now + 600, now);
        let a: SocketAddr = "198.51.100.1:4000".parse().unwrap();
        let b: SocketAddr = "198.51.100.2:4000".parse().unwrap();
        let junk = encode_blind_relay_packet(&[0x99; 16], &[0u8; 1200]);
        let unpaired = encode_blind_relay_packet(&tag, &[0u8; 1200]);

        // Far more than one second's budget of unknown-tag and unpaired-leg traffic.
        for _ in 0..500 {
            assert!(relay.resolve_forward_target(b, &junk, now).is_none());
            assert!(relay.resolve_forward_target(a, &unpaired, now).is_none());
        }
        assert_eq!(relay.used_bandwidth_bps(now), 0);

        // Once B pairs, its frames to A still fit in the untouched budget.
        let frame = encode_blind_relay_packet(&tag, &[0u8; 1200]);
        assert_eq!(relay.resolve_forward_target(b, &frame, now), Some(a));
        assert_eq!(relay.resolve_forward_target(a, &frame, now), Some(b));
        assert!(relay.used_bandwidth_bps(now) > 0);
    }
}
