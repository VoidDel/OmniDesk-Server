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

pub const DEFAULT_RELAY_PORT: u16 = 36582;

#[derive(Debug, Clone)]
pub struct RelaySlot {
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
    relay_enabled: AtomicBool,
    max_relay_mbps: AtomicU32,
    window_second: AtomicI64,
    window_bytes: AtomicU64,
    prev_window_bytes: AtomicU64,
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
            relay_enabled: AtomicBool::new(enabled),
            max_relay_mbps: AtomicU32::new(max_mbps.max(1)),
            window_second: AtomicI64::new(0),
            window_bytes: AtomicU64::new(0),
            prev_window_bytes: AtomicU64::new(0),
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

    pub fn allocate_slot(&self, session_tag: [u8; 16], expires_at_unix: i64, now_unix: i64) {
        self.slots.insert(
            session_tag,
            RelaySlot {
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

    /// Releases an active relay slot immediately (e.g. after background P2P upgrade succeeds).
    pub fn release_slot(&self, session_tag: &[u8; 16]) -> bool {
        self.slots.remove(session_tag).is_some()
    }

    /// Verifies a Control-Plane Ed25519 `SignedRelayTicket` in memory (`< 10 us`) and allocates a
    /// rate-limited & quota-capped VIP blind relay slot (`doc/03 §4.2`).
    pub fn allocate_vip_ticket_slot(
        &self,
        ticket: &SignedRelayTicket,
        root_vk: &VerifyingKey,
        now_unix: i64,
    ) -> Result<[u8; 16], String> {
        verify_relay_ticket(root_vk, ticket, now_unix)
            .map_err(|e| format!("VIP relay ticket rejected: {e}"))?;
        let tag = ticket.claims.session_tag;
        self.slots.insert(
            tag,
            RelaySlot {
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
        if !self.try_consume_bandwidth(raw.len() as u64, now_unix) {
            return None;
        }

        let mut remove_expired = false;
        let mut forward_to = None;
        if let Some(mut slot) = self.slots.get_mut(&session_tag) {
            if slot.expires_at_unix < now_unix {
                remove_expired = true;
            } else {
                let pkt_len = raw.len() as u64;
                if let Some(cap) = slot.max_bytes
                    && slot.bytes_forwarded.saturating_add(pkt_len) > cap
                {
                    return None;
                }
                if let Some(max_kbps) = slot.max_rate_kbps {
                    if slot.slot_window_sec != now_unix {
                        slot.slot_window_sec = now_unix;
                        slot.slot_window_bytes = 0;
                    }
                    let slot_cap = (u64::from(max_kbps) * 1_000 / 8).max(1500);
                    if slot.slot_window_bytes.saturating_add(pkt_len) > slot_cap {
                        return None;
                    }
                    slot.slot_window_bytes = slot.slot_window_bytes.saturating_add(pkt_len);
                }
                slot.last_packet_unix = now_unix;
                slot.bytes_forwarded = slot.bytes_forwarded.saturating_add(pkt_len);
                if slot.leg_a.is_none() || slot.leg_a == Some(src) {
                    slot.leg_a = Some(src);
                    forward_to = slot.leg_b;
                } else if slot.leg_b.is_none() || slot.leg_b == Some(src) {
                    slot.leg_b = Some(src);
                    forward_to = slot.leg_a;
                }
            }
        }
        if remove_expired {
            self.slots.remove(&session_tag);
            return None;
        }
        forward_to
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
}
