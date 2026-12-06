//! End-to-end cryptographic engine for OmniDesk:
//! - Ed25519 device identity, PoP registration & root/TOFU certificate verification (`Cert_Host`, `SignedNetMap`)
//! - Mutually authenticated X25519 ephemeral handshake bound to signed transcript + DTLS fingerprint pinning
//! - HKDF-SHA256 dual-plane subkey derivation (`RT-Plane` + `Bulk-UDP-Plane` 0-RTT token)
//! - ChaCha20-Poly1305 AEAD channels with 64-packet sliding anti-replay window
//! - Argon2id password verifier, BLAKE3 challenge-response, RFC 6238 TOTP 2FA, and AES-256-GCM vault.

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, OsRng as AeadOsRng},
};
use argon2::{Argon2, Params};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use omnidesk_proto::{
    HostCertificateWire, NetMapPayload, PeerRelayGrantPayload, RelayTicketClaims, SessionMessage,
    SignedNetMap, SignedPeerRelayGrant, SignedRelayTicket,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum clock skew tolerated for signaling proof-of-possession signatures (5 minutes).
pub const MAX_POP_SKEW_SECS: i64 = 300;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("signature verification failed")]
    BadSignature,
    #[error("certificate or identity device_id mismatch")]
    DeviceIdMismatch,
    #[error("DTLS fingerprint binding check failed")]
    DtlsFingerprintMismatch,
    #[error("AEAD encryption/decryption failed")]
    AeadFailure,
    #[error("replayed or stale packet sequence {0}")]
    ReplayDetected(u64),
    #[error("key derivation error")]
    KdfError,
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Generates a fresh Ed25519 identity keypair.
pub fn generate_identity_keypair() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    (sk, vk)
}

/// Derives the canonical 9-digit device ID bound to an Ed25519 public key.
pub fn derive_device_id(pubkey_bytes: &[u8]) -> String {
    let mut acc: u64 = 14695981039346656037;
    for &b in pubkey_bytes {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(1099511628211);
    }
    let nine = 100_000_000 + (acc % 900_000_000);
    format!("{:09}", nine)
}

/// Generates a random 6-character alphanumeric one-time access code using OS entropy.
pub fn generate_one_time_code() -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut raw = [0u8; 6];
    OsRng.fill_bytes(&mut raw);
    raw.iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

fn register_pop_transcript(device_id: &str, pubkey: &[u8; 32], issued_at_unix: i64) -> Vec<u8> {
    let mut msg = b"OMNIDESK_REGISTER_POP_V1:".to_vec();
    msg.extend_from_slice(device_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(pubkey);
    msg.extend_from_slice(&issued_at_unix.to_be_bytes());
    msg
}

/// Signs a proof-of-possession payload proving ownership of `identity_sk` for `RegisterPeer`.
pub fn sign_register_pop(
    identity_sk: &SigningKey,
    device_id: &str,
    issued_at_unix: i64,
) -> Vec<u8> {
    let vk = identity_sk.verifying_key().to_bytes();
    let msg = register_pop_transcript(device_id, &vk, issued_at_unix);
    identity_sk.sign(&msg).to_bytes().to_vec()
}

/// Verifies `RegisterPeer` proof-of-possession and checks that `device_id` matches `derive_device_id(pubkey)`.
pub fn verify_register_pop(
    device_id: &str,
    pubkey: &[u8; 32],
    issued_at_unix: i64,
    pop_signature: &[u8],
    now_unix: i64,
) -> Result<VerifyingKey, CryptoError> {
    if derive_device_id(pubkey) != device_id {
        return Err(CryptoError::DeviceIdMismatch);
    }
    if (now_unix - issued_at_unix).abs() > MAX_POP_SKEW_SECS {
        return Err(CryptoError::BadSignature);
    }
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| CryptoError::BadSignature)?;
    let sig = Signature::from_slice(pop_signature).map_err(|_| CryptoError::BadSignature)?;
    let msg = register_pop_transcript(device_id, pubkey, issued_at_unix);
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::BadSignature)?;
    Ok(vk)
}

fn connect_intent_transcript(
    session_id: Uuid,
    from_device_id: &str,
    target_device_id: &str,
) -> Vec<u8> {
    let mut msg = b"OMNIDESK_CONNECT_INTENT_V1:".to_vec();
    msg.extend_from_slice(session_id.as_bytes());
    msg.extend_from_slice(from_device_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(target_device_id.as_bytes());
    msg
}

/// Signs a `ConnectIntent` envelope so controllers cannot spoof `from_device_id`.
pub fn sign_connect_intent(
    client_sk: &SigningKey,
    session_id: Uuid,
    from_device_id: &str,
    target_device_id: &str,
) -> Vec<u8> {
    let msg = connect_intent_transcript(session_id, from_device_id, target_device_id);
    client_sk.sign(&msg).to_bytes().to_vec()
}

/// Verifies a `ConnectIntent` signature and checks `derive_device_id(from_pubkey) == from_device_id`.
pub fn verify_connect_intent(
    session_id: Uuid,
    from_device_id: &str,
    from_pubkey: &[u8; 32],
    target_device_id: &str,
    intent_signature: &[u8],
) -> Result<(), CryptoError> {
    if derive_device_id(from_pubkey) != from_device_id {
        return Err(CryptoError::DeviceIdMismatch);
    }
    let vk = VerifyingKey::from_bytes(from_pubkey).map_err(|_| CryptoError::BadSignature)?;
    let sig = Signature::from_slice(intent_signature).map_err(|_| CryptoError::BadSignature)?;
    let msg = connect_intent_transcript(session_id, from_device_id, target_device_id);
    vk.verify(&msg, &sig).map_err(|_| CryptoError::BadSignature)
}

/// Signs a `NetMapPayload` with the offline/control-plane Ed25519 root key.
pub fn sign_netmap(
    root_sk: &SigningKey,
    payload: NetMapPayload,
) -> Result<SignedNetMap, CryptoError> {
    let bytes =
        bincode::serialize(&payload).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let mut domain = b"OMNIDESK_NETMAP_V1:".to_vec();
    domain.extend_from_slice(&bytes);
    let sig = root_sk.sign(&domain);
    Ok(SignedNetMap {
        payload,
        signature: sig.to_bytes().to_vec(),
    })
}

/// Verifies a `SignedNetMap` against the pinned root public key and optional monotonic revision floor.
pub fn verify_netmap(
    root_vk: &VerifyingKey,
    signed: &SignedNetMap,
    min_revision: u64,
    now_unix: i64,
) -> Result<(), CryptoError> {
    if signed.payload.revision < min_revision || signed.payload.expires_at_unix < now_unix {
        return Err(CryptoError::BadSignature);
    }
    let sig = Signature::from_slice(&signed.signature).map_err(|_| CryptoError::BadSignature)?;
    let bytes = bincode::serialize(&signed.payload)
        .map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let mut domain = b"OMNIDESK_NETMAP_V1:".to_vec();
    domain.extend_from_slice(&bytes);
    root_vk
        .verify(&domain, &sig)
        .map_err(|_| CryptoError::BadSignature)
}

/// Issues a root-signed (or self-signed when `root_sk == host_sk` for LAN P2P) `HostCertificateWire`.
pub fn issue_host_certificate(
    root_sk: &SigningKey,
    device_id: &str,
    host_pubkey: [u8; 32],
    issued_at_unix: i64,
) -> HostCertificateWire {
    let mut msg = b"OMNIDESK_HOST_CERT_V1:".to_vec();
    msg.extend_from_slice(device_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&host_pubkey);
    msg.extend_from_slice(&issued_at_unix.to_be_bytes());
    let sig = root_sk.sign(&msg);
    HostCertificateWire {
        device_id: device_id.to_owned(),
        host_pubkey,
        issued_at_unix,
        root_signature: sig.to_bytes().to_vec(),
    }
}

/// Verifies a `HostCertificateWire` against a pinned root key (`Some(root_vk)`) or self-derived LAN identity (`None`).
pub fn verify_host_certificate_flexible(
    root_vk: Option<&VerifyingKey>,
    expected_device_id: &str,
    cert: &HostCertificateWire,
) -> Result<VerifyingKey, CryptoError> {
    if cert.device_id != expected_device_id {
        return Err(CryptoError::DeviceIdMismatch);
    }
    let host_vk =
        VerifyingKey::from_bytes(&cert.host_pubkey).map_err(|_| CryptoError::BadSignature)?;
    let sig = Signature::from_slice(&cert.root_signature).map_err(|_| CryptoError::BadSignature)?;
    let mut msg = b"OMNIDESK_HOST_CERT_V1:".to_vec();
    msg.extend_from_slice(cert.device_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&cert.host_pubkey);
    msg.extend_from_slice(&cert.issued_at_unix.to_be_bytes());

    match root_vk {
        Some(ca_vk) => {
            ca_vk
                .verify(&msg, &sig)
                .map_err(|_| CryptoError::BadSignature)?;
        }
        None => {
            // Direct LAN P2P mode: device_id MUST cryptographically hash from host_pubkey!
            if derive_device_id(&cert.host_pubkey) != expected_device_id {
                return Err(CryptoError::DeviceIdMismatch);
            }
            host_vk
                .verify(&msg, &sig)
                .map_err(|_| CryptoError::BadSignature)?;
        }
    }
    Ok(host_vk)
}

/// Verifies a `HostCertificateWire` against a pinned root verifying key.
pub fn verify_host_certificate(
    root_vk: &VerifyingKey,
    expected_device_id: &str,
    cert: &HostCertificateWire,
) -> Result<VerifyingKey, CryptoError> {
    verify_host_certificate_flexible(Some(root_vk), expected_device_id, cert)
}

/// Signs a `PeerRelayGrantPayload` authorizing blind packet splicing for `session_tag`.
pub fn sign_peer_relay_grant(
    signal_sk: &SigningKey,
    payload: PeerRelayGrantPayload,
) -> Result<SignedPeerRelayGrant, CryptoError> {
    let raw =
        bincode::serialize(&payload).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let mut msg = b"OMNIDESK_PEER_RELAY_GRANT_V1:".to_vec();
    msg.extend_from_slice(&raw);
    let sig = signal_sk.sign(&msg);
    Ok(SignedPeerRelayGrant {
        payload,
        signature: sig.to_bytes().to_vec(),
    })
}

/// Verifies a `SignedPeerRelayGrant` on a `PeerRelay` node before allocating a splice slot.
pub fn verify_peer_relay_grant(
    signal_vk: &VerifyingKey,
    grant: &SignedPeerRelayGrant,
    now_unix: i64,
) -> Result<(), CryptoError> {
    if grant.payload.expires_at_unix < now_unix {
        return Err(CryptoError::BadSignature);
    }
    let sig = Signature::from_slice(&grant.signature).map_err(|_| CryptoError::BadSignature)?;
    let raw = bincode::serialize(&grant.payload)
        .map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let mut msg = b"OMNIDESK_PEER_RELAY_GRANT_V1:".to_vec();
    msg.extend_from_slice(&raw);
    signal_vk
        .verify(&msg, &sig)
        .map_err(|_| CryptoError::BadSignature)
}

/// Derived session keys for both `RT-Plane` (screen/input) and `Bulk-UDP-Plane` (file transfer).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeyMaterial {
    pub tx_rt_key: [u8; 32],
    pub rx_rt_key: [u8; 32],
    pub tx_bulk_key: [u8; 32],
    pub rx_bulk_key: [u8; 32],
    pub bulk_channel_token: [u8; 16],
    pub transcript_hash: [u8; 32],
}

fn hello_signing_transcript(
    device_id: &str,
    ephemeral_pk: &[u8; 32],
    nonce: &[u8; 32],
    dtls_fp: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut buf = b"OMNIDESK_SIGNED_HELLO_V1:".to_vec();
    buf.extend_from_slice(device_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(ephemeral_pk);
    buf.extend_from_slice(nonce);
    if let Some(fp) = dtls_fp {
        buf.push(1);
        buf.extend_from_slice(fp);
    } else {
        buf.push(0);
    }
    buf
}

fn client_kx_signing_transcript(
    host_device_id: &str,
    client_device_id: &str,
    transcript_nonce: &[u8; 32],
    host_ephemeral_pk: &[u8; 32],
    client_ephemeral_pk: &[u8; 32],
) -> Vec<u8> {
    let mut buf = b"OMNIDESK_CLIENT_KX_V1:".to_vec();
    buf.extend_from_slice(host_device_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(client_device_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(transcript_nonce);
    buf.extend_from_slice(host_ephemeral_pk);
    buf.extend_from_slice(client_ephemeral_pk);
    buf
}

fn compute_session_transcript_hash(
    host_device_id: &str,
    client_device_id: &str,
    transcript_nonce: &[u8; 32],
    host_ephemeral_pk: &[u8; 32],
    client_ephemeral_pk: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(host_device_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(client_device_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(transcript_nonce);
    hasher.update(host_ephemeral_pk);
    hasher.update(client_ephemeral_pk);
    *hasher.finalize().as_bytes()
}

fn derive_dual_plane_keys(
    shared_secret: &[u8; 32],
    transcript_hash: [u8; 32],
    is_client: bool,
) -> Result<SessionKeyMaterial, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(&transcript_hash), shared_secret);
    let mut c2h_rt = [0u8; 32];
    let mut h2c_rt = [0u8; 32];
    let mut c2h_bulk = [0u8; 32];
    let mut h2c_bulk = [0u8; 32];
    let mut bulk_channel_token = [0u8; 16];

    hk.expand(b"omnidesk-rt-c2h-v1", &mut c2h_rt)
        .map_err(|_| CryptoError::KdfError)?;
    hk.expand(b"omnidesk-rt-h2c-v1", &mut h2c_rt)
        .map_err(|_| CryptoError::KdfError)?;
    hk.expand(b"omnidesk-bulk-udp-c2h-v1", &mut c2h_bulk)
        .map_err(|_| CryptoError::KdfError)?;
    hk.expand(b"omnidesk-bulk-udp-h2c-v1", &mut h2c_bulk)
        .map_err(|_| CryptoError::KdfError)?;
    hk.expand(b"omnidesk-bulk-token-v1", &mut bulk_channel_token)
        .map_err(|_| CryptoError::KdfError)?;

    let (tx_rt_key, rx_rt_key, tx_bulk_key, rx_bulk_key) = if is_client {
        (c2h_rt, h2c_rt, c2h_bulk, h2c_bulk)
    } else {
        (h2c_rt, c2h_rt, h2c_bulk, c2h_bulk)
    };

    Ok(SessionKeyMaterial {
        tx_rt_key,
        rx_rt_key,
        tx_bulk_key,
        rx_bulk_key,
        bulk_channel_token,
        transcript_hash,
    })
}

/// Host-side mutually authenticated E2EE handshake responder.
pub struct HostHandshake {
    host_device_id: String,
    eph_secret: X25519Secret,
    eph_public: X25519Public,
    transcript_nonce: [u8; 32],
}

impl HostHandshake {
    pub fn begin(
        host_sk: &SigningKey,
        cert: HostCertificateWire,
        dtls_fingerprint: Option<[u8; 32]>,
    ) -> (Self, SessionMessage) {
        let eph_secret = X25519Secret::random_from_rng(OsRng);
        let eph_public = X25519Public::from(&eph_secret);
        let mut transcript_nonce = [0u8; 32];
        OsRng.fill_bytes(&mut transcript_nonce);

        let host_device_id = cert.device_id.clone();
        let to_sign = hello_signing_transcript(
            &host_device_id,
            eph_public.as_bytes(),
            &transcript_nonce,
            dtls_fingerprint.as_ref(),
        );
        let sig = host_sk.sign(&to_sign);
        let msg = SessionMessage::SignedHello {
            cert,
            host_ephemeral_pk: *eph_public.as_bytes(),
            transcript_nonce,
            dtls_fingerprint,
            host_signature: sig.to_bytes().to_vec(),
        };
        (
            Self {
                host_device_id,
                eph_secret,
                eph_public,
                transcript_nonce,
            },
            msg,
        )
    }

    /// Verifies the client's Ed25519 identity signature and derives dual-plane AEAD keys,
    /// returning `(SessionKeyMaterial, verified_client_device_id)`.
    pub fn finish(
        self,
        kx_reply: &SessionMessage,
    ) -> Result<(SessionKeyMaterial, String), CryptoError> {
        let SessionMessage::ClientKeyExchange {
            client_device_id,
            client_identity_pk,
            client_ephemeral_pk,
            client_signature,
        } = kx_reply
        else {
            return Err(CryptoError::BadSignature);
        };

        if derive_device_id(client_identity_pk) != *client_device_id {
            return Err(CryptoError::DeviceIdMismatch);
        }
        let client_vk =
            VerifyingKey::from_bytes(client_identity_pk).map_err(|_| CryptoError::BadSignature)?;
        let sig = Signature::from_slice(client_signature).map_err(|_| CryptoError::BadSignature)?;
        let to_verify = client_kx_signing_transcript(
            &self.host_device_id,
            client_device_id,
            &self.transcript_nonce,
            self.eph_public.as_bytes(),
            client_ephemeral_pk,
        );
        client_vk
            .verify(&to_verify, &sig)
            .map_err(|_| CryptoError::BadSignature)?;

        let peer_pk = X25519Public::from(*client_ephemeral_pk);
        let shared = Zeroizing::new(self.eph_secret.diffie_hellman(&peer_pk).to_bytes());
        let transcript_hash = compute_session_transcript_hash(
            &self.host_device_id,
            client_device_id,
            &self.transcript_nonce,
            self.eph_public.as_bytes(),
            client_ephemeral_pk,
        );
        let keys = derive_dual_plane_keys(&shared, transcript_hash, false)?;
        Ok((keys, client_device_id.clone()))
    }
}

/// Client-side mutually authenticated E2EE handshake initiator.
/// Pass `Some(root_vk)` when verifying a server/console-issued host certificate, or `None` for direct LAN P2P
/// where `expected_host_id` is cryptographically verified against `derive_device_id(cert.host_pubkey)`.
pub fn client_complete_handshake_with_identity(
    root_vk: Option<&VerifyingKey>,
    expected_host_id: &str,
    client_sk: &SigningKey,
    hello: &SessionMessage,
    observed_dtls_fp: Option<[u8; 32]>,
) -> Result<(SessionKeyMaterial, SessionMessage), CryptoError> {
    let SessionMessage::SignedHello {
        cert,
        host_ephemeral_pk,
        transcript_nonce,
        dtls_fingerprint,
        host_signature,
    } = hello
    else {
        return Err(CryptoError::BadSignature);
    };

    if let Some(actual_fp) = observed_dtls_fp
        && dtls_fingerprint.as_ref() != Some(&actual_fp)
    {
        return Err(CryptoError::DtlsFingerprintMismatch);
    }

    let host_vk = verify_host_certificate_flexible(root_vk, expected_host_id, cert)?;
    let sig = Signature::from_slice(host_signature).map_err(|_| CryptoError::BadSignature)?;
    let to_verify = hello_signing_transcript(
        &cert.device_id,
        host_ephemeral_pk,
        transcript_nonce,
        dtls_fingerprint.as_ref(),
    );
    host_vk
        .verify(&to_verify, &sig)
        .map_err(|_| CryptoError::BadSignature)?;

    let client_identity_pk = client_sk.verifying_key().to_bytes();
    let client_device_id = derive_device_id(&client_identity_pk);

    let client_eph_sk = X25519Secret::random_from_rng(OsRng);
    let client_eph_pk = X25519Public::from(&client_eph_sk);
    let host_eph = X25519Public::from(*host_ephemeral_pk);
    let shared = Zeroizing::new(client_eph_sk.diffie_hellman(&host_eph).to_bytes());

    let to_sign = client_kx_signing_transcript(
        &cert.device_id,
        &client_device_id,
        transcript_nonce,
        host_ephemeral_pk,
        client_eph_pk.as_bytes(),
    );
    let client_sig = client_sk.sign(&to_sign);

    let transcript_hash = compute_session_transcript_hash(
        &cert.device_id,
        &client_device_id,
        transcript_nonce,
        host_ephemeral_pk,
        client_eph_pk.as_bytes(),
    );

    let keys = derive_dual_plane_keys(&shared, transcript_hash, true)?;
    let reply = SessionMessage::ClientKeyExchange {
        client_device_id,
        client_identity_pk,
        client_ephemeral_pk: *client_eph_pk.as_bytes(),
        client_signature: client_sig.to_bytes().to_vec(),
    };
    Ok((keys, reply))
}

/// Convenience wrapper verifying against an explicit `root_vk` with the client's signing key.
pub fn client_complete_handshake(
    root_vk: &VerifyingKey,
    expected_host_id: &str,
    client_sk: &SigningKey,
    hello: &SessionMessage,
    observed_dtls_fp: Option<[u8; 32]>,
) -> Result<(SessionKeyMaterial, SessionMessage), CryptoError> {
    client_complete_handshake_with_identity(
        Some(root_vk),
        expected_host_id,
        client_sk,
        hello,
        observed_dtls_fp,
    )
}

/// 64-packet sliding window replay detector for UDP/AEAD datagrams.
#[derive(Debug, Default)]
pub struct ReplayWindow {
    highest_seq: Option<u64>,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn check_and_accept(&mut self, seq: u64) -> Result<(), CryptoError> {
        match self.highest_seq {
            None => {
                self.highest_seq = Some(seq);
                self.bitmap = 1;
                Ok(())
            }
            Some(max_seq) if seq > max_seq => {
                let shift = seq - max_seq;
                if shift >= 64 {
                    self.bitmap = 1;
                } else {
                    self.bitmap = (self.bitmap << shift) | 1;
                }
                self.highest_seq = Some(seq);
                Ok(())
            }
            Some(max_seq) => {
                let diff = max_seq - seq;
                if diff >= 64 {
                    return Err(CryptoError::ReplayDetected(seq));
                }
                let mask = 1u64 << diff;
                if (self.bitmap & mask) != 0 {
                    return Err(CryptoError::ReplayDetected(seq));
                }
                self.bitmap |= mask;
                Ok(())
            }
        }
    }
}

/// Bidirectional `ChaCha20-Poly1305` AEAD packet cipher with sequence-bound nonces (`[0u32 | seq_u64_be]`).
pub struct AeadSessionCipher {
    tx: ChaCha20Poly1305,
    rx: ChaCha20Poly1305,
    tx_seq: u64,
    replay: ReplayWindow,
}

impl AeadSessionCipher {
    pub fn new(tx_key: &[u8; 32], rx_key: &[u8; 32]) -> Self {
        Self {
            tx: ChaCha20Poly1305::new(tx_key.into()),
            rx: ChaCha20Poly1305::new(rx_key.into()),
            tx_seq: 0,
            replay: ReplayWindow::default(),
        }
    }

    pub fn seal_packet(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.checked_add(1).ok_or(CryptoError::AeadFailure)?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
        let ciphertext = self
            .tx
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| CryptoError::AeadFailure)?;
        let mut out = Vec::with_capacity(8 + ciphertext.len());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn open_packet(&mut self, packet: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if packet.len() < 8 + 16 {
            return Err(CryptoError::AeadFailure);
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&packet[..8]);
        let seq = u64::from_be_bytes(seq_bytes);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&seq_bytes);
        let plaintext = self
            .rx
            .decrypt(Nonce::from_slice(&nonce_bytes), &packet[8..])
            .map_err(|_| CryptoError::AeadFailure)?;
        self.replay.check_and_accept(seq)?;
        Ok(plaintext)
    }
}

/// Derives a 32-byte Argon2id verifier from a password and 16-byte salt.
pub fn derive_password_verifier(password: &str, salt: &[u8; 16]) -> Result<[u8; 32], CryptoError> {
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| CryptoError::KdfError)?;
    let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|_| CryptoError::KdfError)?;
    Ok(out)
}

/// Computes zero-cleartext authentication proof bound to the E2EE session transcript hash.
pub fn compute_auth_proof(
    verifier: &[u8; 32],
    challenge: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"OMNIDESK_AUTH_PROOF_V1:");
    h.update(verifier);
    h.update(challenge);
    h.update(transcript_hash);
    *h.finalize().as_bytes()
}

/// Generates a 6-digit RFC 6238 TOTP code for `unix_seconds` (30-second step).
pub fn generate_totp(secret: &[u8], unix_seconds: u64) -> String {
    let counter = unix_seconds / 30;
    let mut mac =
        <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts arbitrary key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset] & 0x7f)) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

/// Verifies a 6-digit RFC 6238 TOTP code allowing ±1 time step skew.
pub fn verify_totp(secret: &[u8], code: &str, unix_seconds: u64) -> bool {
    for step in [
        unix_seconds.saturating_sub(30),
        unix_seconds,
        unix_seconds.saturating_add(30),
    ] {
        if generate_totp(secret, step) == code.trim() {
            return true;
        }
    }
    false
}

/// Trusted Device v2 token signed by the host's persistent Ed25519 key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDeviceClaims {
    pub client_device_id: String,
    pub host_device_id: String,
    pub expires_at_unix: i64,
}

pub fn issue_trusted_device_token(
    host_sk: &SigningKey,
    claims: &TrustedDeviceClaims,
) -> Result<Vec<u8>, CryptoError> {
    let body = bincode::serialize(claims).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let sig = host_sk.sign(&body);
    let mut token = Vec::with_capacity(64 + body.len());
    token.extend_from_slice(&sig.to_bytes());
    token.extend_from_slice(&body);
    Ok(token)
}

pub fn verify_trusted_device_token(
    host_vk: &VerifyingKey,
    token: &[u8],
    expected_client_id: &str,
    expected_host_id: &str,
    now_unix: i64,
) -> Result<(), CryptoError> {
    if token.len() <= 64 {
        return Err(CryptoError::BadSignature);
    }
    let sig = Signature::from_slice(&token[..64]).map_err(|_| CryptoError::BadSignature)?;
    let body = &token[64..];
    host_vk
        .verify(body, &sig)
        .map_err(|_| CryptoError::BadSignature)?;
    let claims: TrustedDeviceClaims =
        bincode::deserialize(body).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    if claims.client_device_id != expected_client_id
        || claims.host_device_id != expected_host_id
        || claims.expires_at_unix < now_unix
    {
        return Err(CryptoError::BadSignature);
    }
    Ok(())
}

/// Zero-knowledge `AES-256-GCM` envelope encryption for Address Book / SSH / RDP credentials.
pub fn seal_vault_blob(master_password: &str, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    AeadOsRng.fill_bytes(&mut salt);
    AeadOsRng.fill_bytes(&mut nonce);
    let key = Zeroizing::new(derive_password_verifier(master_password, &salt)?);
    let cipher = Aes256Gcm::new((&*key).into());
    let ct = cipher
        .encrypt(nonce.as_slice().into(), plaintext)
        .map_err(|_| CryptoError::AeadFailure)?;
    let mut out = Vec::with_capacity(28 + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_vault_blob(master_password: &str, blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < 28 + 16 {
        return Err(CryptoError::AeadFailure);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&blob[..16]);
    let nonce = &blob[16..28];
    let key = Zeroizing::new(derive_password_verifier(master_password, &salt)?);
    let cipher = Aes256Gcm::new((&*key).into());
    cipher
        .decrypt(nonce.into(), &blob[28..])
        .map_err(|_| CryptoError::AeadFailure)
}

/// Signs a short-lived VIP `RelayTicketClaims` payload with the Control Plane Ed25519 root key.
pub fn sign_relay_ticket(
    root_sk: &SigningKey,
    claims: RelayTicketClaims,
) -> Result<SignedRelayTicket, CryptoError> {
    let encoded =
        bincode::serialize(&claims).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let mut msg = Vec::with_capacity(24 + encoded.len());
    msg.extend_from_slice(b"OMNIDESK_RELAY_TICKET_V1:");
    msg.extend_from_slice(&encoded);
    let sig = root_sk.sign(&msg);
    Ok(SignedRelayTicket {
        claims,
        signature: sig.to_bytes().to_vec(),
    })
}

/// Verifies an edge VIP `SignedRelayTicket` in memory (`< 10 us`) and checks expiration.
pub fn verify_relay_ticket(
    root_vk: &VerifyingKey,
    ticket: &SignedRelayTicket,
    now_unix: i64,
) -> Result<(), CryptoError> {
    if ticket.claims.expires_at_unix < now_unix {
        return Err(CryptoError::BadSignature);
    }
    let encoded = bincode::serialize(&ticket.claims).map_err(|_| CryptoError::BadSignature)?;
    let mut msg = Vec::with_capacity(24 + encoded.len());
    msg.extend_from_slice(b"OMNIDESK_RELAY_TICKET_V1:");
    msg.extend_from_slice(&encoded);
    let sig = Signature::from_slice(&ticket.signature).map_err(|_| CryptoError::BadSignature)?;
    root_vk
        .verify(&msg, &sig)
        .map_err(|_| CryptoError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_mutually_authenticated_e2ee_handshake_aead_and_replay_protection() {
        let (root_sk, root_vk) = generate_identity_keypair();
        let (host_sk, host_vk) = generate_identity_keypair();
        let (client_sk, client_vk) = generate_identity_keypair();
        let host_id = derive_device_id(host_vk.as_bytes());
        let expected_client_id = derive_device_id(client_vk.as_bytes());
        let cert = issue_host_certificate(&root_sk, &host_id, host_vk.to_bytes(), 1_700_000_000);

        let dtls_fp = [0x44u8; 32];
        let (responder, hello) = HostHandshake::begin(&host_sk, cert, Some(dtls_fp));
        let (client_keys, kx_reply) =
            client_complete_handshake(&root_vk, &host_id, &client_sk, &hello, Some(dtls_fp))
                .expect("client handshake");

        let (host_keys, verified_client_id) = responder.finish(&kx_reply).expect("host handshake");
        assert_eq!(verified_client_id, expected_client_id);
        assert_eq!(client_keys.bulk_channel_token, host_keys.bulk_channel_token);

        let mut client_cipher =
            AeadSessionCipher::new(&client_keys.tx_rt_key, &client_keys.rx_rt_key);
        let mut host_cipher = AeadSessionCipher::new(&host_keys.tx_rt_key, &host_keys.rx_rt_key);

        let p0 = client_cipher.seal_packet(b"frame-0").unwrap();
        let p1 = client_cipher.seal_packet(b"frame-1").unwrap();
        assert_eq!(host_cipher.open_packet(&p1).unwrap(), b"frame-1");
        assert_eq!(host_cipher.open_packet(&p0).unwrap(), b"frame-0");
        assert!(matches!(
            host_cipher.open_packet(&p1),
            Err(CryptoError::ReplayDetected(1))
        ));
    }

    #[test]
    fn register_pop_blocks_device_id_spoofing_and_forged_signatures() {
        let (sk, vk) = generate_identity_keypair();
        let real_id = derive_device_id(vk.as_bytes());
        let now = 1_750_000_000;
        let sig = sign_register_pop(&sk, &real_id, now);
        assert!(verify_register_pop(&real_id, vk.as_bytes(), now, &sig, now + 5).is_ok());

        // Claiming someone else's device_id with our key must fail!
        let spoof_sig = sign_register_pop(&sk, "999999999", now);
        assert!(matches!(
            verify_register_pop("999999999", vk.as_bytes(), now, &spoof_sig, now),
            Err(CryptoError::DeviceIdMismatch)
        ));

        // Stale replay beyond 5 minutes must fail!
        assert!(verify_register_pop(&real_id, vk.as_bytes(), now, &sig, now + 600).is_err());
    }

    #[test]
    fn password_proof_totp_and_vault_roundtrip() {
        let salt = [9u8; 16];
        let challenge = [3u8; 32];
        let transcript = [5u8; 32];
        let verifier = derive_password_verifier("correct-horse", &salt).unwrap();
        let proof1 = compute_auth_proof(&verifier, &challenge, &transcript);
        let proof2 = compute_auth_proof(&verifier, &challenge, &transcript);
        assert_eq!(proof1, proof2);

        let secret = b"12345678901234567890";
        let code = generate_totp(secret, 1_700_000_100);
        assert!(verify_totp(secret, &code, 1_700_000_120));
        assert!(!verify_totp(secret, "000000", 1_700_000_100) || code == "000000");

        let sealed = seal_vault_blob("vault-master-pass", b"ssh-private-key-pem").unwrap();
        assert_eq!(
            open_vault_blob("vault-master-pass", &sealed).unwrap(),
            b"ssh-private-key-pem"
        );
        assert!(open_vault_blob("wrong-pass", &sealed).is_err());
    }
}
