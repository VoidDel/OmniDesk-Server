# OmniDesk Server

Standalone multi-node signaling, dual-port RFC 5780 STUN, cryptographically signed `NetMap` topology coordinator, and blind `PeerRelay` matchmaker server for [**OmniDesk**](https://github.com/VoidDel/OmniDesk).

## Key Capabilities

- **Zero-Upgrade Multi-Node Sync (`SignedNetMap`)**: Signs cluster node lists and monotonic revision numbers with `Ed25519`, broadcasting node additions, weight updates, and graceful `Draining` transitions in real time over HTTP (`/api/v1/netmap`) and WebSocket (`/ws`) without requiring client updates.
- **Dual-Port RFC 5780 STUN & P2P Signaling**: Exposes primary signaling + STUN (`21116/udp`) alongside an alternate STUN port (`21115/udp`) so clients accurately classify Endpoint-Independent vs. Linear/Random Symmetric NATs before running 5-stage UDP hole punching.
- **Dedicated E2EE Blind Relay (`21117/udp`) & `PeerRelay` Matchmaker**: Splices outer `[0x52 | session_tag(16B) | ChaCha20-Poly1305_ciphertext]` frames at line speed—either via matched `L1/L2` client peers or this server's dedicated `21117/udp` blind relay—without ever decrypting or inspecting end-to-end encrypted session payloads.
- **Zero-Touch Account Auto-Enrollment (`--owner-id`)**: Pass `--owner-id "<CustomerUID>.<Secret>"` and `--console-url "<URL>"` to automatically enroll a private server under your account, distribute its signed `NetMap` metadata to all your logged-in devices, and dynamically pull bandwidth caps (`maxRelayMbps`) and graceful drain directives.
- **Persistent Root Identity**: Automatically generates or loads `id_ed25519` and `id_ed25519.pub` from `--key-dir` on startup.

## Repository Layout

```text
omnidesk-server/
├─ crates/
│  ├─ omnidesk-proto/       # Shared wire framing, SignedNetMap & SignalEnvelope definitions
│  ├─ omnidesk-crypto/      # Ed25519 root CA, NetMap & PeerRelay grant signing/verification
│  └─ omnidesk-server/      # UDP signaling/STUN engine + Axum HTTP/WebSocket coordinator
├─ deploy/
│  └─ systemd/              # Linux systemd service unit
├─ Dockerfile               # Multi-stage minimal Bookworm container image
└─ docker-compose.yml       # Multi-region cluster deployment template
```

## Quick Start

### Run with Cargo

```bash
# Build and launch a standalone node
cargo run --release -p omnidesk-server -- \
  --node-id sig-node-01 \
  --region ap-east \
  --key-dir ./data \
  --listen 0.0.0.0:21116 \
  --stun-alt 0.0.0.0:21115 \
  --http-ws 0.0.0.0:21118

# Print the generated cluster Ed25519 public key (hex)
cargo run --release -p omnidesk-server -- --key-dir ./data --print-pubkey

# Auto-enroll a private signaling + E2EE blind relay server under your account
omnidesk-server \
  --owner-id "U-83920415.<deploy_secret>" \
  --console-url "https://console.example.com" \
  --public-host "203.0.113.10:21116"
```

### Run Multi-Node Cluster with Docker Compose

```bash
docker compose up -d --build
curl -s http://127.0.0.1:21118/healthz
```

### Dynamic Cluster Node Management API

When `--admin-token <SECRET>` (or `OMNIDESK_ADMIN_TOKEN`) is set, administrative endpoints require `Authorization: Bearer <SECRET>`:

- `GET /healthz` — Node readiness, active peer count, current `NetMap` revision, and root public key.
- `GET /api/v1/netmap` — Latest `Ed25519`-signed `SignedNetMap` snapshot.
- `POST /api/v1/nodes/upsert` — Register or update a signaling node and broadcast live `NetMapPush` to connected clients.
- `POST /api/v1/nodes/drain` — Mark a node `draining` or `offline` for zero-downtime maintenance.
- `GET /ws` — WebSocket live stream for `NetMapPush` and browser signaling.

## License

[MIT](./LICENSE)
