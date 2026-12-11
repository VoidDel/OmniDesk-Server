# OmniDesk Server

Single-port multiplexed signaling, STUN, `ChaCha20-Poly1305` end-to-end encrypted (`E2EE`) blind relay, and cryptographically signed `NetMap` topology server for [**OmniDesk**](https://github.com/VoidDel/OmniDesk).

## Key Capabilities

- **Single-Port Wire Multiplexing**: Demultiplexes signaling + STUN (`0x4F 0x44` `"OD"` magic) and E2EE blind relay datagrams (`0x52` `'R'` magic) on a **single UDP socket**, with HTTP `/healthz` and WebSocket `/ws` sharing the exact same port number over TCP.
- **Zero-Config Random Boot Port & Remote Console Port Control**:
  - **Native / Systemd / Host-Network**: When started with `--owner-id`, the first boot automatically binds an OS-assigned conflict-free random port (`0.0.0.0:0`), persists it to `port_state.json`, reports its endpoint to the management console, and supports **zero-downtime remote port hot-rebinding** whenever you assign a preferred port in the console or desktop client.
  - **Bridged Docker**: Pre-maps only **one port (`36580/udp` + `36580/tcp`)** via `OMNIDESK_FIXED_PORT=true`.
- **Zero-Upgrade Multi-Node Sync (`SignedNetMap`)**: Signs cluster node lists and monotonic revision numbers with `Ed25519`, broadcasting node additions, port updates, weight changes, and graceful `Draining` transitions in real time without client upgrades.
- **Blind `PeerRelay` & Dedicated Relay**: Splices outer `[0x52 | session_tag(16B) | ciphertext]` packets at line speed without ever decrypting or inspecting inner session payloads.

## Repository Layout

```text
omnidesk-server/
├─ crates/
│  └─ omnidesk-server/      # Single-port UDP mux, dynamic hot-rebind supervisor & Axum WS coordinator
├─ deploy/
│  └─ systemd/              # Linux systemd service unit (dynamic port ready)
├─ Dockerfile               # Multi-stage Bookworm container image (single port 36580)
└─ docker-compose.yml       # Multi-region cluster deployment template
```

The wire format (`omnidesk-proto`) and signing (`omnidesk-crypto`) come from the [OmniDesk](https://github.com/VoidDel/OmniDesk) repository, pinned by `rev` in `Cargo.toml`.

## Quick Start

### 1. Account-Bound Private Server (Zero Port / IP Flags)

```bash
# First boot picks a random conflict-free port, auto-detects public IP, and reports to Console.
# You can view or hot-switch its port anytime from the Web Console or Desktop Client!
omnidesk-server \
  --owner-id "U-83920415.<deploy_secret>" \
  --console-url "https://console.example.com"
```

### 2. Docker Deployment (Single Pre-Defined Port `36580`)

```bash
docker run -d --name omnidesk-server --restart unless-stopped \
  -p 36580:36580/udp -p 36580:36580/tcp \
  -v omnidesk-data:/var/lib/omnidesk \
  ghcr.io/voiddel/omnidesk-server:latest \
  --owner-id "U-83920415.<deploy_secret>" \
  --console-url "https://console.example.com"
```

### 3. Standalone / Cluster Mode

```bash
cargo run --release -p omnidesk-server -- \
  --node-id sig-node-01 \
  --region ap-east \
  --key-dir ./data \
  --listen 0.0.0.0:36580

# Print the generated cluster Ed25519 public key (hex)
cargo run --release -p omnidesk-server -- --key-dir ./data --print-pubkey
```

### Relay Bandwidth per Session

A session relayed without a ticket is told how much it may use: an equal share of the node's relay bandwidth (set in the console) among the sessions using it, at most 24 Mbps. Clients keep file transfers and the screen within that. If the server's real uplink is faster, raise the limit (1-100):

```bash
omnidesk-server --relay-session-mbps 60   # or OMNIDESK_RELAY_SESSION_MBPS=60
```

If the real uplink is slower than 24 Mbps, set the node's relay bandwidth in the console to what it can carry. Nodes start at 200 Mbps there, whatever the server can do.

## License

[MIT](./LICENSE)
