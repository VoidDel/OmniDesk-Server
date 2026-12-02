# Multi-stage build for OmniDesk single-port multiplexed server (Signaling + STUN + E2EE Blind Relay + WS).
FROM rust:1.85-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p omnidesk-server

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/omnidesk-server /usr/local/bin/omnidesk-server
VOLUME ["/var/lib/omnidesk"]

ENV OMNIDESK_LISTEN=0.0.0.0:36580 \
    OMNIDESK_HTTP_WS=0.0.0.0:36580 \
    OMNIDESK_FIXED_PORT=true

EXPOSE 36580/udp 36580/tcp
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:36580/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/omnidesk-server", "--key-dir=/var/lib/omnidesk"]
