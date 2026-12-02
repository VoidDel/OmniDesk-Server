# Multi-stage build for OmniDesk signaling, dual-port RFC 5780 STUN, and signed NetMap server.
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

EXPOSE 21115/udp 21116/udp 21117/udp 21118/tcp
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:21118/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/omnidesk-server", "--key-dir=/var/lib/omnidesk"]
