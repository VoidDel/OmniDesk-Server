use clap::Parser;
use omnidesk_proto::{NodeLifecycle, NodeTelemetry, SignalNodeInfo};
use omnidesk_server::{
    DEFAULT_HTTP_WS_PORT, DEFAULT_RELAY_PORT, DEFAULT_SIGNAL_PORT, DEFAULT_STUN_ALT_PORT,
    ServerClusterState, build_http_router,
    console_sync::{ConsoleEnrollmentConfig, spawn_console_sync_loop},
    load_or_generate_root_keypair,
    relay::run_blind_relay_loop,
    run_udp_loop,
};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-server",
    about = "OmniDesk multi-node signaling, dual-port RFC 5780 STUN, dedicated E2EE blind relay, and signed NetMap server"
)]
struct Cli {
    #[arg(long, env = "OMNIDESK_NODE_ID", default_value = "sig-node-01")]
    node_id: String,

    #[arg(long, env = "OMNIDESK_ALIAS")]
    alias: Option<String>,

    #[arg(long, env = "OMNIDESK_REGION", default_value = "default")]
    region: String,

    #[arg(long, env = "OMNIDESK_HOST_DOMAIN", default_value = "localhost")]
    host_domain: String,

    /// Optional public IP or IP:Port advertised to peers and Console (e.g. 203.0.113.10 or 203.0.113.10:21116).
    #[arg(long, env = "OMNIDESK_PUBLIC_HOST")]
    public_host: Option<String>,

    /// Account-bound deployment credential (`CustomerUID.Secret`) for automatic Console enrollment.
    #[arg(long, env = "OMNIDESK_OWNER_ID")]
    owner_id: Option<String>,

    /// Management Console URL for `--owner-id` auto-provisioning and remote configuration sync.
    #[arg(long, env = "OMNIDESK_CONSOLE_URL")]
    console_url: Option<String>,

    #[arg(long, env = "OMNIDESK_KEY_DIR", default_value = "./data")]
    key_dir: PathBuf,

    #[arg(long, env = "OMNIDESK_ADMIN_TOKEN")]
    admin_token: Option<String>,

    #[arg(
        long,
        env = "OMNIDESK_LISTEN",
        default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_SIGNAL_PORT))
    )]
    listen: SocketAddr,

    #[arg(
        long,
        env = "OMNIDESK_STUN_ALT",
        default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_STUN_ALT_PORT))
    )]
    stun_alt: SocketAddr,

    #[arg(
        long,
        env = "OMNIDESK_RELAY_LISTEN",
        default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_RELAY_PORT))
    )]
    relay_listen: SocketAddr,

    #[arg(
        long,
        env = "OMNIDESK_HTTP_WS",
        default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_HTTP_WS_PORT))
    )]
    http_ws: SocketAddr,

    /// Print the cluster Ed25519 root public key (hex) and exit.
    #[arg(long)]
    print_pubkey: bool,

    /// Validate configuration flags and exit.
    #[arg(long)]
    check: bool,
}

fn resolve_public_addr(public_host: Option<&str>, listen: SocketAddr) -> SocketAddr {
    let Some(raw) = public_host.map(str::trim).filter(|s| !s.is_empty()) else {
        return listen;
    };
    if let Ok(sock) = raw.parse::<SocketAddr>() {
        return sock;
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return SocketAddr::new(ip, listen.port());
    }
    listen
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    if cli.check {
        println!(
            "omnidesk-server configuration valid (udp={}, stun_alt={}, relay={}, http_ws={})",
            cli.listen, cli.stun_alt, cli.relay_listen, cli.http_ws
        );
        return Ok(());
    }

    let (root_sk, root_vk) = load_or_generate_root_keypair(&cli.key_dir)?;
    let pubkey_hex = hex::encode(root_vk.to_bytes());
    if cli.print_pubkey {
        println!("{pubkey_hex}");
        return Ok(());
    }

    let effective_node_id = if cli.owner_id.is_some() && cli.node_id == "sig-node-01" {
        format!("priv-{}", &pubkey_hex[..10])
    } else {
        cli.node_id.clone()
    };

    let public_signal_addr = resolve_public_addr(cli.public_host.as_deref(), cli.listen);
    let public_relay_addr = SocketAddr::new(public_signal_addr.ip(), cli.relay_listen.port());

    let state = ServerClusterState::with_keypair(
        &effective_node_id,
        root_sk,
        root_vk,
        cli.admin_token,
        vec![],
    );
    state.set_public_relay_addr(public_relay_addr);
    state.upsert_node(SignalNodeInfo {
        node_id: effective_node_id.clone(),
        region_id: cli.region.clone(),
        host_domain: cli.host_domain.clone(),
        ipv4_addrs: if public_signal_addr.is_ipv4() {
            vec![public_signal_addr]
        } else {
            vec![]
        },
        ipv6_addrs: if public_signal_addr.is_ipv6() {
            vec![public_signal_addr]
        } else {
            vec![]
        },
        stun_alt_port: cli.stun_alt.port(),
        ws_port: cli.http_ws.port(),
        node_pubkey: state.root_vk.to_bytes(),
        status: NodeLifecycle::Online,
        weight: 100,
        telemetry: NodeTelemetry::default(),
    });

    let primary_udp = Arc::new(UdpSocket::bind(cli.listen).await?);
    let alt_udp = Arc::new(UdpSocket::bind(cli.stun_alt).await?);
    let relay_udp = Arc::new(UdpSocket::bind(cli.relay_listen).await?);
    let tcp_listener = TcpListener::bind(cli.http_ws).await?;

    tracing::info!(
        node_id = %effective_node_id,
        region = %cli.region,
        pubkey = %pubkey_hex,
        udp_primary = %cli.listen,
        udp_stun_alt = %cli.stun_alt,
        udp_blind_relay = %cli.relay_listen,
        http_ws = %cli.http_ws,
        owner_bound = cli.owner_id.is_some(),
        "OmniDesk server online"
    );

    if let (Some(owner_id), Some(console_url)) = (cli.owner_id, cli.console_url)
        && !owner_id.trim().is_empty()
        && !console_url.trim().is_empty()
    {
        let hostname = std::env::var("HOSTNAME").unwrap_or_else(|_| effective_node_id.clone());
        spawn_console_sync_loop(
            Arc::clone(&state),
            ConsoleEnrollmentConfig {
                owner_id,
                console_url,
                public_addr: public_signal_addr,
                hostname,
                alias: cli.alias,
                region_id: cli.region,
                host_domain: cli.host_domain,
                stun_alt_port: cli.stun_alt.port(),
                relay_port: cli.relay_listen.port(),
                ws_port: cli.http_ws.port(),
            },
        );
    }

    let s1 = Arc::clone(&state);
    tokio::spawn(async move {
        run_udp_loop(s1, primary_udp).await;
    });
    let s2 = Arc::clone(&state);
    tokio::spawn(async move {
        run_udp_loop(s2, alt_udp).await;
    });
    let relay_engine = Arc::clone(&state.relay);
    tokio::spawn(async move {
        run_blind_relay_loop(relay_engine, relay_udp).await;
    });

    axum::serve(tcp_listener, build_http_router(state)).await?;
    Ok(())
}
