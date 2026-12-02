use clap::Parser;
use omnidesk_proto::{NodeLifecycle, NodeTelemetry, SignalNodeInfo};
use omnidesk_server::{
    DEFAULT_HTTP_WS_PORT, DEFAULT_SIGNAL_PORT, DEFAULT_STUN_ALT_PORT, ServerClusterState,
    build_http_router, load_or_generate_root_keypair, run_udp_loop,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-server",
    about = "OmniDesk multi-node signaling, dual-port RFC 5780 STUN, and signed NetMap coordinator"
)]
struct Cli {
    #[arg(long, env = "OMNIDESK_NODE_ID", default_value = "sig-node-01")]
    node_id: String,

    #[arg(long, env = "OMNIDESK_REGION", default_value = "default")]
    region: String,

    #[arg(long, env = "OMNIDESK_HOST_DOMAIN", default_value = "localhost")]
    host_domain: String,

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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    if cli.check {
        println!(
            "omnidesk-server configuration valid (udp={}, stun_alt={}, http_ws={})",
            cli.listen, cli.stun_alt, cli.http_ws
        );
        return Ok(());
    }

    let (root_sk, root_vk) = load_or_generate_root_keypair(&cli.key_dir)?;
    let pubkey_hex = hex::encode(root_vk.to_bytes());
    if cli.print_pubkey {
        println!("{pubkey_hex}");
        return Ok(());
    }

    let state =
        ServerClusterState::with_keypair(&cli.node_id, root_sk, root_vk, cli.admin_token, vec![]);
    state.upsert_node(SignalNodeInfo {
        node_id: cli.node_id.clone(),
        region_id: cli.region.clone(),
        host_domain: cli.host_domain.clone(),
        ipv4_addrs: vec![cli.listen],
        ipv6_addrs: vec![],
        stun_alt_port: cli.stun_alt.port(),
        ws_port: cli.http_ws.port(),
        node_pubkey: state.root_vk.to_bytes(),
        status: NodeLifecycle::Online,
        weight: 100,
        telemetry: NodeTelemetry::default(),
    });

    let primary_udp = Arc::new(UdpSocket::bind(cli.listen).await?);
    let alt_udp = Arc::new(UdpSocket::bind(cli.stun_alt).await?);
    let tcp_listener = TcpListener::bind(cli.http_ws).await?;

    tracing::info!(
        node_id = %cli.node_id,
        region = %cli.region,
        pubkey = %pubkey_hex,
        udp_primary = %cli.listen,
        udp_stun_alt = %cli.stun_alt,
        http_ws = %cli.http_ws,
        "OmniDesk server online"
    );

    let s1 = Arc::clone(&state);
    tokio::spawn(async move {
        run_udp_loop(s1, primary_udp).await;
    });
    let s2 = Arc::clone(&state);
    tokio::spawn(async move {
        run_udp_loop(s2, alt_udp).await;
    });

    axum::serve(tcp_listener, build_http_router(state)).await?;
    Ok(())
}
