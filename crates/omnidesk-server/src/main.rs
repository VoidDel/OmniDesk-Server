use clap::Parser;
use omnidesk_proto::{NodeLifecycle, NodeTelemetry, SignalNodeInfo};
use omnidesk_server::{
    DEFAULT_SIGNAL_PORT, DEFAULT_STUN_ALT_PORT, ServerClusterState,
    console_sync::{ConsoleEnrollmentConfig, spawn_console_sync_loop},
    endpoint::{DynamicEndpointSupervisor, load_persisted_port},
    load_or_generate_root_keypair,
    relay::{DEFAULT_SESSION_MBPS, MAX_SESSION_MBPS},
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-server",
    about = "OmniDesk single-port multiplexed signaling, STUN, E2EE blind relay, and signed NetMap server"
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

    /// Optional public IP or IP:Port override (when omitted, Console auto-detects public IP).
    #[arg(long, env = "OMNIDESK_PUBLIC_HOST")]
    public_host: Option<String>,

    /// Account-bound deployment credential (`CustomerUID.Secret`) for automatic Console enrollment.
    #[arg(long, env = "OMNIDESK_OWNER_ID")]
    owner_id: Option<String>,

    /// Management Console URL for `--owner-id` auto-provisioning and dynamic port/policy sync.
    #[arg(long, env = "OMNIDESK_CONSOLE_URL")]
    console_url: Option<String>,

    #[arg(long, env = "OMNIDESK_KEY_DIR", default_value = "./data")]
    key_dir: PathBuf,

    #[arg(long, env = "OMNIDESK_ADMIN_TOKEN")]
    admin_token: Option<String>,

    /// Explicit unified UDP listen address (Signaling + STUN + Blind Relay).
    /// When omitted with `--owner-id`, first boot selects a random port (`0.0.0.0:0`) and allows remote Console port rebinding.
    #[arg(long, env = "OMNIDESK_LISTEN")]
    listen: Option<SocketAddr>,

    /// Optional secondary UDP STUN port for multi-port RFC 5780 NAT classification clusters.
    #[arg(long, env = "OMNIDESK_STUN_ALT")]
    stun_alt: Option<SocketAddr>,

    /// Optional explicit TCP HTTP/WebSocket listen address (defaults to matching the unified UDP port).
    #[arg(long, env = "OMNIDESK_HTTP_WS")]
    http_ws: Option<SocketAddr>,

    /// Lock port in bridged container environments (prevents remote port hot-rebinding).
    #[arg(long, env = "OMNIDESK_FIXED_PORT", default_value_t = false)]
    fixed_port: bool,

    /// Most one relayed session is told to use without a ticket, in Mbps (1-100). Raise it only
    /// if the server's real uplink carries that much.
    #[arg(
        long,
        env = "OMNIDESK_RELAY_SESSION_MBPS",
        default_value_t = DEFAULT_SESSION_MBPS,
        value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_SESSION_MBPS))
    )]
    relay_session_mbps: u32,

    /// Print the cluster Ed25519 root public key (hex) and exit.
    #[arg(long)]
    print_pubkey: bool,

    /// Validate configuration flags and exit.
    #[arg(long)]
    check: bool,
}

fn parse_advertised_ip(public_host: Option<&str>) -> Option<IpAddr> {
    let raw = public_host?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(sock) = raw.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    raw.parse::<IpAddr>().ok()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    if cli.check {
        println!(
            "omnidesk-server configuration valid (listen={:?}, fixed_port={})",
            cli.listen, cli.fixed_port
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

    // Determine bind IP, initial port, and whether dynamic Console port rebind is allowed:
    // - If `--listen` or `--fixed-port` is set (e.g. Docker): use fixed port.
    // - Else if `--owner-id` is set: load saved port from `port_state.json`, or `0` (random OS port) on first boot!
    // - Else (standalone manual server): default to `0.0.0.0:36580`.
    let port_fixed = cli.fixed_port || cli.listen.is_some();
    let bind_ip = cli
        .listen
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip());
    let initial_udp_port = if let Some(explicit) = cli.listen {
        explicit.port()
    } else if cli.owner_id.is_some() {
        load_persisted_port(&cli.key_dir).unwrap_or(0)
    } else {
        DEFAULT_SIGNAL_PORT
    };
    let explicit_tcp_port = cli.http_ws.map(|a| a.port());
    let advertised_ip = parse_advertised_ip(cli.public_host.as_deref())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    let state = ServerClusterState::with_keypair(
        &effective_node_id,
        root_sk,
        root_vk,
        cli.admin_token,
        vec![],
    );
    state.relay.set_session_mbps(cli.relay_session_mbps);
    state.upsert_node(SignalNodeInfo {
        node_id: effective_node_id.clone(),
        region_id: cli.region.clone(),
        host_domain: cli.host_domain.clone(),
        ipv4_addrs: if advertised_ip.is_ipv4() {
            vec![SocketAddr::new(advertised_ip, initial_udp_port)]
        } else {
            vec![]
        },
        ipv6_addrs: if advertised_ip.is_ipv6() {
            vec![SocketAddr::new(advertised_ip, initial_udp_port)]
        } else {
            vec![]
        },
        stun_alt_port: cli.stun_alt.map(|a| a.port()).unwrap_or(
            if initial_udp_port == DEFAULT_SIGNAL_PORT {
                DEFAULT_STUN_ALT_PORT
            } else {
                initial_udp_port.saturating_add(1)
            },
        ),
        ws_port: explicit_tcp_port.unwrap_or(initial_udp_port),
        node_pubkey: state.root_vk.to_bytes(),
        status: NodeLifecycle::Online,
        weight: 100,
        telemetry: NodeTelemetry::default(),
    });

    let endpoint = DynamicEndpointSupervisor::new(bind_ip, port_fixed, Some(cli.key_dir.clone()));
    let (bound_udp_port, bound_stun_alt_port, bound_tcp_port) = endpoint
        .bind_or_rebind_with_stun_alt(
            &state,
            initial_udp_port,
            cli.stun_alt.map(|a| a.port()),
            explicit_tcp_port,
        )
        .await?;
    if !advertised_ip.is_unspecified() {
        state.set_public_relay_addr(SocketAddr::new(advertised_ip, bound_udp_port));
    }

    tracing::info!(
        node_id = %effective_node_id,
        region = %cli.region,
        pubkey = %pubkey_hex,
        unified_udp_port = bound_udp_port,
        stun_alt_port = bound_stun_alt_port,
        http_ws_port = bound_tcp_port,
        port_mode = if port_fixed { "fixed" } else { "dynamic" },
        owner_bound = cli.owner_id.is_some(),
        "OmniDesk single-port server online"
    );

    if let (Some(owner_id), Some(console_url)) = (cli.owner_id, cli.console_url)
        && !owner_id.trim().is_empty()
        && !console_url.trim().is_empty()
    {
        let hostname = std::env::var("HOSTNAME").unwrap_or_else(|_| effective_node_id.clone());
        spawn_console_sync_loop(
            Arc::clone(&state),
            Arc::clone(&endpoint),
            ConsoleEnrollmentConfig {
                owner_id,
                console_url,
                advertised_ip,
                hostname,
                alias: cli.alias,
                region_id: cli.region,
                host_domain: cli.host_domain,
            },
        );
    }

    // Periodic stale peer reaper (evicts peers silent longer than PEER_STALE_TTL_SECS).
    {
        let reaper_state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                interval.tick().await;
                let evicted = reaper_state.evict_stale_peers(ServerClusterState::now_unix());
                if evicted > 0 {
                    tracing::debug!(evicted, "Evicted stale peers from signaling table");
                }
            }
        });
    }

    // Wait cleanly for Ctrl-C / SIGINT shutdown signal.
    tokio::signal::ctrl_c().await?;
    endpoint.shutdown();
    Ok(())
}
