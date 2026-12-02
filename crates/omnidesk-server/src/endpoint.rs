//! Dynamic single-port UDP/TCP listener supervisor with first-boot random port persistence
//! and zero-downtime hot-rebinding triggered by Console `preferredPort` directives.

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::AbortHandle;

use crate::{ServerClusterState, build_http_router, run_udp_loop};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPortState {
    udp_port: u16,
}

pub fn load_persisted_port(key_dir: &Path) -> Option<u16> {
    let path = key_dir.join("port_state.json");
    let raw = fs::read_to_string(path).ok()?;
    let parsed: PersistedPortState = serde_json::from_str(&raw).ok()?;
    (parsed.udp_port > 0).then_some(parsed.udp_port)
}

pub fn save_persisted_port(key_dir: &Path, udp_port: u16) {
    let _ = fs::create_dir_all(key_dir);
    let path = key_dir.join("port_state.json");
    if let Ok(json) = serde_json::to_string_pretty(&PersistedPortState { udp_port }) {
        let _ = fs::write(path, format!("{json}\n"));
    }
}

pub struct DynamicEndpointSupervisor {
    bind_ip: IpAddr,
    port_fixed: bool,
    key_dir: Option<PathBuf>,
    active_udp_port: AtomicU16,
    active_tcp_port: AtomicU16,
    udp_abort: Mutex<Option<AbortHandle>>,
    tcp_abort: Mutex<Option<AbortHandle>>,
    last_error: RwLock<Option<String>>,
}

impl DynamicEndpointSupervisor {
    pub fn new(bind_ip: IpAddr, port_fixed: bool, key_dir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            bind_ip,
            port_fixed,
            key_dir,
            active_udp_port: AtomicU16::new(0),
            active_tcp_port: AtomicU16::new(0),
            udp_abort: Mutex::new(None),
            tcp_abort: Mutex::new(None),
            last_error: RwLock::new(None),
        })
    }

    pub fn is_fixed(&self) -> bool {
        self.port_fixed
    }

    pub fn active_udp_port(&self) -> u16 {
        self.active_udp_port.load(Ordering::SeqCst)
    }

    pub fn active_tcp_port(&self) -> u16 {
        self.active_tcp_port.load(Ordering::SeqCst)
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.read().clone()
    }

    /// Binds (or hot-rebinds) the unified UDP listener (Signaling + STUN + E2EE Blind Relay)
    /// and matching HTTP/WebSocket TCP listener. If `requested_udp_port == 0`, the OS assigns
    /// an available random ephemeral port. If binding fails on hot-rebind, the existing
    /// listener remains active with zero downtime.
    pub async fn bind_or_rebind(
        &self,
        state: &Arc<ServerClusterState>,
        requested_udp_port: u16,
        explicit_tcp_port: Option<u16>,
    ) -> Result<(u16, u16), String> {
        if requested_udp_port > 0 && self.active_udp_port() == requested_udp_port {
            *self.last_error.write() = None;
            return Ok((self.active_udp_port(), self.active_tcp_port()));
        }

        let udp_target = SocketAddr::new(self.bind_ip, requested_udp_port);
        let udp_sock = match UdpSocket::bind(udp_target).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                let msg = format!("unable to bind UDP {udp_target}: {e}");
                *self.last_error.write() = Some(msg.clone());
                return Err(msg);
            }
        };
        let actual_udp_port = udp_sock.local_addr().map_err(|e| e.to_string())?.port();

        let desired_tcp_port = explicit_tcp_port.unwrap_or(actual_udp_port);
        let tcp_listener =
            match TcpListener::bind(SocketAddr::new(self.bind_ip, desired_tcp_port)).await {
                Ok(l) => l,
                Err(_) if explicit_tcp_port.is_none() => {
                    TcpListener::bind(SocketAddr::new(self.bind_ip, 0))
                        .await
                        .map_err(|e| format!("unable to bind fallback TCP port: {e}"))?
                }
                Err(e) => {
                    let msg = format!(
                        "unable to bind TCP {}:{desired_tcp_port}: {e}",
                        self.bind_ip
                    );
                    *self.last_error.write() = Some(msg.clone());
                    return Err(msg);
                }
            };
        let actual_tcp_port = tcp_listener.local_addr().map_err(|e| e.to_string())?.port();

        // Spawn new UDP & HTTP tasks and atomically abort previous listeners!
        let s_udp = Arc::clone(state);
        let new_udp_task = tokio::spawn(async move {
            run_udp_loop(s_udp, udp_sock).await;
        });
        if let Some(prev) = self.udp_abort.lock().replace(new_udp_task.abort_handle()) {
            prev.abort();
        }

        let router = build_http_router(Arc::clone(state));
        let new_tcp_task = tokio::spawn(async move {
            let _ = axum::serve(tcp_listener, router).await;
        });
        if let Some(prev) = self.tcp_abort.lock().replace(new_tcp_task.abort_handle()) {
            prev.abort();
        }

        self.active_udp_port
            .store(actual_udp_port, Ordering::SeqCst);
        self.active_tcp_port
            .store(actual_tcp_port, Ordering::SeqCst);
        *self.last_error.write() = None;

        state.update_bound_ports(actual_udp_port, actual_tcp_port);
        if !self.port_fixed
            && let Some(ref dir) = self.key_dir
        {
            save_persisted_port(dir, actual_udp_port);
        }

        Ok((actual_udp_port, actual_tcp_port))
    }

    pub fn shutdown(&self) {
        if let Some(h) = self.udp_abort.lock().take() {
            h.abort();
        }
        if let Some(h) = self.tcp_abort.lock().take() {
            h.abort();
        }
    }
}
