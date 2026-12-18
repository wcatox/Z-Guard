use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::x25519::{PublicKey, StaticSecret};
use serde::Serialize;
use tokio::time::interval;
use zguard_core::LogBuffer;

use crate::store::{decode_key_32, Client, PanelConfig, ServerTransportMode, Store};
use crate::transport::{ServerObfsFactory, TransportControl};
use crate::tun_linux::{
    open_tun, setup_kernel_network, teardown_kernel_network, LinuxTunRx, LinuxTunTx,
};

type ServerDevice = Device<(ServerObfsFactory, LinuxTunTx, LinuxTunRx)>;

#[derive(Debug, Clone, Default, Serialize)]
pub struct PeerStatView {
    pub endpoint: String,
    pub transport_active: String,
    pub handshake: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub online: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct LivePeerStats {
    rx_bps: u64,
    tx_bps: u64,
}

pub struct WgEngine {
    device: Arc<ServerDevice>,
    store: Arc<Store>,
    transport: TransportControl,
    logs: Arc<LogBuffer>,
    live_stats: Arc<Mutex<HashMap<String, LivePeerStats>>>,
    _stats_guard: Option<tokio::task::JoinHandle<()>>,
}

impl WgEngine {
    pub async fn start(cfg: &PanelConfig, store: Arc<Store>, logs: Arc<LogBuffer>) -> Result<Self> {
        let mode = ServerTransportMode::parse(&cfg.server.transport)
            .unwrap_or(ServerTransportMode::Hybrid);

        let (tun_tx, tun_rx) = open_tun("zg0", &cfg.server.subnet, cfg.server.mtu)?;
        setup_kernel_network(
            "zg0",
            &cfg.server.wan_iface,
            &cfg.server.subnet,
            cfg.server.port,
            cfg.server.alt_port,
            &logs,
        )?;

        let server_priv = StaticSecret::from(decode_key_32(&cfg.server.server_priv)?);
        let mut peers = Vec::new();
        for c in &cfg.clients {
            if !c.enabled {
                continue;
            }
            if let Ok(peer) = build_peer(c) {
                peers.push(peer);
            }
        }

        let (factory, transport) = ServerObfsFactory::new(
            mode,
            &cfg.server.secret,
            cfg.server.port,
            cfg.server.alt_port,
            logs.clone(),
        )?;

        let device = Arc::new(
            DeviceBuilder::new()
                .with_udp(factory)
                .with_private_key(server_priv)
                .with_peers(peers)
                .with_ip_pair(tun_tx, tun_rx)
                .build()
                .await
                .context("build gotatun server device")?,
        );

        logs.log(format!(
            "[WG] Rust gotatun активен: zg0 {subnet}.1/24 порт={} alt_port={} пиров={}",
            cfg.server.port,
            cfg.server.alt_port,
            cfg.clients.iter().filter(|c| c.enabled).count(),
            subnet = cfg.server.subnet
        ));

        let live_stats = Arc::new(Mutex::new(HashMap::new()));
        let stats_guard = Self::spawn_stats_ticker(
            device.clone(),
            store.clone(),
            logs.clone(),
            live_stats.clone(),
        );
        Ok(Self {
            device,
            store,
            transport,
            logs,
            live_stats,
            _stats_guard: Some(stats_guard),
        })
    }

    fn spawn_stats_ticker(
        device: Arc<ServerDevice>,
        store: Arc<Store>,
        logs: Arc<LogBuffer>,
        live_stats: Arc<Mutex<HashMap<String, LivePeerStats>>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut interval = interval(Duration::from_secs(2));
            let mut last_sample = Instant::now();
            let mut last_disk_flush = Instant::now();
            let mut dirty_stats = false;
            let mut prev_stats: HashMap<String, (u64, u64)> = HashMap::new();

            loop {
                interval.tick().await;
                let sample_time = Instant::now();
                let elapsed_secs = sample_time.duration_since(last_sample).as_secs().max(1);
                last_sample = sample_time;
                let unix_time = crate::store::unix_now();
                let peers = device.peers().await;
                let mut deltas = HashMap::new();
                let mut current_live = HashMap::new();
                let mut any_traffic = false;

                for peer in peers {
                    let pub_b64 = STANDARD.encode(peer.peer.public_key.as_bytes());
                    let rx_bytes = peer.stats.rx_bytes as u64;
                    let tx_bytes = peer.stats.tx_bytes as u64;
                    let (prev_rx, prev_tx) = prev_stats
                        .entry(pub_b64.clone())
                        .or_insert((rx_bytes, tx_bytes));
                    let delta_rx = rx_bytes.saturating_sub(*prev_rx);
                    let delta_tx = tx_bytes.saturating_sub(*prev_tx);
                    *prev_rx = rx_bytes;
                    *prev_tx = tx_bytes;

                    if delta_rx > 0 || delta_tx > 0 {
                        any_traffic = true;
                    }
                    deltas.insert(pub_b64.clone(), (delta_rx, delta_tx));
                    current_live.insert(
                        pub_b64,
                        LivePeerStats {
                            rx_bps: delta_rx.saturating_mul(8) / elapsed_secs,
                            tx_bps: delta_tx.saturating_mul(8) / elapsed_secs,
                        },
                    );
                }

                {
                    let mut live = live_stats.lock().unwrap_or_else(|e| e.into_inner());
                    *live = current_live;
                }

                let snap = store.snapshot();
                let has_expiry_due = snap
                    .clients
                    .iter()
                    .any(|c| c.enabled && c.expires_at > 0 && unix_time > c.expires_at);

                let disabled = if any_traffic || has_expiry_due {
                    match store.write_in_memory(|cfg| {
                        let mut disabled: Vec<(String, String, bool, bool)> = Vec::new();
                        for client in &mut cfg.clients {
                            if let Some((delta_rx, delta_tx)) = deltas.get(&client.pub_key) {
                                client.total_rx = client.total_rx.saturating_add(*delta_rx);
                                client.total_tx = client.total_tx.saturating_add(*delta_tx);
                            }

                            let used = client.total_rx.saturating_add(client.total_tx);
                            let quota_exceeded = client.traffic_limit_gb > 0
                                && used >= client.traffic_limit_gb.saturating_mul(1_073_741_824);
                            let expired = client.expires_at > 0 && unix_time > client.expires_at;

                            if client.enabled && (quota_exceeded || expired) {
                                client.enabled = false;
                                disabled.push((
                                    client.pub_key.clone(),
                                    client.name.clone(),
                                    quota_exceeded,
                                    expired,
                                ));
                            }
                        }
                        Ok(disabled)
                    }) {
                        Ok(disabled) => {
                            if any_traffic {
                                dirty_stats = true;
                            }
                            disabled
                        }
                        Err(err) => {
                            logs.log(format!("[WG] не удалось обновить статистику: {err}"));
                            Vec::new()
                        }
                    }
                } else {
                    Vec::new()
                };

                if !disabled.is_empty()
                    || (dirty_stats && last_disk_flush.elapsed() >= Duration::from_secs(60))
                {
                    if let Err(err) = store.save() {
                        logs.log(format!("[WG] не удалось сохранить статистику: {err}"));
                    } else {
                        dirty_stats = false;
                        last_disk_flush = Instant::now();
                    }
                }

                for (pub_key, name, quota_exceeded, expired) in disabled {
                    logs.log(format!(
                        "[QUOTA] пир {name} отключён: quota_exceeded={quota_exceeded} expired={expired}"
                    ));
                    let raw_key = match decode_key_32(&pub_key) {
                        Ok(key) => key,
                        Err(err) => {
                            logs.log(format!("[WG] некорректный ключ пира {name}: {err}"));
                            continue;
                        }
                    };
                    let key = PublicKey::from(raw_key);
                    if let Err(err) = device.remove_peer(&key).await {
                        logs.log(format!("[WG] не удалось отключить пир {name}: {err}"));
                    }
                }
            }
        })
    }

    pub async fn add_peer(&self, client: &Client) -> Result<()> {
        let peer = build_peer(client)?;
        self.device
            .add_peer(peer)
            .await
            .map_err(|e| anyhow::anyhow!("add_peer: {e}"))?;
        self.logs
            .log(format!("[WG] +пир {} ({}/32)", client.name, client.ip));
        Ok(())
    }

    pub async fn remove_peer(&self, pub_key_b64: &str) -> Result<()> {
        let key = PublicKey::from(decode_key_32(pub_key_b64)?);
        let _ = self
            .device
            .remove_peer(&key)
            .await
            .map_err(|e| anyhow::anyhow!("remove_peer: {e}"))?;
        self.logs.log("[WG] -пир удалён/приостановлен");
        Ok(())
    }

    pub fn set_transport_mode(&self, mode: ServerTransportMode) {
        self.transport.set_mode(mode);
        self.logs
            .log(format!("[TRANSPORT] переключён на {}", mode.as_str()));
    }

    pub fn bound_status(&self) -> (bool, bool, bool) {
        self.transport.bound_status()
    }

    pub async fn get_stats(&self) -> HashMap<String, PeerStatView> {
        let now = crate::store::unix_now();
        let peers = self.device.peers().await;
        let mut out = HashMap::with_capacity(peers.len());
        let live = self.live_stats.lock().unwrap_or_else(|e| e.into_inner());

        for p in peers {
            let pub_b64 = STANDARD.encode(p.peer.public_key.as_bytes());
            let (real_ep, tr_active) = match p
                .peer
                .endpoint
                .and_then(|vaddr| self.transport.describe_endpoint(vaddr))
            {
                Some(view) => (view.real_endpoint, view.transport.to_string()),
                None => (
                    p.peer.endpoint.map(|e| e.to_string()).unwrap_or_default(),
                    String::new(),
                ),
            };
            let (hs_unix, online) = match p.stats.last_handshake {
                Some(d) => {
                    let secs = d.as_secs() as i64;
                    (now.saturating_sub(secs), secs < 180)
                }
                None => (0, false),
            };
            let rates = live.get(&pub_b64).copied().unwrap_or_default();
            out.insert(
                pub_b64,
                PeerStatView {
                    endpoint: real_ep,
                    transport_active: tr_active,
                    handshake: hs_unix,
                    rx_bytes: p.stats.rx_bytes as u64,
                    tx_bytes: p.stats.tx_bytes as u64,
                    rx_bps: rates.rx_bps,
                    tx_bps: rates.tx_bps,
                    online,
                },
            );
        }
        out
    }

    pub async fn stop(self) {
        let WgEngine {
            device,
            store,
            logs,
            _stats_guard: stats_guard,
            ..
        } = self;
        if let Some(stats_guard) = stats_guard {
            stats_guard.abort();
            let _ = stats_guard.await;
        }
        let _ = store.save();
        match Arc::try_unwrap(device) {
            Ok(device) => device.stop().await,
            Err(_) => logs.log("[WG] устройство остановлено без graceful shutdown"),
        }
        teardown_kernel_network();
    }
}

fn build_peer(c: &Client) -> Result<Peer> {
    let pub_key = PublicKey::from(decode_key_32(&c.pub_key)?);
    let cidr = format!("{}/32", c.ip.trim());
    let mut peer = Peer::new(pub_key).with_allowed_ip(cidr.parse().context("parse AllowedIPs")?);
    peer.keepalive = Some(25);
    Ok(peer)
}
