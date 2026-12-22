use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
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
    dirty_stats: Arc<AtomicBool>,
    stats_guard: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl WgEngine {
    pub async fn start(cfg: &PanelConfig, store: Arc<Store>, logs: Arc<LogBuffer>) -> Result<Self> {
        let mode = ServerTransportMode::parse(&cfg.server.transport)
            .unwrap_or(ServerTransportMode::Hybrid);

        let unix_now = crate::store::unix_now();
        let has_due_at_start = cfg.clients.iter().any(|c| {
            if !c.enabled {
                return false;
            }
            let (quota_exceeded, expired) = client_quota_or_expired(c, unix_now);
            quota_exceeded || expired
        });
        let effective_cfg = if has_due_at_start {
            let mut startup_disabled: Vec<(String, bool, bool)> = Vec::new();
            match store.write(|mutable| {
                for c in &mut mutable.clients {
                    if !c.enabled {
                        continue;
                    }
                    let (quota_exceeded, expired) = client_quota_or_expired(c, unix_now);
                    if quota_exceeded || expired {
                        c.enabled = false;
                        startup_disabled.push((c.name.clone(), quota_exceeded, expired));
                    }
                }
                Ok(())
            }) {
                Ok(()) => {
                    for (name, quota_exceeded, expired) in startup_disabled {
                        logs.log(format!(
                            "[QUOTA] пир {name} отключён при запуске: quota_exceeded={quota_exceeded} expired={expired}"
                        ));
                    }
                }
                Err(err) => {
                    logs.log(format!(
                        "[QUOTA] не удалось сохранить отключение просроченных пиров при запуске: {err}"
                    ));
                }
            }
            store.snapshot()
        } else {
            store.snapshot()
        };

        let server_priv = StaticSecret::from(decode_key_32(&effective_cfg.server.server_priv)?);
        let mut peers = Vec::new();
        for c in &effective_cfg.clients {
            if !c.enabled {
                continue;
            }
            let (quota_exceeded, expired) = client_quota_or_expired(c, unix_now);
            if quota_exceeded || expired {
                continue;
            }
            if let Ok(peer) = build_peer(c, effective_cfg.server.keepalive) {
                peers.push(peer);
            }
        }
        let active_peers = peers.len();

        let (factory, transport) = ServerObfsFactory::new(
            mode,
            &effective_cfg.server.secret,
            effective_cfg.server.port,
            effective_cfg.server.alt_port,
            logs.clone(),
        )?;

        let (tun_tx, tun_rx) = open_tun(
            "zg0",
            &effective_cfg.server.subnet,
            effective_cfg.server.mtu,
        )?;
        setup_kernel_network(
            "zg0",
            &effective_cfg.server.wan_iface,
            &effective_cfg.server.subnet,
            effective_cfg.server.port,
            effective_cfg.server.alt_port,
            &logs,
        )?;

        let device = match DeviceBuilder::new()
            .with_udp(factory)
            .with_private_key(server_priv)
            .with_peers(peers)
            .with_ip_pair(tun_tx, tun_rx)
            .build()
            .await
        {
            Ok(dev) => Arc::new(dev),
            Err(err) => {
                teardown_kernel_network();
                return Err(err).context("build gotatun server device");
            }
        };

        logs.log(format!(
            "[WG] Rust gotatun активен: zg0 {subnet}.1/24 порт={} alt_port={} пиров={active_peers}",
            effective_cfg.server.port,
            effective_cfg.server.alt_port,
            subnet = effective_cfg.server.subnet
        ));

        let live_stats = Arc::new(Mutex::new(HashMap::new()));
        let dirty_stats = Arc::new(AtomicBool::new(false));
        let stats_guard = Self::spawn_stats_ticker(
            device.clone(),
            store.clone(),
            logs.clone(),
            live_stats.clone(),
            dirty_stats.clone(),
        );
        Ok(Self {
            device,
            store,
            transport,
            logs,
            live_stats,
            dirty_stats,
            stats_guard: Mutex::new(Some(stats_guard)),
        })
    }

    fn spawn_stats_ticker(
        device: Arc<ServerDevice>,
        store: Arc<Store>,
        logs: Arc<LogBuffer>,
        live_stats: Arc<Mutex<HashMap<String, LivePeerStats>>>,
        dirty_stats: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut interval = interval(Duration::from_secs(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_sample = Instant::now();
            let mut last_disk_flush = Instant::now();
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
                    let (prev_rx, prev_tx) = prev_stats.entry(pub_b64.clone()).or_insert((0, 0));
                    let delta_rx = if rx_bytes >= *prev_rx {
                        rx_bytes - *prev_rx
                    } else {
                        rx_bytes
                    };
                    let delta_tx = if tx_bytes >= *prev_tx {
                        tx_bytes - *prev_tx
                    } else {
                        tx_bytes
                    };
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

                prev_stats.retain(|k, _| current_live.contains_key(k));

                {
                    let mut live = live_stats.lock().unwrap_or_else(|e| e.into_inner());
                    *live = current_live;
                }

                let snap = store.snapshot();
                let has_quota_or_expiry_due = snap.clients.iter().any(|c| {
                    if !c.enabled {
                        return false;
                    }
                    let (quota_exceeded, expired) = client_quota_or_expired(c, unix_time);
                    quota_exceeded || expired
                });

                let disabled = if any_traffic || has_quota_or_expiry_due {
                    match store.write_in_memory(|cfg| {
                        let mut disabled: Vec<(String, String, bool, bool)> = Vec::new();
                        for client in &mut cfg.clients {
                            if let Some((delta_rx, delta_tx)) = deltas.get(&client.pub_key) {
                                client.total_rx = client.total_rx.saturating_add(*delta_rx);
                                client.total_tx = client.total_tx.saturating_add(*delta_tx);
                            }

                            let (quota_exceeded, expired) =
                                client_quota_or_expired(client, unix_time);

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
                                dirty_stats.store(true, Ordering::Release);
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
                    || (dirty_stats.load(Ordering::Acquire)
                        && last_disk_flush.elapsed() >= Duration::from_secs(60))
                {
                    if let Err(err) = store.save() {
                        logs.log(format!("[WG] не удалось сохранить статистику: {err}"));
                    } else {
                        dirty_stats.store(false, Ordering::Release);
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
        let keepalive = self.store.snapshot().server.keepalive;
        let peer = build_peer(client, keepalive)?;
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

    pub async fn stop_shared(&self) {
        let guard = self
            .stats_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(stats_guard) = guard {
            stats_guard.abort();
            let _ = stats_guard.await;
        }
        if self.dirty_stats.swap(false, Ordering::AcqRel) {
            let _ = self.store.save();
        }
        teardown_kernel_network();
    }

    pub async fn stop(self) {
        let guard = self
            .stats_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(stats_guard) = guard {
            stats_guard.abort();
            let _ = stats_guard.await;
        }
        if self.dirty_stats.swap(false, Ordering::AcqRel) {
            let _ = self.store.save();
        }
        match Arc::try_unwrap(self.device) {
            Ok(device) => device.stop().await,
            Err(_) => self
                .logs
                .log("[WG] устройство остановлено без graceful shutdown"),
        }
        teardown_kernel_network();
    }
}

pub(crate) fn client_quota_or_expired(c: &Client, unix_time: i64) -> (bool, bool) {
    let used = c.total_rx.saturating_add(c.total_tx);
    let quota_exceeded =
        c.traffic_limit_gb > 0 && used >= c.traffic_limit_gb.saturating_mul(1_073_741_824);
    let expired = c.expires_at > 0 && unix_time > c.expires_at;
    (quota_exceeded, expired)
}

fn build_peer(c: &Client, keepalive: u16) -> Result<Peer> {
    let pub_key = PublicKey::from(decode_key_32(&c.pub_key)?);
    let cidr = format!("{}/32", c.ip.trim());
    let mut peer = Peer::new(pub_key).with_allowed_ip(cidr.parse().context("parse AllowedIPs")?);
    peer.keepalive = (keepalive > 0).then_some(keepalive);
    Ok(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_and_expiry_detection_handles_idle_limits() {
        let c = Client {
            id: "1".into(),
            name: "test".into(),
            ip: "10.66.66.2".into(),
            priv_key: String::new(),
            pub_key: String::new(),
            enabled: true,
            created_at: "0".into(),
            transport: String::new(),
            total_rx: 2 * 1_073_741_824,
            total_tx: 0,
            traffic_limit_gb: 2,
            expires_at: 1000,
            note: String::new(),
        };
        assert_eq!(client_quota_or_expired(&c, 500), (true, false));
        assert_eq!(client_quota_or_expired(&c, 1500), (true, true));
    }
}
