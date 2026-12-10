use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::x25519::{PublicKey, StaticSecret};
use serde::Serialize;
use zguard_core::LogBuffer;

use crate::store::{decode_key_32, Client, PanelConfig, ServerTransportMode};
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
    pub online: bool,
}

pub struct WgEngine {
    device: ServerDevice,
    transport: TransportControl,
    logs: Arc<LogBuffer>,
}

impl WgEngine {
    pub async fn start(cfg: &PanelConfig, logs: Arc<LogBuffer>) -> Result<Self> {
        let mode = ServerTransportMode::parse(&cfg.server.transport)
            .unwrap_or(ServerTransportMode::Hybrid);

        let (tun_tx, tun_rx) = open_tun("zg0", &cfg.server.subnet, cfg.server.mtu)?;
        setup_kernel_network("zg0", &cfg.server.wan_iface, &cfg.server.subnet, &logs)?;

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

        let (factory, transport) =
            ServerObfsFactory::new(mode, &cfg.server.secret, cfg.server.port, logs.clone())?;

        let device = DeviceBuilder::new()
            .with_udp(factory)
            .with_private_key(server_priv)
            .with_peers(peers)
            .with_ip_pair(tun_tx, tun_rx)
            .build()
            .await
            .context("build gotatun server device")?;

        logs.log(format!(
            "[WG] Rust gotatun активен: zg0 {subnet}.1/24 порт={} пиров={}",
            cfg.server.port,
            cfg.clients.iter().filter(|c| c.enabled).count(),
            subnet = cfg.server.subnet
        ));

        Ok(Self {
            device,
            transport,
            logs,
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

    pub async fn get_stats(&self) -> HashMap<String, PeerStatView> {
        let now = crate::store::unix_now();
        let peers = self.device.peers().await;
        let mut out = HashMap::with_capacity(peers.len());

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
            out.insert(
                pub_b64,
                PeerStatView {
                    endpoint: real_ep,
                    transport_active: tr_active,
                    handshake: hs_unix,
                    rx_bytes: p.stats.rx_bytes as u64,
                    tx_bytes: p.stats.tx_bytes as u64,
                    online,
                },
            );
        }
        out
    }

    pub async fn stop(self) {
        self.device.stop().await;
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
