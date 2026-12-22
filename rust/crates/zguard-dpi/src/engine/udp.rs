use std::time::{Duration, Instant};

use anyhow::Result;
use windivert_sys::address::WINDIVERT_ADDRESS;
use zguard_core::ai::{DpiFailureReason, DpiTelemetryEvent};

use super::autolearn::UdpFlowState;
use super::divert::{send_injected, send_original};
use super::packet::{
    build_udp_packet, corrupt_udp_checksum, domain_matches_pattern, FlowKey, Ipv4View,
};
use super::WorkerCtx;
use crate::assets;
use crate::strategy::{UdpFakeBlob, UdpFakeKind};

fn is_quic_initial(p: &[u8]) -> bool {
    p.len() >= 1200 && (p[0] & 0x80) != 0 && p[1..5] != [0, 0, 0, 0]
}

fn is_discord_or_stun(p: &[u8]) -> bool {
    let is_disc = p.len() == 74 && p[0] == 0x00 && p[1] == 0x01 && p[2] == 0x00 && p[3] == 0x46;
    let is_stun = p.len() >= 20
        && p.len() <= 256
        && p[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && (p[0] & 0xc0) == 0;
    is_disc || is_stun
}

pub(super) fn handle_udp(
    ctx: &mut WorkerCtx,
    data: &[u8],
    address: &WINDIVERT_ADDRESS,
    ip: &Ipv4View,
) -> Result<()> {
    if !address.outbound() || data.len() < ip.header_len + 8 {
        return send_original(&ctx.divert, data, address);
    }

    let udp_payload = &data[ip.header_len + 8..];
    let dom_opt = ctx.ip_cache.as_ref().and_then(|c| c.lookup(ip.dst_ip));
    let snap = ctx.list_store.snapshot();
    let mut matched_rule = None;
    for rule in &ctx.strategy.udp_rules {
        if !rule
            .port_ranges
            .iter()
            .any(|&(a, b)| ip.dst_port >= a && ip.dst_port <= b)
        {
            continue;
        }
        if let Some(ref dom) = dom_opt {
            if rule.exclude_direct && snap.direct.matches(dom) {
                continue;
            }
            if rule.exclude_vpn && snap.vpn.matches(dom) {
                continue;
            }
            if !rule.exclude_domains.is_empty() {
                let dom_lower = dom.to_ascii_lowercase();
                if rule
                    .exclude_domains
                    .iter()
                    .any(|d| domain_matches_pattern(&dom_lower, d))
                {
                    continue;
                }
            }
        }
        if !rule.include_domains.is_empty() {
            let Some(ref dom) = dom_opt else {
                continue;
            };
            let dom_lower = dom.to_ascii_lowercase();
            if !rule
                .include_domains
                .iter()
                .any(|d| domain_matches_pattern(&dom_lower, d))
            {
                continue;
            }
        }
        if rule.match_direct || rule.match_auto {
            let Some(ref dom) = dom_opt else {
                continue;
            };
            if snap.vpn.matches(dom) {
                continue;
            }
            let matched_list = (rule.match_direct && snap.direct.matches(dom))
                || (rule.match_auto && snap.auto.matches(dom));
            if !matched_list {
                continue;
            }
        }
        matched_rule = Some(rule);
        break;
    }
    let Some(rule) = matched_rule else {
        return send_original(&ctx.divert, data, address);
    };

    let should_inject = match rule.payload_kind {
        UdpFakeKind::QuicInitial => {
            if !is_quic_initial(udp_payload) {
                false
            } else if let Some(ref dom) = dom_opt {
                !snap.vpn.matches(dom) && (rule.match_auto || !snap.auto.matches(dom))
            } else {
                true
            }
        }
        UdpFakeKind::DiscordStun => {
            dom_opt.as_deref().is_none_or(|d| !snap.vpn.matches(d))
                && is_discord_or_stun(udp_payload)
        }
    };
    if !should_inject {
        return send_original(&ctx.divert, data, address);
    }

    if let Some(limit) = rule.out_limit {
        let key = FlowKey {
            local_port: ip.src_port,
            remote_ip: ip.dst_ip,
            remote_port: ip.dst_port,
        };
        if ctx.udp_flows.len() > 2048 {
            ctx.udp_flows
                .retain(|_, f| f.last_seen.elapsed() < Duration::from_secs(60));
            while ctx.udp_flows.len() > 4096 {
                let Some(oldest) = ctx
                    .udp_flows
                    .iter()
                    .min_by_key(|(_, f)| f.last_seen)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                ctx.udp_flows.remove(&oldest);
            }
        }
        let now = Instant::now();
        let flow = ctx.udp_flows.entry(key).or_insert(UdpFlowState {
            out_packets: 0,
            last_inject: None,
            last_seen: now,
        });
        if flow
            .last_inject
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(15))
        {
            flow.out_packets = 0;
        }
        flow.out_packets = flow.out_packets.saturating_add(1);
        flow.last_seen = now;
        if flow.out_packets > u32::from(limit) {
            if flow.out_packets == u32::from(limit).saturating_add(1) {
                if let Some(log) = &ctx.telemetry {
                    let domain = ctx
                        .ip_cache
                        .as_ref()
                        .and_then(|c| c.lookup(ip.dst_ip))
                        .unwrap_or_else(|| "unknown-quic".to_string());
                    let raw = format!("QUIC retries > {limit} (udp :{})", ip.dst_port);
                    log.record(DpiTelemetryEvent::new(
                        domain,
                        "quic",
                        ctx.strategy_label.clone(),
                        DpiFailureReason::QuicDisconnect,
                        raw,
                    ));
                }
            }
            return send_original(&ctx.divert, data, address);
        }
        flow.last_inject = Some(now);
    }

    let fake_payload = rule.custom_fake_blob.as_deref().unwrap_or({
        match rule.fake_blob {
            UdpFakeBlob::QuicInitial => assets::QUIC_INITIAL,
            UdpFakeBlob::DiscordDiscovery => assets::DISCORD_DISCOVERY,
            UdpFakeBlob::Stun => assets::STUN,
        }
    });
    for _ in 0..rule.repeats.max(1) {
        if let Some(mut fake) = build_udp_packet(data, ip, fake_payload) {
            if rule.badsum {
                corrupt_udp_checksum(&mut fake, ip.header_len);
            }
            send_injected(&ctx.divert, address, fake)?;
        }
    }
    send_original(&ctx.divert, data, address)
}
