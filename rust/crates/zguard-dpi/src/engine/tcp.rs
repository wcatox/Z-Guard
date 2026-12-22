use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::Result;
use windivert_sys::address::WINDIVERT_ADDRESS;

use super::autolearn::HelloFrag;
use super::divert::{send_injected, send_original};
use super::packet::{
    build_tcp_packet, domain_matches_pattern, parse_tcp, split_segments, split_segments_at,
    FlowKey, Ipv4View, TcpFooling,
};
use super::WorkerCtx;
use crate::assets;
use crate::strategy::TcpRule;
use crate::tls::ClientHello;

pub(super) fn collect_tcp_port_ranges(rules: &[TcpRule]) -> Vec<(u16, u16)> {
    let mut ranges = Vec::new();
    for rule in rules {
        if rule.port_ranges.is_empty() {
            if !ranges.contains(&(443, 443)) {
                ranges.push((443, 443));
            }
        } else {
            for &r in &rule.port_ranges {
                if !ranges.contains(&r) {
                    ranges.push(r);
                }
            }
        }
    }
    if ranges.is_empty() {
        ranges.push((443, 443));
    }
    ranges
}

fn is_tracked_tcp_port(rules: &[TcpRule], port: u16) -> bool {
    collect_tcp_port_ranges(rules)
        .into_iter()
        .any(|(a, b)| port >= a && port <= b)
}

pub(super) fn handle_tcp(
    ctx: &mut WorkerCtx,
    data: &[u8],
    address: &WINDIVERT_ADDRESS,
    ip: &Ipv4View,
) -> Result<()> {
    let Some(tcp) = parse_tcp(data, ip.header_len) else {
        return send_original(&ctx.divert, data, address);
    };
    if !address.outbound()
        && is_tracked_tcp_port(&ctx.strategy.tcp_rules, ip.src_port)
        && tcp.is_rst()
    {
        let key = FlowKey {
            local_port: ip.dst_port,
            remote_ip: ip.src_ip,
            remote_port: ip.src_port,
        };
        ctx.auto.on_inbound_rst(key);
        ctx.hello_frags.remove(&key);
        return send_original(&ctx.divert, data, address);
    }
    if !address.outbound() || !is_tracked_tcp_port(&ctx.strategy.tcp_rules, ip.dst_port) {
        return send_original(&ctx.divert, data, address);
    }

    let key = FlowKey {
        local_port: ip.src_port,
        remote_ip: ip.dst_ip,
        remote_port: ip.dst_port,
    };
    if tcp.payload.is_empty() {
        if tcp.is_syn_only() {
            ctx.auto.on_syn(key, tcp.seq);
        } else if tcp.is_fin_or_rst() {
            ctx.auto.on_close(key);
            ctx.hello_frags.remove(&key);
        }
        return send_original(&ctx.divert, data, address);
    }

    let Some(hello) = ClientHello::parse(tcp.payload) else {
        if let Some((full, prev_len, base_seq)) =
            try_reassemble_hello(&mut ctx.hello_frags, key, tcp.seq, tcp.payload)
        {
            ctx.auto.on_client_hello(key, &full.sni, base_seq);
            let Some(ref rule) = log_sni_once(ctx, ip.dst_port, &full.sni, true) else {
                return send_original(&ctx.divert, data, address);
            };
            if rule.use_fake {
                let fake_seq = tcp.seq.wrapping_add_signed(rule.fake_seq_offset);
                let fake_payload = rule
                    .custom_fake_blob
                    .as_deref()
                    .unwrap_or(assets::TLS_CLIENT_HELLO);
                for _ in 0..rule.fake_repeats.max(1) {
                    if let Some(mut fake) = build_tcp_packet(
                        data,
                        ip.header_len,
                        &tcp,
                        fake_payload,
                        fake_seq,
                        TcpFooling::from_rule(rule),
                    ) {
                        if rule.fake_badsum {
                            fake[ip.header_len + 17] ^= 0x01;
                        }
                        send_injected(&ctx.divert, address, fake)?;
                    }
                }
            }
            if let Some(order) = rule.split_order {
                let segments =
                    split_segments_at(tcp.payload, &full, prev_len, &rule.split_positions, order);
                if !segments.is_empty() {
                    for (offset, chunk) in segments {
                        if let Some(segment) = build_tcp_packet(
                            data,
                            ip.header_len,
                            &tcp,
                            chunk,
                            tcp.seq.wrapping_add(offset as u32),
                            TcpFooling::default(),
                        ) {
                            send_injected(&ctx.divert, address, segment)?;
                        }
                    }
                    return Ok(());
                }
            }
            return send_original(&ctx.divert, data, address);
        }
        if tcp.payload.first() == Some(&0x16) {
            ctx.auto.on_tls_retransmit(key, tcp.seq);
        } else if tcp.payload.first() == Some(&0x17) {
            ctx.hello_frags.remove(&key);
            ctx.auto
                .on_established_and_track(key, tcp.seq, tcp.payload.len(), tcp.is_fin_or_rst());
        } else {
            ctx.auto.on_non_tls_payload(key, tcp.seq);
        }
        return send_original(&ctx.divert, data, address);
    };

    ctx.hello_frags.remove(&key);
    ctx.auto.on_client_hello(key, &hello.sni, tcp.seq);
    let matched = log_sni_once(ctx, ip.dst_port, &hello.sni, false);
    let Some(ref rule) = matched else {
        return send_original(&ctx.divert, data, address);
    };

    if rule.use_fake {
        let fake_seq = tcp.seq.wrapping_add_signed(rule.fake_seq_offset);
        let fake_payload = rule
            .custom_fake_blob
            .as_deref()
            .unwrap_or(assets::TLS_CLIENT_HELLO);
        for _ in 0..rule.fake_repeats.max(1) {
            if let Some(mut fake) = build_tcp_packet(
                data,
                ip.header_len,
                &tcp,
                fake_payload,
                fake_seq,
                TcpFooling::from_rule(rule),
            ) {
                if rule.fake_badsum {
                    fake[ip.header_len + 17] ^= 0x01;
                }
                send_injected(&ctx.divert, address, fake)?;
            }
        }
    }

    let Some(order) = rule.split_order else {
        return send_original(&ctx.divert, data, address);
    };
    let segments = split_segments(tcp.payload, &hello, &rule.split_positions, order);
    if segments.is_empty() {
        return send_original(&ctx.divert, data, address);
    }
    for (offset, chunk) in segments {
        if let Some(segment) = build_tcp_packet(
            data,
            ip.header_len,
            &tcp,
            chunk,
            tcp.seq.wrapping_add(offset as u32),
            TcpFooling::default(),
        ) {
            send_injected(&ctx.divert, address, segment)?;
        }
    }
    Ok(())
}

fn log_sni_once(ctx: &mut WorkerCtx, dst_port: u16, sni: &str, frag: bool) -> Option<TcpRule> {
    let snap = ctx.list_store.snapshot();
    let matched = select_tcp_rule(
        &ctx.strategy.tcp_rules,
        dst_port,
        sni,
        snap.direct.matches(sni),
        snap.vpn.matches(sni),
        snap.auto.matches(sni),
    );
    if ctx.seen.insert(sni.to_string()) {
        if ctx.seen.len() > 2048 {
            ctx.seen.clear();
        }
        let tag = match (matched, frag) {
            (Some(r), true) if r.use_fake => "fake+split (frag)",
            (Some(_), true) => "split (frag)",
            (None, true) => "pass (frag)",
            (Some(r), false) if r.use_fake => "fake+split",
            (Some(_), false) => "split",
            (None, false) => "pass",
        };
        ctx.logs.log(format!("[DPI] tls {sni} -> {tag}"));
    }
    matched.cloned()
}

fn try_reassemble_hello(
    frags: &mut HashMap<FlowKey, HelloFrag>,
    key: FlowKey,
    seq: u32,
    payload: &[u8],
) -> Option<(ClientHello, usize, u32)> {
    let now = Instant::now();
    if payload.starts_with(&[0x16, 0x03]) {
        if frags.len() >= 512 {
            frags.retain(|_, f| f.updated.elapsed() < Duration::from_secs(5));
            if frags.len() >= 512 {
                if let Some(oldest) = frags.iter().min_by_key(|(_, f)| f.updated).map(|(k, _)| *k) {
                    frags.remove(&oldest);
                }
            }
        }
        frags.insert(
            key,
            HelloFrag {
                buf: payload.to_vec(),
                base_seq: seq,
                updated: now,
            },
        );
        return None;
    }
    let frag = frags.get_mut(&key)?;
    if seq == frag.base_seq.wrapping_add(frag.buf.len() as u32)
        && frag.buf.len() + payload.len() <= 4096
    {
        let prev_len = frag.buf.len();
        let base_seq = frag.base_seq;
        frag.buf.extend_from_slice(payload);
        frag.updated = now;
        if let Some(parsed) = ClientHello::parse(&frag.buf) {
            frags.remove(&key);
            return Some((parsed, prev_len, base_seq));
        }
    }
    None
}

fn select_tcp_rule<'a>(
    rules: &'a [TcpRule],
    dst_port: u16,
    sni: &str,
    is_direct: bool,
    is_vpn: bool,
    is_auto: bool,
) -> Option<&'a TcpRule> {
    if is_vpn {
        return None;
    }
    let sni_lower = sni.to_ascii_lowercase();
    for rule in rules {
        if !rule.port_ranges.is_empty()
            && !rule
                .port_ranges
                .iter()
                .any(|&(a, b)| dst_port >= a && dst_port <= b)
        {
            continue;
        }
        if rule.exclude_direct && is_direct {
            continue;
        }
        if rule.exclude_vpn && is_vpn {
            continue;
        }
        if !rule.exclude_domains.is_empty()
            && rule
                .exclude_domains
                .iter()
                .any(|d| domain_matches_pattern(&sni_lower, d))
        {
            continue;
        }
        if !rule.include_domains.is_empty()
            && !rule
                .include_domains
                .iter()
                .any(|d| domain_matches_pattern(&sni_lower, d))
        {
            continue;
        }
        if rule.match_direct && is_direct {
            return Some(rule);
        }
        if rule.match_auto && is_auto {
            return Some(rule);
        }
        if !rule.match_direct && !rule.match_auto {
            return Some(rule);
        }
    }
    None
}
