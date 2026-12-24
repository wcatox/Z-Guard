use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;
use zguard_core::dns::SmartResolver;
use zguard_core::lists::{is_auto_eligible, DomainSet, ListStore};
use zguard_core::LogBuffer;

use crate::dns::{
    build_a_response, build_empty_noerror, extract_a_records, parse_question, wrap_ipv4_udp,
    FakeIpNat,
};
use crate::probe::ProbeRelayHandle;
use crate::transport::ProtectFd;

pub(crate) const SMART_DNS_LISTEN_IP: Ipv4Addr = Ipv4Addr::new(10, 66, 66, 254);

const DEFAULT_WARP_SMART_DOMAINS: &[&str] = &[
    "gemini.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "alkalimakersuite-pa.clients6.google.com",
    "clients6.google.com",
    "makersuite.google.com",
    "ai.google.dev",
    "notebooklm.google.com",
    "bard.google.com",
    "openai.com",
    "chatgpt.com",
    "claude.ai",
    "anthropic.com",
    "grok.com",
    "x.ai",
    "perplexity.ai",
    "copilot.microsoft.com",
    "spotify.com",
    "scdn.co",
];

fn is_default_warp_smart(qname: &str) -> bool {
    let host = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    DEFAULT_WARP_SMART_DOMAINS
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_dns_query(
    dns_req: &[u8],
    client_ip: Ipv4Addr,
    client_port: u16,
    vpn_dns: Ipv4Addr,
    lists: &ListStore,
    custom_vpn: &DomainSet,
    custom_direct: &DomainSet,
    smart_target: &str,
    smart_resolver: Option<&SmartResolver>,
    nat: &Mutex<FakeIpNat>,
    protect: &ProtectFd,
    _logs: &LogBuffer,
    relay: &Mutex<Option<ProbeRelayHandle>>,
    auto_probe: bool,
    full_smart_only: bool,
) -> Option<Vec<u8>> {
    let q = parse_question(dns_req)?;
    let lsnap = lists.snapshot();

    if full_smart_only {
        let is_smart_full = !smart_target.is_empty()
            && (lsnap.smart.matches(&q.qname)
                || (lsnap.smart.is_empty() && is_default_warp_smart(&q.qname)));
        let dns_resp = if is_smart_full {
            if q.qtype == 28 || q.qtype == 65 {
                build_empty_noerror(dns_req, q.q_end)
            } else if let Some(resolver) = smart_resolver {
                let boot = [
                    SocketAddr::new(vpn_dns.into(), 53),
                    SocketAddr::from(([1, 1, 1, 1], 53)),
                ];
                match resolver
                    .forward_smart(smart_target, dns_req, false, &boot)
                    .await
                {
                    Ok(r) => r,
                    Err(_) => udp_query(SocketAddr::new(vpn_dns.into(), 53), dns_req, None).await?,
                }
            } else {
                udp_query(SocketAddr::new(vpn_dns.into(), 53), dns_req, None).await?
            }
        } else {
            udp_query(SocketAddr::new(vpn_dns.into(), 53), dns_req, None).await?
        };
        return Some(wrap_ipv4_udp(
            SMART_DNS_LISTEN_IP,
            53,
            client_ip,
            client_port,
            &dns_resp,
        ));
    }

    let is_smart = !smart_target.is_empty() && lsnap.smart.matches(&q.qname);
    let is_direct = !is_smart
        && (custom_direct.matches(&q.qname)
            || (!custom_vpn.matches(&q.qname)
                && !lsnap.auto.matches(&q.qname)
                && lsnap.direct.matches(&q.qname)));
    let is_vpn = !is_smart
        && !is_direct
        && (custom_vpn.matches(&q.qname)
            || lsnap.vpn.matches(&q.qname)
            || lsnap.auto.matches(&q.qname));

    // Неизвестный иностранный домен: отдаём relay-адрес 198.19.x.x, чтобы TLS ClientHello
    // прошёл напрямую и AutoLearn увидел DPI-блок. known-direct/CIS/IP — мимо релей.
    let probe_eligible = auto_probe
        && !is_smart
        && !is_vpn
        && !is_direct
        && is_auto_eligible(&q.qname, &lsnap, Some(custom_direct));
    if probe_eligible && (q.qtype == 28 || q.qtype == 65) {
        // Probe-релей слушает только IPv4 — гасим AAAA и HTTPS/SVCB.
        return Some(wrap_ipv4_udp(
            SMART_DNS_LISTEN_IP,
            53,
            client_ip,
            client_port,
            &build_empty_noerror(dns_req, q.q_end),
        ));
    }

    let dns_resp = if is_vpn {
        if q.qtype == 28 || q.qtype == 65 {
            // Suppress AAAA and HTTPS/SVCB so Android/Chrome uses IPv4 Fake-IP immediately
            build_empty_noerror(dns_req, q.q_end)
        } else if q.qtype == 1 {
            // Query upstream DNS inside the WireGuard tunnel (vpn_dns/32 is routed via TUN)
            let raw = udp_query(SocketAddr::new(vpn_dns.into(), 53), dns_req, None).await?;
            let ips = extract_a_records(&raw);
            if let Some(&real_ip) = ips.first() {
                let fake_ip = nat.lock().ok()?.alloc_vpn_fake(real_ip, &q.qname);
                build_a_response(dns_req, q.q_end, fake_ip, 30)
            } else {
                raw
            }
        } else {
            udp_query(SocketAddr::new(vpn_dns.into(), 53), dns_req, None).await?
        }
    } else if is_smart {
        if let Some(resolver) = smart_resolver {
            let boot = [
                SocketAddr::from(([77, 88, 8, 8], 53)),
                SocketAddr::from(([8, 8, 8, 8], 53)),
            ];
            match resolver
                .forward_smart(smart_target, dns_req, false, &boot)
                .await
            {
                Ok(r) => r,
                Err(_) => {
                    udp_query(
                        SocketAddr::from(([77, 88, 8, 8], 53)),
                        dns_req,
                        Some(protect),
                    )
                    .await?
                }
            }
        } else {
            udp_query(
                SocketAddr::from(([77, 88, 8, 8], 53)),
                dns_req,
                Some(protect),
            )
            .await?
        }
    } else {
        // Direct: bypass TUN via protected socket.
        let raw = match udp_query(
            SocketAddr::from(([77, 88, 8, 8], 53)),
            dns_req,
            Some(protect),
        )
        .await
        {
            Some(r) => r,
            None => udp_query(SocketAddr::from(([8, 8, 8, 8], 53)), dns_req, Some(protect)).await?,
        };

        // Неизвестный иностранный хост → probe-пул 198.19.x.x: TLS/QUIC идёт через
        // userspace-релей, где AutoLearn ловит DPI-блок и учит домен в autohostlist.
        if probe_eligible && q.qtype == 1 && relay.lock().ok()?.is_some() {
            if let Some(&real_ip) = extract_a_records(&raw).first() {
                let alloc = {
                    let mut n = nat.lock().ok()?;
                    n.alloc_probe_fake(real_ip, &q.qname)
                };
                if let Some((fake_ip, evicted)) = alloc {
                    let registered_ok = if let Some(h) = relay.lock().ok()?.as_ref() {
                        if let Some(old_fake) = evicted {
                            h.relay.unregister(old_fake);
                        }
                        h.relay.register(fake_ip);
                        true
                    } else {
                        false
                    };
                    if registered_ok {
                        return Some(wrap_ipv4_udp(
                            SMART_DNS_LISTEN_IP,
                            53,
                            client_ip,
                            client_port,
                            &build_a_response(dns_req, q.q_end, fake_ip, 30),
                        ));
                    }
                }
            }
        }
        return Some(wrap_ipv4_udp(
            SMART_DNS_LISTEN_IP,
            53,
            client_ip,
            client_port,
            &raw,
        ));
    };

    Some(wrap_ipv4_udp(
        SMART_DNS_LISTEN_IP,
        53,
        client_ip,
        client_port,
        &dns_resp,
    ))
}

async fn udp_query(
    upstream: SocketAddr,
    req: &[u8],
    protect: Option<&ProtectFd>,
) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    if let Some(p) = protect {
        if !p(sock.as_raw_fd()) {
            return None;
        }
    }
    let expected_txid = (req.len() >= 2).then(|| [req[0], req[1]]);
    sock.send_to(req, upstream).await.ok()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 1500];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let (n, from) = timeout(remaining, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if from != upstream || n < 12 {
            continue;
        }
        if let Some(txid) = expected_txid {
            if buf[0..2] != txid {
                continue;
            }
        }
        return Some(buf[..n].to_vec());
    }
}
