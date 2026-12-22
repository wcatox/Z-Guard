use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::mpsc as tokio_mpsc;
use tokio::time::timeout;

use zguard_core::ai::{AdapterInfo, DnsBindInfo};
use zguard_core::dns::{build_a_query, extract_a_answers, SmartResolver};

use super::{Command, PendingInterrupt};

pub(super) fn system32_exe(rel: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(rel)
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ProbeSummary {
    pub(super) successes: u32,
    pub(super) targets: u32,
    pub(super) bytes: u64,
    pub(super) avg_latency_ms: u64,
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut exts = Vec::with_capacity(128 + sni_bytes.len());
    // SNI extension (0x0000)
    if !sni_bytes.is_empty() && sni_bytes.len() <= 253 {
        let name_len = sni_bytes.len() as u16;
        let list_len = name_len + 3;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&name_len.to_be_bytes());
        exts.extend_from_slice(sni_bytes);
    }
    // supported_versions (TLS 1.3 + TLS 1.2)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // supported_groups (x25519)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    // signature_algorithms
    exts.extend_from_slice(&[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04]);
    // key_share (dummy x25519 public key)
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&[0x42u8; 32]);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
    body.extend_from_slice(&[0x5au8; 32]); // random
    body.push(0x00); // session_id_len = 0
                     // cipher_suites (3 standard suites)
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0xc0, 0x2f, 0xc0, 0x2b]);
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = hs_len + 4;
    let mut pkt = Vec::with_capacity(5 + rec_len);
    pkt.extend_from_slice(&[0x16, 0x03, 0x01]);
    pkt.extend_from_slice(&(rec_len as u16).to_be_bytes());
    pkt.push(0x01); // ClientHello
    pkt.push(((hs_len >> 16) & 0xff) as u8);
    pkt.push(((hs_len >> 8) & 0xff) as u8);
    pkt.push((hs_len & 0xff) as u8);
    pkt.extend_from_slice(&body);
    pkt
}

async fn direct_tls_probe(host: &str) -> (bool, u64, u64) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let started = Instant::now();
    let lookup = timeout(Duration::from_secs(2), tokio::net::lookup_host((host, 443))).await;
    let Ok(Ok(addrs)) = lookup else {
        return (false, started.elapsed().as_millis() as u64, 0);
    };
    let Some(addr) = addrs.into_iter().find(SocketAddr::is_ipv4) else {
        return (false, started.elapsed().as_millis() as u64, 0);
    };
    let Ok(Ok(mut stream)) = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await else {
        return (false, started.elapsed().as_millis() as u64, 0);
    };
    let client_hello = build_tls_client_hello(host);
    let write_res = timeout(Duration::from_millis(1000), async {
        stream.write_all(&client_hello).await?;
        stream.flush().await
    })
    .await;
    if !matches!(write_res, Ok(Ok(()))) {
        return (false, started.elapsed().as_millis() as u64, 0);
    }

    let mut total = 0u64;
    let mut header = [0u8; 2];
    let mut header_len = 0usize;
    let mut saw_server_hello = false;
    let mut first_byte_ms: Option<u64> = None;
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        // Once a valid TLS ServerHello record starts (0x16 0x03), stop shortly after trailing records.
        let wait = if saw_server_hello {
            remaining.min(Duration::from_millis(250))
        } else {
            remaining
        };
        match timeout(wait, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if first_byte_ms.is_none() {
                    first_byte_ms = Some(started.elapsed().as_millis() as u64);
                }
                for &b in &buf[..n] {
                    if header_len < 2 {
                        header[header_len] = b;
                        header_len += 1;
                        if header_len == 2 && header == [0x16, 0x03] {
                            saw_server_hello = true;
                        }
                    }
                }
                total = total.saturating_add(n as u64);
                if total >= 16_384 {
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    let latency = first_byte_ms.unwrap_or_else(|| started.elapsed().as_millis() as u64);
    (saw_server_hello && total > 0, latency, total)
}

async fn run_dpi_benchmark(targets: &[String]) -> ProbeSummary {
    let mut summary = ProbeSummary {
        successes: 0,
        targets: targets.len() as u32,
        bytes: 0,
        avg_latency_ms: 0,
    };
    let mut total_latency = 0u64;
    for host in targets {
        let (ok, latency, bytes) = direct_tls_probe(host).await;
        if ok {
            summary.successes += 1;
            total_latency += latency;
        }
        summary.bytes += bytes;
    }
    summary.avg_latency_ms = if summary.successes > 0 {
        total_latency / u64::from(summary.successes)
    } else {
        0
    };
    summary
}

pub(super) async fn run_dpi_benchmark_cancellable(
    targets: &[String],
    commands: &mut tokio_mpsc::UnboundedReceiver<Command>,
    deferred: &mut VecDeque<Command>,
) -> (ProbeSummary, Option<PendingInterrupt>) {
    let fut = run_dpi_benchmark(targets);
    tokio::pin!(fut);
    loop {
        tokio::select! {
            summary = &mut fut => return (summary, None),
            maybe_cmd = commands.recv() => {
                match maybe_cmd {
                    Some(Command::Disconnect) => return (ProbeSummary::default(), Some(PendingInterrupt::Disconnect)),
                    Some(Command::Shutdown(done)) => return (ProbeSummary::default(), Some(PendingInterrupt::Shutdown(done))),
                    Some(other) => {
                        super::session::push_deferred_cmd(deferred, other);
                    }
                    None => return (ProbeSummary::default(), Some(PendingInterrupt::Disconnect)),
                }
            }
        }
    }
}

pub(super) fn probe_is_better(candidate: &ProbeSummary, baseline: &ProbeSummary) -> bool {
    if candidate.successes == 0 {
        return false;
    }
    if candidate.successes != baseline.successes {
        return candidate.successes > baseline.successes;
    }
    if candidate.bytes > baseline.bytes {
        let baseline_lat = baseline.avg_latency_ms.max(50);
        return candidate.avg_latency_ms <= baseline_lat.saturating_mul(3) + 250;
    }
    candidate.bytes >= baseline.bytes
        && candidate.avg_latency_ms.saturating_add(50) < baseline.avg_latency_ms
}

pub(super) fn collect_adapters() -> Vec<AdapterInfo> {
    let script = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $items = @(); Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $a = $_; $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue); $routes = @(Get-NetRoute -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue); $dns = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses); $ip = if ($ips.Count -gt 0) { [string]$ips[0].IPAddress } else { '' }; if ($ip) { $items += [pscustomobject]@{ name = [string]$a.Name; ip = $ip; gateway = if ($routes.Count -gt 0) { [string]$routes[0].NextHop } else { $null }; mtu = [int]$a.MtuSize; dns_servers = @($dns) } } }; if ($items.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($items) -Compress }"#;
    let mut command =
        std::process::Command::new(system32_exe(r"WindowsPowerShell\v1.0\powershell.exe"));
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let Ok(mut child) = command.spawn() else {
        return Vec::new();
    };
    let stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout_pipe {
            use std::io::Read;
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let stdout_bytes = reader.join().unwrap_or_default();
    if !status.is_some_and(|st| st.success()) {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&stdout_bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let value: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let items = match value {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(_) => vec![value],
        _ => return Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|item| {
            let name = item["name"].as_str()?.to_string();
            let ip = item["ip"].as_str().unwrap_or("").to_string();
            if ip.is_empty() {
                return None;
            }
            let gateway = item["gateway"]
                .as_str()
                .filter(|s| !s.is_empty() && *s != "0.0.0.0")
                .map(str::to_string);
            let mtu = item["mtu"].as_u64().unwrap_or(1500) as u16;
            let dns_servers = item["dns_servers"]
                .as_array()
                .map(|servers| {
                    servers
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Some(AdapterInfo {
                name,
                ip,
                gateway,
                mtu,
                dns_servers,
            })
        })
        .collect()
}

pub(super) fn detect_conflicting_tuns(adapters: &[AdapterInfo]) -> Vec<String> {
    let suspicious_names = [
        "tun",
        "wintun",
        "wireguard",
        "openvpn",
        "amnezia",
        "outline",
        "sing-box",
        "singbox",
        "clash",
        "v2ray",
        "nekoray",
        "hiddify",
        "tailscale",
        "zerotier",
        "radmin",
        "warp",
    ];
    let mut conflicts = Vec::new();
    for adapter in adapters {
        let lower = adapter.name.to_ascii_lowercase();
        if lower.contains("z-guard") || lower.contains("zguard") || lower == "wg0" {
            continue;
        }
        let ip = adapter.ip.as_str();
        let special_ip = ip.starts_with("198.18.")
            || ip.starts_with("172.18.")
            || ip.starts_with("172.19.")
            || ip.starts_with("100.64.")
            || ip.starts_with("100.100.");
        let suspicious_name = suspicious_names.iter().any(|n| lower.contains(n));
        if special_ip || suspicious_name {
            conflicts.push(format!("{} ({})", adapter.name, adapter.ip));
        }
    }
    conflicts
}

pub(super) async fn probe_local_dns() -> DnsBindInfo {
    let addr = SocketAddr::from(([127, 0, 0, 1], 53));
    let query = build_a_query("example.com");
    let socket = match tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await {
        Ok(socket) => socket,
        Err(error) => {
            return DnsBindInfo {
                port: 53,
                success: false,
                error: Some(format!("не удалось открыть UDP-сокет: {error}")),
            };
        }
    };
    if let Err(error) = socket.send_to(&query, addr).await {
        return DnsBindInfo {
            port: 53,
            success: false,
            error: Some(format!("отправка DNS-запроса на 127.0.0.1:53: {error}")),
        };
    }
    let mut buf = [0u8; 512];
    match timeout(Duration::from_millis(700), socket.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) if n >= 12 && query.len() >= 2 && buf[0..2] == query[0..2] => DnsBindInfo {
            port: 53,
            success: true,
            error: None,
        },
        Ok(Ok(_)) => DnsBindInfo {
            port: 53,
            success: false,
            error: Some("пустой ответ DNS 127.0.0.1:53".into()),
        },
        Ok(Err(error)) => DnsBindInfo {
            port: 53,
            success: false,
            error: Some(format!("ошибка приёма DNS: {error}")),
        },
        Err(_) => DnsBindInfo {
            port: 53,
            success: false,
            error: Some("таймаут DNS 127.0.0.1:53 (прокси не отвечает)".into()),
        },
    }
}

pub(super) async fn probe_smart_dns(target: &str) -> String {
    let target = target.trim();
    if target.is_empty() {
        return "Укажите адрес Smart DNS".into();
    }
    let resolver = match SmartResolver::new() {
        Ok(r) => r,
        Err(e) => return format!("Ошибка TLS: {e}"),
    };
    let query = build_a_query("aistudio.google.com");
    let upstreams: [SocketAddr; 2] = [
        SocketAddr::from(([77, 88, 8, 8], 53)),
        SocketAddr::from(([1, 1, 1, 1], 53)),
    ];
    let started = Instant::now();
    match timeout(
        Duration::from_secs(10),
        resolver.forward_smart(target, &query, false, &upstreams),
    )
    .await
    {
        Ok(Ok(resp)) => {
            let ips = extract_a_answers(&resp);
            let ms = started.elapsed().as_millis();
            if let Some(first) = ips.first() {
                format!("Smart DNS OK: aistudio.google.com → {first} ({ms} мс)")
            } else {
                format!("Smart DNS ответил без A-записи ({ms} мс)")
            }
        }
        Ok(Err(error)) => format!("Ошибка Smart DNS: {error}"),
        Err(_) => "Таймаут Smart DNS (10 с)".into(),
    }
}

pub(super) async fn probe_youtube() -> String {
    let started = Instant::now();
    match timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host(("youtube.com", 443)),
    )
    .await
    {
        Ok(Ok(mut addrs)) => {
            if let Some(addr) = addrs.find(SocketAddr::is_ipv4) {
                match timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
                    Ok(Ok(_)) => {
                        let ms = started.elapsed().as_millis();
                        format!("YouTube доступен: {} ({ms} мс)", addr.ip())
                    }
                    Ok(Err(e)) => format!("YouTube TCP ошибка ({}): {e}", addr.ip()),
                    Err(_) => format!("YouTube таймаут TCP ({})", addr.ip()),
                }
            } else {
                "YouTube: IPv4 адрес не найден".into()
            }
        }
        Ok(Err(e)) => format!("YouTube DNS ошибка: {e}"),
        Err(_) => "YouTube: таймаут DNS".into(),
    }
}

async fn ping_udp_dns(server: Ipv4Addr) -> Option<u64> {
    let addr = SocketAddr::new(server.into(), 53);
    let socket = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await.ok()?;
    socket.connect(addr).await.ok()?;
    let query = build_a_query("example.com");
    if query.len() < 12 {
        return None;
    }
    let txid = [query[0], query[1]];
    let started = Instant::now();
    socket.send(&query).await.ok()?;
    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match timeout(remaining, socket.recv(&mut buf)).await {
            Ok(Ok(n)) if n >= 12 && buf[0..2] == txid => {
                return Some(started.elapsed().as_millis() as u64);
            }
            Ok(Ok(_)) => continue,
            Ok(Err(_)) | Err(_) => return None,
        }
    }
}

pub(super) async fn ping(server: Option<Ipv4Addr>, panel_port: Option<u16>) -> Option<u64> {
    let server = server?;
    if let Some(ms) = ping_udp_dns(server).await {
        return Some(ms);
    }
    let mut ports = Vec::with_capacity(3);
    if let Some(p) = panel_port {
        ports.push(p);
    }
    ports.push(53);
    if panel_port.is_none() {
        ports.push(8080);
    }
    ports.dedup();
    for port in ports {
        let started = Instant::now();
        let addr = SocketAddr::new(server.into(), port);
        if matches!(
            timeout(Duration::from_millis(800), TcpStream::connect(addr)).await,
            Ok(Ok(_))
        ) {
            return Some(started.elapsed().as_millis() as u64);
        }
    }
    None
}
