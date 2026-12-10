//! DNS proxy, Smart DNS and wire helpers.

pub mod http;
pub mod proxy;
pub mod smart;
pub mod wire;

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub use proxy::{DnsConfig, DnsProxy};
pub use smart::SmartResolver;
pub use wire::{
    build_a_query, build_empty_no_error, build_query, extract_a_answers, is_suppressed_type,
    parse_question, Question, CLASS_IN, TYPE_A, TYPE_AAAA, TYPE_HTTPS,
};

pub const UDP_TIMEOUT: Duration = Duration::from_secs(3);
pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const TCP_IO_TIMEOUT: Duration = Duration::from_secs(4);
pub const MAX_UDP_RESPONSE: usize = 4096;
pub const MAX_TCP_RESPONSE: usize = 65535;

/// Forward a raw DNS message over UDP.
pub async fn query_udp(server: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    let socket = UdpSocket::bind(("0.0.0.0", 0))
        .await
        .context("bind UDP DNS socket")?;
    socket
        .connect(server)
        .await
        .with_context(|| format!("connect UDP DNS {server}"))?;
    socket.send(request).await.context("send UDP DNS query")?;

    let mut buf = vec![0u8; MAX_UDP_RESPONSE];
    let n = timeout(UDP_TIMEOUT, socket.recv(&mut buf))
        .await
        .map_err(|_| anyhow!("UDP DNS timeout from {server}"))?
        .context("recv UDP DNS response")?;
    Ok(buf[..n].to_vec())
}

/// Forward a raw DNS message over TCP (2-byte length prefix).
pub async fn query_tcp(server: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    let request_len =
        u16::try_from(request.len()).map_err(|_| anyhow!("DNS message too large for TCP"))?;

    let mut stream = timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(server))
        .await
        .map_err(|_| anyhow!("TCP DNS connect timeout to {server}"))?
        .with_context(|| format!("connect TCP DNS {server}"))?;

    timeout(TCP_IO_TIMEOUT, async {
        stream.write_all(&request_len.to_be_bytes()).await?;
        stream.write_all(request).await?;
        stream.flush().await?;

        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await?;
        let length = u16::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_TCP_RESPONSE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid DNS response length",
            ));
        }
        let mut response = vec![0u8; length];
        stream.read_exact(&mut response).await?;
        Ok(response)
    })
    .await
    .map_err(|_| anyhow!("TCP DNS I/O timeout to {server}"))?
    .context("TCP DNS exchange")
}
