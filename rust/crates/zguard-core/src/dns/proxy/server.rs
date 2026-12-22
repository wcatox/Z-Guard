use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

use super::DnsProxy;

const MAX_UDP_REQUEST: usize = 4096;
const MAX_TCP_REQUEST: usize = 65535;

impl DnsProxy {
    /// Bind a UDP socket suitable for local DNS serving (disables
    /// `SIO_UDP_CONNRESET` on Windows so ICMP Port Unreachable cannot break
    /// `recv_from`).
    pub async fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
        let socket = UdpSocket::bind(addr).await?;
        #[cfg(windows)]
        crate::transport::disable_udp_connreset(&socket);
        Ok(socket)
    }

    /// Bind a TCP listener for DNS-over-TCP.
    pub async fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
        TcpListener::bind(addr).await
    }

    /// Serve UDP DNS until `stop` becomes `true` or the sender is dropped.
    pub async fn serve_udp(
        self: Arc<Self>,
        addr: SocketAddr,
        stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let socket = Self::bind_udp(addr).await?;
        self.serve_udp_socket(socket, stop).await
    }

    /// Serve UDP DNS on an already-bound socket.
    pub async fn serve_udp_socket(
        self: Arc<Self>,
        socket: UdpSocket,
        mut stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let socket = Arc::new(socket);
        let mut buffer = vec![0u8; MAX_UDP_REQUEST];

        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
                received = socket.recv_from(&mut buffer) => {
                    let (length, peer) = match received {
                        Ok(pair) => pair,
                        Err(error) => {
                            if matches!(
                                error.kind(),
                                ErrorKind::ConnectionReset
                                    | ErrorKind::ConnectionAborted
                                    | ErrorKind::ConnectionRefused
                                    | ErrorKind::Interrupted
                                    | ErrorKind::WouldBlock
                                    | ErrorKind::TimedOut
                            ) {
                                continue;
                            }
                            self.logs.log(format!("[DNS] UDP recv error: {error}"));
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    if length == 0 {
                        continue;
                    }
                    let request = buffer[..length].to_vec();
                    let this = self.clone();
                    let socket = socket.clone();
                    let permit = match self.semaphore.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => continue,
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(response) = this.handle(&request, false).await {
                            let _ = socket.send_to(&response, peer).await;
                        }
                    });
                }
            }
        }
        Ok(())
    }

    /// Serve TCP DNS (2-byte length prefix) until stopped.
    pub async fn serve_tcp(
        self: Arc<Self>,
        addr: SocketAddr,
        stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let listener = Self::bind_tcp(addr).await?;
        self.serve_tcp_listener(listener, stop).await
    }

    /// Serve TCP DNS on an already-bound listener.
    pub async fn serve_tcp_listener(
        self: Arc<Self>,
        listener: TcpListener,
        mut stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (mut stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(error) => {
                            if matches!(
                                error.kind(),
                                ErrorKind::ConnectionReset
                                    | ErrorKind::ConnectionAborted
                                    | ErrorKind::Interrupted
                                    | ErrorKind::WouldBlock
                            ) {
                                continue;
                            }
                            self.logs.log(format!("[DNS] TCP accept error: {error}"));
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let this = self.clone();
                    let permit = match self.semaphore.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => continue,
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) = this.handle_tcp_connection(&mut stream).await {
                            this.logs.log(format!("[DNS] TCP {peer}: {error:#}"));
                        }
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_tcp_connection(&self, stream: &mut tokio::net::TcpStream) -> Result<()> {
        let mut length = [0u8; 2];
        timeout(Duration::from_secs(5), stream.read_exact(&mut length))
            .await
            .map_err(|_| anyhow::anyhow!("TCP DNS read timeout"))??;

        let length = u16::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_TCP_REQUEST {
            anyhow::bail!("invalid TCP DNS request length {length}");
        }
        let mut request = vec![0u8; length];
        timeout(Duration::from_secs(5), stream.read_exact(&mut request))
            .await
            .map_err(|_| anyhow::anyhow!("TCP DNS body read timeout"))??;

        if let Some(response) = self.handle(&request, true).await {
            let length = u16::try_from(response.len()).unwrap_or(u16::MAX);
            timeout(Duration::from_secs(5), async {
                stream.write_all(&length.to_be_bytes()).await?;
                stream.write_all(&response[..length as usize]).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| anyhow::anyhow!("TCP DNS write timeout"))??;
        }
        Ok(())
    }
}
