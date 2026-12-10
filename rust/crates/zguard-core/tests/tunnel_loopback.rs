//! In-process two-device tunnel test: gotatun + wgobfs, no TUN driver, no
//! network access. This is the strongest check we can run while the production
//! Windows client is connected (its WinDivert filter owns ICMP on this host).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use gotatun::device::{DeviceBuilder, Peer};
use gotatun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use zguard_core::{tun_channel, ObfsTransportFactory, TransportMode};

fn ipv4_icmp_echo(source: Ipv4Addr, destination: Ipv4Addr, seq: u16) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&0x1234u16.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(b"zguard-loopback");
    let sum = zguard_proto::checksum(&icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());

    let mut ip = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, 1, 0, 0];
    ip.extend_from_slice(&source.octets());
    ip.extend_from_slice(&destination.octets());
    let total = (ip.len() + icmp.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    let sum = zguard_proto::checksum(&ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

#[tokio::test]
async fn two_gotatun_devices_handshake_over_wgobfs() {
    let secret = "loopback-wgobfs-secret";
    let server_secret = StaticSecret::random();
    let client_secret = StaticSecret::random();
    let server_pub = PublicKey::from(&server_secret);
    let client_pub = PublicKey::from(&client_secret);

    let probe = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let server_addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let (mut server_host, server_tun_tx, server_tun_rx) = tun_channel(16, 1360);
    let (mut client_host, client_tun_tx, client_tun_rx) = tun_channel(16, 1360);

    let server_factory = ObfsTransportFactory::new(
        TransportMode::UdpWgobfs,
        secret,
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .unwrap();
    let server_peer = Peer::new(client_pub).with_allowed_ip("10.66.66.2/32".parse().unwrap());

    let server = DeviceBuilder::new()
        .with_udp(server_factory)
        .with_listen_port(server_addr.port())
        .with_private_key(server_secret)
        .with_peer(server_peer)
        .with_ip_pair(server_tun_tx, server_tun_rx)
        .build()
        .await
        .unwrap();

    let client_factory =
        ObfsTransportFactory::new(TransportMode::UdpWgobfs, secret, server_addr).unwrap();
    let client_peer = Peer::new(server_pub)
        .with_endpoint(server_addr)
        .with_allowed_ip("0.0.0.0/0".parse().unwrap());

    let client = DeviceBuilder::new()
        .with_udp(client_factory)
        .with_private_key(client_secret)
        .with_peer(client_peer)
        .with_ip_pair(client_tun_tx, client_tun_rx)
        .build()
        .await
        .unwrap();

    timeout(Duration::from_secs(5), client.force_handshake(&server_pub))
        .await
        .expect("handshake timeout")
        .expect("handshake failed");

    let packet = ipv4_icmp_echo(
        Ipv4Addr::new(10, 66, 66, 2),
        Ipv4Addr::new(10, 66, 66, 1),
        7,
    );
    client_host.send_ip(&packet).await.unwrap();

    let received = timeout(Duration::from_secs(3), server_host.recv_ip())
        .await
        .expect("server did not receive inner packet")
        .unwrap();
    assert_eq!(received, packet);

    // Reply in the opposite direction: swap source/destination and turn the
    // echo request into an echo reply.
    let mut reply = received;
    reply[12..16].copy_from_slice(&[10, 66, 66, 1]);
    reply[16..20].copy_from_slice(&[10, 66, 66, 2]);
    reply[20] = 0;
    reply[22..24].copy_from_slice(&[0, 0]);
    reply[10..12].copy_from_slice(&[0, 0]);
    let sum = zguard_proto::checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&sum.to_be_bytes());
    let sum = zguard_proto::checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&sum.to_be_bytes());
    server_host.send_ip(&reply).await.unwrap();

    let answer = timeout(Duration::from_secs(3), client_host.recv_ip())
        .await
        .expect("client did not receive reply")
        .unwrap();
    assert_eq!(answer, reply);

    client.stop().await;
    server.stop().await;
}
