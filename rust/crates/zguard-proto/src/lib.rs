//! Z-Guard wire protocol.

#![forbid(unsafe_code)]

pub mod link;
pub mod udp2icmp;
pub mod wgobfs;
pub mod wireguard;

pub use link::{
    AiConfig, AiPrompts, AiProvider, AppConfig, CloudBundle, LinkError, Profile, RoutingConfig,
    Transport, WgConfig, DEFAULT_KEEPALIVE, DEFAULT_MTU, DEFAULT_SERVER_IP, DEFAULT_STREAM_A_ARGS,
    DEFAULT_VPN_DNS,
};
pub use udp2icmp::{
    checksum, decap_client, decap_server, encap_client, encap_server, encode_client_icmp_into,
    encode_server_icmp_into, FlowKey, IcmpIdMap, IcmpMessage, UdpView, DEFAULT_ID_TTL_SECS,
    ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST,
};
pub use wgobfs::{WgObfs, WgObfsError};
pub use wireguard::{handshake_kind, HandshakeKind};
