//! Embedded fake payloads from zapret2 (`files/fake/*.bin`).

/// Realistic TLS ClientHello used for the fake packet.
pub const TLS_CLIENT_HELLO: &[u8] =
    include_bytes!("../../../assets/fake/tls_clienthello_iana_org.bin");

/// Realistic QUIC Initial used for UDP fake packets.
pub const QUIC_INITIAL: &[u8] =
    include_bytes!("../../../assets/fake/quic_initial_www_google_com.bin");

/// Discord IP discovery payload.
pub const DISCORD_DISCOVERY: &[u8] =
    include_bytes!("../../../assets/fake/discord-ip-discovery-with-port.bin");

/// STUN binding request payload.
pub const STUN: &[u8] = include_bytes!("../../../assets/fake/stun.bin");
