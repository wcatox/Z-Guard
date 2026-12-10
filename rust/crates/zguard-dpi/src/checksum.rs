//! IPv4/TCP/UDP checksum helpers for injected packets.

use zguard_proto::checksum;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Recompute the IPv4 header and TCP/UDP checksums in place.
pub fn fix_ipv4_checksums(packet: &mut [u8]) {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || ihl > packet.len() {
        return;
    }

    packet[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    match packet[9] {
        IPPROTO_TCP => {
            if packet.len() <= ihl + 20 {
                return;
            }
            let tcp_header_len = usize::from(packet[ihl + 12] >> 4) * 4;
            if tcp_header_len < 20 || ihl + tcp_header_len > packet.len() {
                return;
            }
            packet[ihl + 16..ihl + 18].copy_from_slice(&[0, 0]);
            let sum = transport_checksum(
                IPPROTO_TCP,
                &packet[12..16],
                &packet[16..20],
                &packet[ihl..],
            );
            packet[ihl + 16..ihl + 18].copy_from_slice(&sum.to_be_bytes());
        }
        IPPROTO_UDP => {
            if packet.len() < ihl + 8 {
                return;
            }
            // A zero UDP checksum means "not computed" in IPv4.
            if packet[ihl + 6] == 0 && packet[ihl + 7] == 0 {
                return;
            }
            packet[ihl + 6..ihl + 8].copy_from_slice(&[0, 0]);
            let sum = transport_checksum(
                IPPROTO_UDP,
                &packet[12..16],
                &packet[16..20],
                &packet[ihl..],
            );
            packet[ihl + 6..ihl + 8].copy_from_slice(&sum.to_be_bytes());
        }
        _ => {}
    }
}

fn transport_checksum(protocol: u8, src: &[u8], dst: &[u8], segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(src);
    pseudo.extend_from_slice(dst);
    pseudo.push(0);
    pseudo.push(protocol);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_header_checksum_is_valid() {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = IPPROTO_UDP;
        packet[12..16].copy_from_slice(&[10, 66, 66, 2]);
        packet[16..20].copy_from_slice(&[10, 66, 66, 1]);

        fix_ipv4_checksums(&mut packet);
        assert_eq!(checksum(&packet[..20]), 0);
    }
}
