//! Small diagnostic helper: decode a profile without ever printing secrets.
//!
//! ```text
//! cargo run --example inspect_profile -- C:\z-guard\bin\profile.json
//! ```

use zguard_proto::Profile;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "profile.json".to_string());
    let profile = Profile::load(&path)?;

    println!(
        "name={:?} endpoint={}:{} transport={:?} wg_address={} server_ip={} mtu={} keepalive={} list_sync={}",
        profile.name,
        profile.endpoint,
        profile.port,
        profile.transport_kind(),
        profile.wg.address,
        profile.wg.server_ip,
        profile.wg.mtu,
        profile.wg.keepalive,
        !profile.routing.lists_url.is_empty(),
    );
    Ok(())
}
