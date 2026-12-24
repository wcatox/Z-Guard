//! Windows platform layer for Z-Guard.

#![cfg(windows)]

pub mod dpapi;
pub mod processes;
pub mod routes;
pub mod tun;

pub use processes::{
    list_running_processes, process_for_tcp_flow, remote_ips_for_apps, RunningProcess,
};
pub use routes::WindowsRoutes;
pub use tun::{
    flush_dns, restore_dns, restore_dns_or_static, set_dns, start_tunnel,
    start_tunnel_with_options, start_tunnel_with_port, WindowsTunnel,
};
