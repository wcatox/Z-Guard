//! Stream A DPI bypass (Windows) and shared zapret2 strategy parser.

pub mod assets;
pub mod checksum;
#[cfg(windows)]
pub mod engine;
pub mod lists;
pub mod strategy;
pub mod tls;

#[cfg(windows)]
pub use engine::{DpiConfig, DpiEngine, RawFailHook};
pub use lists::DpiLists;
pub use strategy::{
    AutoLearnConfig, DpiStrategy, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE, PRESET_AGGRESSIVE_LUA,
    PRESET_RAW_CLI, PRESET_SOFT_SPLIT_LUA,
};
pub use tls::ClientHello;
