//! Stream A DPI bypass (Windows) and shared zapret2 strategy parser.
//! Also supports classic zapret v1 .bat / CLI configs.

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
    AutoLearnConfig, DpiConfigFormat, DpiStrategy, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE,
    PRESET_AGGRESSIVE_LUA, PRESET_RAW_CLI, PRESET_SOFT_SPLIT_LUA, PRESET_ZAPRET1_CLASSIC,
};
pub use tls::ClientHello;
pub use zguard_core::ai::{DpiFailureReason, DpiTelemetryEvent, DpiTelemetryLog};
