use std::collections::VecDeque;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

const TELEMETRY_CAP: usize = 64;

/// DPI telemetry failure reason (short, machine-readable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiFailureReason {
    TcpRstFromCensor,
    TimeoutAfterClientHello,
    QuicDisconnect,
    ThrottlingAfter16kb,
    Unknown,
}

impl DpiFailureReason {
    pub fn parse(s: &str) -> Self {
        match s {
            "TCP_RST_от_ТСПУ" | "tcp_rst_from_censor" => Self::TcpRstFromCensor,
            "Таймаут_после_ClientHello" | "timeout_after_client_hello" => {
                Self::TimeoutAfterClientHello
            }
            "Обрыв_QUIC" | "quic_disconnect" => Self::QuicDisconnect,
            "Троттлинг_после_16KB" | "throttling_after_16kb" => {
                Self::ThrottlingAfter16kb
            }
            _ => Self::Unknown,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TcpRstFromCensor => "TCP_RST_от_ТСПУ",
            Self::TimeoutAfterClientHello => "Таймаут_после_ClientHello",
            Self::QuicDisconnect => "Обрыв_QUIC",
            Self::ThrottlingAfter16kb => "Троттлинг_после_16KB",
            Self::Unknown => "Unknown",
        }
    }
}

/// Single DPI telemetry event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiTelemetryEvent {
    pub timestamp: u64,
    pub domain: String,
    pub transport: String,
    pub strategy: String,
    pub failure_reason: DpiFailureReason,
    pub raw_reason: String,
}

impl DpiTelemetryEvent {
    pub fn new(
        domain: impl Into<String>,
        transport: impl Into<String>,
        strategy: impl Into<String>,
        failure_reason: DpiFailureReason,
        raw_reason: impl Into<String>,
    ) -> Self {
        Self {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            domain: domain.into(),
            transport: transport.into(),
            strategy: strategy.into(),
            failure_reason,
            raw_reason: raw_reason.into(),
        }
    }
}

/// Bounded ring buffer for DPI telemetry.
#[derive(Debug, Default)]
pub struct DpiTelemetryLog {
    buffer: Mutex<VecDeque<DpiTelemetryEvent>>,
}

impl DpiTelemetryLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, event: DpiTelemetryEvent) {
        let mut buf = self.buffer.lock().unwrap_or_else(|e| e.into_inner());
        if buf.len() >= TELEMETRY_CAP {
            buf.pop_front();
        }
        buf.push_back(event);
    }

    pub fn snapshot(&self) -> Vec<DpiTelemetryEvent> {
        self.buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn compact_json(&self) -> String {
        let events = self.snapshot();
        serde_json::to_string(&events).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpi_telemetry_log_cap() {
        let log = DpiTelemetryLog::new();
        for i in 0..70 {
            log.record(DpiTelemetryEvent::new(
                format!("domain{i}.example"),
                "icmp_cgnat",
                "strategy",
                DpiFailureReason::TcpRstFromCensor,
                "reason",
            ));
        }
        let snap = log.snapshot();
        assert_eq!(snap.len(), TELEMETRY_CAP);
        assert_eq!(snap[0].domain, "domain6.example"); // oldest evicted
    }

    #[test]
    fn dpi_failure_reason_parsing() {
        assert_eq!(
            DpiFailureReason::parse("TCP_RST_от_ТСПУ"),
            DpiFailureReason::TcpRstFromCensor
        );
        assert_eq!(
            DpiFailureReason::parse("Таймаут_после_ClientHello"),
            DpiFailureReason::TimeoutAfterClientHello
        );
        assert_eq!(
            DpiFailureReason::parse("Обрыв_QUIC"),
            DpiFailureReason::QuicDisconnect
        );
        assert_eq!(
            DpiFailureReason::parse("Троттлинг_после_16KB"),
            DpiFailureReason::ThrottlingAfter16kb
        );
        assert_eq!(
            DpiFailureReason::parse("unknown"),
            DpiFailureReason::Unknown
        );
    }
}
