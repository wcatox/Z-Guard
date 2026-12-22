//! Bounded in-memory log buffer, compatible with the Go client's 250-line ring.

use std::collections::VecDeque;
use std::sync::Mutex;

use chrono::Local;

/// A thread-safe, bounded log buffer.
#[derive(Debug)]
pub struct LogBuffer {
    lines: Mutex<VecDeque<String>>,
    capacity: usize,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new(250)
    }
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            lines: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    /// Append one line, prefixed with a local `HH:MM:SS` timestamp.
    pub fn log(&self, message: impl AsRef<str>) {
        let line = format!("[{}] {}", Local::now().format("%H:%M:%S"), message.as_ref());
        let mut lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        if lines.len() == self.capacity {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    /// Snapshot all retained lines, oldest first.
    pub fn snapshot(&self) -> Vec<String> {
        self.lines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        let mut lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        lines.clear();
        lines.shrink_to_fit();
    }

    pub fn len(&self) -> usize {
        self.lines.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_the_newest_lines() {
        let logs = LogBuffer::new(3);
        for i in 0..5 {
            logs.log(format!("line {i}"));
        }
        let lines = logs.snapshot();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with("line 2"));
        assert!(lines[2].ends_with("line 4"));
    }

    #[test]
    fn clear_empties_buffer() {
        let logs = LogBuffer::new(3);
        logs.log("x");
        logs.clear();
        assert!(logs.is_empty());
    }

    #[test]
    fn zero_capacity_is_clamped_to_one() {
        let logs = LogBuffer::new(0);
        logs.log("a");
        logs.log("b");
        assert_eq!(logs.len(), 1);
        assert!(logs.snapshot()[0].ends_with("b"));
    }
}
