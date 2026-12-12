//! Keeps the tail of a job's stdout so the daemon can put it in the result.

use std::collections::VecDeque;
use std::sync::Mutex;

use crate::executor::{EventSink, OutputStream};

/// An [`EventSink`] that keeps stdout lines, dropping the oldest ones past `max_bytes`. stderr and
/// progress are ignored. If lines were dropped the text starts mid-stream: a consumer that parses it
/// as a whole document fails closed rather than reading a partial one.
pub struct StdoutTail {
    max_bytes: usize,
    /// The kept lines and their total size in bytes (each line counts one extra for its newline).
    state: Mutex<(VecDeque<String>, usize)>,
}

impl StdoutTail {
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            state: Mutex::new((VecDeque::new(), 0)),
        }
    }

    /// The kept stdout, or `None` when nothing was printed.
    pub fn take(&self) -> Option<String> {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.is_empty() {
            return None;
        }
        Some(
            g.0.iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }
}

impl EventSink for StdoutTail {
    fn emit_line(&self, stream: OutputStream, line: &str) {
        if stream != OutputStream::Stdout {
            return;
        }
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.1 += line.len() + 1;
        g.0.push_back(line.to_owned());
        while g.1 > self.max_bytes && g.0.len() > 1 {
            if let Some(old) = g.0.pop_front() {
                g.1 -= old.len() + 1;
            }
        }
    }

    fn emit_progress(&self, _message: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_stdout_in_order_and_ignores_stderr() {
        let t = StdoutTail::new(1024);
        t.emit_line(OutputStream::Stdout, "a");
        t.emit_line(OutputStream::Stderr, "noise");
        t.emit_line(OutputStream::Stdout, "b");
        assert_eq!(t.take().as_deref(), Some("a\nb"));
    }

    #[test]
    fn nothing_printed_is_none() {
        assert_eq!(StdoutTail::new(8).take(), None);
    }

    #[test]
    fn drops_the_oldest_lines_past_the_cap() {
        let t = StdoutTail::new(8);
        for l in ["aaaa", "bbbb", "cccc"] {
            t.emit_line(OutputStream::Stdout, l);
        }
        assert_eq!(t.take().as_deref(), Some("cccc"));
    }
}
