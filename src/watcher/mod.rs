use crate::engine::matcher::PatternMatcher;
use crate::engine::parser::IpParser;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, RawFd};

pub mod inotify;
pub mod journal;

pub use inotify::InotifyWatcher;
pub use journal::JournalWatcher;

/// Non-owning `AsRawFd` wrapper for file descriptors registered with Tokio's `AsyncFd`
/// whose lifecycle is managed explicitly by the enclosing watcher.
pub struct NonClosingFd(pub RawFd);

impl AsRawFd for NonClosingFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

pub const CHUNK_SIZE: usize = 64 * 1024; // 64 KB fixed read buffer
pub const MAX_LOG_LINE: usize = 64 * 1024;

/// Shared zero-allocation-per-line framing buffer used by both `InotifyWatcher` and `JournalWatcher`.
/// Safely reassembles fragmented partial writes and discards oversized (> 64 KB) lines without
/// merging them into subsequent log lines.
pub struct LineBuffer {
    read_buf: Box<[u8; CHUNK_SIZE]>,
    carry_over: Vec<u8>,
    discarding_line: bool,
}

impl Default for LineBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl LineBuffer {
    pub fn new() -> Self {
        Self {
            read_buf: Box::new([0u8; CHUNK_SIZE]),
            carry_over: Vec::with_capacity(512),
            discarding_line: false,
        }
    }

    #[inline]
    pub fn read_slice_mut(&mut self) -> &mut [u8] {
        &mut self.read_buf[..]
    }

    #[inline]
    pub fn reset(&mut self) {
        self.carry_over.clear();
        self.discarding_line = false;
    }

    /// Processes `n` bytes previously read into `self.read_buf` and invokes `callback` for each complete line.
    pub fn process_read_bytes<F>(&mut self, n: usize, callback: F) -> usize
    where
        F: FnMut(&[u8]),
    {
        let chunk = &self.read_buf[..n];
        Self::process_chunk(
            &mut self.carry_over,
            &mut self.discarding_line,
            chunk,
            callback,
        )
    }

    pub fn process_chunk<F>(
        carry_over: &mut Vec<u8>,
        discarding_line: &mut bool,
        chunk: &[u8],
        mut callback: F,
    ) -> usize
    where
        F: FnMut(&[u8]),
    {
        let mut count = 0;
        let mut start = 0;

        for (idx, &b) in chunk.iter().enumerate() {
            if b != b'\n' {
                continue;
            }
            let line_part = &chunk[start..idx];
            start = idx + 1;
            if *discarding_line {
                *discarding_line = false;
                carry_over.clear();
                count += 1;
                continue;
            }
            if carry_over.len().saturating_add(line_part.len()) > MAX_LOG_LINE {
                carry_over.clear();
                count += 1;
                continue;
            }
            if carry_over.is_empty() {
                callback(line_part.strip_suffix(b"\r").unwrap_or(line_part));
            } else {
                carry_over.extend_from_slice(line_part);
                callback(carry_over.strip_suffix(b"\r").unwrap_or(carry_over));
                carry_over.clear();
            }
            count += 1;
        }

        if !*discarding_line && start < chunk.len() {
            let tail = &chunk[start..];
            if carry_over.len().saturating_add(tail.len()) > MAX_LOG_LINE {
                carry_over.clear();
                *discarding_line = true;
            } else {
                carry_over.extend_from_slice(tail);
            }
        }
        count
    }
}

/// Integrates log stream lines with the Aho-Corasick pattern matcher and zero-copy IP extractor.
/// Returns the detected offender IP if the line matches any active failure pattern.
#[inline]
pub fn process_log_line(line: &[u8], matcher: &PatternMatcher) -> Option<IpAddr> {
    if matcher.is_match(line) {
        IpParser::extract_ip_from_bytes(line)
    } else {
        None
    }
}
