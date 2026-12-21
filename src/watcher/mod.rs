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
/// Bytes kept from the end of an oversized line. Offender IP sits near the tail of SSH-style
/// lines, so bounded lines must never be dropped unscanned.
pub const TAIL_KEEP: usize = 4 * 1024;

/// Shared framing buffer used by `InotifyWatcher` and `JournalWatcher`.
/// Reassembles fragmented writes. An oversized line is not dropped: its first `MAX_LOG_LINE`
/// bytes (head) and a rolling `TAIL_KEEP` window of the newest bytes (tail) are emitted as one
/// synthetic line `head + ' ' + tail`, so forged long usernames or log bodies cannot bypass
/// pattern matching or IP extraction.
pub struct LineBuffer {
    read_buf: Box<[u8; CHUNK_SIZE]>,
    head: Vec<u8>,
    tail: Vec<u8>,
    overflowed: bool,
    composite: Vec<u8>,
    truncated_lines: u64,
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
            head: Vec::with_capacity(512),
            tail: Vec::new(),
            overflowed: false,
            composite: Vec::new(),
            truncated_lines: 0,
        }
    }

    #[inline]
    pub fn read_slice_mut(&mut self) -> &mut [u8] {
        &mut self.read_buf[..]
    }

    #[inline]
    pub fn reset(&mut self) {
        self.head.clear();
        self.tail.clear();
        self.overflowed = false;
    }

    /// Number of oversized lines that were scanned head+tail instead of being dropped.
    #[inline]
    pub fn truncated_lines(&self) -> u64 {
        self.truncated_lines
    }

    /// Processes `n` bytes previously read into `self.read_buf` and invokes `callback` for each complete line.
    pub fn process_read_bytes<F>(&mut self, n: usize, mut callback: F) -> usize
    where
        F: FnMut(&[u8]),
    {
        let n = n.min(CHUNK_SIZE);
        let mut count = 0;
        let mut start = 0usize;

        for idx in 0..n {
            if self.read_buf[idx] != b'\n' {
                continue;
            }
            self.feed(start, idx);
            self.finish_line(&mut callback);
            count += 1;
            start = idx + 1;
        }

        if start < n {
            self.feed(start, n);
        }
        count
    }

    /// Feeds `read_buf[start..end]` into the current line: head up to `MAX_LOG_LINE`, then tail window.
    fn feed(&mut self, start: usize, end: usize) {
        if start >= end {
            return;
        }
        let mut pos = start;
        if !self.overflowed {
            let room = MAX_LOG_LINE.saturating_sub(self.head.len());
            let take = room.min(end - pos);
            self.head.extend_from_slice(&self.read_buf[pos..pos + take]);
            pos += take;
            if pos < end {
                self.overflowed = true;
            }
        }
        if self.overflowed {
            let mut tail = std::mem::take(&mut self.tail);
            Self::push_tail_buf(&mut tail, &self.read_buf[pos..end]);
            self.tail = tail;
        }
    }

    fn push_tail_buf(tail: &mut Vec<u8>, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if bytes.len() >= TAIL_KEEP {
            tail.clear();
            tail.extend_from_slice(&bytes[bytes.len() - TAIL_KEEP..]);
            return;
        }
        tail.extend_from_slice(bytes);
        let excess = tail.len().saturating_sub(TAIL_KEEP);
        if excess > 0 {
            tail.drain(..excess);
        }
    }

    fn finish_line<F>(&mut self, callback: &mut F)
    where
        F: FnMut(&[u8]),
    {
        if !self.overflowed {
            let line = self.head.strip_suffix(b"\r").unwrap_or(&self.head);
            callback(line);
            self.head.clear();
            return;
        }

        self.truncated_lines += 1;
        if self.truncated_lines % 10_000 == 1 {
            tracing::warn!(
                "Scanned {} oversized log line(s) head+tail (line limit {} bytes)",
                self.truncated_lines,
                MAX_LOG_LINE
            );
        }

        // Space separator: a token cut at the boundary must not fuse into a bogus IP or pattern.
        self.composite.clear();
        self.composite.extend_from_slice(&self.head);
        self.composite.push(b' ');
        self.composite.extend_from_slice(&self.tail);
        if let Some(stripped) = self.composite.strip_suffix(b"\r") {
            callback(stripped);
        } else {
            let composite = std::mem::take(&mut self.composite);
            callback(&composite);
            self.composite = composite;
            self.composite.clear();
        }
        self.head.clear();
        self.tail.clear();
        self.overflowed = false;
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
