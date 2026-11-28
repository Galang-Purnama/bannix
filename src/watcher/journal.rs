use super::{LineBuffer, NonClosingFd};
use crate::c_ffi::RawSocketBridge;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

enum JournalBackend {
    UnixSocket {
        stream: Option<UnixStream>,
    },
    SystemdJournal {
        unit_filter: Option<String>,
        child: Option<Child>,
        stdout: Option<ChildStdout>,
    },
}

/// Non-blocking reader for systemd-journald logs (both native `journalctl --follow` streaming
/// and direct Unix domain socket streams).
pub struct JournalWatcher {
    target_path: PathBuf,
    backend: JournalBackend,
    async_fd: Option<AsyncFd<NonClosingFd>>,
    line_buf: LineBuffer,
}

impl JournalWatcher {
    pub fn new<P: AsRef<Path>>(target: P) -> Self {
        let path_buf = target.as_ref().to_path_buf();
        let raw_str = path_buf.to_string_lossy().trim().to_string();

        let is_unix_socket = if raw_str.is_empty() {
            false
        } else if let Ok(meta) = fs::symlink_metadata(&path_buf) {
            meta.file_type().is_socket()
        } else {
            raw_str.ends_with(".sock") || raw_str.ends_with(".socket")
        };

        let mut watcher = if is_unix_socket {
            let stream = UnixStream::connect(&path_buf).ok().and_then(|s| {
                s.set_nonblocking(true).ok()?;
                Some(s)
            });
            Self {
                target_path: path_buf,
                backend: JournalBackend::UnixSocket { stream },
                async_fd: None,
                line_buf: LineBuffer::new(),
            }
        } else {
            let unit_filter = Self::parse_unit_filter(&raw_str);
            Self {
                target_path: path_buf,
                backend: JournalBackend::SystemdJournal {
                    unit_filter,
                    child: None,
                    stdout: None,
                },
                async_fd: None,
                line_buf: LineBuffer::new(),
            }
        };

        if matches!(watcher.backend, JournalBackend::SystemdJournal { .. }) {
            let _ = watcher.reconnect();
        }

        watcher
    }

    fn parse_unit_filter(raw: &str) -> Option<String> {
        if raw.is_empty()
            || raw.eq_ignore_ascii_case("journald")
            || raw.eq_ignore_ascii_case("systemd")
            || raw.starts_with('/')
        {
            None
        } else {
            Some(raw.to_string())
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.target_path
    }

    pub fn is_connected(&self) -> bool {
        match &self.backend {
            JournalBackend::UnixSocket { stream } => stream.is_some(),
            JournalBackend::SystemdJournal { stdout, .. } => stdout.is_some(),
        }
    }

    fn current_raw_fd(&self) -> Option<RawFd> {
        match &self.backend {
            JournalBackend::UnixSocket { stream } => stream.as_ref().map(|s| s.as_raw_fd()),
            JournalBackend::SystemdJournal { stdout, .. } => stdout.as_ref().map(|s| s.as_raw_fd()),
        }
    }

    fn disconnect(&mut self) {
        self.async_fd = None;
        self.line_buf.reset();
        match &mut self.backend {
            JournalBackend::UnixSocket { stream } => {
                *stream = None;
            }
            JournalBackend::SystemdJournal { child, stdout, .. } => {
                *stdout = None;
                if let Some(mut proc_child) = child.take() {
                    let _ = proc_child.kill();
                    let _ = proc_child.wait();
                }
            }
        }
    }

    pub fn reconnect(&mut self) -> io::Result<()> {
        self.disconnect();

        match &mut self.backend {
            JournalBackend::UnixSocket { stream } => {
                let s = UnixStream::connect(&self.target_path)?;
                s.set_nonblocking(true)?;
                *stream = Some(s);
                Ok(())
            }
            JournalBackend::SystemdJournal {
                unit_filter,
                child,
                stdout,
            } => {
                let mut cmd = Command::new("journalctl");
                cmd.args(["--follow", "--no-tail", "--output=short", "--quiet"]);
                if let Some(filter) = unit_filter.as_deref() {
                    if filter.contains('=') {
                        cmd.arg(filter);
                    } else {
                        cmd.args(["-u", filter]);
                    }
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());

                let mut spawned = cmd.spawn()?;
                let out = spawned
                    .stdout
                    .take()
                    .ok_or_else(|| io::Error::other("failed to capture journalctl stdout"))?;
                if !RawSocketBridge::set_nonblocking(out.as_raw_fd()) {
                    let _ = spawned.kill();
                    let _ = spawned.wait();
                    return Err(io::Error::other("failed to set journalctl pipe nonblocking"));
                }
                *stdout = Some(out);
                *child = Some(spawned);
                Ok(())
            }
        }
    }

    /// Truly asynchronous non-blocking journal line waiter backed by Tokio's `AsyncFd`.
    pub async fn wait_and_drain<F>(&mut self, mut callback: F) -> Result<usize, io::Error>
    where
        F: FnMut(&[u8]),
    {
        if !self.is_connected() && self.reconnect().is_err() {
            tokio::time::sleep(Duration::from_secs(2)).await;
            return Ok(0);
        }

        if self.async_fd.is_none() {
            if let Some(fd) = self.current_raw_fd() {
                // SAFETY: `fd` stays valid until `disconnect()`, which explicitly drops
                // `self.async_fd` prior to dropping the owning `UnixStream` or `ChildStdout`.
                let registered =
                    unsafe { AsyncFd::register_with_interest(NonClosingFd(fd), Interest::READABLE)? };
                self.async_fd = Some(registered);
            }
        }

        if let Some(async_fd) = self.async_fd.as_ref() {
            let mut guard = async_fd.readable().await?;
            guard.clear_ready();
        } else {
            tokio::time::sleep(Duration::from_millis(250)).await;
            return Ok(0);
        }

        Ok(self.drain_available(&mut callback))
    }

    /// Reads available lines from the journal stream without blocking.
    pub fn poll_next_lines<F>(&mut self, mut callback: F) -> usize
    where
        F: FnMut(&[u8]),
    {
        if !self.is_connected() && self.reconnect().is_err() {
            return 0;
        }
        self.drain_available(&mut callback)
    }

    fn drain_available<F>(&mut self, callback: &mut F) -> usize
    where
        F: FnMut(&[u8]),
    {
        let mut lines_count = 0;
        let mut disconnected = false;

        loop {
            let buf_slice = self.line_buf.read_slice_mut();
            let read_res = match &mut self.backend {
                JournalBackend::UnixSocket {
                    stream: Some(stream),
                } => stream.read(buf_slice),
                JournalBackend::SystemdJournal {
                    stdout: Some(stdout),
                    ..
                } => stdout.read(buf_slice),
                _ => break,
            };

            match read_res {
                Ok(0) => {
                    disconnected = true;
                    break;
                }
                Ok(n) => {
                    lines_count += self.line_buf.process_read_bytes(n, &mut *callback);
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    break;
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(_) => {
                    disconnected = true;
                    break;
                }
            }
        }

        if disconnected {
            self.disconnect();
        }

        lines_count
    }
}

impl Drop for JournalWatcher {
    fn drop(&mut self) {
        self.disconnect();
    }
}
