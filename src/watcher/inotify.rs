use super::{LineBuffer, NonClosingFd};
use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

/// Non-blocking, zero-allocation log file reader using inotify + Tokio AsyncFd (or epoll in sync mode).
/// Handles log rotations (`IN_MOVE_SELF`, `IN_DELETE_SELF`, `IN_ATTRIB`) automatically without blocking
/// the single-threaded Tokio runtime.
pub struct InotifyWatcher {
    file_path: PathBuf,
    file_fd: RawFd,
    inotify_fd: RawFd,
    epoll_fd: RawFd,
    watch_desc: i32,
    async_fd: Option<AsyncFd<NonClosingFd>>,
    line_buf: LineBuffer,
    seek_to_end: bool,
    reopen_attempts: u32,
}

impl InotifyWatcher {
    pub fn new<P: AsRef<Path>>(file_path: P, seek_to_end: bool) -> Result<Self, io::Error> {
        let path_buf = file_path.as_ref().to_path_buf();
        let mut watcher = Self {
            file_path: path_buf,
            file_fd: -1,
            inotify_fd: -1,
            epoll_fd: -1,
            watch_desc: -1,
            async_fd: None,
            line_buf: LineBuffer::new(),
            seek_to_end,
            reopen_attempts: 0,
        };

        // Try initial open (if file already exists)
        let _ = watcher.open_and_watch();
        Ok(watcher)
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    pub fn is_active(&self) -> bool {
        self.file_fd >= 0 && self.watch_desc >= 0
    }

    /// Number of oversized log lines scanned as head+tail instead of dropped.
    #[inline]
    pub fn truncated_lines(&self) -> u64 {
        self.line_buf.truncated_lines()
    }

    fn ensure_inotify_fd(&mut self) -> Result<(), io::Error> {
        if self.inotify_fd >= 0 {
            return Ok(());
        }

        let ifd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if ifd < 0 {
            return Err(io::Error::last_os_error());
        }

        let efd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if efd < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(ifd) };
            return Err(err);
        }

        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: ifd as u64,
        };
        let ret = unsafe { libc::epoll_ctl(efd, libc::EPOLL_CTL_ADD, ifd, &mut event) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(ifd);
                libc::close(efd);
            }
            return Err(err);
        }

        self.inotify_fd = ifd;
        self.epoll_fd = efd;
        Ok(())
    }

    fn open_and_watch(&mut self) -> Result<(), io::Error> {
        self.close_current();

        if !self.file_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Log file does not exist yet",
            ));
        }

        let c_path = CString::new(self.file_path.to_string_lossy().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        if self.seek_to_end {
            unsafe { libc::lseek(fd, 0, libc::SEEK_END) };
        }

        if let Err(err) = self.ensure_inotify_fd() {
            unsafe { libc::close(fd) };
            return Err(err);
        }

        let mask = libc::IN_MODIFY | libc::IN_MOVE_SELF | libc::IN_DELETE_SELF | libc::IN_ATTRIB;
        let wd = unsafe { libc::inotify_add_watch(self.inotify_fd, c_path.as_ptr(), mask) };
        if wd < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        self.file_fd = fd;
        self.watch_desc = wd;
        Ok(())
    }

    fn close_current(&mut self) {
        if self.watch_desc >= 0 && self.inotify_fd >= 0 {
            unsafe { libc::inotify_rm_watch(self.inotify_fd, self.watch_desc) };
            self.watch_desc = -1;
        }
        if self.file_fd >= 0 {
            unsafe { libc::close(self.file_fd) };
            self.file_fd = -1;
        }
    }

    /// Truly asynchronous non-blocking log line waiter backed by Tokio's reactor (`AsyncFd`).
    /// Never blocks the `current_thread` runtime and consumes zero CPU while idle.
    pub async fn wait_and_drain<F>(&mut self, mut callback: F) -> Result<usize, io::Error>
    where
        F: FnMut(&[u8]),
    {
        if self.file_fd < 0 {
            if self.open_and_watch().is_ok() {
                if self.reopen_attempts > 0 {
                    tracing::info!(
                        "Log file {} opened after {} retry attempt(s)",
                        self.file_path.display(),
                        self.reopen_attempts
                    );
                    self.reopen_attempts = 0;
                }
                return Ok(self.drain_file_to_eof(&mut callback));
            }
            // Log may not exist yet (early boot, rotated away). Keep retrying with bounded backoff
            // instead of failing the worker permanently.
            self.reopen_attempts = self.reopen_attempts.saturating_add(1);
            if self.reopen_attempts == 1 || self.reopen_attempts.is_multiple_of(60) {
                tracing::warn!(
                    "Log file {} not available (attempt {}), retrying",
                    self.file_path.display(),
                    self.reopen_attempts
                );
            }
            let delay_ms = (100 * self.reopen_attempts as u64).min(1000);
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            return Ok(0);
        }

        if self.async_fd.is_none() && self.inotify_fd >= 0 {
            // SAFETY: `self.inotify_fd` remains open and valid until `InotifyWatcher::drop`,
            // which explicitly drops `self.async_fd` before calling `libc::close(self.inotify_fd)`.
            let registered = unsafe {
                AsyncFd::register_with_interest(NonClosingFd(self.inotify_fd), Interest::READABLE)?
            };
            self.async_fd = Some(registered);
        }

        if let Some(async_fd) = self.async_fd.as_ref() {
            let mut guard = async_fd.readable().await?;
            guard.clear_ready();
            let lines = self.drain_inotify_events(&mut callback);
            Ok(lines)
        } else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(0)
        }
    }

    /// Synchronous epoll-backed poller (used by unit/integration tests and non-async callers).
    pub fn poll_next_lines<F>(
        &mut self,
        timeout_ms: i32,
        mut callback: F,
    ) -> Result<usize, io::Error>
    where
        F: FnMut(&[u8]),
    {
        if self.file_fd < 0 {
            if self.open_and_watch().is_ok() {
                return Ok(self.drain_file_to_eof(&mut callback));
            }
            if timeout_ms > 0 {
                std::thread::sleep(Duration::from_millis(timeout_ms as u64));
            }
            return Ok(0);
        }

        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
        let nfds = unsafe {
            libc::epoll_wait(
                self.epoll_fd,
                events.as_mut_ptr(),
                events.len() as i32,
                timeout_ms,
            )
        };

        if nfds < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                return Ok(0);
            }
            return Err(err);
        }

        if nfds == 0 {
            return Ok(0);
        }

        Ok(self.drain_inotify_events(&mut callback))
    }

    fn drain_inotify_events<F>(&mut self, callback: &mut F) -> usize
    where
        F: FnMut(&[u8]),
    {
        let mut total_lines = 0;
        let mut inotify_buf = [0u8; 4096];

        loop {
            let n = unsafe {
                libc::read(
                    self.inotify_fd,
                    inotify_buf.as_mut_ptr() as *mut libc::c_void,
                    inotify_buf.len(),
                )
            };

            if n <= 0 {
                break;
            }

            let mut offset = 0;
            let n_read = n as usize;

            while offset + std::mem::size_of::<libc::inotify_event>() <= n_read {
                let event_ptr =
                    unsafe { &*(inotify_buf[offset..].as_ptr() as *const libc::inotify_event) };

                let mask = event_ptr.mask;
                offset += std::mem::size_of::<libc::inotify_event>() + event_ptr.len as usize;

                if (mask & (libc::IN_MOVE_SELF | libc::IN_DELETE_SELF)) != 0 {
                    // Log rotation detected:
                    // 1. Drain remaining bytes in old file
                    total_lines += self.drain_file_to_eof(&mut *callback);

                    // 2. Read newly created replacement file from byte 0
                    self.seek_to_end = false;
                    self.line_buf.reset();
                    self.close_current();

                    // 3. Reopen replacement log file if already created
                    if self.open_and_watch().is_ok() {
                        total_lines += self.drain_file_to_eof(&mut *callback);
                    }
                } else if (mask & (libc::IN_MODIFY | libc::IN_ATTRIB)) != 0 {
                    total_lines += self.drain_file_to_eof(&mut *callback);
                }
            }
        }

        total_lines
    }

    /// Reads all currently available bytes from `file_fd` up to EOF and emits complete lines.
    pub fn drain_file_to_eof<F>(&mut self, mut callback: F) -> usize
    where
        F: FnMut(&[u8]),
    {
        if self.file_fd < 0 {
            return 0;
        }

        // copytruncate rotation: the inode is reused and the file shrinks. Without this check the
        // read offset sits past EOF forever and the jail goes blind. Detect shrink and rewind.
        // Only when the path still resolves to the same inode; a replaced file is handled by
        // reopen-on-move instead, rewinding here would replay the rotated content twice.
        let same_inode = {
            use std::os::unix::io::FromRawFd;
            // SAFETY: `file_fd` is a valid, owned descriptor; wrapper prevents closing it.
            let borrowed =
                std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(self.file_fd) });
            match (borrowed.metadata(), std::fs::metadata(&self.file_path)) {
                (Ok(a), Ok(b)) => {
                    use std::os::unix::fs::MetadataExt;
                    a.dev() == b.dev() && a.ino() == b.ino()
                }
                _ => false,
            }
        };
        if same_inode {
            if let Ok(meta) = std::fs::metadata(&self.file_path) {
                let pos = unsafe { libc::lseek(self.file_fd, 0, libc::SEEK_CUR) };
                if pos > 0 && meta.len() < pos as u64 {
                    unsafe { libc::lseek(self.file_fd, 0, libc::SEEK_SET) };
                    self.line_buf.reset();
                    tracing::info!(
                        "Detected log truncation (copytruncate) on {}: rewound from {} to 0",
                        self.file_path.display(),
                        pos
                    );
                }
            }
        }

        let mut lines_count = 0;

        loop {
            let buf_slice = self.line_buf.read_slice_mut();
            let n = unsafe {
                libc::read(
                    self.file_fd,
                    buf_slice.as_mut_ptr() as *mut libc::c_void,
                    buf_slice.len(),
                )
            };

            if n <= 0 {
                break;
            }

            lines_count += self.line_buf.process_read_bytes(n as usize, &mut callback);
        }

        lines_count
    }
}

impl Drop for InotifyWatcher {
    fn drop(&mut self) {
        // Deregister from Tokio reactor before closing underlying file descriptors
        self.async_fd = None;
        self.close_current();
        if self.epoll_fd >= 0 {
            unsafe { libc::close(self.epoll_fd) };
        }
        if self.inotify_fd >= 0 {
            unsafe { libc::close(self.inotify_fd) };
        }
    }
}
