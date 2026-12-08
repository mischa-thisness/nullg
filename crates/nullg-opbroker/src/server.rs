//! Unix domain socket listener and connection handler for `nullg-opbroker`.

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs;
    use std::io::{self, Write};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use crate::broker::{read_bounded_request_line, BrokerResponse, BrokerService};
    use crate::cli::ListenMode;
    use crate::linux_sys::{
        peer_credentials, set_cloexec, take_systemd_unix_listener, wait_readable,
    };
    use crate::op_runner::SecretFetcher;
    use crate::peer::{inspect_linux_peer, DenyReason};
    use crate::ratelimit::Clock;

    /// Maximum concurrent client handlers (matches `Backlog=16` in `nullg-opbroker.socket`).
    const MAX_CONCURRENT_CONNS: usize = 16;

    /// Per-connection I/O timeout to prevent slowloris resource exhaustion.
    const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(5);

    /// Acquires the listening `UnixListener` from systemd socket activation or direct path binding.
    pub fn bind_listener(mode: &ListenMode) -> io::Result<UnixListener> {
        match mode {
            ListenMode::SocketActivation => take_systemd_unix_listener(),
            ListenMode::DirectSocket(path) => bind_direct_socket(path),
        }
    }

    fn bind_direct_socket(path: &Path) -> io::Result<UnixListener> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_socket() {
                fs::remove_file(path)?;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to overwrite non-socket path",
                ));
            }
        }
        let listener = UnixListener::bind(path)?;
        set_cloexec(listener.as_raw_fd())?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        Ok(listener)
    }

    /// Runs the Unix socket accept loop until `shutdown` becomes `true` (or fatal accept error).
    pub fn serve_until<F, C, W>(
        listener: UnixListener,
        service: Arc<BrokerService<F, C, W>>,
        shutdown: Arc<AtomicBool>,
    ) -> io::Result<()>
    where
        F: SecretFetcher + 'static,
        C: Clock + 'static,
        W: Write + Send + 'static,
    {
        listener.set_nonblocking(true)?;
        let active = Arc::new(AtomicUsize::new(0));

        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    let prev = active.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_CONCURRENT_CONNS {
                        active.fetch_sub(1, Ordering::AcqRel);
                        let mut s = stream;
                        let _ = BrokerResponse::Deny(DenyReason::RateLimited).write_wire(&mut s);
                        continue;
                    }
                    let svc = Arc::clone(&service);
                    let active_ref = Arc::clone(&active);
                    thread::spawn(move || {
                        let _guard = ActiveGuard(active_ref);
                        handle_stream(stream, &svc);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let _ = wait_readable(listener.as_raw_fd(), 250);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }

        Ok(())
    }

    struct ActiveGuard(Arc<AtomicUsize>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Handles a single accepted Linux `UnixStream` using `SO_PEERCRED` + `/proc/<pid>/*`.
    pub fn handle_stream<F, C, W>(mut stream: UnixStream, service: &BrokerService<F, C, W>)
    where
        F: SecretFetcher,
        C: Clock,
        W: Write + Send,
    {
        let _ = set_cloexec(stream.as_raw_fd());
        let _ = stream.set_read_timeout(Some(STREAM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(STREAM_IO_TIMEOUT));

        // Capture peer credentials & /proc snapshot immediately while peer holds socket open.
        let peer_info = peer_credentials(stream.as_raw_fd())
            .ok()
            .map(inspect_linux_peer);

        let response = match read_bounded_request_line(&mut stream) {
            Ok(raw_line) => service.handle_request(peer_info.as_ref(), &raw_line),
            Err(reason) => {
                // Route malformed lines through handle_request so an audit record is still emitted.
                let _ = reason;
                service.handle_request(peer_info.as_ref(), b"")
            }
        };

        let _ = response.write_wire(&mut stream);
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{bind_listener, handle_stream, serve_until};
