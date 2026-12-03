//! Operator-owned local transport. Chain metadata can never select this path.
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::{
    fd::AsRawFd,
    unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
};

const MAX_HEADERS: usize = 32 * 1024;
const MAX_BODY: u64 = 16 * 1024 * 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn stage(stage: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{stage}: {error}"))
}

/// Validate at configuration time and again before every connection. A private
/// containing directory and peer credentials allow legitimate backend restart.
pub(super) fn validate_path(path: &Path) -> io::Result<()> {
    #[cfg(not(unix))]
    {
        let _ = path;
        return Err(invalid("local backend sockets require Unix"));
    }
    #[cfg(unix)]
    {
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return Err(invalid(
                "local backend socket requires a normalized absolute path",
            ));
        }
        // Reject symlinks at every path component, including the final socket.
        let mut prefix = std::path::PathBuf::new();
        for component in path.components() {
            prefix.push(component);
            match fs::symlink_metadata(&prefix) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(invalid("local socket path cannot contain symlinks"))
                }
                Ok(_) => {}
                Err(error) if prefix == path && error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let parent = path
            .parent()
            .ok_or_else(|| invalid("missing socket parent"))?;
        let metadata = fs::symlink_metadata(parent)?;
        // SAFETY: geteuid has no pointer arguments or side effects.
        let owner = unsafe { libc::geteuid() };
        if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
            return Err(invalid(
                "socket parent must be an owner-only directory owned by this process uid",
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
struct DeadlineStream {
    stream: UnixStream,
    deadline: Instant,
}

#[cfg(unix)]
impl DeadlineStream {
    fn ready(&self, events: libc::c_short) -> io::Result<()> {
        loop {
            let remaining = self
                .deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "local backend deadline"))?;
            let timeout = remaining
                .as_millis()
                .saturating_add(1)
                .min(i32::MAX as u128) as i32;
            let mut descriptor = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events,
                revents: 0,
            };
            // SAFETY: one initialized pollfd, valid fd owned by this stream.
            let result = unsafe { libc::poll(&mut descriptor, 1, timeout) };
            if result > 0 {
                return Ok(());
            }
            if result == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "local backend deadline",
                ));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

#[cfg(unix)]
impl Read for DeadlineStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            self.ready(libc::POLLIN)?;
            match self.stream.read(buffer) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                result => return result,
            }
        }
    }
}

#[cfg(unix)]
impl Write for DeadlineStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            self.ready(libc::POLLOUT)?;
            match self.stream.write(buffer) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                result => return result,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(unix)]
fn verify_peer(stream: &UnixStream) -> io::Result<()> {
    let mut uid: libc::uid_t = 0;
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let mut gid: libc::gid_t = 0;
        // SAFETY: valid connected fd and pointers to initialized uid/gid storage.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: valid fd and storage of the declared size.
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut credentials as *mut _ as *mut _,
                &mut length,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        uid = credentials.uid;
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    return Err(invalid(
        "peer credentials unsupported on this Unix platform",
    ));
    if uid != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "local backend peer uid mismatch",
        ));
    }
    Ok(())
}

pub(super) struct LocalResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Box<dyn Read + Send>,
}

#[cfg(unix)]
struct Body {
    reader: BufReader<DeadlineStream>,
    remaining: Option<u64>,
    total: u64,
    chunked: bool,
    chunk_remaining: u64,
    complete: bool,
}

#[cfg(unix)]
fn line(reader: &mut impl BufRead, budget: &mut usize) -> io::Result<String> {
    let mut bytes = Vec::new();
    let read = reader
        .take((*budget + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    if read == 0 || read > *budget || !bytes.ends_with(b"\r\n") {
        return Err(invalid("invalid or oversized local backend headers"));
    }
    *budget -= read;
    String::from_utf8(bytes).map_err(|_| invalid("invalid header encoding"))
}

#[cfg(unix)]
impl Read for Body {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.complete {
            return Ok(0);
        }
        if self.chunked && self.chunk_remaining == 0 {
            let mut budget = MAX_HEADERS;
            let header = line(&mut self.reader, &mut budget)?;
            self.chunk_remaining =
                u64::from_str_radix(header.trim().split(';').next().unwrap_or(""), 16)
                    .map_err(|_| invalid("invalid local backend chunk"))?;
            if self.chunk_remaining == 0 {
                while line(&mut self.reader, &mut budget)? != "\r\n" {}
                self.complete = true;
                return Ok(0);
            }
        }
        let limit = self.remaining.unwrap_or(u64::MAX).min(if self.chunked {
            self.chunk_remaining
        } else {
            u64::MAX
        });
        if limit == 0 {
            self.complete = true;
            return Ok(0);
        }
        let length = buffer.len().min(limit.min(usize::MAX as u64) as usize);
        let read = self.reader.read(&mut buffer[..length])?;
        if read == 0 && (self.chunked || self.remaining.is_some_and(|left| left != 0)) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated local backend response",
            ));
        }
        self.total += read as u64;
        if self.total > MAX_BODY {
            return Err(invalid("local backend response too large"));
        }
        if let Some(remaining) = &mut self.remaining {
            *remaining -= read as u64;
        }
        if self.chunked {
            self.chunk_remaining -= read as u64;
            if self.chunk_remaining == 0 {
                let mut delimiter = [0; 2];
                self.reader.read_exact(&mut delimiter)?;
                if delimiter != *b"\r\n" {
                    return Err(invalid("invalid chunk delimiter"));
                }
            }
        }
        Ok(read)
    }
}

pub(super) fn request(
    path: &Path,
    method: &str,
    route: &str,
    body: &[u8],
    timeout: Duration,
) -> io::Result<LocalResponse> {
    validate_path(path)?;
    #[cfg(not(unix))]
    {
        let _ = (method, route, body, timeout);
        Err(invalid("Unix required"))
    }
    #[cfg(unix)]
    {
        if !matches!(method, "GET" | "POST")
            || !matches!(
                route,
                "/v1/models"
                    | "/health"
                    | "/v1/chat/completions"
                    | "/v1/completions"
                    | "/v1/embeddings"
            )
        {
            return Err(invalid("unsupported local backend route"));
        }
        let deadline = Instant::now() + timeout;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(invalid(
                "backend socket must be owner-only and owned by this process uid",
            ));
        }
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket
            .connect_timeout(&socket2::SockAddr::unix(path)?, timeout)
            .map_err(|error| stage("connect", error))?;
        let stream: UnixStream = socket.into();
        verify_peer(&stream).map_err(|error| stage("peer credentials", error))?;
        // Readiness polling enforces a total deadline without changing socket
        // options after peer shutdown (Darwin rejects such changes with EINVAL).
        stream.set_nonblocking(true)?;
        let mut stream = DeadlineStream { stream, deadline };
        let header = format!("{method} {route} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(header.as_bytes())?;
        stream.write_all(body)?;
        let mut reader = BufReader::new(stream);
        let mut budget = MAX_HEADERS;
        let status_line = line(&mut reader, &mut budget)?;
        let mut status_fields = status_line.split_whitespace();
        if !matches!(status_fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
            return Err(invalid("invalid backend HTTP version"));
        }
        let status = status_fields
            .next()
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|code| (200..=599).contains(code))
            .ok_or_else(|| invalid("invalid backend HTTP status"))?;
        let mut content_type = "application/json".to_owned();
        let mut remaining = None;
        let mut chunked = false;
        loop {
            let header = line(&mut reader, &mut budget)?;
            if header == "\r\n" {
                break;
            }
            if header[..header.len() - 2]
                .bytes()
                .any(|byte| byte < 32 && byte != b'\t' || byte == 127)
            {
                return Err(invalid("invalid header control byte"));
            }
            let (name, value) = header
                .trim_end()
                .split_once(':')
                .ok_or_else(|| invalid("invalid backend header"))?;
            match name.to_ascii_lowercase().as_str() {
                "content-type" => content_type = value.trim().to_owned(),
                "content-length" => {
                    if remaining.is_some() {
                        return Err(invalid("duplicate content-length"));
                    }
                    let length = value
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| invalid("invalid content-length"))?;
                    if length > MAX_BODY {
                        return Err(invalid("local backend response too large"));
                    }
                    remaining = Some(length);
                }
                "transfer-encoding" => {
                    if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                        return Err(invalid("unsupported transfer-encoding"));
                    }
                    chunked = true;
                }
                _ => {}
            }
        }
        if chunked && remaining.is_some() {
            return Err(invalid("ambiguous backend body framing"));
        }
        Ok(LocalResponse {
            status,
            content_type,
            body: Box::new(Body {
                reader,
                remaining,
                total: 0,
                chunked,
                chunk_remaining: 0,
                complete: false,
            }),
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixListener,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    struct Fixture {
        path: std::path::PathBuf,
        directory: std::path::PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            static SEQUENCE: AtomicU64 = AtomicU64::new(0);
            let root = if cfg!(target_os = "macos") {
                "/private/tmp"
            } else {
                "/tmp"
            };
            let directory = std::path::PathBuf::from(format!(
                "{root}/nuls-local-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            Self {
                path: directory.join("backend.sock"),
                directory,
            }
        }
        fn listener(&self) -> UnixListener {
            let listener = UnixListener::bind(&self.path).unwrap();
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600)).unwrap();
            listener
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.directory).unwrap();
        }
    }

    #[test]
    fn validates_private_parent_without_requiring_a_live_backend() {
        let fixture = Fixture::new();
        assert!(validate_path(&fixture.path).is_ok());
        assert!(request(
            &fixture.path,
            "GET",
            "/health",
            b"",
            Duration::from_millis(50)
        )
        .is_err());
        std::fs::set_permissions(&fixture.directory, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(validate_path(&fixture.path).is_err());
    }

    #[test]
    fn rejects_symlinks_and_nonprivate_socket_before_sending_data() {
        let fixture = Fixture::new();
        let _listener = fixture.listener();
        let link = fixture.directory.join("link.sock");
        std::os::unix::fs::symlink(&fixture.path, &link).unwrap();
        assert!(validate_path(&link).is_err());
        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(request(
            &fixture.path,
            "GET",
            "/health",
            b"",
            Duration::from_millis(50)
        )
        .is_err());
    }

    fn response(body: &'static [u8]) -> io::Result<Vec<u8>> {
        let fixture = Fixture::new();
        let listener = fixture.listener();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = [0; 4096];
            stream.read(&mut input).unwrap();
            stream.write_all(body).unwrap();
        });
        let result = request(&fixture.path, "GET", "/health", b"", Duration::from_secs(1))
            .and_then(|mut response| {
                let mut body = Vec::new();
                response.body.read_to_end(&mut body)?;
                Ok(body)
            });
        worker.join().unwrap();
        result
    }

    #[test]
    fn decodes_chunked_body_and_rejects_ambiguous_truncated_and_oversized_frames() {
        assert_eq!(
            response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
                .unwrap(),
            b"abc"
        );
        for body in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: a\rb\r\n\r\n",
        ] {
            assert!(response(body).is_err());
        }
    }

    #[test]
    fn verifies_the_connected_peer_for_repeated_connections() {
        let fixture = Fixture::new();
        let listener = fixture.listener();
        let worker = thread::spawn(move || {
            for _ in 0..200 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut input = [0; 4096];
                stream.read(&mut input).unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .unwrap();
            }
        });
        for _ in 0..200 {
            let mut response =
                request(&fixture.path, "GET", "/health", b"", Duration::from_secs(1)).unwrap();
            let mut body = Vec::new();
            response.body.read_to_end(&mut body).unwrap();
            assert_eq!(body, b"{}");
        }
        worker.join().unwrap();
    }

    #[test]
    fn backend_dribbling_cannot_extend_the_absolute_deadline() {
        let fixture = Fixture::new();
        let listener = fixture.listener();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = [0; 4096];
            stream.read(&mut input).unwrap();
            for byte in b"HTTP/1.1 200 OK\r\n\r\n" {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });
        let started = Instant::now();
        assert!(request(
            &fixture.path,
            "GET",
            "/health",
            b"",
            Duration::from_millis(60)
        )
        .is_err());
        assert!(started.elapsed() < Duration::from_millis(250));
        worker.join().unwrap();
    }
}
