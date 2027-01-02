//! Linux client for the fixed, socket-activated Python runtime helper.
use Error::{HelperUnavailable, InvalidProtocol};
use proxyforge_protocol::{Error, Job};
use serde_json::Value;
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::Path,
    time::{Duration, Instant},
};

pub(crate) struct Helper<'a> {
    path: &'a Path,
    uid: u32,
}

fn verify_peer(stream: &UnixStream, expected: u32) -> Result<(), Error> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let size = size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = size;
    // SAFETY: stream owns a live fd; both outputs point to initialized, writable
    // storage of the exact size expected by Linux SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len != size || cred.uid != expected {
        return Err(HelperUnavailable);
    }
    Ok(())
}

impl Helper<'_> {
    pub(crate) fn system() -> Self {
        Self {
            path: Path::new("/run/proxyforge-runtime.sock"),
            uid: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture(path: &Path, uid: u32) -> Helper<'_> {
        Helper { path, uid }
    }

    pub(crate) fn available(&self) -> bool {
        self.path.symlink_metadata().is_ok_and(|m| {
            m.file_type().is_socket() && m.uid() == self.uid && m.mode() & 0o002 == 0
        })
    }

    pub(crate) fn connect(&self) -> Result<Connection, Error> {
        if !self.available() {
            return Err(HelperUnavailable);
        }
        let socket =
            Socket::new(Domain::UNIX, Type::STREAM, None).map_err(|_| HelperUnavailable)?;
        let addr = SockAddr::unix(self.path).map_err(|_| HelperUnavailable)?;
        socket
            .connect_timeout(&addr, Duration::from_secs(2))
            .map_err(|_| HelperUnavailable)?;
        let stream: UnixStream = socket.into();
        verify_peer(&stream, self.uid)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| HelperUnavailable)?;
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|_| HelperUnavailable)?;
        Ok(Connection(stream))
    }
}

pub(crate) enum Service {
    Scan,
    Counters,
    Check,
    Renew,
}

pub(crate) fn trusted_file(path: &Path, limit: u64) -> Option<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let m = file.metadata().ok()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

pub(crate) fn marker(name: &str) -> bool {
    trusted_file(&Path::new("/opt/proxyforge-agent").join(name), 32)
        .is_some_and(|s| s.trim_ascii() == b"1")
}

pub(crate) struct Connection(UnixStream);

impl Connection {
    pub(crate) fn close(&self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }

    pub(crate) fn execute(
        &self,
        job: &Job,
        mut guard: impl FnMut() -> Result<(), Error>,
    ) -> Result<Value, Error> {
        let result = self.exchange(&job.runtime_request()?, 8192, 620, &mut guard)?;
        if !crate::jobs::valid_result(&result, true) {
            return Err(InvalidProtocol);
        }
        Ok(result)
    }

    pub(crate) fn service(
        &self,
        service: Service,
        guard: impl FnMut() -> Result<(), Error>,
    ) -> Result<Value, Error> {
        let (action, max, seconds) = match service {
            Service::Scan => ("adopt.scan_privileged", 65536, 15),
            Service::Counters => ("nft.read_user_counters", 131072, 10),
            Service::Check => ("acme.check_due", 32768, 15),
            Service::Renew => ("acme.renew_due", 32768, 600),
        };
        let reply = self.exchange(&serde_json::json!({"type":action}), max, seconds, guard)?;
        if reply["status"] != "success" || !reply["output"].is_object() || !reply["error"].is_null()
        {
            return Err(InvalidProtocol);
        }
        Ok(reply)
    }

    pub(crate) fn exchange(
        &self,
        request: &Value,
        max: usize,
        seconds: u64,
        mut guard: impl FnMut() -> Result<(), Error>,
    ) -> Result<Value, Error> {
        let mut bytes = serde_json::to_vec(request).map_err(|_| InvalidProtocol)?;
        bytes.push(b'\n');
        if bytes.len() > 1_572_864 {
            return Err(InvalidProtocol);
        }
        let mut stream = &self.0;
        guard()?;
        stream.write_all(&bytes).map_err(|_| HelperUnavailable)?;
        // Do not half-close: Python uses MSG_PEEK and treats EOF as cancellation.
        let started = Instant::now();
        let mut buffer = vec![0; max + 1];
        let mut used = 0;
        loop {
            guard()?;
            if started.elapsed() >= Duration::from_secs(seconds) {
                return Err(HelperUnavailable);
            }
            match stream.read(&mut buffer[used..]) {
                Ok(0) => return Err(InvalidProtocol),
                Ok(count) => used += count,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => return Err(HelperUnavailable),
            }
            if used > max {
                return Err(InvalidProtocol);
            }
            if let Some(end) = buffer[..used].iter().position(|b| *b == b'\n') {
                if end + 1 != used {
                    return Err(InvalidProtocol);
                }
                guard()?;
                let result = serde_json::from_slice(&buffer[..end]).map_err(|_| InvalidProtocol)?;

                return Ok(result);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "real-time 40 second lease fence"]
    fn stalled_renewal_closes_socket_at_fence() {
        use crate::lease::Lease;
        use proxyforge_protocol::Renewed;
        let (client, mut server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(46)))
            .unwrap();
        let connection = Connection(client);
        let started = Instant::now();
        let peer = std::thread::spawn(move || {
            let mut request = String::new();
            server.read_to_string(&mut request).unwrap();
            assert!(request.contains("acme.renew_due"));
            started.elapsed()
        });
        let confirm = || {
            Ok(Renewed {
                lease_until: f64::MAX,
            })
        };
        let result = Lease::confirm(confirm).unwrap().maintain(
            &connection,
            Duration::from_secs(10),
            || {
                std::thread::sleep(Duration::from_secs(33));
                confirm()
            },
            || panic!("late confirmation"),
            |guard| connection.service(Service::Renew, guard),
        );
        assert_eq!(result, Err(Error::JobRejected));
        let elapsed = peer.join().unwrap();
        eprintln!("peer EOF at {elapsed:?}");
        assert!((40.0..42.0).contains(&elapsed.as_secs_f64()));
    }

    #[test]
    fn rejects_wrong_kernel_peer_uid() {
        let (client, _server) = UnixStream::pair().unwrap();
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        assert_eq!(verify_peer(&client, uid), Ok(()));
        assert_eq!(
            verify_peer(&client, uid.wrapping_add(1)),
            Err(HelperUnavailable)
        );
    }
}
