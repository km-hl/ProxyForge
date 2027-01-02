//! Keep the socket reader independent of blocking controller requests. Losing
//! confirmation drops the socket even if an HTTP call is still waiting.
use crate::helper::Connection;
use proxyforge_protocol::{Error, Renewed};
use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy)]
pub(crate) struct Lease {
    since: Instant,
    until: f64,
}
impl Lease {
    pub(crate) fn confirm(renew: impl FnOnce() -> Result<Renewed, Error>) -> Result<Self, Error> {
        let since = Instant::now();
        let until = renew()?.lease_until;
        let lease = Self { since, until };
        lease.check()?;
        Ok(lease)
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::JobRejected)?;
        if self.until <= now.as_secs_f64() || self.since.elapsed() >= Duration::from_secs(40) {
            return Err(Error::JobRejected);
        }
        Ok(())
    }

    pub(crate) fn maintain<T>(
        mut self,
        connection: &Connection,
        interval: Duration,
        renew: impl Fn() -> Result<Renewed, Error> + Sync + Send,
        heartbeat: impl Fn() -> Result<(), Error> + Sync + Send,
        execute: impl FnOnce(&mut dyn FnMut() -> Result<(), Error>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        thread::scope(|scope| {
            let (stop, wait) = mpsc::channel::<()>();
            let (updates, rx) = mpsc::channel();
            let mut current = self;
            let worker = scope.spawn(move || -> Result<(), Error> {
                // Wake the socket reader and signal cancellation to Python on
                // any worker exit, even if the reader is blocked in recv().
                struct Disconnect<'a>(&'a Connection);
                impl Drop for Disconnect<'_> {
                    fn drop(&mut self) {
                        self.0.close();
                    }
                }
                let _disconnect = Disconnect(connection);
                loop {
                    let remaining = interval.saturating_sub(current.since.elapsed());
                    if !matches!(
                        wait.recv_timeout(remaining),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        return Ok(());
                    }
                    current.check()?;
                    let next = Self::confirm(&renew)?;
                    current.check()?;
                    updates.send(next).map_err(|_| Error::JobRejected)?;
                    current = next;
                    heartbeat()?;
                }
            });
            let result = execute(&mut || {
                loop {
                    match rx.try_recv() {
                        Ok(new) => self = new,
                        Err(mpsc::TryRecvError::Disconnected) => return Err(Error::JobRejected),
                        Err(mpsc::TryRecvError::Empty) => return self.check(),
                    }
                }
            });
            connection.close();
            drop(stop);
            worker.join().map_err(|_| Error::JobRejected)??;
            for new in rx {
                self = new;
            }
            self.check()?;
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn monotonic_fence_and_expired_wall_clock() {
        let old = Lease {
            since: Instant::now() - Duration::from_secs(40),
            until: f64::MAX,
        };
        assert_eq!(old.check(), Err(Error::JobRejected));
        assert!(Lease::confirm(|| Ok(Renewed { lease_until: 1.0 })).is_err());
    }
}
