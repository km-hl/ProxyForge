//! Keep telemetry, probes and periodic certificate work off the lease thread.
use crate::{
    config::Config,
    exits,
    helper::{Helper, Service},
    jobs::binding,
    traffic,
    transport::Controller,
};
use proxyforge_protocol::Error;
use serde_json::Value;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

fn certificates(mut request: impl FnMut(Service) -> Result<Value, Error>) -> Result<(), Error> {
    let check = request(Service::Check)?;
    if check["output"]["due_count"]
        .as_u64()
        .ok_or(Error::InvalidProtocol)?
        > 0
    {
        request(Service::Renew)?;
    }
    Ok(())
}

#[derive(Default)]
pub struct Maintenance {
    enabled: Arc<AtomicBool>,
    exits: Option<JoinHandle<()>>,
    traffic: Option<JoinHandle<Result<(), Error>>>,
    certificates: Option<JoinHandle<Result<(), Error>>>,
    next_check: Option<Instant>,
}

impl Maintenance {
    pub fn pause(&self) {
        self.enabled.store(false, Ordering::Release)
    }
    pub fn tick(
        &mut self,
        client: &Controller,
        cfg: &Config,
        path: &Path,
        once: bool,
    ) -> Result<(), Error> {
        self.enabled.store(true, Ordering::Release);
        if self.traffic.as_ref().is_some_and(|t| t.is_finished()) {
            let res = self
                .traffic
                .take()
                .unwrap()
                .join()
                .map_err(|_| Error::InvalidConfig)?;
            match res {
                Err(Error::CredentialRejected) => return Err(Error::CredentialRejected),
                Err(_) => eprintln!("Traffic synchronization unavailable"),
                Ok(()) => (),
            }
        }
        if self.traffic.is_none() {
            let (client, cfg, path, enabled) = (
                client.clone(),
                cfg.clone(),
                path.to_owned(),
                self.enabled.clone(),
            );
            let flush = move || {
                traffic::flush(&path, &cfg.instance_id, |body| {
                    if !enabled.load(Ordering::Acquire) {
                        return Err(Error::JobRejected);
                    }
                    client.post("/api/agent/traffic", body, cfg.token.as_deref())
                })
            };
            if once {
                return flush();
            }
            self.traffic = Some(thread::spawn(flush));
        }
        if self.exits.as_ref().is_none_or(|t| t.is_finished()) {
            let (client, cfg, path, enabled) = (
                client.clone(),
                cfg.clone(),
                path.to_owned(),
                self.enabled.clone(),
            );
            self.exits = Some(thread::spawn(move || {
                let mut schedule = exits::Schedule::default();
                let identity = binding(&cfg);
                while enabled.load(Ordering::Acquire) {
                    let res = schedule.poll(&path, &identity, |body| {
                        if !enabled.load(Ordering::Acquire) {
                            return Err(Error::JobRejected);
                        }
                        client.post("/api/agent/best-exit", body, cfg.token.as_deref())
                    });
                    if matches!(res, Err(Error::CredentialRejected)) {
                        break;
                    }
                    thread::sleep(Duration::from_secs(if res.is_err() { 15 } else { 1 }));
                }
            }));
        }
        if self.certificates.as_ref().is_some_and(|t| t.is_finished())
            && !matches!(self.certificates.take().unwrap().join(), Ok(Ok(())))
        {
            self.next_check = Some(Instant::now() + Duration::from_secs(300));
            eprintln!("Certificate check unavailable");
        }
        if self.certificates.is_none() && self.next_check.is_none_or(|when| when <= Instant::now())
        {
            self.next_check = Some(Instant::now() + Duration::from_secs(12 * 3600));
            let enabled = self.enabled.clone();
            self.certificates = Some(thread::spawn(move || {
                certificates(|action| {
                    Helper::system().connect()?.service(action, || {
                        if enabled.load(Ordering::Acquire) {
                            Ok(())
                        } else {
                            Err(Error::JobRejected)
                        }
                    })
                })
            }));
        }
        Ok(())
    }
}
impl Drop for Maintenance {
    fn drop(&mut self) {
        self.pause()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renew_only_when_due() {
        for n in [0, 2] {
            let mut renewed = false;
            certificates(|action| match action {
                Service::Check => Ok(serde_json::json!({"output":{"due_count":n}})),
                Service::Renew => {
                    renewed = true;
                    Ok(Value::Null)
                }
                _ => panic!(),
            })
            .unwrap();
            assert_eq!(renewed, n > 0);
        }
    }
}
