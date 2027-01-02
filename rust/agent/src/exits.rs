//! Measure only the entry-to-exit TCP handshake. The Controller owns selection,
//! hysteresis and deployment. No proxy traffic is relayed here.
use crate::{
    addresses::public,
    config::{read_private, write_private},
};
use proxyforge_protocol::{Error, Error::InvalidConfig, id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{TcpStream, ToSocketAddrs},
    path::Path,
    thread,
    time::{Duration, Instant},
};

#[derive(Serialize, Deserialize)]
struct Target {
    id: String,
    host: String,
    port: u16,
}
#[derive(Serialize, Deserialize)]
struct Group {
    id: String,
    interval: u64,
    targets: Vec<Target>,
}
#[derive(Serialize, Deserialize)]
struct Plan {
    binding: Value,
    groups: Vec<Group>,
}

fn target(v: &Value) -> Option<Target> {
    let (host, port) = v["addr"].as_str()?.rsplit_once(':')?;
    let host = v["probe_host"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(host)
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = match v["probe_port"].as_u64().unwrap_or(0) {
        0 => port.parse().ok()?,
        p => u16::try_from(p).ok()?,
    };
    if host.is_empty()
        || host.len() > 253
        || port == 0
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(Target {
        id: v["id"].as_str()?.into(),
        host: host.into(),
        port,
    })
}
pub(crate) fn save(path: &Path, binding: Value, spec: &Value) -> Result<(), Error> {
    let mut groups = Vec::new();
    for g in spec["best_exit_groups"].as_array().into_iter().flatten() {
        let Some(key) = g["id"].as_str().filter(|v| id(v)) else {
            continue;
        };
        let targets = g["exits"]
            .as_array()
            .ok_or(InvalidConfig)?
            .iter()
            .map(target)
            .collect::<Option<Vec<_>>>()
            .ok_or(InvalidConfig)?;
        groups.push(Group {
            id: key.into(),
            interval: g["probe_interval"].as_u64().unwrap_or(15).clamp(5, 300),
            targets,
        });
    }
    write_private(
        &path.with_file_name("best-exit.json"),
        &serde_json::to_vec(&Plan { binding, groups }).map_err(|_| InvalidConfig)?,
    )
}

fn measure(t: &Target) -> Value {
    let addr = (t.host.as_str(), t.port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut ips| ips.find(|addr| public(addr.ip())));
    sample(|| {
        let start = Instant::now();
        TcpStream::connect_timeout(&addr?, Duration::from_millis(1500)).ok()?;
        Some(start.elapsed().as_secs_f64() * 1000.0)
    })
}
fn sample(mut probe: impl FnMut() -> Option<f64>) -> Value {
    let mut total = 0.;
    let mut successes = 0;
    for _ in 0..3 {
        if let Some(ms) = probe() {
            successes += 1;
            total += ms;
        }
    }
    json!({"entry_latency_ms":total/f64::from(successes.max(1)),"entry_loss_pct":100.*f64::from(3-successes)/3.})
}

#[derive(Default)]
pub(crate) struct Schedule(HashMap<String, Instant>);
impl Schedule {
    pub(crate) fn poll(
        &mut self,
        path: &Path,
        binding: &Value,
        send: impl Fn(&Value) -> Result<Value, Error>,
    ) -> Result<(), Error> {
        let file = path.with_file_name("best-exit.json");
        if !file.try_exists().map_err(|_| InvalidConfig)? {
            return Ok(());
        }
        let raw = read_private(&file, 524288)?;
        let plan: Plan = serde_json::from_slice(&raw).map_err(|_| InvalidConfig)?;
        if plan.binding != *binding || plan.groups.len() > 32 {
            return Err(InvalidConfig);
        }
        self.0
            .retain(|key, _| plan.groups.iter().any(|g| g.id == *key));
        for group in plan.groups {
            if group.targets.is_empty() || group.targets.len() > 16 || !id(&group.id) {
                return Err(InvalidConfig);
            }
            if self.0.get(&group.id).is_some_and(|t| *t > Instant::now()) {
                continue;
            }
            self.0.insert(
                group.id.clone(),
                Instant::now() + Duration::from_secs(group.interval.clamp(5, 300)),
            );
            let probes = thread::scope(|scope| {
                let tasks: Vec<_> = group
                    .targets
                    .iter()
                    .map(|t| scope.spawn(|| (t.id.clone(), measure(t))))
                    .collect();
                tasks
                    .into_iter()
                    .map(|h| h.join().map_err(|_| InvalidConfig))
                    .collect::<Result<serde_json::Map<_, _>, _>>()
            })?;
            if read_private(&file, 524288)? != raw {
                return Ok(());
            }
            send(
                &json!({"instance_id":binding["instance_id"],"group_id":group.id,"probes":probes}),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_and_loss() {
        let t = target(&json!({"id":"e","addr":"[2001:db8::1]:443","probe_port":8443})).unwrap();
        assert_eq!(t.host, "2001:db8::1");
        assert_eq!(t.port, 8443);
        let mut probes = [None, Some(12.), Some(14.)].into_iter();
        let out = sample(|| probes.next().unwrap());
        assert_eq!(out["entry_latency_ms"], 13.);
        assert!((out["entry_loss_pct"].as_f64().unwrap() - 33.3333).abs() < 0.001);
        assert_eq!(sample(|| None)["entry_loss_pct"], 100.);
    }
}
