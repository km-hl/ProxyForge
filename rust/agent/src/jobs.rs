//! Capability-gated job execution and durable, identity-bound replay.
use crate::{
    adoption,
    config::{Config, read_private, write_private},
    helper::{self, Helper, Service},
    lease::Lease,
    status,
    transport::Controller,
};
use Error::{InvalidConfig, InvalidProtocol};
use proxyforge_protocol::{
    Claim, Error, HEARTBEAT, HeartbeatReply, Renewed, Status, VERSION, id, runtime_action,
    runtime_error, singbox_action,
};
use serde_json::{Value, json};
use std::{collections::HashSet, path::Path, time::Duration};

const MAX_BYTES: u64 = 262144;
const MAX_ENTRIES: usize = 128;

pub(crate) fn valid_result(result: &Value, runtime: bool) -> bool {
    if !result
        .as_object()
        .is_some_and(|o| o.len() == 3 && o.contains_key("output") && o.contains_key("error"))
    {
        return false;
    }
    match result["status"].as_str() {
        Some("success") => {
            result["error"].is_null()
                && serde_json::from_value::<Status>(result["output"].clone())
                    .is_ok_and(|s| s.valid())
        }
        Some("failed") => {
            result["output"].is_null()
                && if runtime {
                    result["error"].as_str().is_some_and(runtime_error)
                } else {
                    result["error"] == "probe_failed"
                }
        }
        _ => false,
    }
}

fn journal(path: &Path, cfg: &Config) -> Result<Vec<Value>, Error> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(_) => return Err(InvalidConfig),
        _ => (),
    }
    let mut data: Value =
        serde_json::from_slice(&read_private(path, MAX_BYTES)?).map_err(|_| InvalidConfig)?;
    if !data.as_object().is_some_and(|v| v.len() == 2) || data["binding"] != binding(cfg) {
        return Err(InvalidConfig);
    }
    let Value::Array(entries) = data["entries"].take() else {
        return Err(InvalidConfig);
    };
    if entries.len() > MAX_ENTRIES {
        return Err(InvalidConfig);
    }
    let mut seen = HashSet::new();
    for entry in &entries {
        let identity = &entry["identity"];
        let key = identity["id"].as_str().ok_or(InvalidConfig)?;
        let action = identity["type"].as_str().ok_or(InvalidConfig)?;
        let runtime = runtime_action(action);
        let valid_identity = if runtime {
            identity.as_object().is_some_and(|o| o.len() == 3)
                && identity["deployment_revision"].as_str().is_some_and(|s| {
                    s.len() == 64 && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
                })
        } else {
            identity == &status_identity(key)
                || (action == "adopt_scan"
                    && identity == &json!({"id":key,"type":action,"deployment_revision":null}))
        };
        if !id(key)
            || !seen.insert(key)
            || !entry.as_object().is_some_and(|v| v.len() == 2)
            || !valid_identity
            || if action == "adopt_scan" && entry["result"]["status"] == "success" {
                let result = &entry["result"];
                !(result
                    .as_object()
                    .is_some_and(|o| o.len() == 3 && o.contains_key("error"))
                    && result["error"].is_null()
                    && adoption::valid_scan(&result["output"]))
            } else {
                !valid_result(&entry["result"], runtime)
            }
        {
            return Err(InvalidConfig);
        }
    }
    Ok(entries)
}

pub(crate) fn binding(cfg: &Config) -> Value {
    json!({"controller":cfg.controller,"instance_id":cfg.instance_id,"agent_id":cfg.agent_id})
}
fn status_identity(key: &str) -> Value {
    json!({"id":key,"type":"singbox.status","deployment_revision":null})
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Inventory,
    Status,
    Runtime,
    Managed,
}

impl Mode {
    pub fn advertise(self, metadata: &mut Value) -> Self {
        if self == Self::Inventory {
            return self;
        }
        if matches!(self, Self::Runtime | Self::Managed) {
            let platform = matches!(
                (metadata["os"].as_str(), metadata["os_version"].as_str()),
                (Some("debian"), Some("12" | "13")) | (Some("ubuntu"), Some("22.04" | "24.04"))
            );
            if !platform
                || !matches!(metadata["arch"].as_str(), Some("amd64" | "arm64"))
                || !Helper::system().available()
            {
                return Self::Inventory;
            }
            if self == Self::Runtime {
                metadata["singbox_jobs_only"] = true.into();
            } else {
                for name in ["deployment", "landing", "chain", "gost"] {
                    if helper::marker(&format!("{name}-protocol")) {
                        metadata[format!("{name}_protocol_version")] = VERSION.into();
                    }
                }
                let nft =
                    helper::trusted_file(Path::new("/var/lib/proxyforge-runtime/nft-capable"), 16);
                metadata["nftables_capable"] = json!(nft.as_ref().map(|s| s.trim_ascii() == b"1"));
            }
            metadata["runtime_protocol_version"] = VERSION.into();
            metadata["supported"] = true.into();
        } else {
            metadata["status_jobs_only"] = true.into();
        }
        metadata["job_protocol_version"] = VERSION.into();
        self
    }
}

pub fn compatible(reply: &HeartbeatReply) -> bool {
    reply.compatible && reply.protocol_version == VERSION && reply.job_protocol_version == VERSION
}

pub fn process(
    controller: &Controller,
    cfg: &Config,
    path: &Path,
    mode: Mode,
    metadata: &Value,
) -> Result<(), Error> {
    if mode == Mode::Inventory {
        return Ok(());
    }
    let helper = Helper::system();
    let runtime = matches!(mode, Mode::Runtime | Mode::Managed).then_some(&helper);
    run(
        cfg,
        path,
        runtime,
        metadata,
        Duration::from_secs(10),
        |url, body, timeout| controller.post_with_timeout(url, body, cfg.token.as_deref(), timeout),
    )
}

fn run(
    cfg: &Config,
    path: &Path,
    helper: Option<&Helper<'_>>,
    metadata: &Value,
    interval: Duration,
    post: impl Fn(&str, &Value, Duration) -> Result<Value, Error> + Sync,
) -> Result<(), Error> {
    let path = path.with_file_name("job-results.json");
    let mut entries = journal(&path, cfg)?;
    let normal = Duration::from_secs(15);
    let short = Duration::from_secs(4);
    let claim = post(
        "/api/agent/jobs/claim",
        &json!({"instance_id":cfg.instance_id}),
        normal,
    )?;
    if claim.get("job").is_none() {
        return Err(InvalidProtocol);
    }
    let Claim { job } = serde_json::from_value(claim).map_err(|_| InvalidProtocol)?;
    let Some(job) = job else { return Ok(()) };
    let runtime = if job.action == "singbox.status" {
        job.validate_status()?;
        None
    } else {
        if metadata["singbox_jobs_only"] == true && !singbox_action(&job.action) {
            return Err(InvalidProtocol);
        }
        if job.action == "adopt_scan" {
            adoption::validate_job(&job)?;
        } else {
            job.runtime_request()?;
            if let Some((kind, _)) = job.action.split_once('.')
                && matches!(kind, "gost" | "chain" | "deployment" | "landing")
                && metadata[format!("{kind}_protocol_version")] != VERSION
            {
                return Err(InvalidProtocol);
            }
        }
        Some(helper.ok_or(InvalidProtocol)?)
    };
    let identity =
        json!({"id":job.id,"type":job.action,"deployment_revision":job.deployment_revision});
    let previous = entries.iter().find(|e| e["identity"]["id"] == job.id);
    if previous.is_some_and(|e| e["identity"] != identity) {
        return Err(InvalidProtocol);
    }
    let send = |action: &str, body: &Value, timeout| {
        post(
            &format!("/api/agent/jobs/{}/{action}", job.id),
            body,
            timeout,
        )
    };
    let lease = job.lease();
    if send("start", &lease, normal)?["status"] != "running" {
        return Err(InvalidProtocol);
    }
    let result = if let Some(previous) = previous {
        previous["result"].clone()
    } else {
        let renew = || -> Result<Renewed, Error> {
            serde_json::from_value(send("renew", &lease, short)?).map_err(|_| InvalidProtocol)
        };
        let guard = Lease::confirm(renew)?;
        let result = if let Some(helper) = runtime {
            let heartbeat = || {
                let reply = serde_json::from_value(post(HEARTBEAT, metadata, short)?)
                    .map_err(|_| InvalidProtocol)?;
                if !compatible(&reply) {
                    return Err(Error::JobRejected);
                }
                Ok(())
            };
            let connection = helper.connect()?;
            guard.maintain(&connection, interval, renew, heartbeat, |check| {
                if job.action == "adopt_scan" {
                    let scan = connection.service(Service::Scan, &mut *check)?;
                    adoption::report(scan, &cfg.instance_id, |body| {
                        check()?;
                        post("/api/agent/adoptions/secrets", body, normal)
                    })
                } else {
                    connection.execute(&job, check)
                }
            })?
        } else {
            let output = status::singbox();
            guard.check()?;
            json!({"status":"success","output":output,"error":null})
        };
        if matches!(job.action.as_str(), "gost.apply" | "gost.remove")
            && result["status"] == "success"
        {
            crate::exits::save(
                &path,
                binding(cfg),
                job.deployment.as_ref().ok_or(InvalidProtocol)?,
            )?;
        }
        if entries.len() == MAX_ENTRIES {
            entries.remove(0);
        }
        entries.push(json!({"identity":identity,"result":result}));
        let binding = binding(cfg);
        let bytes = loop {
            let bytes = serde_json::to_vec(&json!({"binding":binding,"entries":entries}))
                .map_err(|_| InvalidConfig)?;
            if bytes.len() as u64 <= MAX_BYTES {
                break bytes;
            }
            if entries.len() <= 1 {
                return Err(InvalidConfig);
            }
            entries.remove(0);
        };
        // On I/O failure do not acknowledge. The Python helper replays its
        // durable receipt for the same job ID and revision on the next lease.
        write_private(&path, &bytes)?;
        result
    };
    let ack = send(
        "result",
        &json!({"lease_token":job.lease_token,"result":result}),
        normal,
    )?;
    if ack["status"] != result["status"] {
        return Err(InvalidProtocol);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
