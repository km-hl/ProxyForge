//! Wire constraints shared by the inventory client and offline job replay.
mod runtime;
pub use runtime::{configuration, runtime_action};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write;

pub const VERSION: u32 = 1;
pub const REGISTER: &str = "/api/agent/register";
pub const HEARTBEAT: &str = "/api/agent/heartbeat";
pub const POST: [&str; 7] = [
    REGISTER,
    HEARTBEAT,
    "/api/agent/jobs/claim",
    "/api/agent/adoptions",
    "/api/agent/adoptions/secrets",
    "/api/agent/traffic",
    "/api/agent/best-exit",
];
pub const GET: [&str; 1] = ["/api/agent/package.tar.gz"];
pub const BATCH: [&str; 2] = ["/api/agent/traffic", "/api/agent/adoptions/secrets"];
pub const ACTIONS: [&str; 3] = ["start", "renew", "result"];
pub const RESPONSE_LIMIT: usize = 524288;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    CredentialRejected,
    JobRejected,
    AgentConnectionError,
    InvalidConfig,
    InvalidProtocol,
    Busy,
    HelperUnavailable,
}

pub fn post_error(code: u16) -> Error {
    match code {
        401 | 403 => Error::CredentialRejected,
        404 | 409 => Error::JobRejected,
        _ => Error::AgentConnectionError,
    }
}
pub fn id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|x| x.is_ascii_digit() || matches!(x, b'a'..=b'f'))
}
pub fn token(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|s| {
        s.len() == 43
            && s.bytes()
                .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'-' | b'_'))
    })
}
pub fn limit(path: &str) -> Option<usize> {
    if BATCH.contains(&path) {
        return Some(65536);
    }
    if POST.contains(&path) {
        return Some(16384);
    }
    let (job, action) = path.strip_prefix("/api/agent/jobs/")?.split_once('/')?;
    (id(job) && ACTIONS.contains(&action)).then_some(16384)
}

#[derive(Deserialize)]
pub struct Registration {
    pub agent_id: String,
    pub agent_token: String,
    pub protocol_version: u32,
    pub heartbeat_interval: u32,
}
impl Registration {
    pub fn parse(body: Value) -> Result<Self, Error> {
        let r: Self = serde_json::from_value(body).map_err(|_| Error::InvalidProtocol)?;
        if !id(&r.agent_id) || !token(&r.agent_token, "pfagt_") || r.protocol_version != VERSION {
            return Err(Error::InvalidProtocol);
        }
        Ok(r)
    }
}
#[derive(Deserialize)]
pub struct HeartbeatReply {
    pub compatible: bool,
    pub protocol_version: u32,
    pub job_protocol_version: u32,
    pub heartbeat_interval: u32,
}

// Python json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=True).
pub fn digest(value: &Value) -> Result<String, Error> {
    fn emit(v: &Value, out: &mut String) {
        match v {
            Value::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i != 0 {
                        out.push(',')
                    }
                    out.push_str(&serde_json::to_string(k).unwrap());
                    out.push(':');
                    emit(v, out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i != 0 {
                        out.push(',')
                    }
                    emit(v, out);
                }
                out.push(']');
            }
            Value::Number(n) if n.is_f64() => {
                let s = n.to_string();
                // serde_json uses fixed notation one decade longer than CPython.
                if let Some(digits) = s.trim_start_matches('-').strip_prefix("0.0000") {
                    if s.starts_with('-') {
                        out.push('-')
                    }
                    out.push_str(&digits[..1]);
                    if digits.len() > 1 {
                        out.push('.');
                        out.push_str(&digits[1..])
                    }
                    out.push_str("e-05");
                } else if let Some((mantissa, exp)) = s.split_once('e') {
                    write!(out, "{mantissa}e{:+03}", exp.parse::<i32>().unwrap()).unwrap();
                } else {
                    out.push_str(&s)
                }
            }
            _ => out.push_str(&v.to_string()),
        }
    }
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    let mut canonical = String::new();
    emit(&sorted, &mut canonical);
    let mut ascii = String::new();
    for unit in canonical.encode_utf16() {
        if unit >= 127 {
            write!(ascii, "\\u{unit:04x}").unwrap()
        } else {
            ascii.push(unit as u8 as char)
        }
    }
    Ok(format!("{:x}", Sha256::digest(ascii.as_bytes())))
}

#[derive(Deserialize)]
pub struct Claim {
    pub job: Option<Job>,
}

#[derive(Deserialize)]
pub struct Job {
    pub id: String,
    #[serde(rename = "type")]
    pub action: String,
    pub job_protocol_version: u32,
    pub payload: Value,
    pub lease_token: String,
    pub deployment_revision: Option<String>,
    pub deployment: Option<Value>,
}
impl Job {
    pub fn validate_status(&self) -> Result<(), Error> {
        if self.job_protocol_version != VERSION
            || !id(&self.id)
            || !token(&self.lease_token, "")
            || self.action != "singbox.status"
            || self.payload != json!({})
            || self.deployment.is_some()
            || self.deployment_revision.is_some()
        {
            return Err(Error::InvalidProtocol);
        }
        Ok(())
    }
    pub fn validate_start(&self) -> Result<(), Error> {
        if self.action != "singbox.start" {
            return Err(Error::InvalidProtocol);
        }
        self.runtime_request().map(|_| ())
    }
    pub fn lease(&self) -> Value {
        json!({"lease_token":self.lease_token})
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub installed: bool,
    pub running: bool,
    pub version: String,
    pub status: String,
}

impl Status {
    pub fn valid(&self) -> bool {
        self.version.chars().count() <= 128
            && matches!(
                self.status.as_str(),
                "running" | "stopped" | "unknown" | "not_installed"
            )
    }
}

#[derive(Deserialize)]
pub struct Started {
    pub status: String,
}
#[derive(Deserialize)]
pub struct Renewed {
    pub lease_until: f64,
}

pub fn singbox_action(action: &str) -> bool {
    matches!(
        action,
        "singbox.install"
            | "singbox.start"
            | "singbox.stop"
            | "singbox.restart"
            | "singbox.rollback"
    )
}

pub fn runtime_error(code: &str) -> bool {
    matches!(
        code,
        "runtime_unavailable"
            | "runtime_failed"
            | "runtime_cancelled"
            | "rollback_failed"
            | "acme_certbot_missing"
            | "acme_dns_plugin_missing"
            | "acme_port80_in_use"
            | "acme_dns_mismatch"
            | "acme_failed"
            | "port_conflict"
            | "caddy_failed"
            | "config_check_failed"
            | "health_check_failed"
            | "download_failed"
    )
}

/// Compatibility vectors for the original B1 start fixture.
pub enum StartOutcome {
    Success(Status),
    RuntimeUnavailable,
}

impl Job {
    pub fn result_request(&self, outcome: StartOutcome) -> Result<Value, Error> {
        self.validate_start()?;
        let result = match outcome {
            StartOutcome::Success(output) => {
                if !output.valid() {
                    return Err(Error::InvalidProtocol);
                }
                json!({"status":"success","output":output,"error":null})
            }
            StartOutcome::RuntimeUnavailable => json!({
                "status":"failed","output":null,"error":"runtime_unavailable"
            }),
        };
        Ok(json!({"lease_token":self.lease_token,"result":result}))
    }
}
