pub mod addresses;
pub mod config;
mod helper;
pub mod inventory;
pub mod jobs;
mod lease;
pub mod status;
pub mod transport;

mod adoption;
mod traffic;

mod exits;
pub mod maintenance;

/// Explicit, offline transition. Never consume a Python heartbeat bundle.
pub fn upgrade_staged() -> Result<(), proxyforge_protocol::Error> {
    use proxyforge_protocol::Error::{InvalidConfig, InvalidProtocol};
    use sha2::{Digest, Sha256};
    let root = std::path::Path::new("/opt/proxyforge-agent");
    let manifest = helper::trusted_file(&root.join("rust-upgrade"), 160).ok_or(InvalidConfig)?;
    let fields = std::str::from_utf8(&manifest)
        .map_err(|_| InvalidConfig)?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    let [from, to] = fields.as_slice() else {
        return Err(InvalidConfig);
    };
    let mut hash = Sha256::new();
    let mut current = std::fs::File::open("/proc/self/exe").map_err(|_| InvalidConfig)?;
    std::io::copy(&mut current, &mut hash).map_err(|_| InvalidConfig)?;
    if from == to
        || **from != format!("{:x}", hash.finalize())
        || to.len() != 64
        || !to.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
    {
        return Err(InvalidConfig);
    }
    let reply = helper::Helper::system().connect()?.exchange(
        &serde_json::json!({"type":"agent.rust_upgrade","sha256":to}),
        1024,
        30,
        || Ok(()),
    )?;
    if reply["status"] != "success" || reply["output"]["sha256"] != *to {
        return Err(InvalidProtocol);
    }
    Ok(())
}

pub fn scan(cfg: &config::Config) -> Result<(), proxyforge_protocol::Error> {
    use proxyforge_protocol::Error::{InvalidConfig, InvalidProtocol};
    let client = transport::Controller::new(&cfg.controller, false, cfg.ca_file.as_deref())?;
    let token = cfg.token.as_deref().ok_or(InvalidConfig)?;
    let response = helper::Helper::system()
        .connect()?
        .service(helper::Service::Scan, || Ok(()))?;
    let mut result = adoption::report(response, &cfg.instance_id, |body| {
        client.post("/api/agent/adoptions/secrets", body, Some(token))
    })?;
    if result["status"] != "success" {
        return Err(InvalidProtocol);
    }
    result["output"]["instance_id"] = cfg.instance_id.clone().into();
    let ack = client.post("/api/agent/adoptions", &result["output"], Some(token))?;
    if ack["status"] != "ok" {
        return Err(InvalidProtocol);
    }
    Ok(())
}
