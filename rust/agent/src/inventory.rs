use proxyforge_protocol::VERSION;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

fn text(path: &str) -> String {
    fs::read_to_string(path)
        .unwrap_or_default()
        .trim()
        .chars()
        .take(128)
        .collect()
}

fn certificates(path: &Path) -> Vec<Value> {
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return vec![];
    };
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= 262144)
    {
        return vec![];
    }
    let Ok(entries) = serde_json::from_reader::<_, Vec<Value>>(file.take(262145)) else {
        return vec![];
    };
    entries.iter().filter_map(certificate).take(32).collect()
}

fn certificate(item: &Value) -> Option<Value> {
    let field = |key: &str, n| {
        item[key]
            .as_str()
            .unwrap_or("")
            .trim()
            .chars()
            .take(n)
            .collect::<String>()
    };
    let name = field("cert_name", 64);
    let domain = field("domain", 128);
    if name.is_empty() || domain.is_empty() {
        return None;
    }
    let status = item["status"]
        .as_str()
        .filter(|s| matches!(*s, "valid" | "expired" | "expiring"))
        .unwrap_or("unverified");
    let renewal = field("last_renewal_status", 32);
    Some(json!({
        "cert_name": name, "domain": domain, "tls_mode": field("tls_mode", 32),
        "status": status, "expires": field("expires", 64), "days": item["days"].as_i64(),
        "last_renewal_status": if renewal.is_empty() { "none" } else { &renewal }
    }))
}

pub fn collect(instance_id: &str, probes: Option<&mut crate::addresses::Cache>) -> Value {
    let local = crate::addresses::local();
    let addresses = match probes {
        Some(cache) => cache.probe(local),
        None => local.into_iter().flatten().collect(),
    };
    let release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let get = |prefix: &str| {
        release
            .lines()
            .find_map(|s| s.strip_prefix(prefix))
            .unwrap_or("")
            .trim_matches('"')
            .chars()
            .take(128)
            .collect::<String>()
    };
    let machine = text("/etc/machine-id");
    let uptime = text("/proc/uptime")
        .split('.')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_default();
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    json!({
        "instance_id":instance_id,"hostname":text("/proc/sys/kernel/hostname"),
        "machine_id":if machine.is_empty(){String::new()}else{format!("{:x}",Sha256::digest(machine.as_bytes()))},
        "os":get("ID="),"os_version":get("VERSION_ID="),"arch":arch,"uptime":uptime,
        "agent_version":concat!("rust-",env!("CARGO_PKG_VERSION")),"protocol_version":VERSION,
        "job_protocol_version":0,"runtime_protocol_version":0,"deployment_protocol_version":0,
        "landing_protocol_version":0,"chain_protocol_version":0,"gost_protocol_version":0,
        "self_upgrade_protocol_version":0,"bundle_sha256":"","nftables_capable":false,
        "certificates":certificates(Path::new("/var/lib/proxyforge-runtime/certificates.json")),
        "addresses":addresses,"supported":false,
        "singbox":crate::status::singbox()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_summary_fields_are_forwarded() {
        let item = json!({"cert_name":"test","domain":"node.example","days":true,
            "status":"unexpected","private_key":"omitted"});
        let summary = certificate(&item).unwrap();
        assert_eq!(summary["status"], "unverified");
        assert!(summary["days"].is_null());
        assert!(summary.get("private_key").is_none());
        assert!(certificate(&json!({})).is_none());
    }
}
