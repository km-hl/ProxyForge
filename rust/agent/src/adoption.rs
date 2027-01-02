//! Keep the public scan and the private credential batches on separate paths.
use proxyforge_protocol::{Error, Error::InvalidProtocol, Job, VERSION, id, token};
use serde_json::{Value, json};
use std::collections::HashSet;

fn text(v: &Value, n: usize) -> bool {
    v.as_str()
        .is_some_and(|s| s.chars().count() <= n && !s.chars().any(|c| c < ' ' || c == '\u{7f}'))
}
fn source(v: &Value) -> bool {
    v.as_str()
        .and_then(|s| s.strip_prefix("adopt-"))
        .is_some_and(|s| s.len() == 16 && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f')))
}
fn common(item: &Value) -> bool {
    matches!(item["core"].as_str(), Some("sing-box" | "xray" | "caddy"))
        && text(&item["service_name"], 128)
        && text(&item["config_path"], 128)
        && item["config_sha256"].as_str().is_some_and(|s| {
            s.len() == 64 && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
        })
}
pub(crate) fn valid_scan(o: &Value) -> bool {
    let Some(services) = o["services"].as_array() else {
        return false;
    };
    let Some(endpoints) = o["endpoints"].as_array() else {
        return false;
    };
    let mut seen = HashSet::new();
    o.as_object().is_some_and(|m| m.len() == 3)
        && o["scanned_at"].is_u64()
        && services.len() <= 16
        && endpoints.len() <= 32
        && services
            .iter()
            .all(|v| common(v) && v["pid"].is_u64() && v.as_object().unwrap().len() == 5)
        && endpoints.iter().all(|v| {
            common(v)
                && v.as_object().unwrap().len() == 14
                && source(&v["source_key"])
                && seen.insert(v["source_key"].as_str().unwrap())
                && v["adoptable"].is_boolean()
                && matches!(v["tls_mode"].as_str(), Some("none" | "tls" | "reality"))
                && v["listen_port"]
                    .as_u64()
                    .is_some_and(|n| (1..=65535).contains(&n))
                && [
                    ("tag", 64),
                    ("protocol", 32),
                    ("listen", 128),
                    ("network", 32),
                    ("sni", 128),
                    ("ws_path", 128),
                ]
                .iter()
                .all(|(k, n)| text(&v[*k], *n))
        })
}

pub(crate) fn validate_job(job: &Job) -> Result<(), Error> {
    if job.action != "adopt_scan"
        || job.job_protocol_version != VERSION
        || !id(&job.id)
        || !token(&job.lease_token, "")
        || job.payload != json!({})
        || job.deployment_revision.is_some()
        || job.deployment.is_some()
    {
        return Err(InvalidProtocol);
    }
    Ok(())
}

pub(crate) fn report(
    scan: Value,
    instance: &str,
    mut send: impl FnMut(&Value) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let output = &scan["output"];
    if !valid_scan(output) {
        return Err(InvalidProtocol);
    }
    let result = json!({"status":"success","output":output,"error":null});
    // The result route is not a batch endpoint. Never silently truncate a scan.
    if result.to_string().len() + 96 > 16384 {
        return Ok(json!({"status":"failed","output":null,"error":"probe_failed"}));
    }
    let secrets = scan["credentials"].as_object().ok_or(InvalidProtocol)?;
    let mut batch = Vec::new();
    let mut size = 0;
    let mut flush = |items: &[Value]| {
        let ack = send(&json!({"instance_id":instance,"items":items}))?;
        if ack["status"] != "ok" || ack["saved_count"] != items.len() {
            return Err(InvalidProtocol);
        }
        Ok(())
    };
    for ep in output["endpoints"].as_array().unwrap() {
        let key = ep["source_key"].as_str().unwrap();
        let Some(entry) = secrets.get(key) else {
            continue;
        };
        if !entry.is_object() {
            return Err(InvalidProtocol);
        }
        let creds = entry.get("credentials").unwrap_or(entry);
        let empty = json!({});
        let inbound = entry.get("inbound").unwrap_or(&empty);
        if !inbound.is_object() || !creds.is_object() {
            return Err(InvalidProtocol);
        }
        if creds == &empty && inbound == &empty {
            continue;
        }
        let item = json!({"source_key":key,"credentials":creds,"inbound":inbound});
        let len = item.to_string().len() + 1;
        if len > 56000 {
            return Err(InvalidProtocol);
        }
        if size + len > 56000 {
            flush(&batch)?;
            batch.clear();
            size = 0
        }
        size += len;
        batch.push(item);
    }
    if !batch.is_empty() {
        flush(&batch)?
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_are_separate_and_only_for_reported_sources() {
        let key = "adopt-0123456789abcdef";
        let ep = json!({"core":"sing-box","service_name":"","config_path":"fixture","config_sha256":"a".repeat(64),
            "source_key":key,"listen":"::","listen_port":443,"tls_mode":"tls","tag":"","network":"tcp","sni":"","protocol":"trojan","ws_path":"","adoptable":true});
        let mut scan = json!({"output":{"scanned_at":1,"services":[],"endpoints":[ep]},"credentials":{(key):{"credentials":{"password":"synthetic"},"inbound":{}},"unknown":{"extra":true}}});
        let result = report(scan.clone(), "i", |body| {
            assert_eq!(body["items"].as_array().unwrap().len(), 1);
            assert_eq!(body["items"][0]["credentials"]["password"], "synthetic");
            Ok(json!({"status":"ok","saved_count":1}))
        })
        .unwrap();
        assert!(!result.to_string().contains("synthetic"));
        scan["output"]["endpoints"][0]["password"] = json!("unexpected");
        assert!(report(scan, "i", |_| panic!()).is_err());
    }
}
