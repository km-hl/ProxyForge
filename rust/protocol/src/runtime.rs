//! Validate the wire envelope and the bounded parts of each snapshot before
//! forwarding. The Python helper independently validates all rendering rules.
use crate::{Error, Job, VERSION, digest, id, singbox_action, token};
use serde_json::{Value, json};

pub fn runtime_action(action: &str) -> bool {
    singbox_action(action)
        || matches!(
            action,
            "caddy.install"
                | "caddy.start"
                | "caddy.stop"
                | "caddy.restart"
                | "caddy.rollback"
                | "caddy.apply"
                | "caddy.remove"
                | "gost.install"
                | "gost.start"
                | "gost.stop"
                | "gost.restart"
                | "gost.rollback"
        )
        || configuration(action)
}
pub fn configuration(action: &str) -> bool {
    matches!(
        action,
        "deployment.apply"
            | "deployment.remove"
            | "landing.apply"
            | "landing.remove"
            | "chain.apply"
            | "chain.remove"
            | "gost.apply"
            | "gost.remove"
    )
}
fn limited(object: &Value, key: &str, max: usize) -> bool {
    object
        .get(key)
        .is_none_or(|v| v.as_array().is_some_and(|a| a.len() <= max))
}
fn text(v: &Value, max: usize) -> bool {
    v.as_str().is_some_and(|s| {
        !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
    })
}
fn endpoint(v: &Value) -> bool {
    text(&v["name"], 64)
        && text(&v["server"], 253)
        && v["listen_port"]
            .as_u64()
            .is_some_and(|n| (1..=65535).contains(&n))
}
fn direct(s: &Value) -> bool {
    s.as_object().is_some_and(|o| o.len() == 8)
        && endpoint(s)
        && text(&s["server_name"], 253)
        && s["uuid"].as_str().is_some_and(|v| {
            v.len() == 36 && v.replace('-', "").len() == 32 && id(&v.replace('-', ""))
        })
        && ["private_key", "public_key"]
            .iter()
            .all(|k| s[*k].as_str().is_some_and(|v| token(v, "")))
        && s["short_id"].as_str().is_some_and(|v| {
            v.len() == 16 && v.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
        })
}
fn node(s: &Value) -> bool {
    if !endpoint(s) {
        return false;
    }
    match s
        .get("protocol")
        .map(Value::as_str)
        .unwrap_or(Some("ss2022"))
    {
        Some("ss2022") => {
            text(&s["password"], 128)
                && s.get("method").is_none_or(|m| {
                    matches!(
                        m.as_str(),
                        Some("2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm")
                    )
                })
        }
        Some("reality") => {
            text(&s["uuid"], 36)
                && text(&s["reality_private_key"], 43)
                && text(&s["reality_public_key"], 43)
        }
        Some("trojan" | "anytls" | "hysteria2") => {
            s["password"]
                .as_str()
                .is_some_and(|p| p.chars().count() >= 16)
                && text(&s["domain"], 253)
        }
        // Existing controller snapshots may predate the current deployment UI.
        Some("vless-ws") => text(&s["uuid"], 36),
        _ => false,
    }
}
fn landing(s: &Value) -> bool {
    if !s.is_object()
        || !limited(s, "extra_nodes", 32)
        || !limited(s, "adopted_nodes", 32)
        || !limited(s, "returned_adoptions", 32)
        || !limited(s, "disabled_adoptions", 16)
    {
        return false;
    }
    if s["adopted_only"] == true {
        return s.as_object().unwrap().keys().all(|k| {
            matches!(
                k.as_str(),
                "adopted_only" | "adopted_nodes" | "returned_adoptions" | "disabled_adoptions"
            )
        });
    }
    node(s)
        && s["extra_nodes"]
            .as_array()
            .is_none_or(|a| a.iter().all(|v| node(v) && v.get("extra_nodes").is_none()))
}
fn snapshot(action: &str, s: &Value) -> bool {
    if !s.is_object() {
        return false;
    }
    match action {
        "deployment.apply" => direct(s),
        "landing.apply" => landing(s),
        "deployment.remove" | "landing.remove" => s == &json!({}),
        "chain.apply" | "chain.remove" => {
            let d = &s["direct"];
            let c = &s["chain"];
            if s.as_object().unwrap().len() != 2 || !direct(d) || s.get("chain").is_none() {
                return false;
            }
            if action == "chain.remove" {
                return c.is_null();
            }
            let entry = &c["entry"];
            c.as_object().is_some_and(|o| o.len() == 2)
                && direct(entry)
                && landing(&c["landing"])
                && entry["server"] == d["server"]
                && entry["server_name"] == d["server_name"]
                && entry["uuid"] != d["uuid"]
                && entry["listen_port"] != d["listen_port"]
        }
        "gost.apply" | "gost.remove" => {
            let sections = [
                ("forwards", 128),
                ("chains", 64),
                ("relay_services", 32),
                ("best_exit_groups", 32),
            ];
            s.as_object()
                .unwrap()
                .keys()
                .all(|k| k == "metrics_addr" || sections.iter().any(|(name, _)| name == k))
                && sections.iter().all(|(k, n)| {
                    limited(s, k, if action == "gost.remove" { 0 } else { *n })
                        && s[*k]
                            .as_array()
                            .is_none_or(|a| a.iter().all(|item| text(&item["id"], 64)))
                })
                && s["best_exit_groups"].as_array().is_none_or(|a| {
                    a.iter().all(|g| {
                        g["exits"]
                            .as_array()
                            .is_some_and(|e| (1..=16).contains(&e.len()))
                    })
                })
                && s.get("metrics_addr").is_none_or(|v| {
                    v == ""
                        || v.as_str()
                            .and_then(|addr| addr.parse::<std::net::SocketAddr>().ok())
                            .is_some_and(|a| a.ip().is_loopback() && a.port() > 0)
                })
        }
        _ => false,
    }
}
fn simple(action: &str, payload: &Value) -> bool {
    let release = match action {
        "singbox.install" => include_str!("../../../agent/singbox-release.json"),
        "caddy.install" => include_str!("../../../agent/caddy-release.json"),
        "gost.install" => include_str!("../../../agent/gost-release.json"),
        "caddy.apply" => {
            return payload.as_object().is_some_and(|o| o.len() == 1)
                && payload["caddyfile"]
                    .as_str()
                    .is_some_and(|s| s.chars().count() <= 131072);
        }
        _ => return payload == &json!({}),
    };
    let pinned: Value = serde_json::from_str(release).expect("invalid pinned release");
    payload == &json!({"version":pinned["version"]})
}
impl Job {
    pub fn runtime_request(&self) -> Result<Value, Error> {
        let p = &self.payload;
        let action = &self.action;
        if self.job_protocol_version != VERSION
            || !id(&self.id)
            || !token(&self.lease_token, "")
            || !runtime_action(action)
            || Some(digest(&json!([self.id, action, p]))?) != self.deployment_revision
        {
            return Err(Error::InvalidProtocol);
        }
        let mut request = json!({"id":self.id,"type":action,"payload":p,"deployment_revision":self.deployment_revision});
        if configuration(action) {
            let deployment = self.deployment.as_ref().ok_or(Error::InvalidProtocol)?;
            if !p.as_object().is_some_and(|o| o.len() == 3)
                || !p["deployment_id"].as_str().is_some_and(id)
                || !p["revision"]
                    .as_u64()
                    .is_some_and(|n| (1..=2147483647).contains(&n))
                || !snapshot(action, deployment)
                || p["spec_hash"] != digest(deployment)?
            {
                return Err(Error::InvalidProtocol);
            }
            request["deployment"] = deployment.clone();
        } else if self.deployment.is_some() || !simple(action, p) {
            return Err(Error::InvalidProtocol);
        }
        Ok(request)
    }
}
