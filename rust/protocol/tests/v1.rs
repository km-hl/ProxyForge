use proxyforge_protocol::*;
use serde_json::{Value, from_value, json};
fn fixture() -> Value {
    serde_json::from_str(include_str!("../../../tests/fixtures/agent_v1.json")).unwrap()
}

#[test]
fn transport() {
    let v = fixture();
    let t = &v["transport"];
    assert_eq!(json!(POST), t["post"]);
    assert_eq!(json!(GET), t["get"]);
    assert_eq!(json!(BATCH), t["batch"]);
    assert_eq!(json!(ACTIONS), t["job_actions"]);
    assert_eq!(RESPONSE_LIMIT, t["response_bytes"]);
    for p in POST {
        assert_eq!(
            limit(p).unwrap(),
            t[if BATCH.contains(&p) {
                "batch_bytes"
            } else {
                "request_bytes"
            }]
        );
    }
    let id = v["assigned"]["job"]["id"].as_str().unwrap();
    for a in ACTIONS {
        assert_eq!(limit(&format!("/api/agent/jobs/{id}/{a}")), Some(16384))
    }
    for bad in ["../start", "start?", "start/", "claim", "result#"] {
        assert_eq!(limit(&format!("/api/agent/jobs/{id}/{bad}")), None)
    }
    for (code, kind) in t["post_errors"].as_object().unwrap() {
        assert_eq!(
            format!("{:?}", post_error(code.parse().unwrap())),
            kind.as_str().unwrap()
        )
    }
}
#[test]
fn replay() {
    let v = fixture();
    assert!(token(
        v["registration_extra"]["registration_token"]
            .as_str()
            .unwrap(),
        "pfreg_"
    ));
    let reg = Registration::parse(v["registered"].clone()).unwrap();
    let hb: HeartbeatReply = from_value(v["heartbeat_reply"].clone()).unwrap();
    assert!(hb.compatible && hb.heartbeat_interval == reg.heartbeat_interval);
    assert_eq!(hb.protocol_version, v["heartbeat"]["protocol_version"]);
    assert_eq!(
        v["claim"],
        json!({"instance_id":v["heartbeat"]["instance_id"]})
    );
    assert!(
        from_value::<Claim>(v["idle"].clone())
            .unwrap()
            .job
            .is_none()
    );
    let mut job = from_value::<Claim>(v["assigned"].clone())
        .unwrap()
        .job
        .unwrap();
    job.validate_start().unwrap();
    assert_eq!(job.lease(), v["lease"]);
    assert_eq!(
        from_value::<Started>(v["started"].clone()).unwrap().status,
        "running"
    );
    assert_eq!(
        from_value::<Renewed>(v["renewed"].clone())
            .unwrap()
            .lease_until,
        1060.0
    );
    let status = from_value(v["success"]["output"].clone()).unwrap();
    for (outcome, key) in [
        (StartOutcome::Success(status), "success"),
        (StartOutcome::RuntimeUnavailable, "failure"),
    ] {
        let mut expected = v["lease"].clone();
        expected["result"] = v[key].clone();
        assert_eq!(job.result_request(outcome).unwrap(), expected);
    }
    assert_eq!(digest(&v["spec"]).unwrap(), v["spec_hash"]);
    job.deployment_revision = Some("0".repeat(64));
    assert!(job.validate_start().is_err());
    let mut bad = v["assigned"].clone();
    bad["job"]["job_protocol_version"] = json!(true);
    assert!(from_value::<Claim>(bad).is_err());
}

#[test]
fn rejects_malformed_identities_and_leases() {
    let v = fixture();
    for (field, invalid) in [
        ("id", json!("A".repeat(32))),
        ("lease_token", json!("a".repeat(42))),
        ("type", json!("singbox.stop")),
        ("payload", json!({"extra":true})),
        ("job_protocol_version", json!(2)),
    ] {
        let mut job = v["assigned"]["job"].clone();
        job[field] = invalid;
        let parsed: Job = from_value(job).unwrap();
        assert_eq!(
            parsed.result_request(StartOutcome::RuntimeUnavailable),
            Err(Error::InvalidProtocol)
        );
    }
    for (field, invalid) in [
        ("agent_id", json!("a".repeat(31))),
        (
            "agent_token",
            v["registration_extra"]["registration_token"].clone(),
        ),
        ("protocol_version", json!(true)),
    ] {
        let mut response = v["registered"].clone();
        response[field] = invalid;
        assert!(Registration::parse(response).is_err());
    }
}

#[test]
fn digest_is_recursive_and_matches_python_numbers() {
    let a = json!({"name":"测试🌐","nested":[{"b":2,"a":1}]});
    let b = json!({"nested":[{"a":1,"b":2}],"name":"测试🌐"});
    assert_eq!(digest(&a).unwrap(), digest(&b).unwrap());
    assert_eq!(
        digest(&json!({"nested": [1.25, 1e-05, 1e-06, 1e+16, 1e+20, -0.0, 0.15, 20.0]})).unwrap(),
        "54207de85ef0295e8477134b693c8e1025fc9374099f2e16ae45375cd64c943b"
    );
}

#[test]
fn status_runner_rejects_runtime_actions_and_malformed_probes() {
    let mut job = fixture()["assigned"]["job"].clone();
    assert!(
        from_value::<Job>(job.clone())
            .unwrap()
            .validate_status()
            .is_err()
    );
    job["type"] = json!("singbox.status");
    job["deployment_revision"] = Value::Null;
    from_value::<Job>(job.clone())
        .unwrap()
        .validate_status()
        .unwrap();
    for (field, invalid) in [
        ("type", json!("adopt_scan")),
        ("deployment_revision", json!("f".repeat(64))),
        ("payload", json!({"command":"ignored"})),
        ("lease_token", json!("bad")),
        ("job_protocol_version", json!(0)),
    ] {
        let mut bad = job.clone();
        bad[field] = invalid;
        assert!(from_value::<Job>(bad).unwrap().validate_status().is_err());
    }
}

#[test]
fn helper_request_is_minimal_and_pinned() {
    let v = fixture();
    let mut job: Job = from_value(v["assigned"]["job"].clone()).unwrap();
    let release: Value =
        serde_json::from_str(include_str!("../../../agent/singbox-release.json")).unwrap();
    for (action, payload, allowed) in [
        ("singbox.start", json!({}), true),
        ("singbox.stop", json!({}), true),
        ("singbox.restart", json!({}), true),
        ("singbox.rollback", json!({}), true),
        (
            "singbox.install",
            json!({"version":release["version"]}),
            true,
        ),
        ("singbox.install", json!({"version":"unpinned"}), false),
        ("singbox.start", json!({"extra":true}), false),
        ("agent.self_upgrade", json!({}), false),
        ("adopt.scan_privileged", json!({}), false),
        ("caddy.start", json!({}), true),
    ] {
        job.action = action.into();
        job.payload = payload;
        job.deployment_revision = Some(digest(&json!([job.id, job.action, job.payload])).unwrap());
        if allowed {
            assert_eq!(
                job.runtime_request().unwrap(),
                json!({
                    "type":job.action,"id":job.id,"payload":job.payload,"deployment_revision":job.deployment_revision
                })
            );
        } else {
            assert_eq!(job.runtime_request(), Err(Error::InvalidProtocol));
        }
    }
}

#[test]
fn python_runtime_vectors() {
    use std::{path::Path, process::Command};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let venv = root.join(".venv/bin/python");
    let python = if venv.is_file() {
        venv
    } else {
        "python3".into()
    };
    let result = Command::new(python)
        .current_dir(root)
        .env("PYTHONPATH", ".")
        .args(["-B", "-S", "tests/fixtures/runtime_vectors.py"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let requests: Vec<Value> = serde_json::from_slice(&result.stdout).unwrap();
    assert!(requests.len() >= 25);
    for expected in requests {
        let mut wire = expected.clone();
        wire["lease_token"] = "L".repeat(43).into();
        wire["job_protocol_version"] = json!(1);
        let mut job: Job = from_value(wire).unwrap();
        assert!(
            job.runtime_request().is_ok_and(|v| v == expected),
            "{}",
            job.action
        );
        if let Some(spec) = job.deployment.as_mut() {
            spec["extra"] = json!(true);
            assert!(job.runtime_request().is_err());
        }
        job.deployment_revision = Some("0".repeat(64));
        assert!(job.runtime_request().is_err());
    }
}
