use super::*;
use proxyforge_protocol::{Job, digest};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, symlink},
        net::UnixListener,
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    thread,
};
use uuid::Uuid;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(Uuid::new_v4().simple().to_string());
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
    fn python(&self) -> Child {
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
        let mut child = Command::new(python)
            .current_dir(root)
            .env("PYTHONPATH", ".:tests")
            .args(["-B", "-S", "tests/fixtures/runtime_peer.py"])
            .arg(&self.0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        child
    }
    fn uid(&self) -> u32 {
        self.0.metadata().unwrap().uid()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config() -> Config {
    Config {
        controller: "https://controller.example".into(),
        instance_id: "a".repeat(32),
        agent_id: Some("c".repeat(32)),
        token: None,
        allow_insecure: false,
        ca_file: None,
    }
}
fn install() -> Value {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../../tests/fixtures/agent_v1.json")).unwrap();
    let mut job = vectors["assigned"]["job"].clone();
    let pinned: Value =
        serde_json::from_str(include_str!("../../../../agent/singbox-release.json")).unwrap();
    job["type"] = json!("singbox.install");
    job["payload"] = json!({"version":pinned["version"]});
    job["deployment_revision"] = digest(&json!([job["id"], job["type"], job["payload"]]))
        .unwrap()
        .into();
    job
}

#[derive(Default)]
struct Calls {
    renewals: AtomicUsize,
    beats: AtomicUsize,
    reports: AtomicUsize,
}
impl Calls {
    fn process(&self, dir: &Fixture, job: &Value, cancel: bool) -> Result<(), Error> {
        let socket = dir.0.join("helper.sock");
        let helper = Helper::fixture(&socket, dir.uid());
        let meta = json!({"singbox_jobs_only":true});
        run(
            &config(),
            &dir.0.join("config.json"),
            Some(&helper),
            &meta,
            Duration::from_millis(30),
            |path, body, _| match path.rsplit('/').next().unwrap() {
                "claim" => Ok(json!({"job":job})),
                "start" => Ok(json!({"status":"running"})),
                "renew" => {
                    assert_eq!(body["lease_token"], job["lease_token"]);
                    if self.renewals.fetch_add(1, SeqCst) >= 2 && cancel {
                        return Err(Error::JobRejected);
                    }
                    Ok(json!({"lease_until":4102444800.0}))
                }
                "heartbeat" => {
                    assert_eq!(body, &meta);
                    self.beats.fetch_add(1, SeqCst);
                    Ok(
                        json!({"compatible":true,"protocol_version":1,"job_protocol_version":1,"heartbeat_interval":30}),
                    )
                }
                "result" => {
                    assert_eq!(body["lease_token"], job["lease_token"]);
                    assert_eq!(body["result"]["status"], "success");
                    assert!(dir.0.join("job-results.json").is_file());
                    self.reports.fetch_add(1, SeqCst);
                    Ok(json!({"status":"success"}))
                }
                _ => panic!(),
            },
        )
    }
}

#[test]
fn python_receipt_after_failed_write_then_local_replay() {
    let dir = Fixture::new();
    let path = dir.0.join("job-results.json");
    let calls = Calls::default();
    let mut job = install();
    let mut peer = dir.python();
    // Block the atomic rename once the helper has begun, after the initial journal read.
    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..200 {
                if dir
                    .0
                    .join("runtime/releases")
                    .join(job["id"].as_str().unwrap())
                    .exists()
                {
                    fs::create_dir(&path).unwrap();
                    return;
                }
                thread::sleep(Duration::from_millis(5))
            }
            panic!("helper did not begin staging")
        });
        assert_eq!(calls.process(&dir, &job, false), Err(InvalidConfig));
    });
    assert!(peer.wait().unwrap().success());
    assert_eq!(calls.reports.load(SeqCst), 0);
    assert!(calls.beats.load(SeqCst) >= 1);
    fs::remove_dir(&path).unwrap();
    let probe = json!({"identity":status_identity(&"d".repeat(32)),"result":{"status":"failed","output":null,"error":"probe_failed"}});
    write_private(
        &path,
        &serde_json::to_vec(&json!({"binding":binding(&config()),"entries":[probe]})).unwrap(),
    )
    .unwrap();
    let mut peer = dir.python();
    job["lease_token"] = "M".repeat(43).into();
    calls.process(&dir, &job, false).unwrap();
    assert!(peer.wait().unwrap().success());
    assert_eq!(
        fs::read_to_string(dir.0.join("activations")).unwrap(),
        "activated\n"
    );
    assert_eq!(journal(&path, &config()).unwrap().len(), 2);
    assert!(
        !fs::read_to_string(&path)
            .unwrap()
            .contains(job["lease_token"].as_str().unwrap())
    );
    // No listener for the third attempt. Only the Agent's persisted result can succeed.
    job["lease_token"] = "N".repeat(43).into();
    calls.process(&dir, &job, false).unwrap();
    assert_eq!(calls.reports.load(SeqCst), 2);
    job["type"] = "singbox.stop".into();
    job["payload"] = json!({});
    job["deployment_revision"] = digest(&json!([job["id"], job["type"], job["payload"]]))
        .unwrap()
        .into();
    assert_eq!(calls.process(&dir, &job, false), Err(InvalidProtocol));
}

#[test]
fn lost_lease_closes_socket_before_activation() {
    let dir = Fixture::new();
    let mut peer = dir.python();
    let calls = Calls::default();
    assert_eq!(
        calls.process(&dir, &install(), true),
        Err(Error::JobRejected)
    );
    assert!(peer.wait().unwrap().success());
    assert_eq!(calls.reports.load(SeqCst), 0);
    for name in ["activations", "job-results.json", "runtime/receipts.json"] {
        assert!(!dir.0.join(name).exists(), "unexpected {name}")
    }
}

#[test]
fn rejects_untrusted_paths_and_invalid_frames() {
    let dir = Fixture::new();
    let path = dir.0.join("helper.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let link = dir.0.join("link");
    symlink(&path, &link).unwrap();
    assert!(!Helper::fixture(&link, dir.uid()).available());
    assert!(!Helper::fixture(&path, dir.uid() + 1).available());
    let helper = Helper::fixture(&path, dir.uid());
    let job: Job = serde_json::from_value(install()).unwrap();
    for frame in [
        vec![b'x'; 8193],
        b"{}\n{}\n".to_vec(),
        b"{}".to_vec(),
        b"{\"status\":\"failed\",\"output\":null,\"error\":\"unexpected\"}\n".to_vec(),
    ] {
        thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                assert!(!line.contains("lease_token"));
                stream.write_all(&frame).unwrap();
            });
            assert_eq!(
                helper.connect().unwrap().execute(&job, || Ok(())),
                Err(InvalidProtocol)
            );
        });
    }
}

#[test]
fn managed_scan_replays_without_reconnecting() {
    let dir = Fixture::new();
    let socket = dir.0.join("helper.sock");
    let helper = Helper::fixture(&socket, dir.uid());
    let mut job = install();
    job["type"] = json!("adopt_scan");
    job["payload"] = json!({});
    job["deployment_revision"] = Value::Null;
    let mut peer = dir.python();
    for pass in 0..2 {
        run(
            &config(),
            &dir.0.join("config.json"),
            Some(&helper),
            &json!({}),
            Duration::from_secs(10),
            |path, body, _| match path.rsplit('/').next().unwrap() {
                "claim" => Ok(json!({"job":job})),
                "start" => Ok(json!({"status":"running"})),
                "renew" if pass == 0 => Ok(json!({"lease_until":4102444800.0})),
                "result" => {
                    assert_eq!(body["result"]["output"]["scanned_at"], 1);
                    assert!(body["result"].get("credentials").is_none());
                    Ok(json!({"status":"success"}))
                }
                _ => panic!(),
            },
        )
        .unwrap();
        assert!(peer.wait().unwrap().success());
    }
}

#[test]
fn every_runtime_action_disconnects_on_lease_loss() {
    use std::io::Read;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let vectors = Command::new("python3")
        .current_dir(root)
        .env("PYTHONPATH", ".")
        .args(["-B", "-S", "tests/fixtures/runtime_vectors.py"])
        .output()
        .unwrap();
    assert!(vectors.status.success());
    let requests: Vec<Value> = serde_json::from_slice(&vectors.stdout).unwrap();
    let dir = Fixture::new();
    let path = dir.0.join("helper.sock");
    let socket = UnixListener::bind(&path).unwrap();
    let helper = Helper::fixture(&path, dir.uid());
    let metadata = json!({"deployment_protocol_version":1,"chain_protocol_version":1,
        "landing_protocol_version":1,"gost_protocol_version":1});
    for request in requests {
        let mut job = request.clone();
        job["job_protocol_version"] = json!(1);
        job["lease_token"] = json!("T".repeat(43));
        let renewals = AtomicUsize::new(0);
        let result = run(
            &config(),
            &dir.0.join("config.json"),
            Some(&helper),
            &metadata,
            Duration::from_millis(50),
            |route, _, _| match route.rsplit('/').next().unwrap() {
                "claim" => Ok(json!({"job":job})),
                "start" => Ok(json!({"status":"running"})),
                "renew" if renewals.fetch_add(1, SeqCst) == 0 => {
                    Ok(json!({"lease_until":4102444800.0}))
                }
                "renew" => Err(Error::JobRejected),
                _ => panic!("unexpected report"),
            },
        );
        assert_eq!(result, Err(Error::JobRejected));
        socket.set_nonblocking(true).unwrap();
        let (mut stream, _) = socket.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut frame = Vec::new();
        stream.read_to_end(&mut frame).unwrap();
        assert!(frame.len() <= 1_572_864 && frame.ends_with(b"\n"));
        assert!(serde_json::from_slice::<Value>(&frame).unwrap() == request);

        assert!(!dir.0.join("job-results.json").exists());
    }
}
