use proxyforge_agent::{
    config::{Config, lock},
    inventory::collect,
    jobs::{self, Mode},
    transport::Controller,
};
use proxyforge_protocol::{
    Error, Error::InvalidConfig, HEARTBEAT, HeartbeatReply, REGISTER, Registration, VERSION, token,
};
use std::{
    env,
    io::{self, BufRead, Read},
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::Duration,
};
use uuid::Uuid;

fn register(path: &Path, args: &[String]) -> Result<(), Error> {
    // Keep pending registrations for explicit reconciliation after an ambiguous failure.
    if path.symlink_metadata().is_ok() {
        return Err(InvalidConfig);
    }
    let mut args = args.iter();
    let (mut server, mut stdin, mut dev, mut ca) = (None, false, false, None);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--server" => server = Some(args.next().ok_or(InvalidConfig)?),
            "--token-stdin" => stdin = true,
            "--allow-insecure" => dev = true,
            "--ca-file" => ca = Some(PathBuf::from(args.next().ok_or(InvalidConfig)?)),
            _ => return Err(InvalidConfig),
        }
    }
    if !stdin {
        return Err(InvalidConfig);
    }
    let controller = Controller::new(server.ok_or(InvalidConfig)?, dev, ca.as_deref())?;
    let mut input = String::new();
    io::stdin()
        .lock()
        .take(256)
        .read_line(&mut input)
        .map_err(|_| InvalidConfig)?;
    if !token(input.trim(), "pfreg_") {
        return Err(InvalidConfig);
    }
    let mut config = Config {
        controller: controller.origin.clone(),
        instance_id: Uuid::new_v4().simple().to_string(),
        allow_insecure: dev,
        ca_file: ca,
        agent_id: None,
        token: None,
    };
    config.save(path)?;
    let mut body = collect(&config.instance_id, None);
    body["registration_token"] = input.trim().into();
    let registration = Registration::parse(controller.post(REGISTER, &body, None)?)?;
    config.agent_id = Some(registration.agent_id);
    config.token = Some(registration.agent_token);
    config.save(path)
}

fn backoff(failures: &mut u32) -> u32 {
    *failures = (*failures + 1).min(6);
    (5u32 << *failures).min(300)
}

fn run(path: &Path, once: bool, requested: Mode, probe_ips: bool) -> Result<(), Error> {
    let config = Config::load(path)?;
    let controller = Controller::new(
        &config.controller,
        config.allow_insecure,
        config.ca_file.as_deref(),
    )?;
    if matches!(requested, Mode::Runtime | Mode::Managed)
        && !controller.origin.starts_with("https://")
    {
        return Err(InvalidConfig);
    }
    let mut probes = probe_ips.then(proxyforge_agent::addresses::Cache::default);
    let mut maintenance = proxyforge_agent::maintenance::Maintenance::default();
    let mut failures = 0;
    loop {
        let mut metadata = collect(&config.instance_id, probes.as_mut());
        let mode = requested.advertise(&mut metadata);
        let result = controller
            .post(HEARTBEAT, &metadata, config.token.as_deref())
            .and_then(|v| {
                serde_json::from_value::<HeartbeatReply>(v).map_err(|_| Error::InvalidProtocol)
            })
            .and_then(|reply| {
                if jobs::compatible(&reply) {
                    match jobs::process(&controller, &config, path, mode, &metadata) {
                        Ok(()) | Err(Error::JobRejected) => (),
                        Err(e) => return Err(e),
                    }
                }
                if jobs::compatible(&reply) && mode == Mode::Managed {
                    maintenance.tick(&controller, &config, path, once)?;
                } else {
                    maintenance.pause()
                }
                Ok(reply)
            });
        let delay = match result {
            Ok(reply) => {
                if !reply.compatible || reply.protocol_version != VERSION {
                    eprintln!("Incompatible protocol. Inventory only.")
                }
                if once {
                    return Ok(());
                }
                failures = 0;
                reply.heartbeat_interval.clamp(5, 300)
            }
            Err(e) if once || e == Error::CredentialRejected => return Err(e),
            Err(_) => {
                maintenance.pause();
                eprintln!("Synchronization unavailable. Retrying.");
                backoff(&mut failures)
            }
        };
        let jitter = Uuid::new_v4().as_u128() % 3001;
        thread::sleep(Duration::from_millis(delay as u64 * 1000 + jitter as u64));
    }
}

fn execute() -> Result<(), Error> {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| InvalidConfig))
        .collect::<Result<_, _>>()?;
    // Use an explicit development identity throughout migration.
    let [flag, name, command, rest @ ..] = args.as_slice() else {
        return Err(InvalidConfig);
    };
    if flag != "--config" || name.is_empty() {
        return Err(InvalidConfig);
    }
    let path = Path::new(name);
    if path.file_name().is_none_or(|name| {
        matches!(
            name.to_str(),
            Some(
                "job-results.json" | "traffic-state.json" | "best-exit.json" | "upgrade-state.json"
            )
        )
    }) || path.extension().is_some_and(|ext| ext == "lock")
    {
        return Err(InvalidConfig);
    }
    let _guard = lock(path)?;
    match command.as_str() {
        "register" => register(path, rest),
        "adopt-scan" if rest.is_empty() => proxyforge_agent::scan(&Config::load(path)?),
        "upgrade-staged" if rest.is_empty() => {
            Config::load(path)?;
            proxyforge_agent::upgrade_staged()
        }
        "run"
            if rest.iter().all(|arg| {
                matches!(
                    arg.as_str(),
                    "--once"
                        | "--status-jobs"
                        | "--runtime-jobs"
                        | "--managed-jobs"
                        | "--probe-public-ip"
                )
            }) =>
        {
            let mut mode = Mode::Inventory;
            for arg in rest {
                let selected = match arg.as_str() {
                    "--status-jobs" => Mode::Status,
                    "--runtime-jobs" => Mode::Runtime,
                    "--managed-jobs" => Mode::Managed,
                    _ => continue,
                };
                if mode != Mode::Inventory {
                    return Err(InvalidConfig);
                }
                mode = selected;
            }
            run(
                path,
                rest.iter().any(|arg| arg == "--once"),
                mode,
                rest.iter().any(|arg| arg == "--probe-public-ip"),
            )
        }
        _ => Err(InvalidConfig),
    }
}
fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Agent operation failed ({e:?})");
            if e == Error::CredentialRejected {
                ExitCode::from(4)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

#[test]
fn prolonged_outage_is_capped() {
    let mut failures = 0;
    for delay in [10, 20, 40, 80, 160, 300] {
        assert_eq!(backoff(&mut failures), delay)
    }
    for _ in 0..10000 {
        assert_eq!(backoff(&mut failures), 300)
    }
}
