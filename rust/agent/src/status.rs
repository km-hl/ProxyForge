//! Read only the managed binary and its two known systemd unit layouts.
use proxyforge_protocol::Status;
use std::{
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BINARY: &str = "/opt/proxyforge-agent/bin/sing-box";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

fn command(program: &str, args: &[&str]) -> Option<(bool, String)> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(exit)) => {
                let mut bytes = Vec::new();
                child
                    .stdout
                    .take()?
                    .take(4096)
                    .read_to_end(&mut bytes)
                    .ok()?;
                return Some((exit.success(), String::from_utf8_lossy(&bytes).into_owned()));
            }
            Ok(None) if start.elapsed() < Duration::from_secs(3) => {
                thread::sleep(Duration::from_millis(25))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn probe(installed: bool, mut run: impl FnMut(&str, &[&str]) -> Option<(bool, String)>) -> Status {
    let mut status = Status {
        installed,
        running: false,
        version: String::new(),
        status: "not_installed".into(),
    };
    if !installed {
        return status;
    }
    status.status = "unknown".into();
    let Some((ok, version)) = run(BINARY, &["version"]) else {
        return status;
    };
    if ok {
        status.version = version
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(128)
            .collect()
    }
    let Some((mut active, _)) = run(SYSTEMCTL, &["is-active", "proxyforge-singbox.service"]) else {
        return status;
    };
    if !active {
        let Some((true, units)) = run(
            SYSTEMCTL,
            &[
                "list-units",
                "--type=service",
                "--state=active",
                "--no-legend",
                "--plain",
                "proxyforge-singbox@*.service",
            ],
        ) else {
            return status;
        };
        active = !units.trim().is_empty();
    }
    status.running = active;
    status.status = if active { "running" } else { "stopped" }.into();
    status
}

pub fn singbox() -> Status {
    probe(Path::new(BINARY).is_file(), command)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_instances_only() {
        assert_eq!(probe(false, |_, _| panic!()).status, "not_installed");
        assert_eq!(probe(true, |_, _| None).status, "unknown");
        for (units, expected) in [
            ("", "stopped"),
            ("proxyforge-singbox@test.service", "running"),
        ] {
            let s = probe(true, |program, args| match (program, args[0]) {
                (BINARY, "version") => Some((true, "1.0\nignored".into())),
                (SYSTEMCTL, "is-active") => Some((false, String::new())),
                (SYSTEMCTL, "list-units") => Some((true, units.into())),
                _ => panic!(),
            });
            assert_eq!(s.version, "1.0");
            assert_eq!(s.status, expected);
        }
    }
}
