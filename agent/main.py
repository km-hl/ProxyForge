"""python3 -m agent.main --config /etc/proxyforge-agent/config.json register|run"""
import argparse
import json
import os
from pathlib import Path
import random
import re
import secrets
import sys
import threading
import time
import uuid

from .client import Client, AgentConnectionError, CredentialRejected
from .system_info import collect, warm_public_addresses
from .adoption import clear_extracted_credentials, last_extracted_credentials, scan_host
from .jobs import process_job, runner_lock
from .runtime_client import available as runtime_available
from .runtime_client import check_due_certificates, renew_due_certificates
from .self_upgrade import maybe_auto_upgrade
from .traffic_collector import flush_gost_traffic

CERT_CHECK_INTERVAL = 12 * 3600
ADOPT_SECRETS_CHUNK_BYTES = 56000
_cert_renew_state = {"last_checked": 0.0, "worker": None}


def save_config(path, config):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name("." + path.name + "." + secrets.token_hex(8))
    try:
        fd = os.open(str(temporary), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(config, output)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            os.chmod(path, 0o600)
            directory = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def load_config(path):
    path = Path(path)
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise ValueError("Agent config must have mode 0600")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Invalid Agent configuration")
    return value


def register(path, server, registration_token, allow_insecure=False, ca_file=None):
    if Path(path).exists() and load_config(path).get("token"):
        raise ValueError("Already registered; revoke the old Agent before replacing its local config")
    if not re.fullmatch(r"pfreg_[A-Za-z0-9_-]{43}", registration_token):
        raise ValueError("Invalid registration token format")
    client = Client(server, allow_insecure, ca_file)
    instance_id = uuid.uuid4().hex
    pending = {"controller": client.server, "instance_id": instance_id,
               "allow_insecure": allow_insecure, "ca_file": ca_file}
    save_config(path, pending)
    payload = {**collect(instance_id), "registration_token": registration_token}
    # Deliberately no automatic retry: server may have consumed this token.
    result = client.post("/api/agent/register", payload)
    agent_id, agent_token = result.get("agent_id"), result.get("agent_token")
    if not isinstance(agent_id, str) or not isinstance(agent_token, str) or not re.fullmatch(
            r"[a-f0-9]{32}", agent_id) or not re.fullmatch(r"pfagt_[A-Za-z0-9_-]{43}", agent_token):
        raise AgentConnectionError("Invalid registration response; inspect the Controller and issue a new token")
    save_config(path, {**pending, "agent_id": result["agent_id"], "token": result["agent_token"]})


def run(path, once=False):
    with runner_lock(path):
        return run_loop(path, once)


def _chunk_adopted_credential_items(instance_id, items, max_bytes=ADOPT_SECRETS_CHUNK_BYTES):
    """Split extracted adoption secret items into bounded JSON batches under Controller limit."""
    batches = []
    current = []
    for item in items:
        candidate = [*current, item]
        size = len(json.dumps({"instance_id": instance_id, "items": candidate}).encode("utf-8"))
        if size <= max_bytes:
            current = candidate
            continue
        if current:
            batches.append(current)
            current = []
        single_size = len(json.dumps({"instance_id": instance_id, "items": [item]}).encode("utf-8"))
        if single_size <= max_bytes:
            current = [item]
    if current:
        batches.append(current)
    return batches


def _flush_adopted_credentials(client, config):
    extracted = last_extracted_credentials()
    if not extracted:
        return
    items = []
    for skey, entry in extracted.items():
        if not isinstance(entry, dict):
            continue
        if "credentials" in entry or "inbound" in entry:
            creds = entry.get("credentials") if isinstance(entry.get("credentials"), dict) else {}
            inbound = entry.get("inbound") if isinstance(entry.get("inbound"), dict) else {}
        else:
            creds = entry
            inbound = {}
        items.append({"source_key": skey, "credentials": creds, "inbound": inbound})
        if len(items) >= 32:
            break
    if not items:
        return
    batches = _chunk_adopted_credential_items(config["instance_id"], items)
    if not batches:
        return
    try:
        for batch in batches:
            client.post("/api/agent/adoptions/secrets", {"instance_id": config["instance_id"], "items": batch}, config["token"])
        clear_extracted_credentials()
    except (AgentConnectionError, OSError, ValueError):
        pass


def _maybe_schedule_cert_renewal(
    *,
    state=None,
    now_fn=time.monotonic,
    available_fn=None,
    check_fn=None,
    renew_fn=None,
    interval=CERT_CHECK_INTERVAL,
):
    """Fast-check ACME expiry every 12h; run actual certbot renewal asynchronously off the heartbeat loop."""
    tracker = _cert_renew_state if state is None else state
    worker = tracker.get("worker")
    if worker is not None and worker.is_alive():
        return False
    is_avail = runtime_available if available_fn is None else available_fn
    if not is_avail():
        return False
    now = float(now_fn())
    last = float(tracker.get("last_checked") or 0.0)
    if last > 0.0 and (now - last) < float(interval):
        return False
    tracker["last_checked"] = now
    checker = check_due_certificates if check_fn is None else check_fn
    res = checker()
    if not isinstance(res, dict) or int(res.get("due_count") or 0) <= 0:
        return False
    renewer = renew_due_certificates if renew_fn is None else renew_fn

    def _run_renew():
        try:
            renewer()
        except Exception:
            pass

    thread = threading.Thread(target=_run_renew, name="proxyforge-acme-renew", daemon=True)
    tracker["worker"] = thread
    thread.start()
    return True


def run_loop(path, once=False):
    config = load_config(path)
    if not config.get("token"):
        raise ValueError("Registration incomplete; remove any orphan Agent and issue a new registration token")
    client = Client(config["controller"], config.get("allow_insecure", False), config.get("ca_file"))
    failures = 0
    while True:
        try:
            if not once:
                try:
                    warm_public_addresses()
                except Exception:
                    pass
            result = client.post("/api/agent/heartbeat", collect(config["instance_id"]), config["token"])
            if not result.get("compatible", False):
                print("Agent protocol incompatible; inventory only, update required", file=sys.stderr)
            elif result.get("job_protocol_version") == 1:
                process_job(client, config, path)
                if last_extracted_credentials():
                    _flush_adopted_credentials(client, config)
                try:
                    flush_gost_traffic(client, config, path)
                except (AgentConnectionError, OSError, ValueError):
                    pass
                if not once:
                    try:
                        _maybe_schedule_cert_renewal()
                    except Exception:
                        pass
                    try:
                        if maybe_auto_upgrade(client, config, path, result):
                            return 0
                    except (AgentConnectionError, OSError, ValueError):
                        pass
            failures = 0
            if once:
                return 0
            time.sleep(30 + random.uniform(0, 3))
        except CredentialRejected:
            print("Agent credential revoked/rejected; synchronization stopped", file=sys.stderr)
            return 4
        except AgentConnectionError:
            if once:
                return 1
            failures = min(failures + 1, 6)
            print("Agent synchronization unavailable; retrying with backoff", file=sys.stderr)
            time.sleep(min(300, 5 * 2 ** failures) + random.uniform(0, 3))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/etc/proxyforge-agent/config.json"))
    commands = parser.add_subparsers(dest="command", required=True)
    enrollment = commands.add_parser("register")
    enrollment.add_argument("--server", required=True)
    enrollment.add_argument("--token-stdin", action="store_true", required=True)
    enrollment.add_argument("--allow-insecure", action="store_true", help="HTTP for development only")
    enrollment.add_argument("--ca-file")
    runtime = commands.add_parser("run")
    runtime.add_argument("--once", action="store_true")
    commands.add_parser("adopt-scan")
    args = parser.parse_args(argv)
    try:
        if args.command == "register":
            if args.allow_insecure:
                print("WARNING: insecure HTTP is for development only", file=sys.stderr)
            token = sys.stdin.readline(256).strip()
            register(args.config, args.server, token, args.allow_insecure, args.ca_file)
            print("Agent registered; credentials saved privately")
            return 0
        if args.command == "adopt-scan":
            config = load_config(args.config)
            if not config.get("token"):
                raise ValueError("Registration incomplete")
            client = Client(config["controller"], config.get("allow_insecure", False), config.get("ca_file"))
            scan = scan_host()
            result = client.post("/api/agent/adoptions", {**scan, "instance_id": config["instance_id"]}, config["token"])
            _flush_adopted_credentials(client, config)
            print(f"Adoption scan uploaded ({result.get('adopted_count', 0)} endpoints)")
            return 0
        return run(args.config, args.once)
    except (AgentConnectionError, ValueError, OSError, KeyError):
        # Avoid urllib errors, payloads, filenames and credentials in logs.
        print("Agent operation failed. If enrollment was attempted, inspect/remove any orphan "
              "Agent and issue a new token before retrying.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
