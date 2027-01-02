"""Paired Linux B2 samples with ephemeral identities and a loopback v1 Controller."""
import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi import FastAPI
from fastapi.testclient import TestClient

from agent import VERSION
from agent.main import save_config
from proxyforge.control.agent_api import attach_agent_routes
from proxyforge.control.control_store import ControlStore


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def measure(binary, busy, seconds, reverse):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        store = ControlStore(root / "test.db")
        app = FastAPI()
        attach_agent_routes(app, lambda: None, lambda: store)
        api = stack.enter_context(TestClient(app))
        events = {}
        durations = {}
        agents = {}
        gate = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                received = time.monotonic()
                body = self.rfile.read(int(self.headers["Content-Length"]))
                auth = self.headers["Authorization"]
                name, agent_id = agents[auth]
                action = self.path.rsplit("/", 1)[-1]
                started = time.monotonic()
                with gate:
                    reply = api.post(self.path, content=body, headers={
                        "Authorization": auth, "Content-Type": "application/json",
                    })
                handled = time.monotonic()
                if reply.status_code == 200:
                    events[name].setdefault(action, []).append(received)
                    if action == "heartbeat":
                        durations[name].append((handled - started) * 1000)
                    if action == "claim" and busy and reply.json()["job"] is None:
                        raise AssertionError("Expected queued probe")
                self.send_response(reply.status_code)
                self.send_header("Content-Length", str(len(reply.content)))
                self.end_headers()
                self.wfile.write(reply.content)

        server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}"
        processes, start_times, rss, cpu = {}, {}, {}, {}
        # Leave the production code paths untouched but prevent external IP
        # discovery and background upgrades in the comparison process.
        python = [sys.executable, "-B", "-S", "-c",
                  "import sys; import agent.main as m; m.warm_public_addresses=lambda:None; "
                  "m.maybe_auto_upgrade=lambda *a:False; sys.exit(m.run(sys.argv[1]))"]
        commands = [("python", python), ("rust", [binary, "--config"])]
        for name, command in (reversed(commands) if reverse else commands):
            path = root / name / "config.json"
            events[name], durations[name], rss[name] = {}, [], []
            instance = uuid.uuid4().hex
            registration = store.issue_registration(name)
            auth = store.register(registration["registration_token"], {
                "instance_id": instance, "protocol_version": 1, "job_protocol_version": 1,
            }, "127.0.0.1")
            agents["Bearer " + auth["agent_token"]] = name, auth["agent_id"]
            save_config(path, dict(controller=url, allow_insecure=True, instance_id=instance,
                                   token=auth["agent_token"], agent_id=auth["agent_id"]))
            if busy:
                for _ in range(4):
                    store.create_job(auth["agent_id"], uuid.uuid4().hex)
            args = [*command, path]
            if name == "rust":
                args.extend(["run", "--status-jobs"])
            start_times[name] = time.monotonic()
            process = subprocess.Popen(args, cwd=ROOT, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(stop, process)
            processes[name] = process
        until = time.monotonic() + seconds
        while True:
            for name, process in processes.items():
                if process.poll() is not None:
                    raise RuntimeError(f"{name} exited prematurely")
                stat = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
                cpu[name] = (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
                if time.monotonic() - start_times[name] >= 1:
                    rss[name].append(int(stat[21]) * os.sysconf("SC_PAGE_SIZE") // 1024)
            if time.monotonic() >= until:
                break
            time.sleep(min(1, max(0, until - time.monotonic())))
        result = {}
        for name, start in start_times.items():
            beats = events[name]["heartbeat"]
            claims = events[name]["claim"]
            if len(beats) < 2 or (busy and len(events[name].get("result", [])) < 2):
                raise RuntimeError("Insufficient heartbeat or task samples")
            result[name] = dict(
                rss_kib=median(rss[name]), cpu_pct=round(100 * cpu[name] / (time.monotonic() - start), 4),
                first_request_ms=round(1000 * (beats[0] - start), 3),
                first_confirmed_by_claim_ms=round(1000 * (claims[0] - start), 3),
                heartbeat_to_claim_ms=round(1000 * median(b - a for a, b in zip(beats, claims)), 3),
                controller_ms=round(median(durations[name]), 3),
                interval_s=round(median(b - a for a, b in zip(beats, beats[1:])), 3),
                completed=len(events[name].get("result", [])),
            )
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/proxyforge-agent")
    parser.add_argument("--seconds", type=int, default=65, choices=range(65, 91))
    parser.add_argument("--repeats", type=int, default=3, choices=range(1, 11))
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or os.geteuid() == 0:
        raise SystemExit("Use an unprivileged Linux development account")
    if any(Path(p).exists() for p in ("/run/proxyforge-runtime.sock", "/var/lib/proxyforge-runtime",
                                      "/opt/proxyforge-agent")):
        raise SystemExit("Use a clean host without a managed runtime")
    print(json.dumps({"arch": platform.machine(), "python": platform.python_version(),
                      "agent": VERSION, "seconds": args.seconds}), flush=True)
    for i in range(args.repeats):
        for busy in (False, True):
            sample = measure(args.binary.resolve(), busy, args.seconds, bool((i + busy) % 2))
            print(json.dumps({"iteration": i + 1, "busy": busy, **sample}), flush=True)


if __name__ == "__main__":
    main()
