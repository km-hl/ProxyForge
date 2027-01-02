"""Exercise the built inventory binary against isolated Python v1 routes."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from agent.jobs import runner_lock, validate_journal
from agent.main import load_config, save_config
from proxyforge.control.agent_api import attach_agent_routes
from proxyforge.control.control_store import ControlStore
from proxyforge.control.job_store import JobConflict


BINARY = Path(__file__).resolve().parents[1] / "target/debug/proxyforge-agent"


@unittest.skipUnless(BINARY.is_file(), "build the Rust Agent with cargo build --locked")
class RustInventoryTest(unittest.TestCase):
    def start_controller(self, *, tls=False):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.config = Path(directory) / "config.json"
        self.store = ControlStore(Path(directory) / "test.db")
        app = FastAPI()
        attach_agent_routes(app, lambda: None, lambda: self.store)
        api = self.enterContext(TestClient(app))
        self.paths = []
        self.override = None
        self.intercept = lambda path, body: None
        case = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                case.paths.append(self.path)
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                intercepted = case.intercept(self.path, json.loads(raw))
                if intercepted or case.override:
                    status, body = intercepted or case.override
                else:
                    response = api.post(self.path, json=json.loads(raw), headers={
                        "Authorization": self.headers.get("Authorization", "")
                    })
                    status, body = response.status_code, response.content
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                if status == 307:
                    self.send_header("Location", "/unexpected")
                self.end_headers()
                self.wfile.write(body)

        server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        scheme = "http"
        if tls:
            scheme = "https"
            self.ca = self.config.with_suffix(".pem")
            key = self.config.with_suffix(".key")
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "1", "-subj", "/CN=node.example",
                "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=CA:FALSE",
                "-keyout", key, "-out", self.ca,
            ], capture_output=True, check=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.ca, key)
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.origin = f"{scheme}://127.0.0.1:{server.server_port}"
        self.token = self.store.issue_registration("fixture")["registration_token"]
        self.register = ("register", "--server", self.origin, "--token-stdin", "--allow-insecure")

    def invoke(self, *args, expected=0):
        proc = subprocess.run([BINARY, "--config", self.config, *args],
                              input=self.token + "\n", text=True, capture_output=True, timeout=20)
        self.assertNotIn(self.token, proc.stderr + proc.stdout)
        self.assertNotIn(self.origin, proc.stderr + proc.stdout)
        if self.config.is_file() and (secret := json.loads(self.config.read_text()).get("token")):
            self.assertNotIn(secret, proc.stdout + proc.stderr)
        self.assertEqual(proc.returncode, expected, proc.stderr)

    def test_custom_ca(self):
        self.start_controller(tls=True)
        self.invoke(*self.register, expected=1)
        self.assertEqual(self.paths, [])
        self.config.unlink()
        self.invoke(*self.register[:-1], "--ca-file", self.ca)
        self.invoke("run", "--once")
        self.assertEqual(self.paths, ["/api/agent/register", "/api/agent/heartbeat"])

    def test_runtime_requires_tls_and_exclusive_mode(self):
        self.start_controller()
        self.invoke(*self.register)
        self.invoke("run", "--once", "--runtime-jobs", expected=1)
        self.invoke("run", "--once", "--runtime-jobs", "--status-jobs", expected=1)
        self.assertEqual(self.paths, ["/api/agent/register"])

    def test_inventory_and_lock(self):
        self.start_controller()
        self.invoke(*self.register)
        config = load_config(self.config)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.invoke(*self.register, expected=1)
        with runner_lock(self.config):
            self.invoke("run", "--once", expected=1)
        self.config.chmod(0o644)
        self.invoke("run", "--once", expected=1)
        save_config(self.config, config)
        self.invoke("run", "--once")
        self.assertEqual(self.paths, ["/api/agent/register", "/api/agent/heartbeat"])
        agent, = self.store.list_agents()
        self.assertEqual(agent["instance_id"], config["instance_id"])
        self.assertIsNotNone(agent["last_seen"])
        for key in ("job", "runtime", "self_upgrade"):
            self.assertEqual(agent["metadata"][key + "_protocol_version"], 0)
        self.override = 200, json.dumps(dict(compatible=False, protocol_version=2,
                                            heartbeat_interval=30, job_protocol_version=1)).encode()
        self.invoke("run", "--once")
        self.override = 403, config["token"].encode()
        self.invoke("run", expected=4)
        self.assertEqual(self.paths[2:], ["/api/agent/heartbeat"] * 2)

    def test_response_limit(self):
        self.start_controller()
        self.invoke(*self.register)
        body = json.dumps(dict(compatible=True, protocol_version=1, job_protocol_version=1,
                               heartbeat_interval=30)).encode().ljust(524288)
        self.override = 200, body
        self.invoke("run", "--once")
        self.override = 200, body + b" "
        self.invoke("run", "--once", expected=1)

    def test_registration_is_never_retried(self):
        self.start_controller()
        for status, body in [(307, b""), (500, self.token.encode()), (200, b"[]"),
                             (200, b"{}" + b" " * 524288), (200, b"{}")]:
            with self.subTest(status=status):
                self.paths.clear()
                self.override = status, body
                self.invoke(*self.register, expected=1)
                self.invoke(*self.register, expected=1)
                self.invoke("run", "--once", expected=1)
                self.assertEqual(self.paths, ["/api/agent/register"])
                self.assertNotIn(self.token, self.config.read_text())
                self.assertNotIn("token", load_config(self.config))
                self.config.unlink()

    def prepare_probe(self):
        self.start_controller()
        self.now = time.time()
        self.store.clock = lambda: self.now
        self.invoke(*self.register)
        self.probe = ("run", "--once", "--status-jobs")
        self.invoke(*self.probe)
        self.identity = load_config(self.config)
        self.agent_id = self.identity["agent_id"]
        self.journal = self.config.with_name("job-results.json")
        self.binding = {k: self.identity[k] for k in ("controller", "agent_id", "instance_id")}
        self.job = self.store.create_job(self.agent_id, "a" * 32)
        self.paths.clear()

    def test_result_replay_after_exit(self):
        self.prepare_probe()
        with self.assertRaises(JobConflict):
            self.store.create_job(self.agent_id, "b" * 32, "adopt_scan")
        with self.assertRaises(JobConflict):
            self.store.create_job(self.agent_id, "c" * 32, "singbox.start")
        reports = []

        def intercept(path, body):
            if path.endswith("/result"):
                reports.append((body, self.journal.is_file()))
                if len(reports) == 1:
                    return 503, b"{}"

        self.intercept = intercept
        self.invoke(*self.probe, expected=1)
        self.assertEqual([p.split("/")[-1] for p in self.paths],
                         ["heartbeat", "claim", "start", "renew", "result"])
        self.assertTrue(reports[0][1])
        data = load_config(self.journal)
        validate_journal(data, self.binding)
        self.assertEqual(len(data["entries"]), 1)
        raw = self.journal.read_text()
        self.assertNotIn(reports[0][0]["lease_token"], raw)
        self.assertNotIn(self.identity["token"], raw)
        self.now += 61
        self.paths.clear()
        self.invoke(*self.probe)
        self.assertEqual([p.split("/")[-1] for p in self.paths], ["heartbeat", "claim", "start", "result"])
        self.assertNotEqual(reports[0][0]["lease_token"], reports[1][0]["lease_token"])
        self.assertEqual(reports[0][0]["result"], reports[1][0]["result"])
        self.assertEqual(raw, self.journal.read_text())
        self.assertEqual(self.store.list_jobs(self.agent_id)[0]["status"], "success")

    def test_lost_lease_and_write_failure(self):
        self.prepare_probe()

        def expire(path, body):
            if path.endswith("/renew"):
                self.now += 61

        self.intercept = expire
        self.invoke(*self.probe)
        self.assertTrue(self.paths[-1].endswith("/renew"))
        self.assertFalse(self.journal.exists())

        def block_write(path, body):
            if path.endswith("/renew"):
                self.journal.mkdir()

        self.intercept = block_write
        self.invoke(*self.probe, expected=1)
        self.assertTrue(self.journal.is_dir())
        self.assertFalse(any(path.endswith("/result") for path in self.paths))
        self.journal.rmdir()
        self.now += 61
        self.intercept = lambda path, body: None
        self.invoke(*self.probe)
        validate_journal(load_config(self.journal), self.binding)

    def test_journal_rejected_before_claim(self):
        self.prepare_probe()
        for bad in [
            {"binding": dict(self.binding, instance_id="f" * 32), "entries": []},
            {"binding": self.binding, "entries": [{}]},
            {"binding": self.binding, "entries": [], "extra": True},
        ]:
            save_config(self.journal, bad)
            self.invoke(*self.probe, expected=1)
            self.assertEqual(load_config(self.journal), bad)
        self.journal.write_bytes(b" " * 262145)
        self.invoke(*self.probe, expected=1)
        self.assertNotIn("/api/agent/jobs/claim", self.paths)
        self.assertEqual(self.store.list_jobs(self.agent_id)[0]["attempts"], 0)

    def test_python_journal_capacity_and_incompatible_heartbeat(self):
        self.prepare_probe()
        entries = [
            {"identity": {"id": f"{i:032x}", "type": "singbox.status", "deployment_revision": None},
             "result": {"status": "failed", "error": "probe_failed", "output": None}}
            for i in range(128)
        ]
        save_config(self.journal, {"binding": self.binding, "entries": entries})
        self.override = 200, json.dumps(dict(compatible=False, protocol_version=1,
                                            heartbeat_interval=30, job_protocol_version=1)).encode()
        self.invoke(*self.probe)
        self.assertEqual(self.paths, ["/api/agent/heartbeat"])
        self.override = None
        self.invoke(*self.probe)
        journal = load_config(self.journal)
        validate_journal(journal, self.binding)
        self.assertEqual(journal["entries"][:-1], entries[1:])
        self.assertEqual(journal["entries"][-1]["identity"]["id"], self.job["id"])
