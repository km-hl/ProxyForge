"""Language-neutral v1 vectors exercised against both sides of the Python implementation."""

import tempfile
import unittest
import io
import json
from pathlib import Path
from unittest.mock import patch
import urllib.error
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient

from agent import client, jobs, runtime_spec, PROTOCOL_VERSION
from proxyforge.control import agent_api
from proxyforge.control.control_store import ControlStore

V = json.loads((Path(__file__).parent / "fixtures" / "agent_v1.json").read_text(encoding="utf8"))


class MigrationBaselineTest(unittest.TestCase):
    def test_transport_contract(self):
        t = V["transport"]
        assert client.ALLOWED_ENDPOINTS == set(t["post"])
        assert client.ALLOWED_GET_ENDPOINTS == set(t["get"])
        assert client.BATCH_POST_ENDPOINTS == agent_api.BATCH_AGENT_BODY_PATHS == set(t["batch"])
        assert client.DEFAULT_REQUEST_LIMIT == agent_api.DEFAULT_AGENT_BODY_LIMIT == t["request_bytes"]
        assert client.BATCH_REQUEST_LIMIT == agent_api.BATCH_AGENT_BODY_LIMIT == t["batch_bytes"]
        assert client.MAX_RESPONSE_BYTES == t["response_bytes"]
        assert PROTOCOL_VERSION == V["heartbeat"]["protocol_version"]
        with patch("agent.client.urllib.request.build_opener") as opener:
            transport = client.Client("https://example.com")
            send = opener.return_value.open
            send.return_value.__enter__.return_value.read.return_value = b"{}"
            for action in t["job_actions"]:
                assert (
                    transport.post("/api/agent/jobs/" + V["assigned"]["job"]["id"] + "/" + action, {}) == {}
                )
            for code, error in t["post_errors"].items():
                send.side_effect = urllib.error.HTTPError("", int(code), "", {}, io.BytesIO())
                with self.assertRaises(client.AgentConnectionError) as exc:
                    transport.post("/api/agent/heartbeat", V["heartbeat"])
                assert type(exc.exception).__name__ == error

    def test_agent_v1_replay(self):
        for outcome in ("success", "failure"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as directory:
                self.replay(Path(directory), outcome)

    def replay(self, tmp_path, outcome):
        store = ControlStore(tmp_path / "control.db", clock=lambda: 1000)
        app = FastAPI()
        agent_api.attach_agent_routes(app, lambda: None, lambda: store)
        expected = V["assigned"]["job"]
        with TestClient(app) as api:

            def post(path, body, status=200):
                response = api.post("/api/agent/" + path, json=body)
                assert response.status_code == status
                return response.json()

            token = store.issue_registration("fixture")["registration_token"]
            body = {**V["heartbeat"], **V["registration_extra"]}
            assert (
                agent_api.Registration.model_validate(body).registration_token == body["registration_token"]
            )
            registered = post("register", dict(body, registration_token=token))
            assert registered.keys() == V["registered"].keys()
            for key in ("protocol_version", "heartbeat_interval"):
                assert registered[key] == V["registered"][key]
            api.headers["Authorization"] = "Bearer " + registered["agent_token"]
            reply = post("heartbeat", V["heartbeat"])
            reply.pop("latest_bundle_sha256", None)
            assert reply == V["heartbeat_reply"]
            post("heartbeat", dict(V["heartbeat"], protocol_version=True), 422)
            post("heartbeat", dict(V["heartbeat"], extra=True), 422)
            assert post("jobs/claim", V["claim"]) == V["idle"]
            with patch("proxyforge.control.job_store.uuid.uuid4", return_value=uuid.UUID(expected["id"])):
                store.create_job(registered["agent_id"], "d" * 32, expected["type"], expected["payload"])
            with patch(
                "proxyforge.control.job_store.secrets.token_urlsafe", return_value=V["lease"]["lease_token"]
            ):
                job = post("jobs/claim", V["claim"])["job"]
            assert {key: job[key] for key in expected} == expected
            jobs.validate_job(job)
            with self.assertRaises(client.AgentConnectionError):
                jobs.validate_job(dict(job, deployment_revision="0" * 64))
            prefix = "jobs/" + job["id"] + "/"
            assert post(prefix + "start", V["lease"]) == V["started"]
            assert post(prefix + "renew", V["lease"]) == V["renewed"]
            result = dict(V["lease"], result=V[outcome])
            post(prefix + "result", dict(result, lease_token="X" * 43), 409)
            assert post(prefix + "result", result) == {"status": V[outcome]["status"]}
            assert post(prefix + "result", result) == {"status": V[outcome]["status"]}
        assert runtime_spec.spec_hash(V["spec"]) == V["spec_hash"]
