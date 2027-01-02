"""Produce synthetic runtime requests using the Python v1 validators."""
import base64
import json
import sys
import uuid

from agent.runtime_spec import (
    CADDY_RELEASE, CONFIG_ACTIONS, GOST_RELEASE, RELEASE, RUNTIME_ACTIONS,
    revision, spec_hash, validate_runtime_job,
)


def requests():
    entry = dict(name="Entry", server="node.example", server_name="www.example.com",
                 listen_port=443, uuid=str(uuid.UUID(int=1)), private_key="A" * 43,
                 public_key="B" * 42 + "A", short_id="a" * 16)
    landing = dict(name="Landing", server="landing.example.com", listen_port=8388,
                   method="2022-blake3-aes-256-gcm", password=base64.b64encode(bytes(32)).decode())
    group = dict(id="c" * 32, exits=[dict(id="east", addr="node.example:443")],
                 min_advantage_ratio=0.15, min_advantage_ms=20.0)
    specs = {
        "deployment.apply": entry,
        "landing.apply": landing,
        "chain.apply": dict(direct=entry, chain=dict(
            entry=dict(entry, listen_port=8443, uuid=str(uuid.UUID(int=2))), landing=landing)),
        "chain.remove": dict(direct=entry, chain=None),
        "gost.apply": dict(forwards=[dict(id="test", listen_port=8443, exit_group=group["id"])],
                           best_exit_groups=[group]),
    }
    releases = {"singbox.install": RELEASE, "caddy.install": CADDY_RELEASE, "gost.install": GOST_RELEASE}
    for i, action in enumerate(RUNTIME_ACTIONS, 1):
        key = f"{i:032x}"
        payload = {}
        request = {"type": action, "id": key}
        if action in CONFIG_ACTIONS:
            spec = specs.get(action, {})
            request["deployment"] = spec
            payload = dict(deployment_id="f" * 32, revision=1, spec_hash=spec_hash(spec))
        elif action in releases:
            payload = {"version": releases[action]["version"]}
        elif action == "caddy.apply":
            payload = {"caddyfile": "http://127.0.0.1:8080 {\n respond 200\n}\n"}
        request.update(payload=payload, deployment_revision=revision(key, action, payload))
        validate_runtime_job(request)
        yield request


if __name__ == "__main__":
    json.dump(list(requests()), sys.stdout)
