"""Offline administrator-approved Rust upgrades, with no system service access."""
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from agent.runtime_helper import serve_connection
from agent.self_upgrade import apply_rust_upgrade


@unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux peer credentials")
class RustUpgradeTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.current = self.root / "proxyforge-agent"
        self.next = self.root / "proxyforge-agent.next"
        self.current.write_bytes(b"previous")
        self.next.write_bytes(b"\x7fELF\x02\x01\x01" + bytes(11) + b"\x3e" + bytes(45))
        self.pin()

    def pin(self):
        previous = hashlib.sha256(self.current.read_bytes()).hexdigest()
        self.digest = hashlib.sha256(self.next.read_bytes()).hexdigest()
        (self.root / "rust-upgrade").write_text(f"{previous} {self.digest}\n")

    def request(self, **extra):
        def apply(digest):
            return apply_rust_upgrade(digest, root=self.root, owner=os.getuid())

        client, helper = socket.socketpair()
        with client, helper, patch("agent.self_upgrade.apply_rust_upgrade", apply), \
                patch("platform.machine", return_value="x86_64"):
            packet = {"type": "agent.rust_upgrade", "sha256": self.digest, **extra}
            client.sendall(json.dumps(packet).encode() + b"\n")
            restart = serve_connection(helper, None, os.getuid())
            reply = json.loads(client.recv(1024))
            self.assertEqual(restart, reply["status"] == "success")
            return restart

    def test_only_approved_transition_and_keep_previous(self):
        self.assertFalse(self.request(path="other"))
        self.assertFalse(self.request(sha256="0" * 64))
        self.assertTrue(self.request())
        self.assertEqual(self.current.read_bytes(), self.next.read_bytes())
        self.assertEqual(self.current.stat().st_mode & 0o777, 0o755)
        self.assertFalse(self.request())
        self.assertEqual((self.root / "proxyforge-agent.previous").read_bytes(), b"previous")

    def test_reject_modification_wrong_arch_symlink_and_unsafe_permissions(self):
        self.next.chmod(0o666)
        self.assertFalse(self.request())
        self.next.chmod(0o644)
        self.next.rename(self.root / "other")
        self.next.symlink_to("other")
        self.assertFalse(self.request())
        self.next.unlink()
        self.next.write_bytes(b"python archive")
        self.assertFalse(self.request())
        self.pin()
        self.assertFalse(self.request())
        self.assertEqual(self.current.read_bytes(), b"previous")
