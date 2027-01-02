"""Single-use Python Helper for Rust integration tests. No real service or downloader."""
import os
from pathlib import Path
import socket
import sys
import time
from unittest.mock import patch

from agent.runtime_engine import RuntimeEngine
from agent.runtime_helper import serve_connection
from test_runtime_engine import FakeBackend


def main(directory):
    class Backend(FakeBackend):
        def activate(self, release):
            with (directory / "activations").open("a") as out:
                out.write("activated\n")
            super().activate(release)

    def download(candidate, arch, guard):
        for _ in range(30):
            guard()
            time.sleep(0.01)
        (candidate / "sing-box").write_bytes(b"fixture")

    root = directory / "runtime"
    engine = RuntimeEngine(root, Backend(), "amd64", download, service_roots={})
    path = directory / "helper.sock"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(1)
        listener.settimeout(5)
        print("ready", flush=True)
        conn, _ = listener.accept()
        scan = {"scanned_at": 1, "services": [], "endpoints": []}
        with conn, patch("agent.adoption.scan_host", return_value=scan), \
                patch("agent.adoption.last_extracted_credentials", return_value={}):
            serve_connection(conn, engine, os.getuid())
    path.unlink()


if __name__ == "__main__":
    main(Path(sys.argv[1]))
