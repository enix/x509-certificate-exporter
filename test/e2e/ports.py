"""Share kubectl-assigned loopback ports between Tilt probes and the Go tests."""

import http.client
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time


HOST = "127.0.0.1"
TLS = {"secauth", "rbacproxy"}


def port_file(name):
    return Path(os.environ["E2E_RUN_DIR"]) / (name + ".port")


def serve(name, namespace, resource):
    # Let kubectl bind :9793 directly. Choosing a free port and closing
    # the socket ahead of time would race other concurrent test runs.
    port = ""
    while True:
        command = [
            "kubectl", "--namespace", namespace, "port-forward",
            "--address", HOST, resource, f"{port}:9793",
        ]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
            for line in proc.stdout:
                print(line, end="", flush=True)
                match = re.match(r"^Forwarding from 127\.0\.0\.1:(\d+) -> ", line)
                if match and not port:
                    port = match[1]
                    target = port_file(name)
                    tmp = target.with_suffix(".tmp")
                    tmp.write_text(port)
                    tmp.replace(target)
        if not port or name not in TLS:
            sys.exit(proc.returncode or 1)
        # Negative TLS tests can close a tunnel. Keep its assigned port
        # on restart since the Go suite already holds the original URL.
        time.sleep(0.2)


def probe(name):
    try:
        port = int(port_file(name).read_text())
        if name in TLS:
            with socket.create_connection((HOST, port), timeout=1):
                return True
        conn = http.client.HTTPConnection(HOST, port, timeout=1)
        try:
            conn.request("GET", "/healthz")
            return conn.getresponse().status == 200
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        return False


def run_tests():
    def url(name):
        scheme = "https" if name in TLS else "http"
        return f"{scheme}://{HOST}:{int(port_file(name).read_text())}/metrics"

    os.environ["E2E_METRICS_URL"] = ",".join(map(url, ("secrets", "nodes")))
    os.environ["E2E_SECAUTH_URL"] = url("secauth")
    os.environ["E2E_RBACPROXY_URL"] = url("rbacproxy")
    os.execvp("go", ["go", "test", "-tags=e2e", "-count=1", "-timeout=5m", "-v", "./test/e2e/..."])


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(*sys.argv[2:])
    elif sys.argv[1] == "probe":
        sys.exit(0 if probe(sys.argv[2]) else 1)
    elif sys.argv[1] == "test":
        run_tests()
    else:
        sys.exit("expected serve, probe or test")
