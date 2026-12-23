"""Run the release SBOM step with local stand-ins for Syft and Cosign."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "attest-image-sboms.py"
DIGEST = "sha256:" + "a" * 64


def image(name, digest=DIGEST):
    return {"type": "Docker Image", "name": name, "extra": {"Digest": digest}}


class ImageSBOMTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="image sbom ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.plan = self.root / "dist/artifacts.json"
        self.plan.parent.mkdir()
        self.calls = self.root / "calls"
        for tool in ("syft", "cosign"):
            path = self.root / tool
            path.write_text("""#!/bin/sh
set -eu
case "${0##*/}" in
    syft)
        echo "scan $2" >> calls
        [ "$1 $3 $4 $5" = "scan --platform linux/amd64 -o" ]
        echo "$2" > "${6#cyclonedx-json=}" ;;
    cosign)
        echo "attest $6" >> calls
        [ "$1 $2 $4 $5" = "attest --predicate --type cyclonedx" ]
        read -r source < "$3"
        [ "$source" = "registry:$6" ] ;;
esac
[ "${0##*/}" != "$FAIL" ]
""")
            path.chmod(0o755)

    def invoke(self, fail=""):
        return subprocess.run(
            [sys.executable, SCRIPT], cwd=self.root, capture_output=True, text=True,
            env=dict(PATH=str(self.root), TMPDIR=str(self.root), FAIL=fail), timeout=10,
        )

    def test_scans_and_attests_each_repository_and_digest_once(self):
        busybox = "sha256:" + "b" * 64
        self.plan.write_text(json.dumps([
            {"type": "Archive"},
            image("registry:5000/org/demo:latest"),
            image("registry:5000/org/demo:4.0.0"),
            image("registry:5000/org/demo:busybox", busybox),
            image("ghcr.io/org/demo:4.0.0"),
        ]))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        refs = [f"ghcr.io/org/demo@{DIGEST}", f"registry:5000/org/demo@{DIGEST}",
                f"registry:5000/org/demo@{busybox}"]
        expected = [line for ref in refs for line in (f"scan registry:{ref}", f"attest {ref}")]
        self.assertEqual(self.calls.read_text().splitlines(), expected)

    def test_rejects_bad_plan_before_scanning_anything(self):
        good = image("ghcr.io/org/demo:latest")
        for raw in [None, "{", "{}", "[]", '[{"type":"Archive"}]',
                    json.dumps([good])[:-1], json.dumps([good, image("registry:5000/org/demo")]),
                    json.dumps([good, image("ghcr.io/org/demo:busybox", "sha256:bad")]),
                    json.dumps([good, {"type": "Docker Image", "name": "ghcr.io/org/x:v1"}])]:
            with self.subTest(raw=raw):
                if raw is not None:
                    self.plan.write_text(raw)
                self.assertNotEqual(self.invoke().returncode, 0)
                self.assertFalse(self.calls.exists())

    def test_propagates_tool_failures(self):
        self.plan.write_text(json.dumps([image("ghcr.io/org/demo:v1")]))
        for tool in ("syft", "cosign"):
            with self.subTest(tool=tool):
                self.calls.write_text("")
                self.assertNotEqual(self.invoke(tool).returncode, 0)
                self.assertEqual(len(self.calls.read_text().splitlines()), 1 if tool == "syft" else 2)


if __name__ == "__main__":
    unittest.main()
