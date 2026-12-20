"""Exercise the Renovate patcher with local files and synthetic log streams."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PATCHER = Path(__file__).resolve().parents[1] / "renovate-patch.py"


def event(old="v1", new="v2"):
    dep = {
        "depName": "demo",
        "replaceString": f"image=demo:{old}",
        "currentValue": old,
        "updates": [{"newValue": new}, {"newValue": "v99"}],
    }
    package = {"packageFile": "versions.txt", "deps": [dep]}
    plan = {"msg": "packageFiles with updates", "config": {"custom": [package]}}
    return json.dumps(plan) + "\n"


class RenovatePatchTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.versions = Path(work.name) / "versions.txt"

    def patch(self, log):
        # A real producer and pipefail expose an early close of stdin.
        # subprocess.run(input=...) alone suppresses BrokenPipeError.
        return subprocess.run(
            [
                "bash",
                "-o",
                "pipefail",
                "-c",
                'cat | "$@"',
                "renovate:patch",
                sys.executable,
                str(PATCHER),
            ],
            cwd=self.versions.parent,
            input=log,
            text=True,
            capture_output=True,
            timeout=15,
        )

    def test_consumes_large_log_and_uses_only_first_event(self):
        self.versions.write_bytes(b"image=demo:v1\n")
        tail = '{"msg":"other debug output"}\n' * 100_000
        result = self.patch("noise\n{invalid}\n" + event() + event("v2", "v3") + tail)
        self.assertEqual(self.versions.read_bytes(), b"image=demo:v2\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 applied, 0 skipped", result.stderr)

    def test_preserves_mixed_line_endings_and_missing_final_newline(self):
        self.versions.write_bytes(b"# note\r\nimage=demo:v1\r\nother=keep\nlast")
        result = self.patch(event())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.versions.read_bytes(), b"# note\r\nimage=demo:v2\r\nother=keep\nlast"
        )

    def test_skips_ambiguous_match(self):
        original = b"image=demo:v1\r\nimage=demo:v1\n"
        self.versions.write_bytes(original)
        result = self.patch(event())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 applied, 1 skipped", result.stderr)
        self.assertEqual(self.versions.read_bytes(), original)

    def test_missing_event_fails(self):
        result = self.patch('{"msg":"unrelated"}\n')
        self.assertEqual(result.returncode, 1)
        self.assertIn("no `packageFiles with updates` event", result.stderr)


if __name__ == "__main__":
    unittest.main()
