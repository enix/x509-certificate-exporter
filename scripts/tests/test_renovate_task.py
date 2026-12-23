"""Only a successful Renovate dry run may change the working tree."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TASK = shutil.which("task")


@unittest.skipUnless(TASK, "go-task not installed")
class RenovateTaskTest(unittest.TestCase):
    def test_patch_waits_for_docker_to_succeed(self):
        with tempfile.TemporaryDirectory(prefix="renovate task ") as work:
            root = Path(work)
            shutil.copy(ROOT / "Taskfile.yml", root)
            (root / "scripts").mkdir()
            shutil.copy(ROOT / "scripts/renovate-patch.py", root / "scripts")
            tools = root / "tools"
            tools.mkdir()
            for cmd in ("id", "mktemp", "rm"):
                (tools / cmd).symlink_to(shutil.which(cmd))
            (tools / "python3").symlink_to(sys.executable)
            docker = tools / "docker"
            docker.write_text('#!/bin/sh\necho "$PLAN" >&2\nexit "$STATUS"\n')
            docker.chmod(0o755)
            dep = {"depName": "demo", "replaceString": "demo:v1", "currentValue": "v1",
                   "updates": [{"newValue": "v2"}]}
            package = {"packageFile": "versions", "deps": [dep]}
            plan = {"msg": "packageFiles with updates", "config": {"custom": [package]}}
            tmp = root / "tmp"
            tmp.mkdir()
            versions = root / "versions"
            for status in (11, 0):
                with self.subTest(status=status):
                    versions.write_text("demo:v1")
                    result = subprocess.run(
                        [TASK, "renovate:patch"], cwd=root, capture_output=True, text=True,
                        env=dict(PATH=str(tools), HOME=work, TMPDIR=str(tmp),
                                 PLAN=json.dumps(plan), STATUS=str(status)), timeout=15,
                    )
                    self.assertEqual(result.returncode == 0, status == 0, result.stderr)
                    self.assertEqual(versions.read_text(), "demo:v1" if status else "demo:v2")
                    self.assertEqual(list(tmp.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
