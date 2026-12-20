"""Verify run isolation and deferred cleanup using only local stand-ins."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
TASK = shutil.which("task")


@unittest.skipUnless(TASK, "go-task not installed")
class E2ETaskTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="e2e task ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        shutil.copy(ROOT / "Taskfile.yml", self.root)
        shutil.copy(ROOT / ".goreleaser.yaml", self.root)
        # Isolate PATH so a missing stand-in cannot reach a real cluster.
        tools = self.root / "tools"
        tools.mkdir()
        for cmd in ("mkdir", "chmod", "cp", "rm", "wc", "seq"):
            (tools / cmd).symlink_to(shutil.which(cmd))
        # Pin the random suffix, leaving the Taskfile's path logic intact.
        (tools / "python3").write_text("""#!/bin/sh
case "$*" in
    *secrets.token_hex*) echo feedbeef ;;
    *) exec "$PYTHON" "$@" ;;
esac
""")
        (tools / "python3").chmod(0o755)
        for tool in ("k3d", "docker", "kubectl", "tilt"):
            (tools / tool).write_text("""#!/bin/sh
set -eu
case "${0##*/} $*" in
    'k3d kubeconfig get '*) echo fixture ;;
    'k3d cluster delete '*) echo "$KUBECONFIG" > "$HOME/deleted" ;;
    'kubectl '*get*) echo ready ;;
    'docker port '*) echo 127.0.0.1:32100 ;;
    'tilt '*)
        [ "$E2E_REGISTRY_PORT" = 32100 ]
        [ "$XDG_RUNTIME_DIR" = "$E2E_RUN_DIR" ]
        [ "$XDG_STATE_HOME" = "$E2E_RUN_DIR/state" ]
        [ "$E2E_SECAUTH_BUNDLE_PATH" = "$E2E_RUN_DIR/secauth.json" ]
        [ "$KUBECONFIG" = "$E2E_RUN_DIR/kubeconfig.yaml" ]
        [ -s "$KUBECONFIG" ]
        [ -s "$E2E_RUN_DIR/goreleaser.yaml" ]
        echo fixture > "$E2E_SECAUTH_BUNDLE_PATH"
        echo "$E2E_RUN_DIR" > "$HOME/observed"
        exit "$RESULT" ;;
esac
""")
            (tools / tool).chmod(0o755)
        self.env = dict(PATH=str(tools), HOME=str(self.root), TMPDIR=str(self.root), PYTHON=sys.executable)

    def invoke(self, result):
        return subprocess.run(
            [TASK, "test:e2e"],
            cwd=self.root, env=dict(self.env, RESULT=str(result)),
            capture_output=True, text=True, timeout=15,
        )

    def test_removes_run_directory_on_success_and_failure(self):
        observed = self.root / "observed"
        for status in (0, 7):
            with self.subTest(status=status):
                result = self.invoke(status)
                self.assertEqual(result.returncode == 0, status == 0, result.stderr)
                self.assertTrue(observed.exists(), result.stderr)
                directory = Path(observed.read_text().strip())
                self.assertEqual(directory.resolve(), (self.root / "x509ce-e2e-feedbeef").resolve())
                deleted = self.root / "deleted"
                self.assertEqual(deleted.read_text().strip(), str(directory / "kubeconfig.yaml"))
                deleted.unlink()
                self.assertFalse(directory.exists())
                observed.unlink()

    def test_does_not_remove_an_existing_run(self):
        existing = self.root / "x509ce-e2e-feedbeef"
        existing.mkdir()
        marker = existing / "keep"
        marker.touch()
        self.assertNotEqual(self.invoke(0).returncode, 0)
        self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()
