"""Exercise dev teardown without access to a cluster or a Docker daemon."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TASK = shutil.which("task")
LIST_REGISTRIES = "k3d registry list --no-headers"
DELETE_REGISTRY = "k3d registry delete k3d-local-reg"
DELETE_CLUSTER = "k3d cluster delete -- local"
LIST_NETWORKS = "docker network ls --filter label=app=k3d --no-trunc --format {{.Name}} {{.ID}}"
DELETE_NETWORK = "docker network rm local-id"


class DevCleanupTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.config = self.root / "dev kubeconfig.yaml"
        self.log = self.root / "commands"
        # A private PATH prevents fallbacks to real clients even if a mock
        # is missing. Only unlink the temporary kubeconfig created below.
        tools = self.root / "bin"
        tools.mkdir()
        (tools / "bash").symlink_to(shutil.which("bash"))
        for tool in ("tilt", "k3d", "docker", "rm"):
            (tools / tool).write_text("""#!/bin/sh
set -eu
[ "$KUBECONFIG" = "$CONFIG" ]
call="${0##*/} $*"
echo "$call" >> "$LOG"
if [ "$call" = "$FAIL" ]; then exit 7; fi
case "$call" in
    'k3d registry list '*) echo "$REGISTRIES" ;;
    'docker network ls '*) echo "$NETWORKS" ;;
    'rm '*) [ "$#" = 3 ] && [ "$3" = "$CONFIG" ] && exec "$RM" -f -- "$CONFIG" ;;
esac
""")
            (tools / tool).chmod(0o755)
        self.env = {
            "PATH": str(tools),
            "HOME": str(self.root),
            "CONFIG": str(self.config),
            "LOG": str(self.log),
            "RM": shutil.which("rm"),
            "FAIL": "",
            "REGISTRIES": "k3d-local-reg-other registry * running\nk3d-local-reg registry * running",
            "NETWORKS": "k3d-local-other other-id\nk3d-local local-id",
        }
        self.remove_config = f"rm -f -- {self.config}"
        self.cleanup = [
            LIST_REGISTRIES, DELETE_REGISTRY, DELETE_CLUSTER,
            LIST_NETWORKS, DELETE_NETWORK, self.remove_config,
        ]
        self.command = ["bash", ROOT / "scripts/dev-cleanup.sh", "local", "local-reg", self.config]

    def check_run(self, command, expected, **env):
        self.log.write_text("")
        self.config.touch()
        result = subprocess.run(
            command, cwd=self.root, env=dict(self.env, **env),
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(self.log.read_text().splitlines(), expected, result.stderr)
        self.assertEqual(result.returncode != 0, bool(env.get("FAIL")), result.stderr)
        self.assertEqual(self.config.exists(), env.get("FAIL") == self.remove_config)

    def test_teardown_continues_and_reports_each_failure(self):
        calls = ["tilt down", *self.cleanup]
        for failure in calls:
            with self.subTest(failure=failure):
                expected = calls.copy()
                if failure == LIST_REGISTRIES:
                    expected.remove(DELETE_REGISTRY)
                if failure == LIST_NETWORKS:
                    expected.remove(DELETE_NETWORK)
                self.check_run([*self.command, "--tilt"], expected, FAIL=failure)

    def test_already_absent(self):
        self.check_run(
            self.command, [LIST_REGISTRIES, DELETE_CLUSTER, LIST_NETWORKS, self.remove_config],
            REGISTRIES="", NETWORKS="",
        )

    def test_orphan_network_without_registry(self):
        expected = self.cleanup.copy()
        expected.remove(DELETE_REGISTRY)
        self.check_run(self.command, expected, REGISTRIES="")

    @unittest.skipUnless(TASK, "go-task not installed")
    def test_task_targets(self):
        shutil.copy(ROOT / "Taskfile.yml", self.root)
        (self.root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/dev-cleanup.sh", self.root / "scripts")
        args = ["DEV_CLUSTER=local", "DEV_REGISTRY=local-reg", f"KUBECONFIG_DEV={self.config}"]
        self.check_run([TASK, "dev:cluster:down", *args], self.cleanup)
        self.check_run([TASK, "dev:down", *args], ["tilt down", *self.cleanup], FAIL="tilt down")


if __name__ == "__main__":
    unittest.main()
