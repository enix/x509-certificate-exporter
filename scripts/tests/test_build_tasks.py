"""Exercise the build tasks without a Go toolchain or Docker daemon."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TASK = shutil.which("task")


@unittest.skipUnless(TASK, "go-task not installed")
class BuildTasksTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="build tasks ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        shutil.copy(ROOT / "Taskfile.yml", self.root)
        self.link = self.root / "dist/x509-certificate-exporter"
        self.link.parent.mkdir()
        tools = self.root / "bin"
        tools.mkdir()
        for cmd in ("ln", "mkdir", "chmod"):
            (tools / cmd).symlink_to(shutil.which(cmd))
        stub = tools / "goreleaser"
        stub.write_text("""#!/bin/sh
set -eu
echo "$GORELEASER_LOCAL_PLATFORM $GORELEASER_TILT $*" > invocation
if [ "$1" = build ]; then
    echo "$TARGET" > target
    for version in $VERSIONS; do
        dir="dist/x509ce_${TARGET}_$version"
        mkdir "$dir"
        echo fixture > "$dir/x509-certificate-exporter"
        if [ "$version" != "inert" ]; then chmod +x "$dir/x509-certificate-exporter"; fi
    done
fi
""")
        stub.chmod(0o755)
        self.env = dict(
            PATH=str(tools), HOME=str(self.root), TARGET="wrong_target",
            GORELEASER_LOCAL_PLATFORM="1", GORELEASER_TILT="1",
        )

    def invoke(self, task, **env):
        return subprocess.run(
            [TASK, "--silent", task], cwd=self.root, env=dict(self.env, **env),
            capture_output=True, text=True, timeout=10,
        )

    def test_binary_uses_host_target_and_relative_link(self):
        result = self.invoke("build:binary:host", VERSIONS="v1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            (self.root / "invocation").read_text().strip(),
            "0 0 build --single-target --snapshot --clean",
        )
        target = (self.root / "target").read_text().strip()
        self.assertNotEqual(target, "wrong_target")
        self.assertEqual(self.link.readlink(), Path(f"x509ce_{target}_v1") / self.link.name)
        self.assertEqual(self.link.read_text(), "fixture\n")

    def test_binary_requires_exactly_one_match(self):
        for versions in ("", "v1 v2", "inert"):
            with self.subTest(versions=versions):
                result = self.invoke("build:binary:host", VERSIONS=versions)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Expected one executable", result.stderr)
                self.assertFalse(self.link.is_symlink())
                for directory in self.link.parent.glob("x509ce_*"):
                    shutil.rmtree(directory)

    def test_image_modes_override_the_environment(self):
        for mode, inherited, expected in (("host", "0", "1"), ("all", "1", "0")):
            with self.subTest(mode=mode):
                result = self.invoke(f"build:image:{mode}", GORELEASER_LOCAL_PLATFORM=inherited)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    (self.root / "invocation").read_text().strip(),
                    f"{expected} 0 release --snapshot --skip=publish,sign --clean",
                )


if __name__ == "__main__":
    unittest.main()
