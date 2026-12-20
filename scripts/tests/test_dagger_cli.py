"""Provision the Dagger CLI offline from a synthetic release."""

import hashlib
import io
import os
import select
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "dagger-cli.sh"
BINARY = b"#!/bin/sh\necho fixture\n"


class DaggerCliTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        cache = root / "cache dir"
        self.cache = cache / "x509-certificate-exporter" / "dagger"
        self.target = self.cache / "v1.2.3-linux-amd64"
        self.env = dict(
            os.environ,
            XDG_CACHE_HOME=str(cache),
            DAGGER_CLI_REPO_ROOT=str(root),
            PATH=f"{root}:{os.environ['PATH']}",
        )
        (root / "dagger.json").write_text('{"engineVersion":"v1.2.3"}\n')
        (root / "uname").write_text(
            '#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo x86_64;; esac\n'
        )
        (root / "curl").write_text("""#!/bin/sh
set -eu
while [ "$1" != -o ]; do shift; done
cp "$DAGGER_CLI_REPO_ROOT/${3##*/}" "$2"
if [ "${PAUSE_DOWNLOAD:-}" = 1 ] && [ "${3##*/}" = checksums.txt ]; then
    echo ready
    read -r resume
fi
""")
        for tool in ("curl", "uname"):
            (root / tool).chmod(0o755)
        archive = root / "dagger_v1.2.3_linux_amd64.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            member = tarfile.TarInfo("dagger")
            member.size = len(BINARY)
            tar.addfile(member, io.BytesIO(BINARY))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.checksums = root / "checksums.txt"
        self.checksums.write_text(f"{digest}  {archive.name}\n")

    def provision(self):
        return subprocess.run(
            ["bash", SCRIPT], env=self.env, text=True, capture_output=True, timeout=10,
        )

    def test_concurrent_first_install(self):
        # Pause one cold install until the other has published its binary.
        # This forces the race without relying on process scheduling.
        with subprocess.Popen(
            ["bash", SCRIPT], env=dict(self.env, PAUSE_DOWNLOAD="1"), text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as paused:
            self.assertTrue(select.select([paused.stdout], [], [], 10)[0])
            self.assertEqual(paused.stdout.readline(), "ready\n")
            winner = self.provision()
            stdout, stderr = paused.communicate(input="resume\n", timeout=10)
        self.assertEqual(winner.returncode, 0, winner.stderr)
        self.assertEqual(paused.returncode, 0, stderr)
        self.assertEqual(winner.stdout, f"{self.target}\n")
        self.assertEqual(stdout, winner.stdout)
        binary = self.target / "dagger"
        self.assertEqual(binary.read_bytes(), BINARY)
        self.assertTrue(os.access(binary, os.X_OK))
        self.assertEqual(set(self.cache.rglob("*")), {self.target, binary})

        self.checksums.unlink()
        cached = self.provision()
        self.assertEqual(cached.returncode, 0, cached.stderr)
        self.assertEqual(cached.stdout, winner.stdout)

    def test_checksum_failure_does_not_publish(self):
        self.checksums.write_text("invalid  dagger_v1.2.3_linux_amd64.tar.gz\n")
        result = self.provision()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum mismatch", result.stderr)
        self.assertEqual(list(self.cache.rglob("*")), [])


if __name__ == "__main__":
    unittest.main()
