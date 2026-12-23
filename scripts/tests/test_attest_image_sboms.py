"""Run the release SBOM step with local stand-ins for Buildx, Syft and Cosign."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "attest-image-sboms.py"
PLATFORMS = ["linux/amd64", "linux/arm64", "linux/riscv64"]
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def image(name, digest, platforms=PLATFORMS):
    return {"type": "Docker Image", "name": name,
            "extra": {"Digest": digest, "Platforms": platforms}}


def manifest(arch, char):
    return {"mediaType": MANIFEST, "digest": "sha256:" + char * 64,
            "platform": {"os": "linux", "architecture": arch}}


class ImageSBOMTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="image sbom ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.plan = self.root / "dist/artifacts.json"
        self.plan.parent.mkdir()
        self.calls = self.root / "calls"
        self.images = [manifest("amd64", "a"), manifest("arm64", "b"), manifest("riscv64", "c")]
        self.digest = self.index(self.images)
        (self.root / "cat").symlink_to(shutil.which("cat"))
        for tool in ("docker", "syft", "cosign"):
            path = self.root / tool
            path.write_text("""#!/bin/sh
set -eu
case "${0##*/}" in
    docker)
        echo "inspect $5" >> calls
        [ "$1 $2 $3 $4" = "buildx imagetools inspect --raw" ]
        cat "${5##*@sha256:}" ;;
    syft)
        echo "scan $2 $4" >> calls
        [ "$1 $3 $5" = "scan --platform -o" ]
        [ "$FAIL" != "$4" ]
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

    def index(self, manifests, media_type=INDEX):
        raw = json.dumps({"schemaVersion": 2, "mediaType": media_type, "manifests": manifests}).encode()
        digest = hashlib.sha256(raw).hexdigest()
        (self.root / digest).write_bytes(raw)
        return "sha256:" + digest

    def invoke(self, fail=""):
        self.calls.write_text("")
        return subprocess.run(
            [sys.executable, SCRIPT], cwd=self.root, capture_output=True, text=True,
            env=dict(PATH=str(self.root), TMPDIR=str(self.root), FAIL=fail), timeout=10,
        )

    def test_scans_and_attests_only_platform_manifests_in_each_repository(self):
        # BuildKit's extra entries have the same media type as runnable images.
        metadata = dict(manifest("unknown", "f"), platform={"os": "unknown", "architecture": "unknown"},
                        annotations={"vnd.docker.reference.type": "attestation-manifest"})
        digest = self.index([metadata, *reversed(self.images)])
        self.plan.write_text(json.dumps([
            {"type": "Archive"},
            image("registry:5000/org/demo:latest", digest),
            image("registry:5000/org/demo:4.0.0", digest),
            image("ghcr.io/org/demo:4.0.0", digest),
        ]))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = []
        for repo in ["registry:5000/org/demo", "ghcr.io/org/demo"]:
            expected.append(f"inspect {repo}@{digest}")
            for platform, entry in zip(PLATFORMS, self.images):
                ref = f"{repo}@{entry['digest']}"
                expected.extend([f"scan registry:{ref} {platform}", f"attest {ref}"])
        self.assertCountEqual(self.calls.read_text().splitlines(), expected)

    def test_same_child_in_two_indexes_is_attested_once(self):
        docker_image = dict(self.images[0], mediaType="application/vnd.docker.distribution.manifest.v2+json")
        other = self.index([docker_image], "application/vnd.docker.distribution.manifest.list.v2+json")
        self.plan.write_text(json.dumps([
            image("ghcr.io/org/demo:v1", self.digest),
            image("ghcr.io/org/demo:v2", other, ["linux/amd64"]),
        ]))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls.read_text().count("attest "), 3)

    def test_rejects_bad_plan_before_lookup(self):
        name = "ghcr.io/org/demo:latest"
        good = image(name, self.digest)
        invalid = [image("registry:5000/org/demo", self.digest), image(name, "sha256:bad"),
                   {"type": "Docker Image", "name": name},
                   image(name, self.digest, []), image(name, self.digest, None),
                   image(name, self.digest, ["linux/amd64"] * 2),
                   image(name, self.digest, ["linux/amd64"])]
        for raw in [None, "{", "{}", "[]", '[{"type":"Archive"}]', json.dumps([good])[:-1],
                    *(json.dumps([good, bad]) for bad in invalid)]:
            with self.subTest(raw=raw):
                if raw is not None:
                    self.plan.write_text(raw)
                self.assertNotEqual(self.invoke().returncode, 0)
                self.assertEqual(self.calls.read_text(), "")

    def test_invalid_second_index_prevents_all_scans_and_uploads(self):
        amd, arm, riscv = self.images
        for entries in [[], [amd, arm], [amd, arm, riscv, amd],
                        [amd, arm, riscv, manifest("s390x", "d")],
                        [amd, arm, dict(riscv, digest=arm["digest"])],
                        [amd, arm, dict(riscv, mediaType=INDEX)],
                        [amd, arm, dict(riscv, digest="sha256:bad")]]:
            with self.subTest(entries=entries):
                self.plan.write_text(json.dumps([
                    image("ghcr.io/org/demo:v1", self.digest),
                    image("ghcr.io/org/demo:v1-busybox", self.index(entries)),
                ]))
                self.assertNotEqual(self.invoke().returncode, 0)
                self.assertEqual(self.calls.read_text().count("inspect "), 2)
                self.assertNotIn("scan ", self.calls.read_text())
                self.assertNotIn("attest ", self.calls.read_text())

    def test_rejects_substituted_index(self):
        self.plan.write_text(json.dumps([image("ghcr.io/org/demo:v1", self.digest)]))
        (self.root / self.digest.split(":")[1]).write_text("{}")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("index digest mismatch", result.stderr)
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_propagates_tool_failures(self):
        self.plan.write_text(json.dumps([image("ghcr.io/org/demo:v1", self.digest)]))
        for tool, count in [("docker", 1), ("syft", 2), ("cosign", 5)]:
            with self.subTest(tool=tool):
                self.assertNotEqual(self.invoke(tool).returncode, 0)
                self.assertEqual(len(self.calls.read_text().splitlines()), count)

    def test_last_scan_failure_prevents_all_uploads(self):
        self.plan.write_text(json.dumps([image("ghcr.io/org/demo:v1", self.digest)]))
        self.assertNotEqual(self.invoke("linux/riscv64").returncode, 0)
        calls = self.calls.read_text()
        self.assertEqual(calls.count("scan "), 3)
        self.assertNotIn("attest ", calls)


if __name__ == "__main__":
    unittest.main()
