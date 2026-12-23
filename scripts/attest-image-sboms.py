#!/usr/bin/env python3
"""Attach a CycloneDX SBOM to each image index pushed by GoReleaser."""

import json
import re
import subprocess
import tempfile
from pathlib import Path


def image_refs(path: Path) -> list[str]:
    # Validate the entire plan before the first upload. Stable releases
    # produce several tags per index, but each registry needs its own attestation.
    artifacts = json.loads(path.read_bytes())
    if not isinstance(artifacts, list):
        raise SystemExit(f"{path}: expected an array of artifacts")

    refs = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict) or not artifact.get("type"):
            raise SystemExit(f"{path}: missing artifact type")
        if artifact["type"] != "Docker Image":
            continue
        name = artifact.get("name")
        if not isinstance(name, str) or not re.fullmatch(
            r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/[a-z0-9._/-]+:[\w.-]+", name, re.ASCII
        ):
            raise SystemExit(f"{path}: invalid tagged image {name!r}")
        extra = artifact.get("extra")
        digest = extra.get("Digest") if isinstance(extra, dict) else None
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise SystemExit(f"{path}: missing or invalid digest for {name}")
        refs.add(f"{name.rsplit(':', 1)[0]}@{digest}")

    if not refs:
        raise SystemExit(f"{path}: no Docker Image artifacts")
    return sorted(refs)


def main() -> None:
    for ref in image_refs(Path("dist/artifacts.json")):
        print(f"::group::SBOM for {ref}", flush=True)
        try:
            with tempfile.TemporaryDirectory() as work:
                sbom = Path(work) / "sbom.json"
                subprocess.run(["syft", "scan", f"registry:{ref}", "--platform", "linux/amd64",
                                "-o", f"cyclonedx-json={sbom}"], check=True)
                subprocess.run(["cosign", "attest", "--predicate", sbom,
                                "--type", "cyclonedx", ref], check=True)
        finally:
            print("::endgroup::", flush=True)


if __name__ == "__main__":
    main()
