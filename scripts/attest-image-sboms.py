#!/usr/bin/env python3
"""Attach a CycloneDX SBOM to each platform manifest pushed by GoReleaser."""

import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path


DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
IMAGE_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def image_indexes(path: Path) -> dict[str, set[str]]:
    # Stable releases produce several tags per index. Use the digest and
    # platform list recorded at push time, even if a tag has since moved.
    artifacts = json.loads(path.read_bytes())
    if not isinstance(artifacts, list):
        raise SystemExit(f"{path}: expected an array of artifacts")

    indexes = {}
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
        if not isinstance(extra, dict):
            raise SystemExit(f"{path}: missing image metadata for {name}")
        digest = extra.get("Digest")
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise SystemExit(f"{path}: missing or invalid digest for {name}")
        platforms = extra.get("Platforms")
        if not isinstance(platforms, list) or not platforms or not all(
            isinstance(p, str) and re.fullmatch(r"linux/[a-z0-9]+", p) for p in platforms
        ):
            raise SystemExit(f"{path}: missing or invalid platforms for {name}")
        ref = f"{name.rsplit(':', 1)[0]}@{digest}"
        expected = set(platforms)
        if len(expected) != len(platforms) or (ref in indexes and indexes[ref] != expected):
            raise SystemExit(f"{path}: duplicate or conflicting platforms for {ref}")
        indexes[ref] = expected

    if not indexes:
        raise SystemExit(f"{path}: no Docker Image artifacts")
    return indexes


def platform_manifests(ref: str, expected: set[str]) -> dict[str, str]:
    repo, digest = ref.split("@")
    raw = subprocess.check_output(["docker", "buildx", "imagetools", "inspect", "--raw", ref])
    if f"sha256:{hashlib.sha256(raw).hexdigest()}" != digest:
        raise SystemExit(f"{ref}: index digest mismatch")
    index = json.loads(raw)
    if (
        not isinstance(index, dict)
        or index.get("schemaVersion") != 2
        or index.get("mediaType") not in INDEX_TYPES
        or not isinstance(index.get("manifests"), list)
    ):
        raise SystemExit(f"{ref}: expected a multi-platform image index")

    images = {}
    for entry in index["manifests"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("annotations", {}), dict):
            raise SystemExit(f"{ref}: invalid manifest descriptor")
        # BuildKit also stores its attestations as image manifests.
        if entry.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest":
            continue
        platform = entry.get("platform")
        if not isinstance(platform, dict):
            raise SystemExit(f"{ref}: missing manifest platform")
        target = f"{platform.get('os')}/{platform.get('architecture')}"
        child = entry.get("digest")
        if target not in expected or target in images:
            raise SystemExit(f"{ref}: unexpected or duplicate platform {target}")
        if (
            entry.get("mediaType") not in IMAGE_TYPES
            or not isinstance(child, str)
            or not DIGEST.fullmatch(child)
        ):
            raise SystemExit(f"{ref}: invalid image manifest for {target}")
        images[target] = f"{repo}@{child}"

    missing = expected - images.keys()
    if missing:
        raise SystemExit(f"{ref}: missing platforms {sorted(missing)}")
    return images


def image_refs(path: Path) -> dict[str, str]:
    # Validate every index before scanning or uploading. The same manifest
    # in two registries needs an attestation in each repository.
    refs = {}
    for index, expected in image_indexes(path).items():
        for platform, ref in platform_manifests(index, expected).items():
            if ref in refs and refs[ref] != platform:
                raise SystemExit(f"{ref}: conflicting platforms for one manifest")
            refs[ref] = platform
    return refs


def main() -> None:
    refs = image_refs(Path("dist/artifacts.json"))
    with tempfile.TemporaryDirectory() as work:
        # A failed scan must leave no attestations behind. Registry uploads
        # are independent and an upload failure can still leave a partial set.
        pending = []
        for i, (ref, platform) in enumerate(refs.items()):
            print(f"Scanning {platform} {ref}", flush=True)
            sbom = Path(work) / f"sbom-{i}.json"
            subprocess.run(["syft", "scan", f"registry:{ref}", "--platform", platform,
                            "-o", f"cyclonedx-json={sbom}"], check=True)
            pending.append((ref, sbom))

        for ref, sbom in pending:
            print(f"Attesting {ref}", flush=True)
            subprocess.run(["cosign", "attest", "--predicate", sbom,
                            "--type", "cyclonedx", ref], check=True)


if __name__ == "__main__":
    main()
