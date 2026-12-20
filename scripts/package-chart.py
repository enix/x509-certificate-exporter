#!/usr/bin/env python3
"""Build the release chart in a temporary directory, without publishing it."""

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def replace_line(path: Path, pattern: str, replacement: str) -> None:
    # Keep comments (including helm show values documentation) and fail on
    # template drift instead of silently publishing a stale default.
    text, count = re.subn(pattern, lambda _: replacement, path.read_text(), flags=re.MULTILINE)
    if count != 1:
        raise SystemExit(f"{path.name}: expected one match for {pattern!r}, found {count}")
    path.write_text(text)


def set_repository(chart: Path, repository: str) -> None:
    schema_path = chart / "values.schema.json"
    schema = json.loads(schema_path.read_text())
    field = schema["properties"]["image"]["properties"]["repository"]
    old = field["default"]
    if old == repository:
        return
    replace_line(chart / "values.yaml", rf"^  repository: {re.escape(old)}$",
                 f"  repository: {json.dumps(repository)}")
    field["default"] = repository
    schema_path.write_text(json.dumps(schema, indent=2, ensure_ascii=False) + "\n")
    readme = chart / "README.md"
    column = "| image.repository | string | "
    replace_line(readme, "^" + re.escape(column + "`" + json.dumps(old) + "`"),
                 column + "`" + json.dumps(repository) + "`")


def main() -> None:
    name = os.environ["CHART_NAME"]
    image = os.environ["IMAGE_NAME"]
    version = os.environ["GITHUB_REF_NAME"].removeprefix("v")
    # Both workloads use the chart name as a Kubernetes container name.
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name):
        raise SystemExit("CHART_NAME must be a Kubernetes DNS label of at most 63 characters")
    if not image:
        raise SystemExit("IMAGE_NAME must be set")

    with tempfile.TemporaryDirectory() as work:
        chart = Path(work) / "chart"
        shutil.copytree(ROOT / "chart", chart)
        shutil.copyfile(ROOT / "LICENSE", chart / "LICENSE")
        metadata = chart / "Chart.yaml"
        replace_line(metadata, r"^name: .+$", f"name: {json.dumps(name)}")
        prerelease = "-" in version.split("+", 1)[0]
        replace_line(metadata, r"^  artifacthub\.io/prerelease: .+$",
                     f'  artifacthub.io/prerelease: "{str(prerelease).lower()}"')
        # Match the namespace used by every published GoReleaser image.
        set_repository(chart, f"enix/{image}")
        Path("dist").mkdir(exist_ok=True)
        subprocess.run(["helm", "package", chart, "--destination", "dist",
                        "--version", version, "--app-version", version], check=True)


if __name__ == "__main__":
    main()
