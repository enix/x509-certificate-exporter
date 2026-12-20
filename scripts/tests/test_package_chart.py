"""Check the chart as shipped, including the default images in both workloads."""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DEFAULT = "x509-certificate-exporter"


@unittest.skipUnless(shutil.which("helm"), "Helm is required to exercise release packaging")
class ChartPackageTest(unittest.TestCase):
    def package(self, chart, image, version):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        env = dict(os.environ, CHART_NAME=chart, IMAGE_NAME=image, GITHUB_REF_NAME=f"v{version}")
        subprocess.run([sys.executable, ROOT / "scripts/package-chart.py"], cwd=work.name,
                       env=env, check=True, stdout=subprocess.PIPE)
        return Path(work.name) / "dist" / f"{chart}-{version}.tgz"

    def render(self, archive, *args):
        return subprocess.check_output([
            "helm", "template", "sample", archive,
            "--set", "hostPathsExporter.daemonSets.nodes.watchDirectories[0]=/etc/ssl",
            *args,
        ], text=True)

    def test_upstream_defaults(self):
        archive = self.package(DEFAULT, DEFAULT, "4.2.7")
        with tarfile.open(archive) as tgz:
            metadata = tgz.extractfile(f"{DEFAULT}/Chart.yaml").read().decode()
            self.assertIn('artifacthub.io/prerelease: "false"', metadata)
            for name in ("values.yaml", "values.schema.json", "README.md"):
                self.assertEqual(tgz.extractfile(f"{DEFAULT}/{name}").read(),
                                 (ROOT / "chart" / name).read_bytes())
            self.assertEqual(tgz.extractfile(f"{DEFAULT}/LICENSE").read(), (ROOT / "LICENSE").read_bytes())
        self.assertEqual(self.render(archive).count(f"image: quay.io/enix/{DEFAULT}:4.2.7\n"), 2)

    def test_independent_names_and_prerelease(self):
        # "on" is a valid container name but an unquoted YAML boolean.
        archive = self.package("on", "custom-exporter", "4.3.2-rc.2")
        with tarfile.open(archive) as tgz:
            metadata = tgz.extractfile("on/Chart.yaml").read().decode()
            self.assertIn('artifacthub.io/prerelease: "true"', metadata)
            schema = json.load(tgz.extractfile("on/values.schema.json"))
            repository = schema["properties"]["image"]["properties"]["repository"]
            self.assertEqual(repository["default"], "enix/custom-exporter")
            self.assertIn('| image.repository | string | `"enix/custom-exporter"`',
                          tgz.extractfile("on/README.md").read().decode())
        rendered = self.render(archive)
        self.assertEqual(rendered.count("image: quay.io/enix/custom-exporter:4.3.2-rc.2\n"), 2)
        self.assertEqual(rendered.count('- name: "on"\n'), 2)
        self.assertIn('app.kubernetes.io/name: "on"\n', rendered)
        busybox = self.render(archive, "--set", "global.imageRegistry=ghcr.io,image.tagSuffix=-busybox")
        self.assertEqual(busybox.count("image: ghcr.io/enix/custom-exporter:4.3.2-rc.2-busybox\n"), 2)
        custom = self.render(archive, "--set", "image.repository=mirror/other,image.tag=local")
        self.assertEqual(custom.count("image: quay.io/mirror/other:local\n"), 2)

    def test_proxy_name_is_unique_in_each_workload(self):
        archive = self.package("kube-rbac-proxy", DEFAULT, "4.2.7")
        rendered = self.render(archive, "--set", "rbacProxy.enabled=true",
                               "--set", "rbacProxy.tls.existingSecretName=fixture",
                               "--set", "prometheusServiceMonitor.create=false")
        self.assertEqual(rendered.count(f'- name: "{DEFAULT}"\n'), 2)
        self.assertEqual(rendered.count("- name: kube-rbac-proxy\n"), 2)
