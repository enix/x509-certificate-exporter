"""Exercise the Renovate patcher with local files and synthetic log streams."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PATCHER = Path(__file__).resolve().parents[1] / "renovate-patch.py"


def change(old="v1", new="v2"):
    return {
        "depName": "demo",
        "replaceString": f"image=demo:{old}",
        "currentValue": old,
        "updates": [{"newValue": new}, {"newValue": "v99"}],
    }


def event(*deps):
    # Different managers can update the same package file in one plan.
    config = {
        f"manager-{i}": [{"packageFile": "versions.txt", "deps": [dep]}]
        for i, dep in enumerate(deps)
    }
    plan = {"msg": "packageFiles with updates", "config": config}
    return json.dumps(plan) + "\n"


class RenovatePatchTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.versions = Path(work.name) / "versions.txt"

    def patch(self, log):
        # A real producer and pipefail expose an early close of stdin.
        # subprocess.run(input=...) alone suppresses BrokenPipeError.
        return subprocess.run(
            [
                "bash",
                "-o",
                "pipefail",
                "-c",
                'cat | "$@"',
                "renovate:patch",
                sys.executable,
                str(PATCHER),
            ],
            cwd=self.versions.parent,
            input=log,
            text=True,
            capture_output=True,
            timeout=15,
        )

    def test_consumes_large_log_and_uses_only_first_event(self):
        self.versions.write_bytes(b"image=demo:v1\n")
        tail = '{"msg":"other debug output"}\n' * 100_000
        log = "noise\n{invalid}\n" + event(change()) + event(change("v2", "v3"))
        result = self.patch(log + tail)
        self.assertEqual(self.versions.read_bytes(), b"image=demo:v2\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 applied, 0 skipped", result.stderr)

    def test_preserves_mixed_line_endings_and_missing_final_newline(self):
        self.versions.write_bytes(b"# note\r\nimage=demo:v1\r\nother=keep\nlast")
        result = self.patch(event(change()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.versions.read_bytes(), b"# note\r\nimage=demo:v2\r\nother=keep\nlast"
        )

    def test_skips_ambiguous_match(self):
        original = b"image=demo:v1\r\nimage=demo:v1\n"
        self.versions.write_bytes(original)
        result = self.patch(event(change()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 applied, 1 skipped", result.stderr)
        self.assertEqual(self.versions.read_bytes(), original)

    def test_pinned_tag_requires_an_explicit_digest(self):
        digest = "sha256:" + "a" * 64
        original = f"image=demo:v1@{digest}"
        dep = dict(change(), replaceString=original, currentDigest=digest)
        self.versions.write_text(original)
        result = self.patch(event(dep))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("newDigest", result.stderr)
        self.assertEqual(self.versions.read_text(), original)
        dep["updates"][0]["newDigest"] = digest
        result = self.patch(event(dep))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.versions.read_text(), f"image=demo:v2@{digest}")

    def test_tag_and_digest_are_separate_tokens(self):
        old = "sha256:" + "1" * 64
        new = "sha256:" + "1" * 63 + "2"
        original = f"image=demo:1@{old}"
        dep = dict(change("1", "3"), replaceString=original, currentDigest=old)
        for update, tag in [
            ({"newDigest": new}, "1"),
            ({"newValue": "3", "newDigest": new}, "3"),
        ]:
            with self.subTest(update=update):
                self.versions.write_text(original)
                result = self.patch(event(dict(dep, updates=[update])))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.versions.read_text(), f"image=demo:{tag}@{new}")

    def test_explicit_unchanged_digest_must_match_exactly_once(self):
        digest = "sha256:" + "a" * 64
        dep = dict(change(), currentDigest=digest)
        dep["updates"][0]["newDigest"] = digest
        for original in ["image=demo:v1", f"image=demo:v1@{digest} # {digest}"]:
            with self.subTest(original=original):
                self.versions.write_text(original)
                result = self.patch(event(dict(dep, replaceString=original)))
                self.assertIn("currentDigest", result.stderr)
                self.assertEqual(self.versions.read_text(), original)

    def test_missing_tag_cannot_match_inside_new_digest(self):
        digest = "sha256:" + "a" * 64
        original = f"image=demo:latest@{digest}"
        dep = dict(change("7", "8"), replaceString=original, currentDigest=digest)
        dep["updates"][0]["newDigest"] = "sha256:" + "b" * 63 + "7"
        self.versions.write_text(original)
        result = self.patch(event(dep))
        self.assertIn("currentValue", result.stderr)
        self.assertEqual(self.versions.read_text(), original)

    def test_update_cannot_match_output_of_previous_update(self):
        self.versions.write_text("image=demo:v1")
        result = self.patch(event(change(), change("v2", "v3")))
        self.assertIn("1 applied, 1 skipped", result.stderr)
        self.assertEqual(self.versions.read_text(), "image=demo:v2")

    def test_overlapping_contexts_allow_independent_edits_in_either_order(self):
        old, new = "a" * 40, "b" * 40
        action = f"goreleaser/goreleaser-action@{old} # v7"
        snippet = f'{action}\r\n  with:\r\n    version: "v2.20.6"'
        pin = dict(replaceString=action, currentDigest=old, updates=[{"newDigest": new}])
        tool = dict(change("v2.20.6", "v2.100.0"), replaceString=snippet)
        for deps in [(pin, tool), (tool, pin)]:
            with self.subTest(deps=deps):
                self.versions.write_bytes(("# café\n" + snippet).encode())
                result = self.patch(event(*deps))
                self.assertIn("2 applied, 0 skipped", result.stderr)
                expected = "# café\n" + snippet.replace(old, new).replace("v2.20.6", "v2.100.0")
                self.assertEqual(self.versions.read_bytes(), expected.encode())

    def test_conflicting_tag_updates_also_skip_the_paired_digest(self):
        digest = "sha256:" + "a" * 64
        original = f"image=demo:v1@{digest}"
        dep = dict(change(), replaceString=original, currentDigest=digest)
        dep["updates"][0]["newDigest"] = "sha256:" + "b" * 64
        self.versions.write_text(original + "\nimage=demo:v4")
        result = self.patch(event(dep, change("v1", "v3"), change("v4", "v5")))
        self.assertIn("1 applied, 2 skipped", result.stderr)
        self.assertEqual(self.versions.read_text(), original + "\nimage=demo:v5")

    def test_digest_update_cannot_override_a_pin_confirmed_for_a_new_tag(self):
        digest = "sha256:" + "a" * 64
        original = f"image=demo:v1@{digest}"
        dep = dict(change(), replaceString=original, currentDigest=digest)
        dep["updates"][0]["newDigest"] = digest
        pin = dict(dep, updates=[{"newDigest": "sha256:" + "b" * 64}])
        self.versions.write_text(original)
        result = self.patch(event(dep, pin))
        self.assertIn("0 applied, 2 skipped", result.stderr)
        self.assertEqual(self.versions.read_text(), original)

    def test_missing_event_fails(self):
        result = self.patch('{"msg":"unrelated"}\n')
        self.assertEqual(result.returncode, 1)
        self.assertIn("no `packageFiles with updates` event", result.stderr)


if __name__ == "__main__":
    unittest.main()
