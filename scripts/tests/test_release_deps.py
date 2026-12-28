"""Verify the release inventory offline with synthetic GitHub responses."""

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "release-deps.py"
spec = importlib.util.spec_from_file_location("release_deps", SCRIPT)
deps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deps)

SHA = "a" * 40
RUN = {
    "path": ".github/workflows/renovate.yaml",
    "event": "workflow_dispatch",
    "head_branch": "main",
    "head_sha": SHA,
    "status": "completed",
    "conclusion": "success",
    "run_attempt": 2,
}
REPO = f"(repository={deps.REPO})"
MAIN = f"(repository={deps.REPO}, baseBranch=main)"
LOG = "\n".join(
    "2026-01-01T00:00:00.0000000Z " + line
    for line in [
        "  LOG_LEVEL: debug",
        "  RENOVATE_DRY_RUN: full",
        '  RENOVATE_FORCE: {"schedule":null}',
        f"DEBUG: Current branch SHA: {SHA} {REPO}",
        f"\033[32m INFO\033[39m: Dependency extraction complete {MAIN}",
        f"DEBUG: packageFiles with updates {MAIN}",
        '  "config": {"gomod":[{"packageFile":"go.mod","deps":[',
        '    {"depName":"go","skipReason":"disabled"}]}]}',
        "WARN: review the job log",
        '  "rawContents": "unrelated file data"',
        f"DEBUG: branches info extended {REPO}",
        '  "branchesInformation": [{"baseBranch":"main","branchName":"renovate/lock",',
        '    "result":"no-work","upgrades":[{"packageFile":"flake.nix",',
        '    "updateType":"lockFileMaintenance"}]}]',
        f"DEBUG: Updates summary {REPO}",
        '  "updateSummary": [{"baseBranch":"main","total":1}]',
        f" INFO: Repository finished {REPO}",
    ]
)


class InventoryTest(unittest.TestCase):
    def test_only_successful_manual_main_run_at_target(self):
        for field, wrong in [
            ("path", ".github/workflows/tag.yaml"),
            ("event", "schedule"),
            ("head_branch", "release"),
            ("head_sha", "b" * 40),
            ("status", "in_progress"),
            ("conclusion", "failure"),
        ]:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                deps.check_run({**RUN, field: wrong}, SHA)

    def test_wrong_inputs_changed_checkout_and_truncation(self):
        for bad in [
            LOG.replace("full", "lookup"),
            LOG.replace("full", ""),
            LOG.replace('{"schedule":null}', ""),
            LOG.replace("debug", "info"),
            LOG.replace(SHA, "b" * 40),
            LOG.split("Repository finished")[0],
            LOG.replace('"total":1', '"total":2'),
            LOG.replace("flake.nix", ""),
            LOG + "\ntime DEBUG: Current branch SHA: another " + REPO,
            LOG + "\ntime DEBUG: Updates summary " + REPO,
        ]:
            with self.subTest(log=bad), self.assertRaises(ValueError):
                deps.simulation(bad, SHA)

    def test_plan_retains_no_work_and_reports_warnings_without_dumping_logs(self):
        plan = deps.simulation(LOG, SHA)
        self.assertEqual(plan["groups"][0]["branchName"], "renovate/lock")
        self.assertEqual(plan["review_log"], {"WARN:": 1})
        self.assertEqual(plan["skips"], {"disabled": {"go.mod": ["go"]}})
        self.assertNotIn("unrelated file data", json.dumps(plan))

    def setUp(self):
        bot = {"login": deps.BOT}
        self.dashboard = {
            "user": bot,
            "title": "Dependency Dashboard",
            "html_url": "dashboard",
            "updated_at": "yesterday",
            "body": "Blocked #123\n## Detected Dependencies\nold",
        }
        pr = {
            "user": bot,
            "number": 45,
            "title": "Upgrade",
            "head": {"ref": "renovate/test", "repo": {"full_name": deps.REPO}, "sha": "c" * 40},
        }
        self.responses = [
            json.dumps(RUN),
            json.dumps(
                {
                    "jobs": [
                        {"id": 42, "name": "Renovate", "conclusion": "success", "html_url": "job"}
                    ]
                }
            ),
            LOG,
            json.dumps([[], [self.dashboard]]),
            json.dumps([[{**pr, "user": {"login": "someone"}}], [pr]]),
            json.dumps(
                [
                    [
                        {
                            "number": 9,
                            "dependency": {"package": {"name": "pkg"}, "manifest_path": "go.mod"},
                            "security_vulnerability": {"first_patched_version": None},
                        }
                    ]
                ]
            ),
        ]

    def test_reads_latest_attempt_and_live_state_across_pages(self):
        with patch.object(deps.subprocess, "check_output", side_effect=self.responses) as gh:
            result = deps.inventory(123, SHA)
        commands = [c.args[0] for c in gh.call_args_list]
        self.assertIn("runs/123/attempts/2/jobs", commands[1][2])
        self.assertIn("jobs/42/logs", commands[2][2])
        for command in commands[3:]:
            self.assertEqual(command[3:], ["--paginate", "--slurp"])
        self.assertEqual(result["dashboard"]["summary"], "Blocked #123")
        self.assertEqual([pr["sha"] for pr in result["prs"]], ["c" * 40])
        self.assertIsNone(result["alerts"][0]["fixed_in"])

    def test_no_dashboard_or_alert_permission_is_incomplete(self):
        self.responses[-1] = subprocess.CalledProcessError(1, ["gh", "api"])
        with (
            patch.object(deps, "api", side_effect=self.responses),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            deps.inventory(123, SHA)
        self.responses[3] = "[[]]"
        with (
            patch.object(deps, "api", side_effect=self.responses),
            self.assertRaisesRegex(ValueError, "dashboard"),
        ):
            deps.inventory(123, SHA)
