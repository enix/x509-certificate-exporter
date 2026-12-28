#!/usr/bin/env python3
"""Collect a Renovate simulation and live upstream evidence for manual review."""

import argparse
import json
import re
import subprocess
import sys

REPO = "enix/x509-certificate-exporter"
BOT = "enix-renovate[bot]"


def api(path, *flags):
    return subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}", *flags], encoding="utf-8")


def pages(path):
    for page in json.loads(api(path + "&per_page=100", "--paginate", "--slurp")):
        yield from page


def check_run(run, sha):
    expected = {
        "path": ".github/workflows/renovate.yaml",
        "event": "workflow_dispatch",
        "head_branch": "main",
        "head_sha": sha,
        "status": "completed",
        "conclusion": "success",
    }
    for key, value in expected.items():
        if run.get(key) != value:
            raise ValueError(f"expected workflow run {key}={value}")


def log_event(lines, name, scope=""):
    """Read one pretty-printed Renovate event, bounded by its indentation."""
    marker = f"{name} (repository={REPO}{scope})"
    if lines.count(marker) != 1:
        raise ValueError(f"missing or ambiguous log evidence for {marker}")
    fields = []
    for line in lines[lines.index(marker) + 1 :]:
        if not line.startswith(" "):
            break
        # The logger prints undefined for optional branch cache metadata.
        fields.append(re.sub(r'^(\s*"[^"]+": )undefined(,?)$', r"\1null\2", line))
    return json.loads("{" + "\n".join(fields) + "}")


def branch_plan(lines, sha):
    summary = log_event(lines, "DEBUG: Branch summary")
    if summary["baseBranches"] != [{"branchName": "main", "sha": sha}]:
        raise ValueError("Renovate branch summary does not match the target commit")
    branches = summary["branches"]
    active = {b["branchName"]: b["branchSha"] for b in branches}
    names = [*active, *summary["inactiveBranches"]]
    if len(active) != len(branches) or len(set(names)) != len(names):
        raise ValueError("ambiguous Renovate branch summary")

    # Renovate omits both detailed events when its branch cache is empty.
    # In a full simulation even 'no-work' can represent a proposed new PR.
    if not names:
        if any(
            s.startswith(("DEBUG: branches info extended", "DEBUG: Updates summary")) for s in lines
        ):
            raise ValueError("unexpected updates in an empty branch summary")
        return [], active

    groups = log_event(lines, "DEBUG: branches info extended")["branchesInformation"]
    totals = log_event(lines, "DEBUG: Updates summary")["updateSummary"]
    if sorted(g["branchName"] for g in groups) != sorted(names):
        raise ValueError("incomplete Renovate branch summary")
    if any(g["baseBranch"] != "main" or not g["upgrades"] for g in groups):
        raise ValueError("unexpected or incomplete Renovate group")
    upgrades = [u for g in groups for u in g["upgrades"]]
    if any(not u["packageFile"] or not u["updateType"] for u in upgrades):
        raise ValueError("incomplete Renovate update")
    if len(totals) != 1 or totals[0]["baseBranch"] != "main" or totals[0]["total"] != len(upgrades):
        raise ValueError("inconsistent Renovate update count")
    return groups, active


def simulation(log, sha):
    # Drop the Actions timestamps and ANSI colors, retaining JSON indentation.
    log = re.sub(r"\x1b\[[\d;]*m", "", log)
    lines = [line.partition(" ")[2].removeprefix(" ") for line in log.split("\n")]

    # Renovate fetches main independently of Actions' checkout.
    for prefix, value in (
        ("LOG_LEVEL:", "debug"),
        ("RENOVATE_DRY_RUN:", "full"),
        ("RENOVATE_FORCE:", '{"schedule":null}'),
        ("DEBUG: Current branch SHA:", f"{sha} (repository={REPO})"),
    ):
        if [s.strip() for s in lines if s.lstrip().startswith(prefix)] != [f"{prefix} {value}"]:
            raise ValueError(f"missing or ambiguous log evidence for {prefix} {value}")

    result = log_event(lines, "INFO: Repository finished")
    if result["result"] != "done" or result["exitCode"] != 0 or result["enabled"] is not True:
        raise ValueError("Renovate did not complete successfully for this repository")

    scope = ", baseBranch=main"
    stats = log_event(lines, "INFO: Dependency extraction complete", scope)["stats"]
    packages = log_event(lines, "DEBUG: packageFiles with updates", scope)["config"]
    if not isinstance(packages, dict):
        raise TypeError("expected package files by manager")
    counts = {
        manager: {"fileCount": len(files), "depCount": sum(len(f["deps"]) for f in files)}
        for manager, files in packages.items()
    }
    if not any(item["depCount"] for item in counts.values()) or counts != stats["managers"]:
        raise ValueError("incomplete Renovate package extraction")
    groups, heads = branch_plan(lines, sha)
    planned = {g["branchName"] for g in groups}

    # Never echo the debug log. It contains raw file contents and HTTP details.
    signals = (
        "WARN:",
        "ERROR:",
        "FATAL:",
        "INFO: Found no results",
        "DEBUG: GitHub failure:",
        "DEBUG: Failed to",
    )
    skipped = {}
    warnings = []
    ungrouped = []
    for files in packages.values():
        for file in files:
            for dep in file["deps"]:
                if dep.get("warnings"):
                    warnings.append({"file": file["packageFile"], "dependency": dep.get("depName")})
                for update in dep.get("updates", []):
                    if update.get("branchName") not in planned:
                        ungrouped.append(
                            {
                                "file": file["packageFile"],
                                "dependency": dep.get("depName"),
                                "target": update.get("newValue"),
                                "digest": update.get("newDigest"),
                            }
                        )
                if reason := dep.get("skipReason"):
                    names = skipped.setdefault(reason, {}).setdefault(file["packageFile"], [])
                    if dep["depName"] not in names:
                        names.append(dep["depName"])
    return {
        "groups": groups,
        "scanned_heads": heads,
        "ungrouped": ungrouped,
        "dependency_warnings": warnings,
        "review_log": {
            s: count
            for s in signals
            if (count := sum(line.lstrip().startswith(s) for line in lines))
        },
        "skips": skipped,
    }


def inventory(run_id, sha):
    path = f"actions/runs/{run_id}"
    run = json.loads(api(path))
    check_run(run, sha)
    # gh run view --log can silently truncate a step at a long lockfile line.
    jobs = json.loads(api(f"{path}/attempts/{run['run_attempt']}/jobs"))["jobs"]
    successful = [j for j in jobs if j["name"] == "Renovate" and j["conclusion"] == "success"]
    if len(successful) != 1:
        raise ValueError("expected one successful Renovate job")
    job = successful[0]
    plan = simulation(api(f"actions/jobs/{job['id']}/logs"), sha)

    issues = pages("issues?state=open&creator=enix-renovate%5Bbot%5D")
    dashboards = [
        i
        for i in issues
        if "pull_request" not in i
        and i["user"]["login"] == BOT
        and i["title"] == "Dependency Dashboard"
    ]
    if len(dashboards) != 1:
        raise ValueError("expected one open Renovate dashboard")
    dashboard = dashboards[0]
    pulls = pages("pulls?state=open&base=main")
    alerts = pages("dependabot/alerts?state=open")
    return {
        "sha": sha,
        "run": job["html_url"],
        **plan,
        "dashboard": {
            "url": dashboard["html_url"],
            "updated": dashboard["updated_at"],
            "summary": dashboard["body"].partition("## Detected Dependencies")[0].strip(),
        },
        "prs": [
            {
                "number": p["number"],
                "title": p["title"],
                "branch": p["head"]["ref"],
                "sha": p["head"]["sha"],
            }
            for p in pulls
            if p["user"]["login"] == BOT
            and (p["head"]["repo"] or {}).get("full_name") == REPO
            and p["head"]["ref"].startswith("renovate/")
        ],
        "alerts": [
            {
                "number": a["number"],
                "package": a["dependency"]["package"]["name"],
                "file": a["dependency"]["manifest_path"],
                "fixed_in": a["security_vulnerability"]["first_patched_version"],
            }
            for a in alerts
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id", type=int)
    parser.add_argument("--sha", required=True, help="full target commit SHA on main")
    args = parser.parse_args()
    if args.run_id <= 0 or not re.fullmatch("[0-9a-f]{40}", args.sha):
        parser.error("expected a positive run ID and a full lowercase commit SHA")
    try:
        report = inventory(args.run_id, args.sha)
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"Incomplete dependency inventory: {exc}")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
