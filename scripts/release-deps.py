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


def simulation(log, sha):
    # Renovate fetches main independently of Actions' checkout.
    log = re.sub(r"\x1b\[[\d;]*m", "", log)
    lines = [line.partition(" ")[2].strip() for line in log.splitlines()]

    def evidence(prefix, value):
        if [line for line in lines if line.startswith(prefix)] != [prefix + value]:
            raise ValueError(f"missing or ambiguous log evidence for {prefix}{value}")
        return lines.index(prefix + value)

    evidence("LOG_LEVEL:", " debug")
    evidence("RENOVATE_DRY_RUN:", " full")
    evidence("RENOVATE_FORCE:", ' {"schedule":null}')
    evidence("DEBUG: Current branch SHA:", f" {sha} (repository={REPO})")
    evidence("INFO: Dependency extraction complete", f" (repository={REPO}, baseBranch=main)")
    evidence("INFO: Repository finished", f" (repository={REPO})")

    # Keep every proposal, including blocked PRs and lock maintenance. In a
    # full simulation 'no-work' can mean Renovate would create a new branch.
    def summary(event, field, scope=""):
        index = evidence(f"DEBUG: {event}", f" (repository={REPO}{scope})")
        block = "\n".join(lines[index + 1 :])
        if not block.startswith(f'"{field}": '):
            raise ValueError(f"missing {field} in Renovate log")
        return json.JSONDecoder().raw_decode(block.partition(": ")[2])[0]

    packages = summary("packageFiles with updates", "config", ", baseBranch=main")
    groups = summary("branches info extended", "branchesInformation")
    totals = summary("Updates summary", "updateSummary")
    if not isinstance(packages, dict) or not any(packages.values()):
        raise ValueError("no package files extracted")
    if any(item["baseBranch"] != "main" for item in groups + totals):
        raise ValueError("unexpected Renovate base branch")
    for group in groups:
        if not group["branchName"] or not group["upgrades"]:
            raise ValueError("incomplete Renovate group")
        if any(not u["packageFile"] or not u["updateType"] for u in group["upgrades"]):
            raise ValueError("incomplete Renovate update")
    if sum(len(item["upgrades"]) for item in groups) != sum(t["total"] for t in totals):
        raise ValueError("incomplete Renovate branch summary")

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
    for files in packages.values():
        for file in files:
            for dep in file["deps"]:
                if reason := dep.get("skipReason"):
                    names = skipped.setdefault(reason, {}).setdefault(file["packageFile"], [])
                    if dep["depName"] not in names:
                        names.append(dep["depName"])
    return {
        "groups": groups,
        "review_log": {
            s: count for s in signals if (count := sum(line.startswith(s) for line in lines))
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
