#!/usr/bin/env python3
"""Apply Renovate's planned updates to the working tree.

Reads Renovate's structured JSON debug logs from stdin, finds the
`packageFiles with updates` event, and applies each dep's first update
by locating its version and digest in the original `replaceString`.
All matches use the original file, so an edit cannot create or hide a
match for another manager. Unchanged bytes are preserved verbatim.

Best-effort by design — when anything is ambiguous (replaceString
missing, not unique, not present in the file, currentValue not unique
inside it, etc.) the dep is SKIPPED with a diagnostic on stderr.
Better to do nothing than to corrupt a file in a way that confuses
Renovate's own delta logic on the next run.

Output (stdout, one line per applied change):
    updated  <file>: <dep> <old-snippet> -> <new-snippet>
Diagnostics on stderr:
    skipped  <file>: <dep>: <reason>

Exit code is 0 unless the JSON event was missing entirely.

Usage:
    task renovate:patch
    python3 scripts/renovate-patch.py < successful-renovate-run.log
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

# Original byte offsets (end exclusive) and replacement bytes.
Edit = tuple[int, int, bytes]


def main() -> int:
    event = _read_event(sys.stdin)
    if event is None:
        sys.stderr.write(
            "renovate-patch: no `packageFiles with updates` event on stdin\n"
        )
        return 1

    by_file: dict[Path, list] = {}
    for files in (event.get("config") or {}).values():
        for f in files or []:
            path = Path(f.get("packageFile", ""))
            for dep in f.get("deps") or []:
                if dep.get("updates"):
                    by_file.setdefault(path, []).append(dep)

    applied = skipped = 0
    for path, deps in by_file.items():
        content = path.read_bytes() if path.is_file() else None
        plans = [_plan_first_update(content, dep) for dep in deps]
        conflicts = _conflicts(plans)
        edits = []
        summaries = []
        for i, (changes, msg) in enumerate(plans):
            name = deps[i].get("depName", "?")
            if i in conflicts:
                msg = "overlapping updates, ambiguous"
            elif changes:
                edits.extend(changes)
                summaries.append(f"updated  {path}: {name} {msg}\n")
                continue
            if msg:
                sys.stderr.write(f"skipped  {path}: {name}: {msg}\n")
                skipped += 1
        if edits and content is not None:
            path.write_bytes(_replace(content, edits))
            sys.stdout.writelines(summaries)
            applied += len(summaries)

    sys.stderr.write(f"renovate-patch: {applied} applied, {skipped} skipped\n")
    return 0


def _read_event(stream) -> dict[str, Any] | None:
    """Find the `packageFiles with updates` event in Renovate's JSON log stream."""
    for raw in stream:
        raw = raw.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if obj.get("msg") == "packageFiles with updates":
            # Keep the first plan and drain any piped input to avoid SIGPIPE.
            for _ in stream:
                pass
            return obj
    return None


def _conflicts(plans) -> set[int]:
    """Reject the entire update if either of its tokens overlaps another."""
    spans = sorted((a, b, i) for i, (edits, _) in enumerate(plans) for a, b, _ in edits)
    conflicts = set()
    end = owner = -1
    for start, stop, i in spans:
        if start < end:
            conflicts.update((owner, i))
        if stop > end:
            end, owner = stop, i
    return conflicts


def _replace(content: bytes, edits: list[Edit]) -> bytes:
    result = bytearray(content)
    for start, end, value in sorted(edits, reverse=True):
        result[start:end] = value
    return bytes(result)


def _plan_first_update(
    content: bytes | None, dep: dict[str, Any]
) -> tuple[list[Edit], str | None]:
    """Return original file edits and their summary, or a skip reason."""
    update = dep["updates"][0]

    # Skip rollbacks — Renovate sometimes proposes them, but they're
    # never what we want to apply blindly.
    if update.get("updateType") == "rollback":
        return [], "first update is a rollback; bailing"

    old = dep.get("replaceString")
    if not old:
        return [], "no replaceString — manager not supported by patch"

    cur_value = dep.get("currentValue") or ""
    new_value = update.get("newValue") or cur_value
    cur_digest = dep.get("currentDigest") or ""
    new_digest = update.get("newDigest") or ""

    # Only Renovate can evaluate the template to insert a first pin.
    if not cur_digest and new_digest:
        return [], "pinDigest on unpinned dep — needs template eval, leaving to Renovate"
    if cur_digest and cur_value != new_value and not new_digest:
        return [], "version update on pinned dependency has no newDigest"

    raw = old.encode()
    edits = []
    change_tag = bool(cur_value) and cur_value != new_value
    context = raw
    if cur_digest and new_digest and (change_tag or cur_digest != new_digest):
        # Reserve even an unchanged pin so another update cannot change
        # it independently of the tag it was confirmed for.
        digest = cur_digest.encode()
        pos = raw.find(digest)
        if pos < 0 or pos != raw.rfind(digest):
            return [], "currentDigest not unique in replaceString"
        edits.append((pos, pos + len(digest), new_digest.encode()))
        # A short tag can also occur inside a digest. Mask it in place
        # with non-UTF-8 bytes to preserve all original byte offsets.
        context = raw.replace(digest, b"\xff" * len(digest))
    if change_tag:
        value = cur_value.encode()
        pos = context.find(value)
        if pos < 0 or pos != context.rfind(value):
            return [], f"currentValue {cur_value!r} not unique in replaceString"
        edits.append((pos, pos + len(value), new_value.encode()))

    if not edits:
        return [], None
    if content is None:
        return [], "file does not exist"
    start = content.find(raw)
    if start < 0:
        return [], "replaceString not found in file (already edited?)"
    if start != content.rfind(raw):
        return [], "replaceString not unique in file, ambiguous"

    new = _replace(raw, edits).decode()
    absolute = [(start + a, start + b, value) for a, b, value in edits]
    return absolute, f"{_snippet(old)} -> {_snippet(new)}"


def _snippet(s: str, limit: int = 80) -> str:
    s = s.strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


if __name__ == "__main__":
    sys.exit(main())
