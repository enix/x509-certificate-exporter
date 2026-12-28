import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";

// The draft job has no checkout. Exercise its inline Bash, including jq's
// output format and the shell comparison that decides whether to create.
const workflow = readFileSync(new URL("../workflows/tag.yaml", import.meta.url), "utf8");
const step = workflow.split("      - name: Create or resume the draft on the signed tag\n")[1];
const script = step.split("        run: |\n")[1].split(/\n(?= {0,9}\S)/, 1)[0].replace(/^ {10}/gm, "");
const mock = `
gh() {
  case "$1 $2" in
    "api repos/test/repo/git/ref/tags/$TAG") echo '{"object":{"type":"tag","sha":"signed"}}' ;;
    "api --paginate") echo '[]'; echo "$RELEASES" ;;
    *) echo "$*" ;;
  esac
}
`;

function run(tag, releases = []) {
  const { status, stderr, stdout } = spawnSync("bash", ["-c", mock + script], {
    encoding: "utf8",
    env: {
      PATH: process.env.PATH, GITHUB_REPOSITORY: "test/repo", TAG: tag,
      TAG_OBJECT: "signed", RELEASES: JSON.stringify(releases),
    },
  });
  return { status, stderr, calls: stdout.trim().split("\n").filter((line) => line !== "true") };
}

for (const [tag, suffix] of [["v4.3.0-rc.1", " --prerelease"], ["v4.3.0", ""]]) {
  test(`create the draft with notes before dispatching ${tag}`, () => {
    const result = run(tag);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.calls, [
      `release create ${tag} --repo test/repo --verify-tag --draft --title ${tag} --notes-file notes.md${suffix}`,
      `workflow run release.yaml --repo test/repo --ref ${tag}`,
    ]);
  });
}

test("retry dispatch without replacing edited draft notes", () => {
  const tag = "v4.3.0-rc.1";
  const result = run(tag, [{ tag_name: tag, name: tag, draft: true, prerelease: true, body: "edited" }]);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.calls, [`workflow run release.yaml --repo test/repo --ref ${tag}`]);
});

test("a conflicting release blocks creation and dispatch", () => {
  const tag = "v4.3.0";
  const result = run(tag, [{ tag_name: tag, name: tag, draft: false }]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Conflicting release/);
  assert.deepEqual(result.calls, []);
});
