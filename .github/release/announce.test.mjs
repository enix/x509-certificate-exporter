import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";

const repo = "https://github.com/enix/x509-certificate-exporter";
const event = {
  action: "published",
  repository: { html_url: repo },
  release: {
    tag_name: "v4.2.7",
    target_commitish: "main",
    draft: false,
    prerelease: false,
    body: "## Fixes\n\n- [Certificate collection](https://example.org/fix)",
  },
};

function run(payload, mode, env = {}) {
  return spawnSync(process.execPath, mode ? ["announce.mjs", mode] : ["announce.mjs"], {
    cwd: import.meta.dirname,
    env: { GITHUB_REF: `refs/tags/${payload.release.tag_name}`, ...env },
    input: JSON.stringify(payload),
    encoding: "utf8",
    timeout: 10000,
  });
}

test("renders release notes and links to the original tag", () => {
  const result = run(event, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  const message = JSON.parse(result.stdout);
  assert.match(message.text, /x509-certificate-exporter/);
  assert.ok(message.blocks[0].text.text.includes(`<${repo}/releases/tag/v4.2.7|`));
  assert.equal(message.blocks[1].text.type, "plain_text");
  assert.match(message.blocks[1].text.text, /Certificate collection/);
  assert.doesNotMatch(result.stdout, /example\.org/);
});

test("omit generated commit links and credits but keep issue references and literal examples", () => {
  const sha = "abcdef01".repeat(5);
  const commit = `([${sha.slice(0, 7)}](${repo}/commit/${sha}))`;
  const body = [
    "### Bug Fixes",
    `* **api:** fix defaults ${commit} (@a-user)`,
    `* **deps:** update libraries ${commit} (\`@updates[bot]\`)`,
    `* fix selector ${commit}, closes [#32](${repo}/issues/32) (@maintainer)`,
    `* keep (abcdef0) and \`@literal\` ${commit}`,
    "",
    "Additional contributions by @other-user, @another.",
  ].join("\r\n");
  const result = run({ ...event, release: { ...event.release, body } }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).blocks[1].text.text, [
    "Bug Fixes",
    "• api: fix defaults",
    "• deps: update libraries",
    "• fix selector, closes #32",
    "• keep (abcdef0) and `@literal`",
  ].join("\n"));
});

test("only the canonical tag link is markup, even with hand-edited notes", () => {
  const body = "## [4.2.7](https://example.org)\n### Changes\n* **API:** <!channel> <https://example.org|more> (@author)";
  const result = run({
    ...event,
    repository: { html_url: "https://example.org" },
    release: { ...event.release, body },
  }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  const message = JSON.parse(result.stdout);
  const preview = message.blocks.pop();
  assert.deepEqual(preview.text, { type: "plain_text", text: "Changes\n• API: <!channel> <https://example.org|more> (@author)" });
  assert.doesNotMatch(JSON.stringify(message), /channel|author|example\.org/);
  assert.ok(message.text.includes(`${repo}/releases/tag/v4.2.7`));
});

test("only shorten Markdown links outside inline code", () => {
  const link = "[docs](https://example.org)";
  const code = "`" + link + "` and ``a ` " + link + "``";
  const release = { ...event.release, body: "* **`@team`:** " + link + " and " + code };
  const result = run({ ...event, release }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout).blocks[1].text, { type: "plain_text", text: "• `@team`: docs and " + code });
});

test("escaped backticks leave subsequent code and fenced examples intact", () => {
  const code = "`[docs](https://example.org)`";
  const block = "```text\n### literal\n* literal\n• **API:** literal example\n```";
  const release = { ...event.release, body: "show \\` before " + code + " and \\\\" + code + "\n\n" + block };
  const result = run({ ...event, release }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).blocks[1].text.text, "show ` before " + code + " and \\" + code + "\n\n" + block);
});

test("marks a shortened preview and keeps the link to the full release", () => {
  const body = "First change to sources\\[\\].workers and `\\[literal\\]`\n" + "Another change\n".repeat(300) + "Final change";
  const release = { ...event.release, body };
  const result = run({ ...event, release }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  const message = JSON.parse(result.stdout);
  const preview = message.blocks[1].text.text;
  assert.ok(preview.startsWith("First change to sources[].workers and `\\[literal\\]`"));
  assert.ok(preview.endsWith("Another change\n…"));
  assert.ok(preview.length <= 2500);
  assert.ok(!preview.includes("Final change"));
  assert.ok(message.text.includes(`${repo}/releases/tag/v4.2.7`));
});

test("shortens a single long line without splitting a Unicode character", () => {
  const release = { ...event.release, body: "a" + "🔑".repeat(2500) };
  const result = run({ ...event, release }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).blocks[1].text.text, "a" + "🔑".repeat(2497) + "…");
});

test("keeps the prerelease suffix when notes are empty", () => {
  const release = { ...event.release, tag_name: "v5.0.0-rc.1", prerelease: true, body: null };
  const result = run({ ...event, release }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  const message = JSON.parse(result.stdout);
  assert.equal(message.blocks.length, 1);
  assert.ok(message.blocks[0].text.text.includes("v5.0.0-rc.1"));
});

test("rejects unpublished drafts and edits", () => {
  for (const payload of [
    { ...event, release: { ...event.release, draft: true } },
    { ...event, action: "edited" },
    { ...event, release: { ...event.release, tag_name: "latest" } },
  ]) {
    const result = run(payload, "--dry-run");
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Expected a published GitHub release/);
  }
});

test("rejects a release that differs from the verified tag", () => {
  const result = run(event, "--dry-run", { GITHUB_REF: "refs/tags/v4.2.8" });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /verified tag/);
});

test("delivery failures do not expose the webhook", () => {
  const result = run(event, null, { SLACK_WEBHOOK: "invalid:private-token" });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Release announcement failed/);
  assert.doesNotMatch(result.stdout + result.stderr, /private-token/);
});

test("reports a missing webhook outside dry runs", () => {
  const result = run(event);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /SLACK_WEBHOOK/);
});
