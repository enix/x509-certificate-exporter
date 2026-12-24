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

function run(payload, ...args) {
  return spawnSync(process.execPath, ["announce.mjs", ...args], {
    cwd: import.meta.dirname,
    env: {},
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
  assert.ok(message.blocks[0].text.text.includes("*4.2.7*"));
  assert.ok(message.blocks[1].text.text.includes("<https://example.org/fix|Certificate collection>"));
  assert.ok(message.attachments[0].blocks[0].elements[0].text.includes(`<${repo}/releases/tag/v4.2.7|v4.2.7>`));
});

test("marks a shortened preview and keeps the link to the full release", () => {
  const body = "First change\n" + "Another change\n".repeat(300) + "Final change";
  const release = { ...event.release, body };
  const result = run({ ...event, release }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  const message = JSON.parse(result.stdout);
  const preview = message.blocks[1].text.text;
  assert.ok(preview.includes("First change"));
  assert.ok(preview.endsWith("*[...]*"));
  assert.ok(!preview.includes("Final change"));
  assert.ok(message.attachments[0].blocks[0].elements[0].text.includes(`<${repo}/releases/tag/v4.2.7|v4.2.7>`));
});

test("keeps the prerelease suffix when notes are empty", () => {
  const release = { ...event.release, tag_name: "v5.0.0-rc.1", prerelease: true, body: null };
  const result = run({ ...event, release }, "--dry-run");
  assert.equal(result.status, 0, result.stderr);
  const message = JSON.parse(result.stdout);
  assert.equal(message.blocks.length, 1);
  assert.ok(message.blocks[0].text.text.includes("*5.0.0-rc.1*"));
});

test("rejects unpublished drafts and edits", () => {
  for (const payload of [
    { ...event, release: { ...event.release, draft: true } },
    { ...event, action: "edited" },
  ]) {
    const result = run(payload, "--dry-run");
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Expected a published GitHub release/);
  }
});

test("reports a missing webhook outside dry runs", () => {
  const result = run(event);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /SLACK_WEBHOOK/);
});
