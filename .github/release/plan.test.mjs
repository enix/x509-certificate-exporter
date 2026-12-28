import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { analyzeCommits } from "@semantic-release/commit-analyzer";
import { plan, rules } from "./plan.mjs";

const repositoryUrl = "https://github.com/enix/x509-certificate-exporter";

test("only breaking changes can trigger a major release", async () => {
  for (const [message, normal, approved = normal] of [
    ["fix: refresh secrets", "patch"],
    ["deps: bump go", "patch"],
    ["security: harden defaults", "patch"],
    ["perf: avoid reparsing", "patch"],
    ["feat: add a source", "minor"],
    ["docs: update examples", null],
    ["ci: run tests", null],
    ["fix: handle a\n\nbreaking change: not a footer", "patch"],
    ["deps!: require Go 1.26", "minor", "major"],
    ["security(api)!: drop legacy TLS", "minor", "major"],
    ["ci: change artifacts\n\nBREAKING CHANGE: update checks", "minor", "major"],
  ]) {
    const context = { commits: [{ message }], logger: { log() {} }, cwd: process.cwd() };
    assert.equal(await analyzeCommits(rules(false), context), normal, message);
    assert.equal(await analyzeCommits(rules(true), context), approved, message);
  }
});

function fixture(t) {
  const source = mkdtempSync(join(tmpdir(), "plan-test-"));
  t.after(() => rmSync(source, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, {
    cwd: source, encoding: "utf8",
    env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_ALLOW_PROTOCOL: "file" },
  }).trim();
  git("init", "-q", "--initial-branch=main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.invalid");
  function commit(message) {
    git("add", "go.mod");
    git("commit", "--allow-empty", "-qm", message);
    git("update-ref", "refs/remotes/origin/main", "HEAD");
  }
  function promote() {
    git("update-ref", "refs/remotes/origin/release", "HEAD");
  }
  function tag(name) {
    git("tag", "-a", "-m", name, name);
    const channel = name.includes("-rc.") ? "main" : null;
    git("notes", "--ref=semantic-release-" + name, "add", "-m", JSON.stringify({ channels: [channel] }));
  }
  function next(branch = "main", allowMajor = false) {
    return plan({ source, branch, allowMajor, sha: git("rev-parse", "HEAD"), repositoryUrl });
  }
  writeFileSync(join(source, "go.mod"), "module github.com/enix/x509-certificate-exporter/v4\n");
  commit("chore: initial version");
  git("tag", "-a", "-m", "stable", "v4.2.7");
  promote();
  return { source, git, commit, tag, promote, next };
}

test("a candidate series promotes its exact SHA and keeps all migration warnings", async (t) => {
  const { git, commit, tag, promote, next } = fixture(t);
  commit("ci!: replace old artifacts\n\nBREAKING CHANGE: migrate signed downloads");
  commit("fix: read PKCS#12 files (#321)\n\nCloses PKCS#12");
  const refs = git("show-ref");
  const first = await next();
  assert.equal(first.tag, "v4.3.0-rc.1");
  assert.equal(first.warning, "");
  assert.match(first.notes, /BREAKING CHANGES[\s\S]*migrate signed downloads/);
  assert.match(first.notes, /PKCS#12 files/);
  assert.doesNotMatch(first.notes, /issues\/12\)/);
  assert.ok(first.notes.includes(repositoryUrl + "/issues/321"));
  assert.equal(git("show-ref"), refs);
  tag(first.tag);
  await assert.rejects(next(), /No releasable commits/);
  commit("fix: follow up");
  await assert.rejects(next("main", true), /already fixed/);
  const second = await next();
  assert.equal(second.tag, "v4.3.0-rc.2");
  assert.match(second.notes, /follow up/);
  tag(second.tag);
  promote();
  const stable = await next("release");
  assert.equal(stable.tag, "v4.3.0");
  assert.equal(stable.candidate, second.tag);
  assert.match(stable.notes, /migrate signed downloads/);
  assert.match(stable.notes, /follow up/);
  tag(stable.tag);
  commit("fix: next patch");
  assert.equal((await next()).tag, "v4.3.1-rc.1");
});

test("major approval is carried by the first candidate and requires the new module", async (t) => {
  const { source, commit, tag, promote, next } = fixture(t);
  commit("security!: drop an old API");
  const preview = await next("main", true);
  assert.equal(preview.tag, "v5.0.0-rc.1");
  assert.match(preview.warning, /\/v5/);
  writeFileSync(join(source, "go.mod"), "module github.com/enix/x509-certificate-exporter/v5\n");
  commit("chore: move to v5");
  const first = await next("main", true);
  assert.equal(first.warning, "");
  tag(first.tag);
  commit("fix: follow up");
  const second = await next();
  assert.equal(second.tag, "v5.0.0-rc.2");
  tag(second.tag);
  promote();
  assert.equal((await next("release")).tag, "v5.0.0");
});

test("refuse a different SHA or a changed target", async (t) => {
  const { commit, tag, promote, next } = fixture(t);
  commit("fix: patch");
  tag("v4.2.8-rc.1");
  commit("feat: invalidates the patch target");
  promote();
  await assert.rejects(next("release"), /exact commit/);
  await assert.rejects(next(), /expected v4.2.8-rc.2/);
});

test("a revert cannot create a candidate whose stable version would be lower", async (t) => {
  const { git, commit, tag, next } = fixture(t);
  commit("fix: retain this patch");
  commit("feat: add a source");
  tag("v4.3.0-rc.1");
  const feature = git("rev-parse", "HEAD");
  commit(`Revert "feat: add a source"\n\nThis reverts commit ${feature}.`);
  await assert.rejects(next(), /v4.2.8.*expected v4.3.0/);
});

test("skip markers cannot reduce a breaking change to a patch", async (t) => {
  const { commit, next } = fixture(t);
  commit("feat: skip this feature [release skip]");
  commit("fix: ordinary patch");
  assert.equal((await next()).tag, "v4.2.8-rc.1");
  commit("ci!: replace checks [skip release]\n\nBREAKING CHANGE: update checks");
  const result = await next();
  assert.match(result.notes, /BREAKING CHANGES[\s\S]*update checks/);
  assert.equal(result.tag, "v4.3.0-rc.1");
  assert.equal((await next("main", true)).tag, "v5.0.0-rc.1");
});

test("a missing channel blocks both the next candidate and promotion", async (t) => {
  const { git, commit, tag, promote, next } = fixture(t);
  commit("fix: patch");
  tag("v4.2.8-rc.1");
  git("update-ref", "-d", "refs/notes/semantic-release-v4.2.8-rc.1");
  promote();
  await assert.rejects(next("release"), /channel.*v4.2.8-rc.1/);
  git("notes", "--ref=semantic-release-v4.2.8-rc.1", "add", "-m", '{"channels":[null]}');
  await assert.rejects(next("release"), /main channel.*v4.2.8-rc.1/);
  commit("fix: follow up");
  await assert.rejects(next(), /channel.*v4.2.8-rc.1/);
});

test("stable releases without a candidate still honor the major policy", async (t) => {
  const { commit, promote, next } = fixture(t);
  commit("docs: update help");
  await assert.rejects(next(), /No releasable commits/);
  commit("fix!: change the format");
  await assert.rejects(next("release"), /branch has moved/);
  promote();
  assert.equal((await next("release")).tag, "v4.3.0");
  assert.equal((await next("release", true)).tag, "v5.0.0");
});
