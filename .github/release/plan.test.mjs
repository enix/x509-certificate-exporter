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
    ["fix: change defaults\n\n-details-\ncontext\n\nBREAKING CHANGE: migrate", "minor", "major"],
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
  function next(branch = "main", allowMajor = false, authors) {
    return plan({ source, branch, allowMajor, authors, sha: git("rev-parse", "HEAD"), repositoryUrl });
  }
  function verify(tag, branch = "main", allowMajor = false) {
    const output = execFileSync(process.execPath, [join(import.meta.dirname, "verify-plan.mjs")], {
      cwd: source, encoding: "utf8", stdio: "pipe",
      env: {
        PATH: process.env.PATH, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1",
        GITHUB_REF_NAME: branch, GITHUB_SHA: git("rev-parse", "HEAD"),
        TAG: tag, ALLOW_MAJOR: String(allowMajor),
      },
    });
    const [approved, candidate] = output.trim().split("\n");
    assert.equal(approved, "tag=" + tag);
    assert.match(candidate, /^candidate=/);
    return candidate.slice("candidate=".length);
  }
  writeFileSync(join(source, "go.mod"), "module github.com/enix/x509-certificate-exporter/v4\n");
  commit("chore: initial version");
  git("tag", "-a", "-m", "stable", "v4.2.7");
  promote();
  return { source, git, commit, tag, promote, next, verify };
}

test("field-like paragraphs preserve Git attribution and breaking footers", async (t) => {
  const { git, commit, next } = fixture(t);
  commit("fix: change defaults\n\n-hash-\ncontext\n\nBREAKING CHANGE: migrate settings");
  const sha = git("rev-parse", "HEAD");
  const { tag, notes } = await next("main", false, new Map([[sha, "contributor"]]));
  assert.equal(tag, "v4.3.0-rc.1");
  assert.ok(notes.includes(`/commit/${sha})) (@contributor)`));
  assert.match(notes, /BREAKING CHANGES[\s\S]*migrate settings/);
});

test("render Git text literally while retaining code, local issues and verified credits", async (t) => {
  const { git, commit, next } = fixture(t);
  commit("fix(@team)!: ask @someone about [docs](https://example.org) (#321) !#322\n\n" +
    "BREAKING CHANGE: use `--new option` with <https://example.org>\n" +
    "See other/project#123 and www.example.org or @someone\n\nCloses #456");
  const sha = git("rev-parse", "HEAD");
  const { notes } = await next("main", false, new Map([[sha, "contributor"]]));
  assert.ok(notes.includes("**`@team`:** ask `@someone`"));
  assert.ok(notes.includes("use `--new option` with `<https://example.org>`"));
  assert.ok(notes.includes("See `other/project#123` and `www.example.org` or `@someone`"));
  assert.ok(notes.includes(`/commit/${sha})`));
  assert.match(notes, /\(@contributor\)/);
  assert.ok(notes.includes(`[#321](${repositoryUrl}/issues/321)`));
  assert.ok(notes.includes(`\\![#322](${repositoryUrl}/issues/322)`));
  assert.ok(notes.includes(`[#456](${repositoryUrl}/issues/456)`));
  assert.ok(notes.includes("`[docs](https://example.org)`"));
  assert.doesNotMatch(notes, /github\.com\/(?:someone|other)|\/issues\/123/);
});

test("preserve matching code spans and keep emphasis delimiters literal", async (t) => {
  const { commit, next } = fixture(t);
  commit("fix: show ``a ` b`` __strong__ snake_case `__code__`@someone\n\n" +
    "BREAKING CHANGE: show \\` before `[docs](https://example.org)` and `use\n--new-option`");
  const { notes } = await next();
  assert.ok(notes.includes("show ``a ` b`` \\_\\_strong\\_\\_ snake_case `__code__` `@someone`"));
  assert.ok(notes.includes("before `[docs](https://example.org)` and `use --new-option`"));
});

test("escape fallback headings, headers and multiline migration text", async (t) => {
  const { commit, next } = fixture(t);
  commit("@other!: change a setting");
  commit("@fallback\n\nBREAKING CHANGE: read <b>this</b>\n### @team\n![image](https://example.org)");
  const { notes } = await next();
  assert.ok(notes.includes("### `@other`"));
  assert.ok(notes.includes("`@fallback`"));
  assert.ok(notes.includes("\\<b\\>this\\</b\\>"));
  assert.ok(notes.includes("\\#\\#\\# `@team`"));
  assert.ok(notes.includes("`![image](https://example.org)`"));
  assert.doesNotMatch(notes, /<b>|### @/);
});

test("credit authors by full SHA, including contributors with only hidden commits", async (t) => {
  const { git, commit, tag, promote, next } = fixture(t);
  const authors = new Map();
  function add(message, login) {
    commit(message);
    if (login) authors.set(git("rev-parse", "HEAD"), login);
  }
  add("test: hidden coverage", "contributor");
  add("test: more coverage", "contributor");
  add("ci: hidden workflow", "maintainer");
  add("ci: automated check", "updates[bot]");
  add("fix!: handle PKCS#12 (#321)\n\nBREAKING CHANGE: update checks", "maintainer");
  add("fix: unlinked account");
  add("deps: update dependencies", "updates[bot]");
  const first = await next("main", false, authors);
  assert.match(first.notes, /BREAKING CHANGES[\s\S]*update checks/);
  assert.match(first.notes, /PKCS#12.*issues\/321.*\(@maintainer\)/);
  assert.match(first.notes, /update dependencies.*`@updates\[bot\]`/);
  assert.doesNotMatch(first.notes, /unlinked account.*@|hidden coverage|hidden workflow/);
  assert.match(first.notes, /Additional contributions by @contributor\.\s*$/);
  assert.equal(first.notes.match(/@maintainer/g).length, 1);
  assert.equal(first.notes.match(/@contributor/g).length, 1);
  tag(first.tag);
  add("fix: follow up", "another-user");
  const second = await next("main", false, authors);
  assert.match(second.notes, /follow up.*\(@another-user\)/);
  assert.doesNotMatch(second.notes, /@contributor|@maintainer|Additional contributions/);
  tag(second.tag);
  promote();
  const stable = await next("release", false, authors);
  assert.match(stable.notes, /@maintainer/);
  assert.match(stable.notes, /@another-user/);
  assert.match(stable.notes, /Additional contributions by @contributor\./);
});

test("a candidate series promotes its exact SHA and keeps all migration warnings", async (t) => {
  const { git, commit, tag, promote, next, verify } = fixture(t);
  commit("ci!: replace old artifacts\n\nBREAKING CHANGE: migrate signed downloads");
  commit("fix: read PKCS#12 files (#321)\n\nCloses PKCS#12");
  const refs = git("show-ref");
  const first = await next();
  assert.equal(first.tag, "v4.3.0-rc.1");
  assert.equal(verify(first.tag), "");
  assert.equal(first.warning, "");
  assert.match(first.notes, /BREAKING CHANGES[\s\S]*migrate signed downloads/);
  assert.match(first.notes, /PKCS#12 files/);
  assert.doesNotMatch(first.notes, /issues\/12\)/);
  assert.ok(first.notes.includes(repositoryUrl + "/issues/321"));
  assert.equal(git("show-ref"), refs);
  tag(first.tag);
  assert.throws(() => verify("v4.3.0-rc.2"), /No new commits/);
  await assert.rejects(next(), /No releasable commits/);
  commit("fix: follow up");
  await assert.rejects(next("main", true), /already fixed/);
  const second = await next();
  assert.equal(second.tag, "v4.3.0-rc.2");
  assert.equal(verify(second.tag), first.tag);
  assert.match(second.notes, /follow up/);
  tag(second.tag);
  promote();
  const stable = await next("release");
  assert.equal(stable.tag, "v4.3.0");
  assert.equal(verify(stable.tag, "release"), second.tag);
  assert.match(stable.notes, /migrate signed downloads/);
  assert.match(stable.notes, /follow up/);
  tag(stable.tag);
  commit("fix: next patch");
  assert.equal((await next()).tag, "v4.3.1-rc.1");
  assert.equal(verify("v4.3.1-rc.1"), "");
});

test("major approval is carried by the first candidate and requires the new module", async (t) => {
  const { source, commit, tag, promote, next, verify } = fixture(t);
  commit("security!: drop an old API");
  const preview = await next("main", true);
  assert.equal(preview.tag, "v5.0.0-rc.1");
  assert.match(preview.warning, /\/v5/);
  writeFileSync(join(source, "go.mod"), "module github.com/enix/x509-certificate-exporter/v5\n");
  // An uncommitted module change cannot authorize the tag.
  assert.throws(() => verify(preview.tag, "main", true), /Go module must be .*\/v5/);
  commit("chore: move to v5");
  const first = await next("main", true);
  assert.equal(first.warning, "");
  assert.throws(() => verify(first.tag), /Unexpected bump/);
  assert.equal(verify(first.tag, "main", true), "");
  tag(first.tag);
  commit("fix: follow up");
  const second = await next();
  assert.equal(second.tag, "v5.0.0-rc.2");
  assert.equal(verify(second.tag), first.tag);
  tag(second.tag);
  promote();
  assert.equal((await next("release")).tag, "v5.0.0");
  assert.equal(verify("v5.0.0", "release"), second.tag);
});

test("the signer limits new series and direct stable releases independently of the planner", (t) => {
  const { source, commit, promote, verify } = fixture(t);
  assert.throws(() => verify("v4.2.8-rc.1"), /No new commits/);
  commit("fix: patch");
  promote();
  assert.equal(verify("v4.2.8", "release"), "");
  for (const tag of ["v4.2.8", "v4.2.9-rc.1", "v4.3.0-rc.2", "v4.4.0-rc.1", "v6.0.0-rc.1"]) {
    assert.throws(() => verify(tag, "main", true), /Unexpected bump/);
  }
  writeFileSync(join(source, "go.mod"), "module github.com/enix/x509-certificate-exporter/v5\n");
  commit("chore: move to v5");
  promote();
  assert.throws(() => verify("v5.0.0", "release", true), /Missing breaking change/);
  commit("ci: update artifacts\n\nBREAKING CHANGE: update checks");
  promote();
  assert.throws(() => verify("v5.0.0", "release"), /Unexpected bump/);
  assert.equal(verify("v5.0.0", "release", true), "");
});

test("the signer finds the newest candidate on main even when release is behind", (t) => {
  const { git, commit, tag, promote, verify } = fixture(t);
  commit("fix: patch");
  tag("v4.2.8-rc.9");
  promote();
  commit("fix: follow up");
  tag("v4.2.8-rc.10");
  git("checkout", "-q", "--detach", "origin/release");
  assert.throws(() => verify("v4.2.8", "release"), /exact commit of v4.2.8-rc.10/);
  git("checkout", "-q", "main");
  promote();
  assert.throws(() => verify("v4.3.0", "release"), /requires v4.2.8/);
  assert.equal(verify("v4.2.8", "release"), "v4.2.8-rc.10");
  commit("fix: one more patch");
  assert.throws(() => verify("v4.2.8-rc.12"), /requires v4.2.8-rc.11/);
  assert.throws(() => verify("v5.0.0-rc.1", "main", true), /already fixed/);
  assert.equal(verify("v4.2.8-rc.11"), "v4.2.8-rc.10");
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
  const { git, commit, tag, promote, next, verify } = fixture(t);
  commit("fix: patch");
  tag("v4.2.8-rc.1");
  git("update-ref", "-d", "refs/notes/semantic-release-v4.2.8-rc.1");
  promote();
  await assert.rejects(next("release"), /channel.*v4.2.8-rc.1/);
  assert.throws(() => verify("v4.2.8", "release"), /channel.*v4.2.8-rc.1/);
  git("notes", "--ref=semantic-release-v4.2.8-rc.1", "add", "-m", '{"channels":[null]}');
  await assert.rejects(next("release"), /main channel.*v4.2.8-rc.1/);
  commit("fix: follow up");
  await assert.rejects(next(), /channel.*v4.2.8-rc.1/);
  assert.throws(() => verify("v4.2.8-rc.2"), /main channel.*v4.2.8-rc.1/);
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
