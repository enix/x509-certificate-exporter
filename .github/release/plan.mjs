import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { Writable } from "node:stream";
import semanticRelease, { getLogger, resolveConfig } from "@semantic-release/core";
import { analyzeCommits } from "@semantic-release/commit-analyzer";
import { generateNotes } from "@semantic-release/release-notes-generator";
import semver from "semver";
import { git, history, moduleWarning } from "./history.mjs";

const types = [
  { type: "security", section: "Security Updates" },
  { type: "feat", section: "Features" },
  { type: "fix", section: "Bug Fixes" },
  { type: "perf", section: "Performance" },
  { type: "deps", section: "Dependencies" },
  { type: "revert", section: "Reverts" },
  { type: "docs", section: "Documentation" },
];

const parser = {
  preset: "conventionalcommits",
  // A wrapped line starting with "breaking change" is not a footer.
  parserOpts: { notesPattern: (keywords) => new RegExp(`^(${keywords}):\\s+(.*)`) },
};

export function rules(major) {
  return {
    ...parser,
    releaseRules: [
      { breaking: true, release: major ? "major" : "minor" },
      { type: "security", release: "patch" },
      { type: "deps", release: "patch" },
    ],
  };
}

async function releaseNotes(context, repositoryUrl) {
  // The preset treats PKCS#12 as a reference to issue 12, even in prose.
  const commits = context.commits.map((commit) => ({
    ...commit,
    message: commit.message.replaceAll(/\bPKCS#(?=\d)/gi, (s) => s.slice(0, -1) + "&num;"),
  }));
  const notes = await generateNotes({ ...parser, presetConfig: { types } }, {
    ...context, commits, options: { ...context.options, repositoryUrl },
  });
  return notes.replaceAll(/\b(PKCS)&num;(?=\d)/gi, "$1#");
}

// Even in dry-run mode the engine probes push access and fetches branches.
// Keep both sides of that exchange local and leave the checkout untouched.
async function calculate(source, branch, major, repositoryUrl) {
  const temp = mkdtempSync(join(tmpdir(), "release-plan-"));
  const origin = join(temp, "origin.git");
  const cwd = join(temp, "work");
  try {
    git(source, "clone", "-q", "--bare", "--shared", ".", origin);
    // A simulated promotion advances release only in this disposable clone.
    for (const name of ["main", "release"]) {
      const ref = name === branch ? "HEAD" : `refs/remotes/origin/${name}`;
      git(origin, "update-ref", `refs/heads/${name}`, git(source, "rev-parse", ref));
    }
    git(origin, "fetch", "-q", "--no-tags", source, "refs/notes/semantic-release-*:refs/notes/semantic-release-*");
    git(source, "clone", "-q", "--shared", "--no-checkout", "--branch", branch, origin, cwd);

    // Keep raw commit bodies out of the workflow command stream.
    const stdout = new Writable({ write(_chunk, _encoding, done) { done(); } });
    const context = {
      cwd, env: { ...process.env, GIT_ALLOW_PROTOCOL: "file" }, envCi: { branch, isCi: true },
      stdout, stderr: process.stderr, logger: getLogger({ stdout, stderr: process.stderr }),
    };
    const { options, plugins } = await resolveConfig(context, {
      dryRun: true,
      repositoryUrl: pathToFileURL(origin).href,
      tagFormat: "v${version}",
      branches: ["release", { name: "main", prerelease: "rc" }],
      plugins: [
        [{ analyzeCommits }, rules(major)],
        { generateNotes: (_, ctx) => releaseNotes(ctx, repositoryUrl) },
      ],
    }, { buildPlugins: true });
    // Core strips skipped commits before analysis but includes them in notes.
    // Check the full range for breaking changes before applying its filter.
    const analyze = plugins.analyzeCommits;
    plugins.analyzeCommits = async (ctx) => {
      if (ctx.commits.some(({ message }) => /\[skip\s+release\]|\[release\s+skip\]/i.test(message))
          && await analyzeCommits(rules(true), ctx) === "major") {
        return major ? "major" : "minor";
      }
      return analyze(ctx);
    };
    return await semanticRelease({ context: { ...context, options }, plugins });
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

export async function plan({ source, branch, sha, allowMajor, repositoryUrl }) {
  const { stable, rc, target, major } = history({ source, branch, sha, allowMajor });
  const result = await calculate(source, branch, major, repositoryUrl);
  const next = result?.nextRelease;
  if (!next) throw new Error("No releasable commits since the last version");
  const expectedBase = branch === "main" && rc ? rc : stable;
  if (result.lastRelease.gitTag !== expectedBase || next.gitHead !== sha) {
    throw new Error(`Expected the release history to start at ${expectedBase} and end at ${sha}`);
  }
  if (rc) {
    const expected = branch === "main" ? "v" + semver.inc(rc, "prerelease") : target;
    if (next.gitTag !== expected) throw new Error(`Calculated ${next.gitTag}, expected ${expected}`);
    if (branch === "main") {
      // Reverting a feature can lower the stable bump even when the delta
      // since the last candidate is enough to increment the RC number.
      const promotion = await calculate(source, "release", major, repositoryUrl);
      const tag = promotion?.nextRelease?.gitTag;
      if (tag !== target) throw new Error(`Promotion would yield ${tag || "no release"}, expected ${target}`);
    }
  }
  if (!next.notes?.trim()) throw new Error("Missing release notes");
  return { tag: next.gitTag, notes: next.notes, warning: moduleWarning(source, sha, next.gitTag) };
}

if (import.meta.main) {
  const env = process.env;
  const result = await plan({
    source: process.cwd(), branch: env.GITHUB_REF_NAME, sha: env.GITHUB_SHA,
    allowMajor: env.ALLOW_MAJOR === "true", repositoryUrl: `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}`,
  });
  const { tag, notes, warning } = result;
  console.log(`Proposed tag: ${tag}`);
  appendFileSync(env.GITHUB_STEP_SUMMARY, `# ${tag} at ${env.GITHUB_SHA}\n\n${warning}\n\n${notes}\n`);
  if (warning && env.DRY_RUN !== "true") throw new Error(warning);
  writeFileSync(join(env.RUNNER_TEMP, "notes.md"), notes);
  appendFileSync(env.GITHUB_OUTPUT, `tag=${tag}\n`);
}
