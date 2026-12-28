import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { Writable } from "node:stream";
import semanticRelease, { getLogger, resolveConfig } from "@semantic-release/core";
import { analyzeCommits } from "@semantic-release/commit-analyzer";
import { generateNotes } from "@semantic-release/release-notes-generator";
import conventional from "conventional-changelog-conventionalcommits";
import semver from "semver";
import { git, history, moduleWarning } from "./history.mjs";
import { mapProse } from "./markdown.mjs";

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
  parserOpts: {
    // Git metadata already comes from the engine. A "-field-" line in a
    // message must not replace it or consume a subsequent breaking footer.
    fieldPattern: null,
    // A wrapped line starting with "breaking change" is not a footer.
    notesPattern: (keywords) => new RegExp(`^(${keywords}):\\s+(.*)`),
  },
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

// GitHub expands mentions even after a Markdown backslash escape. Keep
// free-form mentions, URLs and cross-repository references in code spans.
function commitText(text) {
  if (!text) return text;
  return mapProse(text, (prose, start) => prose.replace(/\S+/g, (word, index) => {
    if (/@|:\/\/|www\.|\/[\w.-]+#\d/i.test(word)) {
      // Separate generated delimiters from adjacent inline code.
      const offset = start + index;
      const before = text[offset - 1] === "`" ? " " : "";
      const after = text[offset + word.length] === "`" ? " " : "";
      return before + "`" + word.replaceAll("`", "") + "`" + after;
    }
    // Keep snake_case and local issues. Escape ! before a generated issue
    // link so it cannot turn into a Markdown image.
    return word.replace(/[\\`<>\[\]*&~|]|_{2,}|(?<!\w)_|_(?!\w)|#(?!\d)|!(?=#\d)/g,
      (part) => part.length === 1 ? "\\" + part : "\\_".repeat(part.length));
  }), (code) => code.replace(/\r?\n/g, " "));
}

const presetConfig = {
  types,
  // Only link local numeric issues. In particular PKCS#12 is not issue 12.
  issuePattern: /(?<![\w./-]#)\d+\b/,
  formatUserUrl: () => null,
};
const { writer } = conventional(presetConfig);

function renderCommit(commit, context) {
  const result = writer.transform({
    ...commit,
    subject: commitText(commit.subject),
    scope: commit.scope === "*" ? "*" : commitText(commit.scope),
    notes: commit.notes.map((note) => ({ ...note, text: commitText(note.text) })),
    references: commit.references.filter(({ owner, repository, issue }) =>
      !owner && !repository && /^\d+$/.test(issue)),
  }, context);
  if (!result) return;
  // The preset falls back to the raw header and type on unusual commits.
  return { ...result, header: commitText(commit.header), type: commitText(result.type) };
}

// GitHub builds the avatar list from mentions in the release body. Keep
// contributors whose only commits were filtered out of the visible sections.
function creditAuthors(commits, authors) {
  const remaining = new Set(commits.map(({ hash }) => authors.get(hash))
    .filter((login) => login && !login.endsWith("[bot]")));
  return {
    finalizeContext(context) {
      const render = context.commitPartial;
      context.commitPartial = (ctx, commit) => {
        const line = render(ctx, commit);
        const login = authors.get(commit.hash);
        if (!login) return line;
        remaining.delete(login);
        // Avoid mentioning a human account with the same name as an app.
        return line + (login.endsWith("[bot]") ? ` (\`@${login}\`)` : ` (@${login})`);
      };
      return context;
    },
    footerPartial() {
      if (!remaining.size) return "";
      return "Additional contributions by " + [...remaining].sort().map((name) => "@" + name).join(", ") + ".";
    },
  };
}

async function releaseNotes(context, repositoryUrl, authors) {
  const writerOpts = { transform: renderCommit, ...creditAuthors(context.commits, authors) };
  return generateNotes({ ...parser, presetConfig, writerOpts }, {
    ...context, options: { ...context.options, repositoryUrl },
  });
}

// Even in dry-run mode the engine probes push access and fetches branches.
// Keep both sides of that exchange local and leave the checkout untouched.
async function calculate(source, branch, major, repositoryUrl, authors = new Map()) {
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
        { generateNotes: (_, ctx) => releaseNotes(ctx, repositoryUrl, authors) },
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

export async function plan({ source, branch, sha, allowMajor, repositoryUrl, authors }) {
  const { notesBase, rc, target, major } = history({ source, branch, sha, allowMajor });
  const result = await calculate(source, branch, major, repositoryUrl, authors);
  const next = result?.nextRelease;
  if (!next) throw new Error("No releasable commits since the last version");
  if (result.lastRelease.gitTag !== notesBase || next.gitHead !== sha) {
    throw new Error(`Expected the release history to start at ${notesBase} and end at ${sha}`);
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
  const rows = readFileSync(join(env.RUNNER_TEMP, "authors.tsv"), "utf8").trim().split("\n");
  const result = await plan({
    source: process.cwd(), branch: env.GITHUB_REF_NAME, sha: env.GITHUB_SHA,
    authors: new Map(rows.filter(Boolean).map((row) => row.split("\t"))),
    allowMajor: env.ALLOW_MAJOR === "true", repositoryUrl: `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}`,
  });
  const { tag, notes, warning } = result;
  console.log(`Proposed tag: ${tag}`);
  appendFileSync(env.GITHUB_STEP_SUMMARY, `# ${tag} at ${env.GITHUB_SHA}\n\n${warning}\n\n${notes}\n`);
  if (warning && env.DRY_RUN !== "true") throw new Error(warning);
  writeFileSync(join(env.RUNNER_TEMP, "notes.md"), notes);
  appendFileSync(env.GITHUB_OUTPUT, `tag=${tag}\n`);
}
