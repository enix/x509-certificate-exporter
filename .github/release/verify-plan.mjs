// Runs in the signing job, before accessing the private key. Only the proposed
// tag comes from the planner. Derive the promotion checks from Git again.
import { git, history, moduleWarning } from "./history.mjs";

const source = process.cwd();
const { GITHUB_REF_NAME: branch, GITHUB_SHA: sha, TAG: tag } = process.env;
const allowMajor = process.env.ALLOW_MAJOR === "true";
const { stable, rc, target } = history({ source, branch, sha, allowMajor });

if (branch === "main" || !rc) {
  const base = rc || stable;
  if (git(source, "rev-parse", `refs/tags/${base}^{commit}`) === sha) {
    throw new Error(`No new commits since ${base}`);
  }
}

if (rc) {
  const next = BigInt(rc.split("-rc.")[1]) + 1n;
  const expected = branch === "main" ? `${target}-rc.${next}` : target;
  if (tag !== expected) throw new Error(`${rc} requires ${expected}`);
} else {
  const [major, minor, patch] = stable.slice(1).split(".").map(BigInt);
  const suffix = branch === "main" ? "-rc.1" : "";
  const allowed = [`v${major}.${minor}.${patch + 1n}`, `v${major}.${minor + 1n}.0`];
  if (allowMajor && tag === `v${major + 1n}.0.0${suffix}`) {
    // The checkbox permits a major only for a marked breaking change.
    const messages = git(source, "log", "-z", "--format=%B", `refs/tags/${stable}..${sha}`).split("\0");
    if (!messages.some((message) => /^[^\s:()!]+(?:\(.*\))?!: /.test(message)
        || /^BREAKING[ -]CHANGE:\s+\S/m.test(message))) {
      throw new Error("Missing breaking change for a major release");
    }
  } else if (!allowed.some((version) => tag === version + suffix)) {
    throw new Error(`Unexpected bump from ${stable} on ${branch}`);
  }
}

const warning = moduleWarning(source, sha, tag);
if (warning) throw new Error(warning);
console.log(`tag=${tag}`);
console.log(`candidate=${rc || ""}`);
