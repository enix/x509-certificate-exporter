// Both the planner and the isolated signer read their own checkout.
// Keep this module free of npm dependencies.
import { execFileSync } from "node:child_process";

export function git(cwd, ...args) {
  return execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
}

export function history({ source, branch, sha, allowMajor }) {
  if (!["main", "release"].includes(branch)) throw new Error("Expected main or release");
  const ref = (name) => git(source, "rev-parse", "--verify", name + "^{commit}");
  if (ref("HEAD") !== sha || ref(`refs/remotes/origin/${branch}`) !== sha) {
    throw new Error("The requested branch has moved");
  }
  git(source, "merge-base", "--is-ancestor", "origin/release", "origin/main");

  // Git orders vX.Y.Z-rc.N before vX.Y.Z in descending version order.
  // Once the stable tag exists, ignore the RCs for that same version.
  const versions = git(source, "tag", "--merged", "origin/main", "--sort=-version:refname", "--list", "v*")
    .split("\n").filter((tag) => /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-rc\.[1-9]\d*)?$/.test(tag));
  const stable = versions.find((tag) => !tag.includes("-rc."));
  if (!stable) throw new Error("No stable version in the history of main");
  git(source, "merge-base", "--is-ancestor", "refs/tags/" + stable, "origin/release");
  const latest = versions.find((tag) => !tag.startsWith(stable + "-rc."));
  const rc = latest !== stable ? latest : undefined;
  const target = rc?.split("-")[0];
  if (rc) {
    const commit = ref(`refs/tags/${rc}`);
    let channels;
    try {
      const note = git(source, "notes", `--ref=semantic-release-${rc}`, "show", commit);
      channels = JSON.parse(note).channels;
    } catch (cause) {
      throw new Error(`Cannot read the channel for ${rc}`, { cause });
    }
    if (!Array.isArray(channels) || channels.length !== 1 || channels[0] !== "main") {
      throw new Error(`Expected the main channel for ${rc}`);
    }
    if (branch === "release" && commit !== sha) throw new Error(`Promote the exact commit of ${rc}`);
  }
  // Approval belongs to the series. A promotion must reproduce the decision
  // made on the first candidate, even with the checkbox left unchecked.
  const major = rc ? rc.split(".")[0] !== stable.split(".")[0] : allowMajor;
  if (rc && allowMajor && !major) throw new Error(`${rc} already fixed the release target`);
  const notesBase = branch === "main" && rc ? rc : stable;
  return { stable, rc, target, major, notesBase };
}

// Resolve the exact comparison range before running any npm dependencies.
if (import.meta.main) {
  const source = process.cwd();
  const { notesBase } = history({
    source, branch: process.env.GITHUB_REF_NAME, sha: process.env.GITHUB_SHA, allowMajor: false,
  });
  console.log(git(source, "rev-parse", `refs/tags/${notesBase}^{commit}`));
}

export function moduleWarning(source, sha, tag) {
  const module = git(source, "show", sha + ":go.mod").match(/^module\s+(\S+)/m)?.[1];
  const expected = "github.com/enix/x509-certificate-exporter/" + tag.split(".")[0];
  return module === expected ? "" : `Go module must be ${expected} before tagging ${tag}`;
}
