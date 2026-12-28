// The notification job uses only Node built-ins. Never interpret release
// text as markup or use event-supplied URLs for links or delivery.
import { readFileSync } from "node:fs";
import { mapProse } from "./markdown.mjs";

const args = process.argv.slice(2);
const dryRun = args[0] === "--dry-run";
if (args.length && (!dryRun || args.length !== 1)) {
  throw new Error("usage: node announce.mjs [--dry-run] < event.json");
}
const { action, release } = JSON.parse(readFileSync(0, "utf8"));
const tag = release?.tag_name;
if (action !== "published" || release?.draft !== false ||
    !/^v\d+\.\d+\.\d+(?:-rc\.\d+)?$/.test(tag) || process.env.GITHUB_REF !== `refs/tags/${tag}`) {
  throw new Error("Expected a published GitHub release matching the verified tag");
}

const title = `x509-certificate-exporter ${tag}`;
const url = `https://github.com/enix/x509-certificate-exporter/releases/tag/${tag}`;
const message = {
  text: `${title} — ${url}`,
  unfurl_links: false,
  unfurl_media: false,
  blocks: [
    { type: "section", text: { type: "mrkdwn", text: `*<${url}|${title}>*` } },
  ],
};

// Shorten the generated Markdown for readability. Safety comes from
// plain_text, including for notes edited by hand after tag creation.
const summary = (release.body || "")
  .replace(/[\0\x01]/g, "")
  .replace(/\r\n/g, "\n")
  .replace(/^## \[\d+\.\d+\.\d+.*?\n/, "")
  .trim()
  .replace(/(?:^|\n)Additional contributions by @[\w-]+(?:, @[\w-]+)*\.$/, "")
  .trimEnd();
// Identify generated commit links before reducing Markdown to plain text.
// The credit can follow issue references and may contain a bot code span.
const commitLink = / \(\[([a-f0-9]{7})\]\(https:\/\/github\.com\/enix\/x509-certificate-exporter\/commit\/\1[a-f0-9]{33}\)\)/g;
const notes = mapProse(summary, (text) => text
  .replace(/^### /gm, "")
  // Mark list items outside code. Their scope can itself contain inline code.
  .replace(/^\* /gm, "\0")
  .replace(commitLink, "\x01")
  .replace(/\[([^\[\]\n]+)\]\([^()\s]+\)/g, "$1")
  .replace(/\\([\\`<>\[\]*&~|_#!])/g, "$1"))
  .replace(/\x01([^\n\x01]*?)(?: \((?:@[\w-]+|`@[\w-]+\[bot\]`)\))?(?=$|\x01)/gm, "$1")
  .replace(/\0(?:\*\*([^*\n]+:)\*\*)?/g, "• $1");
if (notes) {
  const chars = Array.from(notes);
  let text = notes;
  if (chars.length > 2500) {
    // Prefer a complete line, with a fallback for long paragraphs.
    const prefix = chars.slice(0, 2498).join("");
    const end = prefix.lastIndexOf("\n");
    text = end >= prefix.length / 2 ? prefix.slice(0, end).trimEnd() + "\n…" : prefix.trimEnd() + "…";
  }
  message.blocks.push({ type: "section", text: { type: "plain_text", text } });
}

const body = JSON.stringify(message);
if (dryRun) {
  console.log(body);
} else {
  const webhook = process.env.SLACK_WEBHOOK;
  if (!webhook) throw new Error("Missing SLACK_WEBHOOK");
  try {
    const response = await fetch(webhook, {
      method: "POST", headers: { "Content-Type": "application/json" }, body,
      redirect: "error", signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) throw new Error("Delivery failed");
  } catch {
    // Network errors may include the webhook URL. Keep it out of the logs.
    console.error("Release announcement failed");
    process.exitCode = 1;
  }
}
