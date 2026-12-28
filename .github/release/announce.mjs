// The notification job uses only Node built-ins. Never interpret release
// text as markup or use event-supplied URLs for links or delivery.
import { readFileSync } from "node:fs";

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
const notes = (release.body || "")
  .replace(/^## \[\d+\.\d+\.\d+.*?\n/, "")
  .replace(/^### /gm, "")
  .replace(/^\* /gm, "• ")
  .replace(/^• \*\*([^*\n]+:)\*\*/gm, "• $1")
  .replace(/\[([^\[\]\n]+)\]\([^()\s]+\)/g, "$1")
  .trim();
if (notes) {
  const chars = Array.from(notes);
  const text = chars.length > 2500 ? chars.slice(0, 2499).join("").trimEnd() + "…" : notes;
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
