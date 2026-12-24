// Read a GitHub release event on stdin. With --dry-run, print the Slack
// payload delivered to a temporary loopback webhook.
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import slack from "semantic-release-slack-bot";

const args = process.argv.slice(2);
const dryRun = args[0] === "--dry-run";
if (args.length && (!dryRun || args.length !== 1)) {
  throw new Error("usage: node announce.mjs [--dry-run] < event.json");
}
const { action, release, repository } = JSON.parse(readFileSync(0, "utf8"));
if (action !== "published" || release?.draft !== false || !release.tag_name) {
  throw new Error("Expected a published GitHub release");
}

let local;
let webhook = process.env.SLACK_WEBHOOK;
if (dryRun) {
  local = createServer(async (request, response) => {
    request.setEncoding("utf8");
    let body = "";
    for await (const chunk of request) body += chunk;
    console.log(body);
    response.end("ok");
  });
  await new Promise((resolve) => local.listen(0, "127.0.0.1", resolve));
  webhook = `http://127.0.0.1:${local.address().port}/`;
} else if (!webhook) {
  throw new Error("Set the SLACK_WEBHOOK repository secret before announcing a release");
}

const plugin = {
  packageName: "x509-certificate-exporter",
  notifyOnSuccess: true,
  notifyOnFail: false,
  markdownReleaseNotes: true,
  slackWebhook: webhook,
  // Use only the incoming webhook, even if a developer has a bot token set.
  slackToken: null,
  slackChannel: null,
};
const context = {
  env: {},
  logger: { log() {} },
  branch: { name: release.target_commitish },
  options: { repositoryUrl: repository.html_url },
  nextRelease: {
    version: release.tag_name.replace(/^v/, ""),
    gitTag: release.tag_name,
    notes: release.body || "",
  },
};

try {
  await slack.verifyConditions(plugin, context);
  await slack.success(plugin, context);
} catch (error) {
  // Network errors may include the webhook URL. Keep it out of the logs.
  console.error("Slack announcement failed", error.code || "unknown error");
  process.exitCode = 1;
} finally {
  local?.close();
}
