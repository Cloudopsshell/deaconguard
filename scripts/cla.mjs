// cla.mjs checks and records signatures of the Contributor License Agreement
// (CLA.md). It talks only to the GitHub API, with the workflow's own token,
// and never runs a contributor's code.
//
//   node scripts/cla.mjs check   on a pull request: fails, with the steps to
//                                sign, until every commit author has signed
//   node scripts/cla.mjs sign    on a pull request comment: records the
//                                commenter's signature, then runs the check
//                                again; "recheck" only runs it again
//
// Signatures are kept in signatures/version1/cla.json on the cla-signatures
// branch, as {"signedContributors": [{name, id, comment_id, created_at,
// repoId, pullRequestNo}]}.

import { appendFileSync, readFileSync } from "node:fs";

const SENTENCE = "I have read the CLA Document and I hereby sign the CLA";
const ALLOWLIST = new Set(["shellctl", "dependabot[bot]", "github-actions[bot]"]);
const BRANCH = "cla-signatures";
const FILE = "signatures/version1/cla.json";
const WORKFLOW = "cla.yml";

const { GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_EVENT_PATH, GITHUB_STEP_SUMMARY } = process.env;
const API = process.env.GITHUB_API_URL || "https://api.github.com";
const event = JSON.parse(readFileSync(GITHUB_EVENT_PATH, "utf8"));
const repoURL = `https://github.com/${GITHUB_REPOSITORY}`;

async function github(method, path, body) {
  const response = await fetch(`${API}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${GITHUB_TOKEN}`,
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      ...(body ? { "content-type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (response.status === 404 && method === "GET") return null;
  if (!response.ok) throw new Error(`${method} ${path}: ${response.status} ${await response.text()}`);
  return response.status === 204 ? null : response.json();
}

// signatures returns the recorded list and the file's blob sha (for updates).
async function signatures() {
  const file = await github("GET", `/repos/${GITHUB_REPOSITORY}/contents/${FILE}?ref=${BRANCH}`);
  if (!file) return { list: [], sha: undefined };
  const data = JSON.parse(Buffer.from(file.content, "base64").toString("utf8"));
  return { list: data.signedContributors || [], sha: file.sha };
}

// authors returns each commit's GitHub login, or the commit's email when the
// email isn't linked to an account.
async function authors(number) {
  const found = new Map();
  for (let page = 1; ; page++) {
    const commits = await github("GET", `/repos/${GITHUB_REPOSITORY}/pulls/${number}/commits?per_page=100&page=${page}`);
    for (const commit of commits) {
      const login = commit.author?.login;
      if (login) found.set(login, { login });
      else found.set(`email:${commit.commit.author.email}`, { email: commit.commit.author.email, sha: commit.sha.slice(0, 7) });
    }
    if (commits.length < 100) return [...found.values()];
  }
}

function summary(lines) {
  const text = lines.join("\n") + "\n";
  if (GITHUB_STEP_SUMMARY) appendFileSync(GITHUB_STEP_SUMMARY, text);
  console.log(text);
}

async function check(number) {
  const signed = new Set((await signatures()).list.map((s) => s.name.toLowerCase()));
  const missing = [];
  const unlinked = [];
  for (const author of await authors(number)) {
    if (author.email) unlinked.push(author);
    else if (!ALLOWLIST.has(author.login) && !signed.has(author.login.toLowerCase())) missing.push(author.login);
  }
  if (missing.length === 0 && unlinked.length === 0) {
    summary(["## CLA", "", "Everyone who contributed to this pull request has signed the CLA. Thank you."]);
    return;
  }
  const lines = ["## CLA: not signed yet", ""];
  if (missing.length > 0) {
    lines.push(
      `Thank you for your pull request. Before it can be merged, ${missing.map((m) => "@" + m).join(", ")} please read the`,
      `[DeaconGuard Contributor License Agreement](${repoURL}/blob/main/CLA.md) and sign it by replying on the pull request with:`,
      "",
      "```",
      SENTENCE,
      "```",
      "",
      "You keep the copyright in your work; signing once covers all of your contributions. The check passes within a minute of your reply.",
    );
  }
  if (unlinked.length > 0) {
    lines.push(
      "",
      "These commits use an email address that isn't on any GitHub account, so we can't tell who wrote them:",
      ...unlinked.map((u) => `- ${u.sha}: ${u.email}`),
      "",
      "Add the address to your GitHub account (Settings > Emails), then comment `recheck`.",
    );
  }
  summary(lines);
  process.exitCode = 1;
}

// rerun runs the newest CLA check of the pull request's head commit again.
async function rerun(pr) {
  const runs = await github(
    "GET",
    `/repos/${GITHUB_REPOSITORY}/actions/workflows/${WORKFLOW}/runs?event=pull_request&head_sha=${pr.head.sha}&per_page=1`,
  );
  const run = runs?.workflow_runs?.[0];
  if (!run) {
    console.log("No CLA check run found for this pull request's latest commit.");
    return;
  }
  if (run.status !== "completed") return;
  await github("POST", `/repos/${GITHUB_REPOSITORY}/actions/runs/${run.id}/rerun`);
  console.log(`Ran the CLA check again: ${run.html_url}`);
}

async function sign() {
  const issue = event.issue;
  const comment = event.comment;
  const pr = await github("GET", `/repos/${GITHUB_REPOSITORY}/pulls/${issue.number}`);
  if (comment.body.includes(SENTENCE)) {
    const { list, sha } = await signatures();
    if (!list.some((s) => s.id === comment.user.id)) {
      list.push({
        name: comment.user.login,
        id: comment.user.id,
        comment_id: comment.id,
        created_at: comment.created_at,
        repoId: event.repository.id,
        pullRequestNo: issue.number,
      });
      const content = Buffer.from(JSON.stringify({ signedContributors: list }, null, 2) + "\n").toString("base64");
      await github("PUT", `/repos/${GITHUB_REPOSITORY}/contents/${FILE}`, {
        message: `${comment.user.login} signed the CLA in ${GITHUB_REPOSITORY} #${issue.number}`,
        content,
        sha,
        branch: BRANCH,
      });
      console.log(`Recorded ${comment.user.login}'s signature.`);
    }
  }
  await rerun(pr);
}

const command = process.argv[2];
try {
  if (command === "check") await check(event.pull_request.number);
  else if (command === "sign") await sign();
  else throw new Error("usage: node scripts/cla.mjs check|sign");
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
