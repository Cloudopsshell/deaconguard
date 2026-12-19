# Working on DeaconGuard

Instructions for AI coding assistants, and a short version of the rules for everyone. [CONTRIBUTING.md](CONTRIBUTING.md) and [RELEASING.md](RELEASING.md) have the details.

## What it is

One Go binary with two roles, kept apart on purpose:

- **Agent** (`internal/agent`): runs on each machine, as root, and listens on nothing. It connects out to the server over pinned HTTPS, runs the scans the server asks for and sends back what it read.
- **Server** (`internal/server`): runs without root. It has the dashboard (`web/`, React, embedded in the binary), the JSON API and the database (`internal/store`, SQLite), and it matches packages against the distributions' own advisories. It never trusts a package verdict from an agent.

The optional checks are in `internal/checks`, live detection in `internal/live`, registry images in `internal/images`, `deaconguard mcp` in `internal/mcp` and the documentation in `docs/`.

## Rules

1. **Scans and the agent only read.** They never stop, move, change or delete anything on the machine they watch; DeaconGuard shows the problem and the commands, and a person runs them. If a feature would change that, say so first and get a maintainer's agreement before designing it.
2. **Commands run on a scanned machine are fixed strings** in the source, run through `target.Target`. Nothing from a user or the machine goes into one.
3. **Never report a failed, skipped or partial check as clean.** Use the check's status and say what couldn't be read. The same goes for advisories that couldn't be evaluated.
4. **Our own code and wording.** Don't copy code, detection rules or text from other projects, whatever their licence, or material from the standards that CONTRIBUTING.md rules out. Libraries are fine under the licences it lists.
5. **Light on the machine.** Give new work limits on time, memory, file size and number of results, skip what hasn't changed, and measure CPU and memory on a real scan. State the limits in the docs.
6. **No surprises.** Say up front when a command needs root. Never ask for a password halfway, put a secret on a command line, or log or store a credential.
7. **The documentation ships with the change**, in the same pull request: `CHANGELOG.md`, the README, `docs/`, CLI help and the dashboard's text.
8. **Say what you didn't test.** A claim in the docs or a pull request needs a check behind it. "Should work" is fine if it says so.

## Wording

- Plain and short. Name things as the dashboard does.
- DeaconGuard contains no AI: it "works with your AI assistant". Never call it "AI-powered".
- The assistants are Claude, Cursor, Codex, Gemini CLI and GitHub Copilot. VS Code is an editor, not an assistant.
- Other companies' names only as facts, such as what works with what; never their logos.
- No personal details, private host names or locations in code, examples, commits or pull requests.

## Check your change

```sh
make test vet                                    # Go; also run gofmt
npm ci --prefix web && npm run build --prefix web   # dashboard: types and build
node scripts/check-docs.mjs                      # docs: links, sidebar, images, upgrade notes
npm ci --prefix scripts/mdx && npm run check --prefix scripts/mdx   # docs: every page compiles
sh scripts/check-content.sh                      # no restricted third-party content
```

`docs/static/llms.txt` is generated: after changing a page's title or description, run `node scripts/check-docs.mjs --write`.

## Git

- Work on a branch and open a pull request; `main` is protected. Keep one release or feature per pull request and don't stack release branches.
- `packaging/install.sh` goes live when it's merged, and must work with the latest *released* version.
- Don't merge, tag or publish unless a maintainer asked for it. Release tags are made with `scripts/release-tag.sh`.

## Skills

Step-by-step guides in `.claude/skills/`, readable by any assistant or person:

- [`new-check`](.claude/skills/new-check/SKILL.md): add or extend a scan check.
- [`ui-test`](.claude/skills/ui-test/SKILL.md): test a dashboard change in a real browser.
- [`docs-change`](.claude/skills/docs-change/SKILL.md): update the documentation everywhere a change touches.
