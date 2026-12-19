---
name: new-check
description: Add or extend a DeaconGuard scan check (internal/checks), from its read-only command and limits to the dashboard, docs and tests. Use when adding a check, a finding or a rule to a scan.
---

# Add or extend a scan check

First decide whether it needs a new check at all. Findings about something an existing check already looks at belong in that check: the settings of running containers went into `docker`, not a new check. If the feature would do anything but read, stop and raise it first (AGENTS.md, rule 1).

## 1. Design

- **What can a person do about it?** Every finding has evidence, why it matters and how to fix it. Leave out findings nobody can act on.
- **When is it not a problem?** List the setups where the same evidence is normal. 1.45 nearly reported "AppArmor is off" on machines whose engine doesn't use AppArmor.
- **What if it can't be read?** No root, tool missing, engine stopped, too many results: each gives skipped, partial or failed with a reason, never a clean result.
- **What does it cost?** Set the limits (time, number of files, file size, results) before writing the command.

## 2. Agent side

- The command is a fixed string in `internal/checks`, run through `target.Target`. Parse its output in Go.
- A secret is reported by name and place only. Its value never leaves the machine.
- Write rules in our own words, from how the system works.

## 3. Register a new check id

A new id is needed in all of these. Search for an existing one, such as `"docker"`, to find any this list misses:

- `internal/checks/checks.go`: the definition, and what runs it.
- `internal/agentversion/agentversion.go`: `CheckSince`, with the release that adds it, so an older agent is told to upgrade.
- `internal/agentapi/agentapi.go`: its name in messages.
- `internal/cli/cli.go`: the help text.
- `internal/server/notifications.go`: its events.
- `web/src/api.ts`, `web/src/lib/checks.tsx`, `web/src/pages/Schedules.tsx`, `web/src/components/CheckResultView.tsx`.

## 4. Test

- Unit tests with the command's real output, trimmed and without private names: a finding, a clean result, the normal setups from step 1, and unreadable evidence.
- A real scan on a machine that has the problem and one that doesn't. Compare with what the machine itself says.
- CPU, memory and time of that scan.
- A new server with an older agent: the dashboard says the agent needs an upgrade, and nothing looks clean.
- The dashboard, with the `ui-test` skill.

## 5. Documentation

Use the `docs-change` skill. A check touches at least `docs/content/checks.md`, its own page or section in `docs/content/usage/`, `docs/content/reference/cli.md`, the README and `CHANGELOG.md`. Say what it doesn't cover, its limits and the release it needs.

In the pull request, name what was tested only with made-up data.
