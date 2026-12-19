---
name: docs-change
description: Update DeaconGuard's documentation everywhere a change touches, with screenshots, and check that every page builds. Use when behaviour, commands, defaults, names or wording change, and for documentation-only changes.
---

# Change the documentation

`docs/` is what docs.deaconguard.io publishes, from the latest release. The README, `CHANGELOG.md`, CLI help and the dashboard's text say the same things, so they change together.

## 1. Find every place

Search for the old words before writing new ones, and start with what people read first:

```sh
git grep -n -i "OLD WORDS" -- README.md CHANGELOG.md docs internal/cli web/src packaging deploy
git grep -n "OLD LABEL" -- "*.svg"
```

- The README, `docs/content/index.md` and `docs/content/quick-start.md`.
- The feature's page, `docs/content/faq.md`, and `docs/content/reference/` (CLI, API, environment variables).
- Diagrams and screenshots that show the old behaviour. The homepage has its own copy of the architecture diagram, in the website's repository.

Leave released `CHANGELOG.md` entries as they are.

## 2. Write

- One page for each feature. Say what it does, how to use it, what it doesn't cover, its limits and the release it needs.
- Run every command exactly as the page gives it. `@RELEASE@` becomes the latest version; don't type one in.
- Claim only what was tested.
- A new page needs a title, a description and an entry in `docs/sidebars.js`.
- `docs/content/installation/upgrade.md` is the same for every release. What's special about one goes in its upgrade notes (RELEASING.md).

## 3. Screenshots

- The real dashboard with realistic data, never a drawing of it, in light and dark: `docs/static/img/screens/NAME-light.png` and `NAME-dark.png`, shown with `ThemedImage`. The README's are in `assets/screenshots/`.
- No real host names, addresses or accounts.
- Alt text says what the picture shows, for someone who can't see it.
- Put the `<div className="screenshot">` block between paragraphs with a blank line on each side. Inside a paragraph, the page doesn't build.

## 4. Check

```sh
node scripts/check-docs.mjs --write   # also updates docs/static/llms.txt
npm ci --prefix scripts/mdx && npm run check --prefix scripts/mdx
sh scripts/check-content.sh
```

The first reads the pages as text; the second compiles them as the website does. Both must pass. In the pull request, list the pages you checked and changed.

## Publishing

Documentation goes live with the next release. A maintainer can publish a documentation-only change sooner with a docs tag: see "Documentation-only changes" in RELEASING.md.
