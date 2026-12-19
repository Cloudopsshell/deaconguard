---
name: ui-test
description: Test a DeaconGuard dashboard change in a real browser, against a running server with realistic data, before opening a pull request. Use after changing anything in web/ or an API the dashboard calls.
---

# Test a dashboard change in a browser

A build that passes and a screenshot that looks right are not enough. 0.8.0 shipped with editing a schedule broken, because only creating one was tested in the browser.

## 1. Run the real thing

Build the binary with the new UI (`make build`) and run it: `./deaconguard serve` for a local dashboard without accounts, or a test server with sign-in when roles or agents matter. Use a `DEACONGUARD_HOME` of its own, never a server in use. Don't test against a mocked API.

Script it with Playwright, outside the repository, so it can run again on the release candidate.

## 2. Go through every action

- For each thing a person can make: create, open, edit, turn off and on, delete. Reload after each step, and check the change was kept.
- Save a form without changing anything, and with something invalid.
- As an Operator and a Viewer: what they can't do is hidden or refused.
- Every state: nothing yet, loading, failed, partial, skipped, and an agent too old for the feature.

Fail the script on any API answer of 400 or above that the step doesn't expect, any console or page error, and any error text on the page.

## 3. Check the layout

- Use realistic data: hosts scanned with every check, long host and image names such as `ip-10-92-0-61`, hundreds of findings.
- Widths 2000, 1760, 1360 and 1100, and a phone (390).
- Measure: the page must not scroll sideways (`document.documentElement.scrollWidth <= innerWidth`), and values shouldn't break in the middle of a word.
- Light and dark.

Then look at the screenshots yourself. Read the text as someone who has never seen the feature.

## 4. Report

Make the script exit with an error when a check fails. If its output goes through a pipe, the pipe's exit code hides the failure: read the results.

In the pull request, list what was driven in the browser and what wasn't. Screenshots for the docs show the real dashboard, in light and dark (see the `docs-change` skill).
