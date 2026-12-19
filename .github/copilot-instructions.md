# DeaconGuard development

Follow [AGENTS.md](../AGENTS.md) at the top of this repository: what DeaconGuard is, the rules that are not negotiable, and how to check a change.

The three that matter most in a review:

- Commands run on a scanned machine are fixed, read-only strings, run through the `target.Target` interface.
- A failed, skipped or partial check is never reported as clean.
- Code, detection rules and text are our own, not copied from another project.
