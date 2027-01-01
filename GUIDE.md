# Local operating guide

Use your own trusted terminal with a private home directory. Start in the reviewed fork checkout. On POSIX systems, set `umask 077` for any output you redirect yourself.

## Local setup

Run the CLI directly with `node cli/disappear.js`. To install the optional launcher, inspect the checkout and compare `git rev-parse HEAD` with the full commit ID you intended to install. Pass that independently checked ID to `./install.sh FULL_COMMIT_ID`. An omitted ID selects the current local HEAD.

The installer uses Git, Bash, Node.js and tar. It archives tracked runtime files locally, rejects mismatched revisions and tracked runtime edits, and leaves any existing launcher alone. The symlink at `~/.local/bin/disappear-local` points to a versioned folder under `~/.local/share/disappear-local`. Inspect that path before removing an older installation. Windows users can run the CLI directly.

## Password review

Keep any plaintext CSV in a private, unsynchronized directory outside this checkout. Avoid uploading it to an assistant or cloud drive. The parser reads it in memory and expects a single password column such as `password` or `login_password`. Supported site columns include `url`, `website` and `login_uri`. Titles, logins and notes are excluded from display labels.

```sh
node cli/disappear.js audit-csv ~/private/export.csv --offline --summary-only
node cli/disappear.js triage-csv ~/private/export.csv --offline --summary-only
```

Use regular terminal output for a local review of individual domains. Full JSON includes domains and reuse groups. Check the weak entries outside the queue as well. Only the first ten priority entries enter a CLI-generated plan. Remove temporary exports from the working directory and trash when finished. Backups and synchronization can retain copies.

Optional live range checks send five-character hash prefixes with response padding requested. Check the attempted, checked, failed and skipped counts. Even a completed lookup with no match gives no assurance of password strength or secrecy.

## Review and tracking

The default storage directory is `~/.disappear-local`. Guided onboarding saves `plan.json`. A new onboarding session can replace that file. Use explicit, distinct paths with `plan --out` and `runbook --state` to retain separate review histories. Reusing a state path for a revised plan replaces the previous queue. A change of plan, supplied contact identity or framework resets progress. Use opaque IDs in hand-written plans. Avoid identity flags when a separate state path will do.

`runbook` writes progress metadata and displays a local preview. `next` prioritizes pending tasks before those awaiting a decision. Blocked items stay incomplete. `mark ID STATUS` accepts `pending`, `prefilled`, `awaiting_approval`, `submitted`, `blocked_captcha`, `blocked_auth`, `skipped` or `done`. These are tracking labels only. There is no free-text notes field. Older state formats require a fresh state file.

The tracker expires after 60 days without a write. Expired items are cleared the next time the file is accessed. No background cleanup runs. Delete old plans, logs, state files and legacy upstream data separately when no longer needed.

## Human actions

1. Preview a plan with `act --plan FILE --dry-run --offline`. Review the target, action and destination. Unrecognized actions and conflicting links require manual review.
2. If you choose to use `act --plan FILE` in an interactive terminal, Enter skips. The exact target is required for high-impact actions. The only local remediation is setting a real POSIX SSH directory to mode 0700. Consider shared access and backups before proceeding.
3. Browser handoffs open reference links. The user completes any external action. `autopilot` offers password or passkey links from local playbooks, with individual confirmation. There is no automated form submission. A handoff count says nothing about the result.
4. For personal-data requests, confirm the destination on the service’s current official website, including any outside processor. Keep drafts private. Check applicable rights, requirements and deadlines yourself.

Live Workspace checks query at most 20 items per request through compatible local helpers. Check helper identity, active account and scopes first. A detected executable can still fail to authenticate. Unknown results are not evidence of a clean account. Shared Drive files are only classified as public when permissions indicate access for anyone.
