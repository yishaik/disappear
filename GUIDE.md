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

## Independent agent sessions

Use this mode when a local assistant should run checks on its own. An explicit owner grant is required for each session. A runbook, an old approval or the `--live` flag by itself cannot activate it.

### 1. Pick one account and the smallest permission set

| Permission | Agent result | Provider permission or tool |
| --- | --- | --- |
| `gmail` | Counts for two fixed searches for access notices and security incidents | `gmail.readonly` |
| `drive` | Counts by sharing category for a sample of sensitive file names | `drive.metadata.readonly` |
| `calendar` | Upcoming events and explicitly public events in the primary calendar over 30 days | `calendar.events.readonly` |
| `drafts` | A single batch of unsent, unaddressed Gmail drafts, one per chosen broker | `gmail.compose` |
| `github` | Two-factor status and public and private repository counts, where available | Local `gh api` with its existing login |

Combine Google permissions with commas. Use a separate session for GitHub. Google also requests OpenID and email to check the signed-in account. Read checks look at up to 20 records per query. The `sampled` flag indicates more results or a partial search. A zero count only describes that query. The agent cannot supply its own search strings.

### 2. Preview and open the session yourself

Use a trusted terminal in the reviewed checkout. Run `node cli/disappear.js access --help` for all options. The offline preview needs no credentials.

```sh
node cli/disappear.js access preview --offline --allow gmail,drive --minutes 15
```

For Google, create a dedicated [Google Desktop OAuth client](https://developers.google.com/identity/protocols/oauth2/native-app). Enable the Gmail, Drive or Calendar API for the selected operations. Configure the consent screen and add your account as a test user if applicable. Keep the downloaded client JSON in a private, unsynchronized folder outside the repository. Do not share it with an agent. The browser and terminal must run on the same computer.

```sh
node cli/disappear.js access start --live --allow gmail,drive --client ~/private/google-client.json --minutes 15 --max-runs 10
```

For GitHub, use an existing sign-in to [GitHub CLI](https://cli.github.com/manual/gh_auth_login) on github.com. Use an account with access appropriate for the task. The tool checks the expected login and numeric account ID. Missing private fields return null.

```sh
node cli/disappear.js access start --live --allow github --minutes 10 --max-runs 3
```

Enter the expected primary email or GitHub login at the prompt. Read the grant and type `ALLOW` to continue. Press Enter to cancel. For Google, approve the selected scopes in your browser. If the returned account or scopes differ, access stays closed. A Google token near expiry can shorten the session. Choose 1–60 minutes and 1–100 runs. The defaults are 15 minutes and 10 runs, including failures. Keep the terminal open.

### 3. Give the agent only the printed run command

The agent runs as a separate client on this computer through a restricted command wrapper. Use the printed session ID in place of `ID`. The owner broker holds the provider authorization. The agent can repeat a run or select fewer approved checks. One run can be in progress at a time.

```sh
node cli/disappear.js access status --session ID
node cli/disappear.js access run --session ID --live --json
node cli/disappear.js access run --session ID --live --only drive --json
```

The last example requires a grant containing Drive. Review the results for failed checks. Run commands return JSON and exit with an error if a requested check failed. A local session is independent of the tracking queue and does not mark its items done.

### Connect a local MCP agent

With the owner terminal running, print the configuration for the current session from another trusted terminal. For example, this exposes only the Drive check even if you also approved Gmail.

~~~sh
node cli/disappear.js access mcp-config --session ID --only drive
~~~

Use the resulting server entry with a local [MCP stdio client](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). The adapter needs access to the local session directory under the same user. Grant the model only the named tools. It needs no general shell access. Keep the configuration private since it includes local paths and a session ID. No provider token is included.

The adapter advertises fixed tools with no arguments. Each tool call uses one run. Omit the selection to expose all granted read checks. Drafts require explicit selection with `--only drafts` or a list including drafts. The adapter cannot start a session or add permissions. Refresh the configuration after starting a new session and remove old entries from the host.

### Optional Gmail draft creation

Read the [Gmail permission descriptions](https://developers.google.com/workspace/gmail/api/auth/scopes). Google's compose scope permits draft management and sending. This tool implements only draft creation. A read session does not request that scope.

Choose approved data broker IDs from `access --help`. Check the template in the preview. Only the owner can choose the brokers, and the client must explicitly request drafts.

```sh
node cli/disappear.js access preview --allow drafts --draft-for whitepages,spokeo
node cli/disappear.js access start --live --allow drafts --draft-for whitepages,spokeo --client ~/private/google-client.json --max-runs 1
node cli/disappear.js access run --live --session ID --only drafts
```

Run the last command from the agent or a second terminal after sign-in. A regular read run never creates drafts. Each approved batch is attempted at most once per session, including after a timeout. If the outcome is unknown, inspect Gmail before trying again. Verify every recipient independently and send any message yourself.

### 4. End the session

Press Ctrl+C in the owner terminal or run `node cli/disappear.js access stop --session ID`. The session also ends on expiry or when the run budget is spent. Closing the broker prevents future use of that handle. It cannot undo provider requests already accepted. You can separately remove the app from [Google account connections](https://myaccount.google.com/connections).

The local log at `~/.disappear-local/access.log` records lifecycle events, operation names, run numbers, timestamps and outcomes. It omits identities, message content, credentials, session keys and search results. See [SECURITY.md](SECURITY.md) for the trust assumptions.
