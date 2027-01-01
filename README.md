# Disappear • local fork

Review your digital footprint from a terminal. This fork of [Adam Gavish’s Disappear](https://github.com/agavish/disappear) prepares local checklists, highlights password reuse and helps you decide which accounts need attention. It leaves messages, form submissions and account changes to you.

**Use this checkout for the fork.** The public npm package and the original website belong to the upstream project. Automatic publication and deployment are disabled here.

## Start offline

Use a patched release of Node.js 22, 24 or 26. The CLI has no required external packages.

```sh
git clone https://github.com/yishaik/disappear.git
cd disappear
node cli/disappear.js doctor --offline --json
node cli/disappear.js audit --offline
node cli/disappear.js help --json
```

Run `npm run verify` to run the local checks and tests. On Linux or macOS, the optional `./install.sh` installs a reviewed Git revision as `~/.local/bin/disappear-local`. The [guide](GUIDE.md) explains how to pin the revision.

## Try a plan

This example uses a fictional app. Run these commands in your own terminal. Use a fresh path for each plan you want to keep.

```sh
node cli/disappear.js plan --offline --oauth "Example App" --out ~/.disappear-local/example.json
node cli/disappear.js runbook --offline --plan ~/.disappear-local/example.json --state ~/.disappear-local/example-state.json
node cli/disappear.js next --state ~/.disappear-local/example-state.json
node cli/disappear.js act --offline --dry-run --plan ~/.disappear-local/example.json
```

The preview makes no changes to accounts. Progress is self-reported. An entry marked submitted is neither evidence of submission nor permission to perform a new action.

## Privacy choices

| Task | Default | Optional disclosure |
| --- | --- | --- |
| Check passwords | Local analysis of a sensitive CSV | `audit-csv --live` sends up to 40 five-character hash prefixes to Have I Been Pwned |
| Check an email | Refuses without opt-in | `scan --live` sends the complete email address to XposedOrNot |
| Review Workspace | Detects helper programs | `workspace --live` calls local Gmail, Drive and Calendar helpers in their configured accounts |
| Check developer tools | Local detection | `doctor --live` and `audit --live` can call the GitHub CLI |
| Find contacts | Local suggestions | `mentions --verify --live` makes DNS and HTTPS requests to selected domains |
| Draft a request | Local text | `--compose-link --json` includes the address and message in a Gmail URL. Opening it discloses that data. |

`--offline` takes precedence over `--live` and blocks interactive browser workflows. Use `--summary-only` with `audit-csv`, `triage-csv` or `workspace` for counts without account labels. Review even a summary before sharing it. Avoid putting personal information in shell history.

## Limits

- Keep raw exports, full plans and signed-in tools away from AI assistants. Give an assistant only a redacted summary. See [the assistant guide](SKILL.md).
- A queue weight helps with ordering. It cannot predict a reduction in account takeovers. Skipped checks and failed queries leave coverage gaps.
- Confirm the service, account and destination yourself before acting. Local reference data can go stale. A draft is a template, and follow-up dates are reminders.
- Read the [operating guide](GUIDE.md) and [security notes](SECURITY.md) before using real data.

MIT license. Original copyright © 2026 agavish. See [LICENSE](LICENSE).
