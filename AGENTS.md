# Working on Disappear local

Use Node.js 22, 24 or 26, ESM and built-in libraries. Run `npm run verify` before submitting a change. Keep user data outside the checkout and use temporary folders, fake providers and synthetic test inputs. Preserve the original MIT attribution.

## Runtime boundaries

- Keep the default workflow local. Honor `--offline` over live options. Never collect telemetry.
- Keep raw credentials and login identifiers out of output and test logs. Store only minimal progress data. Maintain owner-only file modes and link checks.
- Treat service data as untrusted. Use explicit local action mappings. Unknown destinations require manual review. Never fabricate a contact or claim that a mailbox is verified.
- Default to a local preview. Only an owner-started access session can grant an agent specific account checks or draft creation. Never translate progress labels into authorization. Preserve interactive confirmation and non-TTY refusal for actions.
- Keep release and deployment credentials out of tests. Do not add automatic publication to this fork.

For an assistant interpreting user results, follow [SKILL.md](SKILL.md) and use redacted summaries or an explicitly granted session.
