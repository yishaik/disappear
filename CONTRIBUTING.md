# Contributing to the local fork

Use the fork checkout and a supported Node.js version. Run `npm run verify` from its root. Tests use Node's built-in runner and local fixtures. The full suite uses Bash and Git on Linux.

Keep changes focused and include a regression test for each policy change. Use temporary home directories, synthetic records and mocked service replies. Keep raw exports, credentials, screenshots of accounts and user plans out of version control.

Check CLI help, assistant instructions and static site examples for consistency. Document any new data disclosure, local write or permission. Follow [SECURITY.md](SECURITY.md) for private reports.
