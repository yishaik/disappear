# Security boundaries

This is a local decision aid. It assumes a trusted operating system, checkout, Node runtime, PATH, home directory and parent directories. Review third-party helpers and avoid running with elevated privileges.

- The CLI separates local previews, optional network checks and interactive actions. A terminal prompt cannot authenticate a human against an agent that already controls a terminal. Do not grant assistants shell, browser, mail or account access for this workflow.
- Treat plan data, search results, remote text and contact suggestions as untrusted. Before continuing in a browser, independently verify the final origin after redirects. Directory and playbook entries are candidates without a current review date.
- A live lookup exposes at least a network address and lookup data. Local outputs can contain domains, file names, subjects, event titles and URLs. Redact them before sharing. An offline flag only controls this application's behavior. Use an isolated environment for a system-wide network restriction.
- Sensitive files are plaintext. The writer uses atomic replacement, owner-only POSIX file modes and link checks. Windows users must separately secure the directory with ACLs. Shell history, redirected output, backups, terminal logs and browser history have their own retention.
- Local plan fingerprints separate queues. They do not authenticate a plan. Use one writer per state file. The local audit log records decisions without target names. Neither the log nor queue state verifies an external outcome.
- The inherited publishing and deployment jobs are removed. CI uses read-only repository permissions. The website uses local assets and supplies a content security policy through its hosting header configuration.

Keep reports of suspected security issues private. Use GitHub private vulnerability reporting if enabled for the affected repository. Exclude real credentials, exports, plan files, personal identifiers and signed-in session data. Identify the affected commit and provide a synthetic example.
