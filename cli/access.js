import path from 'node:path';
import os from 'node:os';
import readline from 'node:readline/promises';
import { logDecision } from '../shared/privateFiles.js';
import { accessPolicy, brokerIds, createSession, approvedDraft } from '../backend/access.js';
import { googleProvider, githubProvider, checkAccount, requestedScopes } from '../backend/accessProviders.js';
import { desktopLogin, readDesktopClient } from '../backend/googleDesktop.js';
import { serveSession, sessionRequest } from '../backend/accessIpc.js';

const common = ['allow', 'minutes', 'max-runs', 'draft-for'];
const options = {
  preview: common,
  start: [...common, 'account', 'client', 'live'],
  run: ['session', 'live', 'only'],
  mcp: ['session', 'live', 'only'],
  'mcp-config': ['session', 'only'],
  stop: ['session'],
  status: ['session'],
};
export const accessHelp = [
  'Access is off until the account holder starts a session in a trusted terminal.',
  'access preview --allow gmail,drive,calendar [--minutes 15] [--max-runs 10]',
  'access start --live --allow gmail,drive,calendar --client FILE [--account EMAIL]',
  'access start --live --allow github [--account LOGIN]   (uses the signed-in gh CLI)',
  'access start --live --allow drafts --draft-for whitepages --client FILE',
  'access run --session ID --live [--only gmail,drive] [--json]',
  'access run --session ID --live --only drafts   (one attempt per approved broker)',
  'access mcp-config --session ID [--only drive]   (print local MCP configuration)',
  'access mcp --session ID --live [--only drive]   (stdio for an agent host)',
  'access status --session ID  |  access stop --session ID',
  'Choose any subset of gmail,drive,calendar,drafts or a separate github session.',
  'Draft targets: ' + brokerIds.join(', '),
  'The owner confirms once. The agent receives counts and status only. No sending, deletion or revocation.',
  'The session ends on Ctrl+C, stop, expiry or its run limit. --offline overrides --live.',
].join('\n');

export function parseAccess(args) {
  const [op, ...flags] = args;
  if (!Object.hasOwn(options, op)) throw new Error('Choose preview, start, run, mcp-config, mcp, status or stop.');
  const allowedFlags = [...options[op], 'offline', 'json'];
  const parsed = Object.create(null);
  for (let i = 0; i < flags.length; i++) {
    const match = /^--([a-z-]+)(?:=(.*))?$/.exec(flags[i]);
    if (!match || !allowedFlags.includes(match[1]) || Object.hasOwn(parsed, match[1])) {
      throw new Error('Invalid or duplicate access option. Run access --help.');
    }
    const [, key, supplied] = match;
    const bool = ['json', 'live', 'offline'].includes(key);
    if (bool && supplied !== undefined) throw new Error('Use boolean flags without a value.');
    const value = bool ? true : supplied ?? flags[++i];
    if (!value || (!bool && value.startsWith('--'))) throw new Error('Missing --' + key + ' value.');
    parsed[key] = value;
  }
  return { op, flags: parsed };
}

const print = value => process.stdout.write(JSON.stringify(value, null, 2) + '\n');

async function confirm(policy, flags) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    const account = checkAccount(policy.provider, flags.account || (await rl.question(
      policy.provider === 'github' ? 'Expected GitHub login: ' : 'Expected Google primary email: ')).trim());
    console.error('Account ' + account + ' • up to ' + policy.minutes + ' min • ' + policy.maxRuns + ' runs');
    for (const description of policy.descriptions) console.error('  - ' + description);
    if (policy.targets.length) {
      console.error('One unsent draft per selected broker. No To, Cc or Bcc.');
      for (const id of policy.targets) console.error('\n' + approvedDraft(id, account));
    }
    console.error('Local processes with this user’s session file can trigger these operations until the session ends.');
    const answer = await rl.question('Type ALLOW to grant this session. Enter cancels: ');
    return answer === 'ALLOW' ? account : null;
  } finally { rl.close(); }
}

export async function cmdAccess(args, die) {
  if (!args.length) return console.log(accessHelp);
  const { op, flags } = parseAccess(args);
  if (op === 'start' || op === 'run' || op === 'mcp') {
    if (flags.offline) return die('Offline mode blocks access sessions.', 1, 'offline_mode');
    if (!flags.live) return die('Use --live for this operation.', 1, 'consent_required');
  }
  if (op === 'mcp' || op === 'mcp-config') {
    const { accessMcp } = await import('./accessMcp.js');
    return accessMcp(flags.session, flags.only, op === 'mcp-config');
  }
  if (op !== 'start' && op !== 'preview') {
    const result = await sessionRequest(flags.session, op, { only: flags.only, live: flags.live });
    if (result.error) return die('Session request refused or unavailable. Check access status and the approved operations.', 1, result.error);
    print(result);
    if (result.results && Object.values(result.results).some(r => !['queried', 'created'].includes(r.status))) process.exitCode = 1;
    return;
  }
  const policy = accessPolicy({ allow: flags.allow, minutes: flags.minutes, maxRuns: flags['max-runs'], draftFor: flags['draft-for'] });
  if (op === 'preview') return print({ mode: 'preview', active: false, ...policy,
    oauthScopes: policy.provider === 'google' ? requestedScopes(policy) : [],
    drafts: policy.targets.map(id => approvedDraft(id, 'owner@example.org')) });

  if (!process.stdin.isTTY || !process.stdout.isTTY || !process.stderr.isTTY) {
    return die('Start a session from your own interactive terminal.', 2, 'confirmation_required');
  }
  const google = policy.provider === 'google';
  if (!google && flags.client) return die('The GitHub session uses gh and takes no Google client.');
  const client = google ? readDesktopClient(flags.client) : null;
  const account = await confirm(policy, flags);
  if (!account) return die('Access cancelled.', 2, 'cancelled');
  let provider;
  try {
    provider = google
      ? await googleProvider(policy, account, await desktopLogin(policy, client))
      : await githubProvider(account);
  } catch {
    return die('Sign-in or account check failed. Check the selected account, client and granted permissions.', 1, 'authorization_failed');
  }
  const log = event => logDecision(path.join(os.homedir(), '.disappear-local', 'access.log'),
    { time: new Date().toISOString(), provider: policy.provider, ...event });
  const session = createSession(policy, provider, log);
  const broker = await serveSession(session, log);
  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'];
  for (const signal of signals) process.once(signal, broker.stop);
  try {
    const example = 'access run --session ' + broker.id + ' --live' +
      (policy.allowed.every(k => k === 'drafts') ? ' --only drafts' : '') + ' --json';
    if (flags.json) print({ ...session.status(), session: broker.id, example });
    else {
      console.log('Session active until ' + session.status().expiresAt + '. Keep this terminal open. Ctrl+C stops access.');
      const prefix = 'node ' + (process.platform === 'win32'
        ? '"' + process.argv[1] + '"'
        : "'" + process.argv[1].replaceAll("'", "'\\''") + "'") + ' ';
      console.log('Agent command: ' + prefix + example);
      console.log('Print MCP config: ' + prefix + 'access mcp-config --session ' + broker.id +
        (policy.allowed.every(k => k === 'drafts') ? ' --only drafts' : ''));
      console.log('Session ID: ' + broker.id);
    }
    if (!(await broker.ended)) return die('Access ended. Check local handle cleanup and the audit log.', 1, 'cleanup_failed');
  } finally {
    for (const signal of signals) process.off(signal, broker.stop);
    broker.stop();
  }
}
