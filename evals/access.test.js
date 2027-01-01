import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { accessPolicy, createSession } from '../backend/access.js';
import { googleProvider, githubProvider, requestedScopes } from '../backend/accessProviders.js';
import { readDesktopClient, desktopLogin } from '../backend/googleDesktop.js';
import { serveSession, sessionRequest } from '../backend/accessIpc.js';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-access-'));
process.env.HOME = process.env.USERPROFILE = home;
test.after(() => fs.rmSync(home, { recursive: true, force: true }));
const cli = fileURLToPath(new URL('../cli/disappear.js', import.meta.url));
const run = promisify(execFile);
const owner = 'owner@example.org';
const grant = policy => ({
  scope: requestedScopes(policy).join(' '), token_type: 'Bearer', expires_in: 3600, access_token: 'synthetic-token',
});
const user = () => Response.json({ sub: 'test-user', email: owner, email_verified: true });
const stub = fn => ({ expiresAt: Number.MAX_SAFE_INTEGER, perform: fn });
const quiet = () => {};
async function invoke(args, expected = 0) {
  let text;
  try {
    const result = await run(process.execPath, [cli, 'access', ...args, '--json'], {
      env: { PATH: home, HOME: home, USERPROFILE: home }, timeout: 8000,
    });
    assert.equal(expected, 0);
    text = result.stdout;
  } catch (err) {
    assert.equal(err.code, expected, err.stderr);
    text = err.stderr;
  }
  return JSON.parse(text);
}

test('Preview is inert. Granting requires live consent and an owner TTY. Offline always wins.', async () => {
  const result = await invoke(['preview', '--allow', 'gmail,drive', '--offline']);
  assert.equal(result.active, false);
  assert.equal(result.minutes, 15);
  assert.equal(result.maxRuns, 10);
  assert.doesNotMatch(JSON.stringify(result), /gmail.compose/);
  assert.equal((await invoke(['start', '--allow', 'github'], 1)).error, 'consent_required');
  assert.equal((await invoke(['start', '--allow', 'gmail', '--live'], 2)).error, 'confirmation_required');
  for (const op of ['start', 'run']) {
    assert.equal((await invoke([op, '--live', '--offline'], 1)).error, 'offline_mode');
  }
  await invoke(['start', '--allow', 'github', '--allow', 'gmail', '--live'], 1);
  await invoke(['run', '--session', '../another', '--live'], 1);
  await invoke(['run', '--live', '--account', owner], 1);
  assert.equal(fs.existsSync(path.join(home, '.disappear-local')), false);
});

test('Grants require a precise allowlist, explicit draft services and bounded time and run limits', () => {
  for (const policy of [
    {}, { allow: '*' }, { allow: 'gmail,github' }, { allow: 'drafts' }, { allow: 'delete' }, { allow: 'send' },
    { allow: 'gmail', draftFor: 'spokeo' }, { allow: 'drafts', draftFor: 'nobody@example.org' },
    { allow: 'drive', minutes: '61' }, { allow: 'github', maxRuns: '0' }, { allow: 'calendar', minutes: '10.5' },
  ]) assert.throws(() => accessPolicy(policy));
  assert.equal(accessPolicy({ allow: 'drive', minutes: '60', maxRuns: '100' }).minutes, 60);
});

test('Desktop sign-in uses local state validation and PKCE and discards any refresh token', async () => {
  const clientFile = path.join(home, 'client.json');
  fs.writeFileSync(clientFile, JSON.stringify({ installed: { client_id: 'demo.apps.googleusercontent.com',
    client_secret: 'fake-client', token_uri: 'https://invalid.example/' } }), { mode: 0o600 });
  const policy = accessPolicy({ allow: 'calendar' });
  let challenge;
  const token = await desktopLogin(policy, readDesktopClient(clientFile), {
    timeoutMs: 5000,
    async show(address) {
      const url = new URL(address);
      assert.equal(url.origin, 'https://accounts.google.com');
      const params = url.searchParams;
      assert.equal(params.get('code_challenge_method'), 'S256');
      challenge = params.get('code_challenge');
      assert.equal(params.get('access_type'), 'online');
      assert.equal(params.get('scope'), requestedScopes(policy).join(' '));
      assert.doesNotMatch(address, /fake-client/);
      const callback = new URL(params.get('redirect_uri'));
      assert.equal(callback.hostname, '127.0.0.1');
      callback.searchParams.set('code', 'fake-code');
      assert.equal((await fetch(callback)).status, 400);
      callback.searchParams.set('state', params.get('state'));
      assert.equal((await fetch(callback)).status, 200);
    },
    async request(url, options) {
      assert.equal(url, 'https://oauth2.googleapis.com/token');
      assert.equal(options.redirect, 'error');
      assert.equal(options.body.get('code'), 'fake-code');
      assert.equal(createHash('sha256').update(options.body.get('code_verifier')).digest('base64url'), challenge);
      return Response.json({ ...grant(policy), refresh_token: 'not-needed' });
    },
  });
  assert.deepEqual(token, grant(policy));
});

test('An unverified or different Google account, extra scope or missing scope cannot open a session', async () => {
  const policy = accessPolicy({ allow: 'gmail' });
  for (const email of ['someone@example.org', owner]) {
    await assert.rejects(googleProvider(policy, owner, grant(policy), async () =>
      Response.json({ sub: '123', email, email_verified: email !== owner })), /account mismatch/);
  }
  for (const scope of ['openid email', grant(policy).scope + ' https://www.googleapis.com/auth/gmail.compose']) {
    await assert.rejects(googleProvider(policy, owner, { ...grant(policy), scope }, async () => assert.fail()), /grant/);
  }
});

test('Google queries are fixed and read-only. Only counts, sampling flags and sharing categories return.', async () => {
  const policy = accessPolicy({ allow: 'gmail,drive,calendar' });
  const calls = [];
  const provider = await googleProvider(policy, owner, grant(policy), async (url, opts) => {
    const { hostname, pathname, searchParams } = new URL(url);
    calls.push(pathname);
    assert.equal(opts.method, 'GET');
    assert.equal(opts.redirect, 'error');
    assert.equal(opts.headers.Authorization, 'Bearer synthetic-token');
    if (hostname === 'openidconnect.googleapis.com') return user();
    assert.doesNotMatch(searchParams.get('fields'), /body|summary|subject|snippet|emailAddress|name/);
    if (pathname.endsWith('/messages')) return Response.json({ messages: [{ id: 'PRIVATE' }], nextPageToken: 'PRIVATE' });
    if (pathname.endsWith('/files')) return Response.json({ files: [
      { name: 'PRIVATE', shared: true, permissions: [{ type: 'anyone', role: 'reader' }] }, { shared: true },
    ] });
    assert.equal(pathname, '/calendar/v3/calendars/primary/events');
    return Response.json({ items: [{ summary: 'PRIVATE', visibility: 'public' }] });
  });
  const data = await createSession(policy, provider, quiet).run();
  assert.equal(data.results.gmail.breaches.count, 1);
  assert.equal(data.results.gmail.oauth.sampled, true);
  assert.equal(data.results.drive.audience.anyone, 1);
  assert.equal(data.results.drive.audience.unknown, 1);
  assert.equal(data.results.calendar.explicitlyPublic, 1);
  assert.doesNotMatch(JSON.stringify(data), /owner|PRIVATE|synthetic-token/);
  assert.equal(calls.length, 5);
  await assert.rejects(provider.perform('drafts'), /granted/);
});

test('Only the approved unaddressed drafts can be created once, separately from read checks', async () => {
  const policy = accessPolicy({ allow: 'drive,drafts', draftFor: 'whitepages,spokeo' });
  const writes = [];
  const provider = await googleProvider(policy, owner, grant(policy), async (url, opts) => {
    if (url.includes('/userinfo')) return user();
    if (url.includes('/drive/')) return Response.json({ files: [] });
    assert.equal(new URL(url).pathname, '/gmail/v1/users/me/drafts');
    assert.equal(opts.method, 'POST');
    const draft = Buffer.from(JSON.parse(opts.body).message.raw, 'base64url').toString();
    writes.push(draft);
    return Response.json({ id: 'hidden' });
  });
  const session = createSession(policy, provider, quiet);
  await session.run();
  assert.equal(writes.length, 0);
  assert.equal((await session.run('gmail,drafts')).error, 'not_granted');
  assert.equal((await session.run('drafts')).results.drafts.confirmed, 2);
  assert.equal((await session.run('drafts')).error, 'drafts_already_attempted');
  assert.equal(writes.length, 2);
  assert.match(writes[0], /Whitepages/);
  assert.match(writes[1], /Spokeo/);
  for (const draft of writes) assert.doesNotMatch(draft, /^(to|cc|bcc):/im);
});

test('Ambiguous writes cannot be replayed. Failures do not echo provider output or add private details to logs.', async () => {
  const policy = accessPolicy({ allow: 'drafts', draftFor: 'spokeo,whitepages' });
  const logs = [];
  let attempts = 0;
  const provider = await googleProvider(policy, owner, grant(policy), async url => {
    if (url.includes('/userinfo')) return user();
    attempts++;
    throw new Error('PRIVATE');
  });
  const session = createSession(policy, provider, data => logs.push(data));
  assert.equal((await session.run()).error, 'not_granted');
  const result = await session.run('drafts');
  assert.equal(result.results.drafts.status, 'outcome_unknown');
  assert.equal(result.results.drafts.unattempted, 1);
  assert.equal((await session.run('drafts')).error, 'drafts_already_attempted');
  assert.equal(attempts, 1);
  assert.doesNotMatch(JSON.stringify([logs, result]), /PRIVATE|spokeo|whitepages|owner|token/);
});

test('Account switches fail closed. No GitHub profile, login or private provider errors reach the agent.', async () => {
  const policy = accessPolicy({ allow: 'github' });
  let id = 100;
  const provider = await githubProvider('demo', async (cmd, args) => {
    assert.equal(cmd, 'gh');
    assert.deepEqual(args.slice(0, 6), ['api', '--hostname', 'github.com', '--method', 'GET', 'user']);
    return { stdout: JSON.stringify({ id, login: 'demo', email: owner, public_repos: 2 }) };
  });
  const session = createSession(policy, provider, quiet);
  const good = await session.run();
  assert.deepEqual(good.results.github, { status: 'queried', twoFactorEnabled: null, publicRepos: 2, privateRepos: null });
  id++;
  assert.deepEqual((await session.run()).results.github, { status: 'failed' });
  assert.doesNotMatch(JSON.stringify(good), /demo|owner/);
});

test('Stopping aborts inflight checks. A busy, expired or exhausted session refuses new work.', async () => {
  const policy = accessPolicy({ allow: 'gmail,drive', maxRuns: '2', minutes: '1' });
  let time = 100;
  const provider = stub(async () => ({ status: 'queried' }));
  const limited = createSession(policy, provider, quiet, () => time);
  assert.equal((await limited.run('gmail')).remainingRuns, 1);
  assert.equal((await limited.run('gmail')).active, false);
  assert.equal((await limited.run('gmail')).error, 'session_closed');
  const expiring = createSession(policy, provider, quiet, () => time);
  time += 60000;
  assert.equal((await expiring.run('drive')).error, 'session_closed');
  let started = 0;
  const session = createSession(policy, stub((action, signal) => new Promise(resolve => {
    started++;
    signal.addEventListener('abort', () => resolve({ status: 'aborted' }), { once: true });
  })), quiet);
  const pending = session.run();
  assert.equal((await session.run()).error, 'busy');
  session.close();
  assert.equal((await pending).error, 'session_closed');
  assert.equal(started, 1);
  const noLog = createSession(policy, stub(() => { started++; }), () => { throw new Error('log failed'); });
  assert.equal((await noLog.run()).error, 'audit_failed');
  assert.equal(started, 1);
});

test('A separate CLI can use a live session, restrict scope and stop it without receiving provider credentials', async t => {
  const calls = [];
  const policy = accessPolicy({ allow: 'drive,calendar' });
  const session = createSession(policy, stub(async action => { calls.push(action); return { status: 'queried' }; }), quiet);
  const broker = await serveSession(session, quiet);
  t.after(broker.stop);
  const filename = path.join(home, '.disappear-local', 'access-' + broker.id + '.json');
  if (process.getuid) assert.equal(fs.statSync(filename).mode & 0o777, 0o600);
  const { port, key } = JSON.parse(fs.readFileSync(filename, 'utf8'));
  const invalid = await new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port });
    sock.on('error', reject);
    let data = '';
    sock.on('data', d => { data += d; });
    sock.on('end', () => resolve(JSON.parse(data)));
    sock.end(JSON.stringify({ op: 'run', live: true, key: 'wrong' }));
  });
  assert.equal(invalid.error, 'access_denied');
  const args = ['--session', broker.id];
  assert.equal((await invoke(['status', ...args])).active, true);
  assert.equal((await invoke(['run', ...args, '--live', '--only', 'gmail'], 1)).error, 'not_granted');
  assert.deepEqual(calls, []);
  const result = await invoke(['run', ...args, '--live', '--only', 'drive']);
  assert.equal(result.results.drive.status, 'queried');
  assert.deepEqual(calls, ['drive']);
  assert.ok(!JSON.stringify(result).includes(key));
  assert.equal((await invoke(['stop', ...args])).stopped, true);
  assert.equal(await broker.ended, true);
  assert.equal(fs.existsSync(filename), false);
  assert.equal((await sessionRequest(broker.id, 'status')).error, 'session_unavailable');
});

test('The local broker closes automatically after its final authorized run', async t => {
  const session = createSession(accessPolicy({ allow: 'github', maxRuns: '1' }), stub(async () => ({ status: 'queried' })), quiet);
  const broker = await serveSession(session, quiet);
  t.after(broker.stop);
  const result = await sessionRequest(broker.id, 'run', { live: true });
  assert.equal(result.remainingRuns, 0);
  assert.equal(result.results.github.status, 'queried');
  assert.equal(await broker.ended, true);
  assert.equal((await sessionRequest(broker.id, 'run', { live: true })).error, 'session_unavailable');
});

async function mcp(config, requests) {
  const server = config.mcpServers['disappear-local'];
  const child = run(server.command, server.args,
    { env: { HOME: home, USERPROFILE: home, PATH: home }, timeout: 10000 });
  const input = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'local-test', version: '1' } } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list' },
    ...requests,
  ].map(r => JSON.stringify({ jsonrpc: '2.0', ...r })).join('\n');
  child.child.stdin.end(input + '\n');
  const { stdout, stderr } = await child;
  assert.equal(stderr, '');
  const messages = stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.ok(messages.every(m => m.jsonrpc === '2.0'));
  assert.equal(messages[0].result.protocolVersion, '2025-11-25');
  return messages;
}

test('Generated MCP configuration runs over stdio with only the chosen tools and no agent-controlled arguments', async t => {
  const calls = [];
  const policy = accessPolicy({ allow: 'drive,calendar,drafts', draftFor: 'spokeo' });
  const session = createSession(policy, stub(async a => { calls.push(a); return { status: 'queried', matches: 2 }; }), quiet);
  const broker = await serveSession(session, quiet);
  t.after(broker.stop);
  const args = ['--session', broker.id];
  assert.equal((await invoke(['mcp', ...args, '--live', '--offline'], 1)).error, 'offline_mode');
  const config = await invoke(['mcp-config', ...args, '--only', 'drive']);
  const toolCall = (id, name, values = {}) => ({ id, method: 'tools/call', params: { name, arguments: values } });
  const replies = await mcp(config, [
    toolCall(3, 'disappear_calendar'), toolCall(4, 'disappear_drive', { query: 'unapproved' }),
    toolCall(5, 'disappear_drive'), toolCall(6, 'disappear_drafts'), toolCall(7, 'disappear_send'),
    { method: 'tools/call', params: { name: 'disappear_drive' } },
  ]);
  assert.deepEqual(replies[1].result.tools.map(o => o.name), ['disappear_drive']);
  assert.equal(replies.length, 7);
  for (const n of [2, 3, 5, 6]) assert.equal(replies[n].error.code, -32602);
  assert.equal(JSON.parse(replies[4].result.content[0].text).matches, 2);
  assert.deepEqual(calls, ['drive']);
  assert.ok(!JSON.stringify(replies).includes(broker.id));
  const defaultConfig = await invoke(['mcp-config', ...args]);
  const readOnly = await mcp(defaultConfig, []);
  assert.deepEqual(readOnly[1].result.tools.map(o => o.name), ['disappear_drive', 'disappear_calendar']);
});

test('The draft MCP tool needs explicit delegation and cannot repeat a batch', async t => {
  const policy = accessPolicy({ allow: 'drafts', draftFor: 'whitepages' });
  let calls = 0;
  const session = createSession(policy, stub(async () => { calls++; return { status: 'created', confirmed: 1 }; }), quiet);
  const broker = await serveSession(session, quiet);
  t.after(broker.stop);
  const args = ['mcp-config', '--session', broker.id];
  await invoke(args, 1);
  const config = await invoke([...args, '--only', 'drafts']);
  const call = { method: 'tools/call', params: { name: 'disappear_drafts', arguments: {} } };
  const replies = await mcp(config, [{ id: 3, ...call }, { id: 4, ...call }, { id: 5, method: 'tools/list' }]);
  assert.equal(replies[1].result.tools[0].annotations.readOnlyHint, false);
  assert.equal(replies[2].result.isError, false);
  assert.equal(replies[3].result.isError, true);
  assert.deepEqual(replies[4].result.tools, []);
  assert.equal(calls, 1);
});
