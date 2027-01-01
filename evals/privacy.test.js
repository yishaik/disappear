import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildActionPlan } from '../backend/executor.js';
import { compileRunbook, syncRunbookToState, getNextAction, markActionStatus, loadState } from '../backend/runbook.js';
import { buildAutopilotPlan } from '../cli/autopilot.js';
import { enrichServiceInfo } from '../backend/directory.js';
import { logDecision, readPrivate, writePrivate } from '../shared/privateFiles.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const read = name => fs.readFileSync(path.join(root, name), 'utf8');
function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = name => path.join(dir, name);
  // All tests, even --live cases, use local fixtures and a fake fetch.
  fs.writeFileSync(file('mock.mjs'), [
    "import { appendFileSync } from 'node:fs';",
    'globalThis.fetch = async (url, options) => {',
    "  appendFileSync('requests', JSON.stringify({ url, padding: options?.headers?.['Add-Padding'] }) + '\\n');",
    "  if (process.env.MOCK === 'busy') return new Response('', {status:429});",
    "  if (process.env.MOCK === 'invalid') return new Response('invalid');",
    "  if (url.includes('xposedornot')) return Response.json({ExposedBreaches:{breaches_details:[]}});",
    "  return new Response('0'.repeat(35) + ':0');",
    '};',
  ].join('\n'));
  const run = (args, expected = 0, env = {}) => {
    const proc = spawnSync(process.execPath, ['--import', './mock.mjs', path.join(root, 'cli/disappear.js'), ...args, '--json'], {
      cwd: dir, env: { HOME: dir, USERPROFILE: dir, PATH: dir, ...env }, encoding: 'utf8', timeout: 10000,
    });
    assert.equal(proc.status, expected, proc.stderr || proc.error?.message);
    return JSON.parse(expected ? proc.stderr : proc.stdout);
  };
  const requests = () => fs.existsSync(file('requests')) ? fs.readFileSync(file('requests'), 'utf8').trim().split('\n').map(JSON.parse) : [];
  return { file, run, requests, dir };
}

test('Login export columns, titles and URL queries stay out of summaries and plans', t => {
  const { file, run, requests } = fixture(t);
  for (const [head, row] of [
    ['url,username,password', 'https://one.example/?id=PRIVATE,PRIVATE@example.org,SECRET'],
    ['login_uri,login_username,login_password', 'https://two.example/PRIVATE,PRIVATE,SECRET'],
    ['name,url,username,password,notes', 'PRIVATE,https://three.example,PRIVATE,SECRET,PRIVATE'],
  ]) {
    fs.writeFileSync(file('input.csv'), head + '\n' + row);
    const result = run(['triage-csv', 'input.csv']);
    assert.equal(result.summary.weakAccounts, 1);
    assert.equal(result.summary.queuedAccounts, 1);
    assert.equal(result.minimumCutQueue[0].action, 'manual_review');
    assert.equal(result.minimumCutQueue[0].cumulativeWeightPct, 100);
    assert.doesNotMatch(JSON.stringify([result, run(['audit-csv', 'input.csv']), run(['plan', '--csv', 'input.csv'])]), /PRIVATE|SECRET|takeover risk/i);
  }
  assert.deepEqual(requests(), []);
});

test('Ambiguous and malformed exports fail closed and cannot replace the input', t => {
  const { file, run } = fixture(t);
  for (const csv of ['url,password,password\none.test,pw,pw', 'url,password\none.test,user,pw', 'url,password\none.test,"bad']) {
    fs.writeFileSync(file('input.csv'), csv);
    run(['audit-csv', 'input.csv'], 1);
    run(['triage-csv', 'input.csv'], 1);
  }
  const csv = 'url,password\none.test,synthetic';
  fs.writeFileSync(file('input.csv'), csv);
  run(['plan', '--csv', 'input.csv', '--out', 'input.csv'], 1);
  assert.equal(fs.readFileSync(file('input.csv'), 'utf8'), csv);
});

test('Full email lookup is opt-in and offline takes precedence', t => {
  const { run, requests } = fixture(t);
  const scan = ['scan', 'user@example.org'];
  assert.equal(run(scan, 1).error, 'consent_required');
  assert.equal(run([...scan, '--live', '--offline'], 1).error, 'offline_mode');
  assert.deepEqual(requests(), []);
  assert.equal(run([...scan, '--live']).degraded, false);
  assert.deepEqual(requests(), [{ url: 'https://api.xposedornot.com/v1/breach-analytics?email=user%40example.org' }]);
});

test('Range lookups use padding, cap attempts and distinguish skipped and failed checks', t => {
  const { run, requests, file } = fixture(t);
  fs.writeFileSync(file('input.csv'), 'url,password\n' + Array.from({ length: 43 }, (_, i) => 'one.example,synthetic-' + i).join('\n'));
  const args = ['audit-csv', 'input.csv'];
  assert.equal(run(args).skippedUnique, 43);
  assert.equal(run([...args, '--offline', '--live']).attemptedUnique, 0);
  assert.deepEqual(requests(), []);
  const live = run([...args, '--live']);
  assert.deepEqual([live.checkedUnique, live.attemptedUnique, live.failedChecks, live.skippedUnique], [40, 40, 0, 3]);
  assert.equal(requests().length, 40);
  assert.ok(requests().every(r => /^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/.test(r.url) && r.padding === 'true'));
  assert.deepEqual(live.compromisedClusters, []);
  for (const MOCK of ['busy', 'invalid']) {
    const failed = run([...args, '--live'], 0, { MOCK });
    assert.deepEqual([failed.checkedUnique, failed.failedChecks, failed.skippedUnique], [0, 40, 3]);
  }
});

test('Monitoring stays monitoring and unexpected URLs or instructions cannot change the preview', t => {
  const { run } = fixture(t);
  const plan = run(['plan']);
  const step = compileRunbook(plan).steps[0];
  assert.equal(step.recipeType, 'google_monitoring');
  assert.doesNotMatch(JSON.stringify(step), /delete|erasure|submit a form/i);
  assert.equal(step.canExecute, false);
  assert.deepEqual(step.postApprovalSteps, []);
  const other = buildActionPlan({ actions: [
    { category: 'delete_account', target: 'Unknown', url: 'https://unknown.example/' },
    { category: 'rotate_password', target: 'GitHub', url: 'https://other.example/', approved: true, exactAction: 'UNTRUSTED' },
  ] });
  assert.ok(other.actions.every(a => a.reviewOnly && !a.url && !a.approved));
  assert.doesNotMatch(JSON.stringify(compileRunbook(other)), /UNTRUSTED|other\.example/);
  assert.throws(() => buildActionPlan({ actions: [{ id: 'a' }, { id: 'a' }] }), /unique/);
  assert.equal(buildAutopilotPlan({ domains: ['unknown.example'] }).totalSteps, 0);
  assert.equal(buildAutopilotPlan({ queue: [{ action: 'rotate_password', domain: 'github.com', targetUrl: 'https://other.example/' }] }).totalSteps, 0);
});

test('Offline mode disallows handoffs and a self-reported status cannot authorize act', t => {
  const { run } = fixture(t);
  run(['plan', '--oauth', 'Sample', '--out', 'plan.json']);
  const rb = run(['runbook', '--plan', 'plan.json']);
  const marked = run(['mark', rb.steps[0].id, 'submitted']);
  assert.equal(marked.selfReported, true);
  for (const args of [['act', '--plan', 'plan.json'], ['autopilot', '--domains', 'github.com']]) {
    assert.equal(run(args, 2).error, 'confirmation_required');
    assert.equal(run([...args, '--offline'], 1).error, 'offline_mode');
    assert.equal(run([...args, '--offline', '--dry-run']).executed, 0);
  }
});

test('Tracking is scoped to a plan and identity, with no stored contact, target or draft', t => {
  const state = fixture(t).file('state.json');
  const plan = { actions: [
    { id: 'alpha', category: 'delete_account', target: 'Whitepages' },
    { id: 'beta', category: 'revoke_oauth', target: 'SampleApp' },
  ] };
  const original = compileRunbook(plan, { email: 'user@example.org', fullName: 'Test Name' });
  syncRunbookToState(original, state);
  markActionStatus(state, 'alpha', 'awaiting_approval');
  assert.equal(getNextAction(state).next.id, 'beta');
  assert.equal(syncRunbookToState(original, state).summary.awaitingApproval, 1);
  assert.doesNotMatch(readPrivate(state), /whitepages|sampleapp|@|Test Name|https:|user%40/i);
  const changed = compileRunbook(plan, { email: 'other@example.org' });
  assert.equal(syncRunbookToState(changed, state).summary.pending, 2);
  markActionStatus(state, 'alpha', 'submitted');
  const revised = compileRunbook({ actions: [plan.actions[0]] }, { email: 'other@example.org' });
  assert.equal(syncRunbookToState(revised, state).summary.pending, 1);
  assert.throws(() => markActionStatus(state, 'beta', 'submitted'), /active plan/);
  markActionStatus(state, 'alpha', 'blocked_auth');
  assert.equal(getNextAction(state).done, false);
  assert.equal(getNextAction(state).next, null);
});

test('Old queues require a fresh start and expired metadata is purged on read', t => {
  const state = fixture(t).file('state.json');
  writePrivate(state, { items: [] });
  assert.throws(() => loadState(state), /Legacy/);
  writePrivate(state, { schemaVersion: '2.0.0', expiresAt: 1, items: [{ id: 'obsolete' }] });
  assert.equal(getNextAction(state).expired, true);
  assert.doesNotMatch(readPrivate(state), /obsolete/);
  assert.equal(getNextAction(state).done, false);
});

test('Private writes replace loose modes and refuse links and shared outputs', { skip: !process.getuid }, t => {
  const { file } = fixture(t);
  const destination = file('plan.json');
  fs.writeFileSync(destination, 'old');
  fs.chmodSync(destination, 0o644);
  writePrivate(destination, { ok: true });
  assert.equal(fs.statSync(destination).mode & 0o777, 0o600);
  const audit = file('audit.log');
  logDecision(audit, { decision: 'skipped' });
  assert.equal(fs.statSync(audit).mode & 0o777, 0o600);
  fs.symlinkSync(destination, file('link'));
  fs.symlinkSync(file('missing'), file('dangling'));
  for (const name of ['link', 'dangling']) {
    assert.throws(() => writePrivate(file(name), {}), /symlink/);
    assert.throws(() => logDecision(file(name), {}), /symlink/);
  }
  fs.linkSync(destination, file('hardlink'));
  assert.throws(() => writePrivate(destination, {}), /unshared/);
  assert.deepEqual(JSON.parse(fs.readFileSync(destination, 'utf8')), { ok: true });
});

test('Workspace distinguishes failed, missing and unqueried helpers from valid empty responses', { skip: !process.getuid }, t => {
  const { file, run } = fixture(t);
  fs.writeFileSync(file('gmail'), '#!/bin/sh\nexit 1\n', { mode: 0o700 });
  fs.writeFileSync(file('gcalendar'), '#!/bin/sh\necho "{}"\n', { mode: 0o700 });
  const local = run(['workspace']);
  assert.equal(local.gmail.status, 'not_queried');
  assert.equal(local.gmail.connected, false);
  const failures = run(['workspace', '--live']);
  assert.equal(failures.gmail.status, 'failed');
  assert.equal(failures.gmail.oauthAlerts, null);
  assert.equal(failures.calendar.status, 'failed');
  assert.equal(failures.drive.status, 'missing');
  fs.writeFileSync(file('gmail'), '#!/bin/sh\necho "[]"\n');
  const files = [{ shared: true }, { shared: false }, ...['user', 'domain', 'anyone'].map(type => ({ shared: true, permissions: [{ type }] }))];
  fs.writeFileSync(file('gdrive'), "#!/bin/sh\necho '" + JSON.stringify({ files }) + "'\n", { mode: 0o700 });
  const ok = run(['workspace', '--live']);
  assert.equal(ok.gmail.connected, true);
  assert.deepEqual(ok.gmail.oauthAlerts, []);
  assert.deepEqual(ok.drive.sensitiveFiles.map(f => f.audience), ['unknown', 'private', 'restricted', 'domain', 'anyone']);
  assert.deepEqual(ok.drive.sensitiveFiles.map(f => f.isPublic), [null, false, false, false, true]);
});

test('Contact suggestions require independent verification and drafts stay local by default', t => {
  const { run } = fixture(t);
  assert.equal(enrichServiceInfo('Whitepages', 'whitepages.example').privacyEmail, '');
  const draft = ['draft', '--service', 'Whitepages', '--email', 'person@example.org'];
  assert.equal(run(draft).requiresRecipientVerification, true);
  assert.equal(run(draft).gmailComposeUrl, '');
  assert.equal(run([...draft, '--compose-link', '--offline']).gmailComposeUrl, '');
  const mention = run(['mentions', '--urls', 'https://www.whitepages.com/profile']).mentions[0];
  assert.equal(mention.requiresRecipientVerification, true);
  assert.equal(mention.draftLetter.to, '');
});

test('Fork has no release jobs, active third-party resources or inline site scripts', () => {
  assert.equal(JSON.parse(read('package.json')).private, true);
  assert.deepEqual(fs.readdirSync(path.join(root, '.github/workflows')), ['ci.yml']);
  assert.match(read('.github/workflows/ci.yml'), /contents: read/);
  assert.match(read('site/_headers'), /Content-Security-Policy: .*connect-src 'none'/);
  assert.doesNotMatch(read('site/index.html'), /<(script|link|img)\b[^>]*(src|href)="https?:|<script(?![^>]* src=)|\sonclick=/i);
  assert.doesNotMatch(read('site/style.css'), /@import|https?:/i);
  for (const name of ['SKILL.md', 'PROMPT.md', 'PROMPTS_BY_ROLE.md', 'llms.txt']) {
    assert.doesNotMatch(read(name), /npx |curl |\bautoSubmit=true\b/);
  }
  assert.equal(read('SKILL.md'), read('site/SKILL.md'));
});

test('Summary-only output omits account domains and fails closed on unsupported commands', t => {
  const { run, file } = fixture(t);
  fs.writeFileSync(file('input.csv'), 'url,password\nhidden.example,demo\ntwo.example,demo');
  for (const name of ['audit-csv', 'triage-csv']) {
    const result = run([name, 'input.csv', '--summary-only']);
    assert.equal(result.totalAccounts, 2);
    assert.doesNotMatch(JSON.stringify(result), /hidden|example|demo/);
  }
  assert.equal(run(['plan', '--summary-only'], 1).error, 'invalid_usage');
  assert.deepEqual(run(['workspace', '--summary-only']).drive, { status: 'missing', counts: { sensitiveFiles: null } });
});
