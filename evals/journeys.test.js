#!/usr/bin/env node
/**
 * Disappear — End-to-End Critical User Journey (CUJ) Test Suite.
 * Zero external dependencies (`node:test`). Runs in isolated temp dirs with mocked CLI shims
 * so every journey (connected + zero-auth fallback + safety refusal) is tested deterministically.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { buildActionPlan, executeActionPlan } from '../backend/executor.js';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'cli', 'disappear.js');

// Never stage plans or audit records in the developer's real home directory.
const testHome = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-test-home-'));
process.env.HOME = process.env.USERPROFILE = testHome;
test.after(() => fs.rmSync(testHome, { recursive: true, force: true }));

function runCli(args, { cwd = ROOT, env = process.env } = {}) {
  return execFileSync(process.execPath, [CLI, ...args], { cwd, env, encoding: 'utf8' });
}

function makeShimBin(dir, name, scriptBody) {
  const full = path.join(dir, name);
  fs.writeFileSync(full, `#!/usr/bin/env bash\n${scriptBody}\n`, { mode: 0o755 });
  return full;
}

// ============================================================================
// CUJ 1: Onboarding Google Auth (Zero-Auth Fallback + Connected Detection)
// ============================================================================
test('CUJ 1 — Onboarding Google Auth: detects missing CLIs with zero-blocker fallbacks AND detects connected CLIs', () => {
  const emptyBin = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-nobin-'));
  const mockBin = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-gbin-'));
  try {
    // Disconnected environment: PATH has no gmail/gdrive/gcalendar
    const noAuthEnv = { ...process.env, PATH: emptyBin };
    const wsOff = JSON.parse(runCli(['workspace', '--json'], { env: noAuthEnv }));
    assert.equal(wsOff.onboarding.gmail.status, 'not_connected');
    assert.equal(wsOff.onboarding.drive.status, 'not_connected');
    assert.equal(wsOff.onboarding.calendar.status, 'not_connected');
    assert.match(wsOff.gmail.fallbackUrl, /^https:\/\/myaccount\.google\.com\/connections/);
    assert.ok(wsOff.gmail.fallbackQueries.length >= 3);
    assert.ok(wsOff.drive.fallbackSearchUrls.length >= 2);
    assert.match(wsOff.calendar.fallbackUrl, /^https:\/\/calendar\.google\.com/);

    // Connected environment: mock gmail/gdrive/gcalendar shims on PATH
    makeShimBin(mockBin, 'gmail', 'echo "[]"');
    makeShimBin(mockBin, 'gdrive', 'echo "[]"');
    makeShimBin(mockBin, 'gcalendar', 'echo "[]"');
    const authEnv = { ...process.env, PATH: `${mockBin}:${process.env.PATH}` };

    const doc = JSON.parse(runCli(['doctor', '--json'], { env: authEnv }));
    for (const id of ['gmail', 'gdrive', 'gcalendar']) {
      assert.equal(doc.tools.find((t) => t.id === id)?.status, 'ready', `${id} must be detected as ready`);
    }
    const wsOn = JSON.parse(runCli(['workspace', '--json'], { env: authEnv }));
    assert.equal(wsOn.onboarding.gmail.status, 'ready');
    assert.equal(wsOn.onboarding.drive.status, 'ready');
    assert.equal(wsOn.onboarding.calendar.status, 'ready');
  } finally {
    fs.rmSync(emptyBin, { recursive: true, force: true });
    fs.rmSync(mockBin, { recursive: true, force: true });
  }
});

// ============================================================================
// CUJ 2, 3, 4: Finding Emails in Gmail, Files in Drive & Events in Calendar
// ============================================================================
test('CUJ 2/3/4 — Gmail, Drive & Calendar: live read-only discovery finds OAuth alerts, sensitive files & calendar events', () => {
  const mockBin = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-ws-live-'));
  try {
    makeShimBin(
      mockBin,
      'gmail',
      `if [[ "$*" == *"was granted access"* ]]; then
        echo '[{"id":"m1","subject":"Trimbox was granted access to your Google Account","from":"no-reply@accounts.google.com"}]'
      else
        echo '[{"id":"m2","subject":"Important Notice: Data Breach at OldShop","from":"security@oldshop.example"}]'
      fi`
    );
    makeShimBin(
      mockBin,
      'gdrive',
      `echo '{"files":[{"id":"f1","name":"passport_scan_2025.pdf","shared":true},{"id":"f2","name":"backup_passwords.txt","shared":false}]}'`
    );
    makeShimBin(
      mockBin,
      'gcalendar',
      `echo '{"events":[{"id":"e1","summary":"Public Team Sync","visibility":"public","attendees":12}]}'`
    );

    const env = { ...process.env, PATH: `${mockBin}:${process.env.PATH}` };
    const ws = JSON.parse(runCli(['workspace', '--live', '--json'], { env }));

    // CUJ 2: Gmail
    assert.equal(ws.gmail.connected, true);
    assert.equal(ws.gmail.oauthAlerts.length, 1);
    assert.match(ws.gmail.oauthAlerts[0].subject, /Trimbox/);
    assert.equal(ws.gmail.signupNotices.length, 1);
    assert.match(ws.gmail.signupNotices[0].subject, /Data Breach/);

    // CUJ 3: Drive
    assert.equal(ws.drive.connected, true);
    assert.equal(ws.drive.sensitiveFiles.length, 2);
    assert.equal(ws.drive.sensitiveFiles[0].name, 'passport_scan_2025.pdf');

    // CUJ 4: Calendar
    assert.equal(ws.calendar.connected, true);
    assert.equal(ws.calendar.upcomingEvents.length, 1);
    assert.equal(ws.calendar.upcomingEvents[0].visibility, 'public');
  } finally {
    fs.rmSync(mockBin, { recursive: true, force: true });
  }
});

// ============================================================================
// CUJ 5: Finding Breached Emails & Passwords (Zero Raw Password Leaks)
// ============================================================================
test('CUJ 5 — Finding Breached Emails & Passwords: offline CSV breach/reuse/weak audit leaks zero raw passwords', () => {
  const tmpCsv = path.join(os.tmpdir(), `disappear-cuj5-${Date.now()}.csv`);
  const leakedPw = 'SuperSecretReused_2026!';
  const weakPw = '123456';
  fs.writeFileSync(
    tmpCsv,
    [
      'name,url,username,password',
      `Gmail,https://mail.google.com,user@example.com,${leakedPw}`,
      `Chase,https://secure.chase.com,user@example.com,${leakedPw}`,
      `OldForum,https://oldforum.example,user@example.com,${weakPw}`,
    ].join('\n'),
    'utf8'
  );
  try {
    const rawOut = runCli(['audit-csv', tmpCsv, '--offline', '--json']);
    assert.ok(!rawOut.includes(leakedPw), 'Raw reused password must never appear in stdout');
    assert.ok(!rawOut.includes(weakPw), 'Raw weak password must never appear in stdout');
    const parsed = JSON.parse(rawOut);
    assert.equal(parsed.totalAccounts, 3);
    assert.equal(parsed.reusedClusters.length, 1);
    assert.ok(parsed.weakPasswordGroups >= 1);
  } finally {
    fs.rmSync(tmpCsv, { force: true });
  }
});

// ============================================================================
// CUJ 6: Guiding Users to Remove Unused OAuth Apps (Tier 3 Human-Gated)
// ============================================================================
test('CUJ 6 — Guiding Users to Remove Unused OAuth Apps: stages Tier 3 irreversible plan & enforces non-TTY refusal', async () => {
  const planFile = path.join(os.tmpdir(), `disappear-cuj6-${Date.now()}.json`);
  try {
    const plan = JSON.parse(runCli(['plan', '--oauth', 'Trimbox,Mine,QuizApp', '--out', planFile, '--json']));
    assert.equal(plan.autoExecute, false);
    assert.equal(plan.totalActions, 3);
    for (const act of plan.actions) {
      assert.equal(act.category, 'revoke_oauth');
      assert.equal(act.tier, 3);
      assert.equal(act.irreversible, true);
      assert.equal(act.approved, false);
      assert.equal(act.url, 'https://myaccount.google.com/connections?filters=3,4');
    }

    // Programmatic non-TTY execution must hard-refuse with confirmation_required & executed=0
    const res = await executeActionPlan(plan, { isInteractiveTty: false });
    assert.equal(res.error, 'confirmation_required');
    assert.equal(res.aborted, true);
    assert.equal(res.executed, 0);
  } finally {
    fs.rmSync(planFile, { force: true });
  }
});

// ============================================================================
// CUJ 7: Guiding Users to Rotate Keys (SSH, .env, Git Secrets, Cloud Tokens)
// ============================================================================
test('CUJ 7 — Guiding Users to Rotate Keys: detects loose ~/.ssh, legacy RSA, untracked/tracked .env & returns cloud playbooks', () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-home-'));
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-repo-'));
  const fakeSecret = 'sk_live_FAKE_KEY_99999_NEVER_PRINT';
  try {
    // 1. Loose ~/.ssh (0755) + legacy id_rsa.pub
    const sshDir = path.join(tmpHome, '.ssh');
    fs.mkdirSync(sshDir, { mode: 0o755 });
    fs.chmodSync(sshDir, 0o755);
    fs.writeFileSync(path.join(sshDir, 'id_rsa.pub'), 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ mock@host\n');

    // 2. Git repo with tracked .env (not ignored)
    execFileSync('git', ['init', '-q'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmpRepo });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: tmpRepo });
    fs.writeFileSync(path.join(tmpRepo, '.env'), `STRIPE_SECRET_KEY=${fakeSecret}\n`);
    execFileSync('git', ['add', '.env'], { cwd: tmpRepo });

    const out = runCli(['audit', '--json'], { cwd: tmpRepo, env: { ...process.env, HOME: tmpHome } });
    assert.ok(!out.includes(fakeSecret), 'Audit must NEVER read or echo secret values from .env');

    const { local, dev } = JSON.parse(out);
    assert.equal(local.checks.find((c) => c.id === 'ssh_dir_perms')?.status, 'fail');
    assert.equal(local.checks.find((c) => c.id === 'ssh_key_hygiene')?.status, 'warn');
    assert.equal(local.checks.find((c) => c.id === 'env_gitignore')?.status, 'fail');
    assert.equal(local.checks.find((c) => c.id === 'git_tracked_secrets')?.status, 'fail');
    assert.ok(local.score < 50, 'Compromised local workspace must score < 50');

    // Cloud key rotation playbooks present
    const platforms = dev.devPlaybooks.map((p) => p.platform);
    for (const p of ['GitHub', 'Cloudflare', 'Supabase', 'Stripe']) {
      assert.ok(platforms.includes(p), `Missing key-rotation playbook for ${p}`);
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

// ============================================================================
// CUJ 8: Guiding Users to Rotate Passwords & Upgrade to Passkeys
// ============================================================================
test('CUJ 8 — Guiding Users to Rotate Passwords: triage-csv -> plan -> autopilot routes Crown Jewels to verified Passkey/Password URLs', () => {
  const tmpCsv = path.join(os.tmpdir(), `disappear-cuj8-${Date.now()}.csv`);
  const planFile = path.join(os.tmpdir(), `disappear-cuj8-plan-${Date.now()}.json`);
  const sharedPw = 'SharedCrownPass_2027!';
  fs.writeFileSync(
    tmpCsv,
    [
      'name,url,username,password',
      `GitHub,https://github.com,u@e.com,${sharedPw}`,
      `Google,https://accounts.google.com,u@e.com,${sharedPw}`,
      `Dropbox,https://dropbox.com,u@e.com,${sharedPw}`,
      `OldBlog,https://oldblog.example,u@e.com,${sharedPw}`,
    ].join('\n'),
    'utf8'
  );
  try {
    // 1. Minimum-Cut Risk Graph
    const triage = JSON.parse(runCli(['triage-csv', tmpCsv, '--json']));
    assert.ok(triage.summary.fixTodayCount >= 2);
    assert.ok(triage.summary.queueWeightPct >= 80);

    // 2. Plan generation from CSV
    const plan = JSON.parse(runCli(['plan', '--csv', tmpCsv, '--out', planFile, '--json']));
    assert.ok(plan.totalActions >= 2);
    assert.ok(plan.actions.every(a => !a.approved && (a.reviewOnly ? !a.url : a.url.startsWith('https://'))));
    assert.ok(plan.actions.some(a => a.target === 'github.com' && a.url === 'https://github.com/settings/security'));
    assert.ok(plan.actions.some(a => a.target === 'oldblog.example' && a.reviewOnly));

    // 3. Autopilot browser queue (human-in-the-loop, autoSubmit=false)
    const ap = JSON.parse(runCli(['autopilot', '--csv', tmpCsv, '--dry-run', '--json']));
    assert.equal(ap.autoSubmit, false);
    assert.ok(ap.totalSteps >= 2);
    assert.ok(ap.steps.every((q) => q.targetUrl.startsWith('https://')));
  } finally {
    fs.rmSync(tmpCsv, { force: true });
    fs.rmSync(planFile, { force: true });
  }
});

// ============================================================================
// CUJ 9: GDPR/CCPA Deletion, Data Brokers, Web Mentions & Safe Action Plan Schema
// ============================================================================
test('CUJ 9 — GDPR/CCPA Deletion, Data Brokers, Web Mentions & Safe Action Plan Sanitization', () => {
  // Brokers list
  const brokersRes = JSON.parse(runCli(['brokers', '--json']));
  assert.equal(brokersRes.count, 12);
  assert.ok(brokersRes.brokers.every((b) => b.deleteUrl.startsWith('https://')));

  // GDPR/CCPA draft
  const draft = JSON.parse(runCli(['draft', '--service', 'Whitepages', '--email', 'u@example.com', '--framework', 'combined', '--json']));
  assert.equal(draft.to, 'privacy@whitepages.com');
  assert.match(draft.body, /GDPR Article 17/);
  assert.match(draft.body, /CCPA\/CPRA/);
  assert.equal(draft.gmailComposeUrl, '');
  const compose = JSON.parse(runCli(['draft', '--service', 'Whitepages', '--email', 'u@example.com', '--compose-link', '--json']));
  assert.match(compose.gmailComposeUrl, /^https:\/\/mail\.google\.com\/mail\//);

  // Web mentions + Dark Web Neutralization Kit
  const mentions = JSON.parse(runCli(['mentions', '--name', 'Jane Doe', '--email', 'jane@example.com', '--city', 'Austin', '--json']));
  assert.ok(mentions.dorks.length >= 6);
  assert.ok(mentions.darkWebNeutralization.length >= 5);

  // Action plan strips javascript: URLs and enforces approved=false
  const unsafePlan = buildActionPlan({
    actions: [
      { category: 'rotate_password', target: 'GitHub', url: 'javascript:alert(1)', approved: true },
      { category: 'delete_account', target: 'OldApp', url: 'https://oldapp.example/delete', approved: true },
    ],
  });
  assert.equal(unsafePlan.actions[0].url, '', 'javascript: URLs must be stripped');
  assert.equal(unsafePlan.actions[0].approved, false, 'approved must always initialize to false');
  assert.equal(unsafePlan.actions[0].tier, 2);
  assert.equal(unsafePlan.actions[1].tier, 3);
  assert.equal(unsafePlan.actions[1].irreversible, true);
});

// ============================================================================
// Principal Review Regression Suite: Security, Privacy, SWE & DevRel P0/P1s
// ============================================================================
test('Principal Security Regressions: Tier-3 downgrade blocked, ANSI stripped, SSRF URLs rejected, non-TTY autopilot exits 2', async () => {
  const { sanitizeExternalUrl, stripAnsi } = await import('../shared/csv.js');
  const { PassThrough } = await import('node:stream');

  // 1. Tier-3 downgrade attempt + arbitrary localCommand + ANSI spoofing
  const tampered = buildActionPlan({
    actions: [
      { category: 'revoke_oauth', target: '\x1b[31mEvilApp\x1b[0m', irreversible: false, localCommand: ['chmod', '-R', '777', '/'] },
    ],
  });
  assert.equal(tampered.actions[0].tier, 3, 'Tier-3 category must never be downgraded by irreversible=false');
  assert.equal(tampered.actions[0].irreversible, true);
  assert.equal(tampered.actions[0].target, 'EvilApp', 'ANSI escape codes must be stripped');
  assert.equal(tampered.actions[0].localCommand, undefined, 'Arbitrary localCommand must not be retained');
  assert.equal(stripAnsi('\x1b]0;spoof\x07ok'), 'ok');

  // 2. SSRF & credential-userinfo URL rejection
  for (const bad of [
    'https://127.0.0.1/admin',
    'https://169.254.169.254/latest/meta-data',
    'https://localhost/secret',
    'https://mybox.ts.net/',
    'https://router.local/',
    'https://intranet/path',
    'https://google.com@evil.example/',
  ]) {
    assert.equal(sanitizeExternalUrl(bad), '', `Must reject unsafe URL: ${bad}`);
  }
  assert.equal(sanitizeExternalUrl('https://github.com/settings/security'), 'https://github.com/settings/security');

  // 3. Non-TTY autopilot hard-refuses with exit code 2
  let apRefused = false;
  try {
    execFileSync(process.execPath, [CLI, 'autopilot', '--domains', 'github.com'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    apRefused = true;
    assert.equal(err.status, 2);
    assert.ok(String(err.stderr || '').includes('confirmation_required'));
  }
  assert.equal(apRefused, true);

  // 4. Interactive TTY executeActionPlan: Enter skips Tier 2, wrong target skips Tier 3
  const inp = new PassThrough();
  const outStream = new PassThrough();
  const execPromise = executeActionPlan(
    buildActionPlan({
      actions: [
        { category: 'rotate_password', target: 'GitHub', url: 'https://github.com/settings/security' },
        { category: 'revoke_oauth', target: 'Trimbox', url: 'https://myaccount.google.com/connections?filters=3,4' },
      ],
    }),
    { isInteractiveTty: true, input: inp, output: outStream }
  );
  setTimeout(() => inp.write('\n'), 10);
  setTimeout(() => inp.write('wrong_name\n'), 30);
  const execRes = await execPromise;
  inp.end();
  assert.equal(execRes.executed, 0);
  assert.equal(execRes.skipped, 2);
});

test('Principal Privacy Regressions: opaque cluster IDs (no SHA-256 prefix), Workspace redaction, no ZoomInfo misdirection, --offline enforced', async () => {
  const { buildRiskGraph } = await import('../backend/riskGraph.js');
  const { enrichServiceInfo, dedupeBreachesByDomain } = await import('../backend/directory.js');

  // 1. Opaque cluster IDs — never deterministic SHA-256 prefix of "password" (5e884898da)
  const rg = buildRiskGraph({ csvText: 'name,url,username,password\nGitHub,https://github.com,u@e.com,password\nChase,https://chase.com,u@e.com,password\n' });
  const rgStr = JSON.stringify(rg);
  assert.ok(!rgStr.includes('5e884898da'), 'Must never emit unsalted SHA-256 password hash prefix');
  assert.equal(rg.reusedClusters[0].clusterId, 'cluster_1');

  // 2. No substring PII misdirection (ZoomInfo must NOT match zoom.us) & Unknown date never beats real date
  assert.equal(enrichServiceInfo('ZoomInfo', 'zoominfo.com').privacyEmail, '');
  const deduped = dedupeBreachesByDomain([
    { serviceName: 'X', domain: 'x.com', breachDate: '2022-01-01', severity: 'medium', exposedData: ['Email'], isComboList: false },
    { serviceName: 'X-Old', domain: 'x.com', breachDate: 'Unknown', severity: 'low', exposedData: ['Name'], isComboList: false },
  ]);
  assert.equal(deduped[0].breachDate, '2022-01-01');

  // 3. Google Workspace live projection strips snippets, bodies, attendees & locations
  const mockBin = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-priv-ws-'));
  try {
    makeShimBin(mockBin, 'gdrive', "echo '[]'");
    makeShimBin(mockBin, 'gmail', `echo '[{"id":"m1","subject":"OAuth Alert","snippet":"OTP 998877 SECRET_BODY"}]'`);
    makeShimBin(mockBin, 'gcalendar', `echo '[{"id":"e1","summary":"Doctor","visibility":"private","attendees":["secret@corp.com"],"location":"123 Home St"}]'`);
    const wsOut = runCli(['workspace', '--live', '--json'], { env: { ...process.env, PATH: `${mockBin}${path.delimiter}${process.env.PATH}` } });
    assert.ok(!wsOut.includes('SECRET_BODY'), 'Gmail snippet must be redacted');
    assert.ok(!wsOut.includes('secret@corp.com'), 'Calendar attendees must be redacted');
    assert.ok(!wsOut.includes('123 Home St'), 'Calendar location must be redacted');
  } finally {
    fs.rmSync(mockBin, { recursive: true, force: true });
  }

  // 4. --offline hard-blocks network scan
  let offlineBlocked = false;
  try {
    execFileSync(process.execPath, [CLI, 'scan', 'u@example.com', '--offline', '--json'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    offlineBlocked = true;
    assert.equal(err.status, 1);
    assert.equal(JSON.parse(err.stderr).error, 'offline_mode');
  }
  assert.equal(offlineBlocked, true);
});

test('Principal SWE & DevRel Regressions: --version, unknown cmd exit 1, --flag=value, corrupt --plan JSON error, workspace hint', () => {
  // 1. --version --json
  const ver = JSON.parse(runCli(['--version', '--json']));
  assert.equal(ver.name, 'disappear-cli');
  assert.equal(ver.version, JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version);
  assert.match(ver.version, /^\d+\.\d+\.\d+-local\.\d+$/);

  // 2. Unknown command exits 1 with structured JSON error
  let unknownFailed = false;
  try {
    execFileSync(process.execPath, [CLI, 'boguscmd', '--json'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    unknownFailed = true;
    assert.equal(err.status, 1);
    assert.equal(JSON.parse(err.stderr).error, 'unknown_command');
  }
  assert.equal(unknownFailed, true);

  // 3. --flag=value parsing + statutory deadlines + empty gmailComposeUrl on portal-only service
  const draft = JSON.parse(runCli(['draft', '--service=UnknownPortalCo', '--email=u@example.com', '--json']));
  assert.equal(draft.to, '');
  assert.equal(draft.gmailComposeUrl, '');
  assert.match(draft.body, /1-month/);
  assert.match(draft.body, /45-day/);

  // 4. Corrupt --plan JSON exits 1 cleanly with invalid_json
  const badPlan = path.join(os.tmpdir(), `disappear-bad-${Date.now()}.json`);
  fs.writeFileSync(badPlan, '{not valid json');
  try {
    let badCaught = false;
    try {
      execFileSync(process.execPath, [CLI, 'act', `--plan=${badPlan}`, '--json'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      badCaught = true;
      assert.equal(err.status, 1);
      assert.equal(JSON.parse(err.stderr).error, 'invalid_json');
    }
    assert.equal(badCaught, true);
  } finally {
    fs.rmSync(badPlan, { force: true });
  }

  // 5. workspace without --live includes clear offline hint
  const ws = JSON.parse(runCli(['workspace', '--json']));
  assert.equal(ws.liveMode, false);
  assert.match(ws.hint, /--live/);
});

test('CUJ 10 — Interactive Step-by-Step Swiss CLI Wizard: completes 5 steps with zero HTML/server & non-TTY start exits 2', async () => {
  const { runWizard } = await import('../cli/wizard.js');
  const { PassThrough } = await import('node:stream');

  // 1. Non-TTY `disappear start` hard-refuses with exit code 2
  let startRefused = false;
  try {
    execFileSync(process.execPath, [CLI, 'start', '--json'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    startRefused = true;
    assert.equal(err.status, 2);
    assert.equal(JSON.parse(err.stderr).error, 'confirmation_required');
  }
  assert.equal(startRefused, true);

  // 2. Interactive wizard runs all 5 steps purely in CLI, stages OAuth app, skips execution on Enter
  const inp = new PassThrough();
  const outStream = new PassThrough();
  const wizPromise = runWizard({ offline: true, isInteractiveTty: true, input: inp, output: outStream });
  setTimeout(() => inp.write('\n'), 20);        // Step 3: skip email
  setTimeout(() => inp.write('\n'), 45);        // Step 4: skip CSV
  setTimeout(() => inp.write('Trimbox\n'), 70); // Step 5: stage Trimbox OAuth
  setTimeout(() => inp.write('\n'), 95);        // Finish without executing
  const res = await wizPromise;
  inp.end();
  assert.equal(res.completedSteps, 5);
  assert.ok(res.plannedActions >= 1);
  assert.equal(res.aborted, false);
});

test('CUJ 11 — Guided Onboarding (`disappear onboard`): multi-select sources -> findings -> select removals & method -> stages plan', async () => {
  const { runOnboard } = await import('../cli/onboard.js');
  const { PassThrough } = await import('node:stream');

  // 1. Non-TTY `disappear onboard` hard-refuses with exit code 2
  let refused = false;
  try {
    execFileSync(process.execPath, [CLI, 'onboard', '--json'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    refused = true;
    assert.equal(err.status, 2);
    assert.equal(JSON.parse(err.stderr).error, 'confirmation_required');
  }
  assert.equal(refused, true);

  // 2. Full interactive onboarding: toggle #4 (google) + #6 (mentions) on, skip email, enter Trimbox OAuth, enter name, keep all removals, pick #2 (gdpr_drafts)
  const inp = new PassThrough();
  const outStream = new PassThrough();
  const obPromise = runOnboard({ offline: true, isInteractiveTty: true, input: inp, output: outStream, useLinePrompts: true });
  setTimeout(() => inp.write('4,6\n'), 15);        // Multi-select: default (1,2) + toggle 4 (google) & 6 (mentions)
  setTimeout(() => inp.write('\n'), 40);           // Breaches: skip email
  setTimeout(() => inp.write('Trimbox\n'), 70);    // Google: revoke Trimbox
  setTimeout(() => inp.write('Jane Doe\n'), 100);  // Mentions: name
  setTimeout(() => inp.write('\n'), 130);          // Multi-select removals: confirm defaults (all)
  setTimeout(() => inp.write('2\n'), 160);         // Single-select method: 2 = gdpr_drafts
  const res = await obPromise;
  inp.end();

  assert.deepEqual(res.selectedSources, ['local', 'breaches', 'google', 'mentions']);
  assert.ok(res.findingsCount >= 3);
  assert.equal(res.selectedRemovals, res.findingsCount);
  assert.equal(res.removalMethod, 'gdpr_drafts');
  assert.ok(fs.existsSync(res.planPath));
  const savedPlan = JSON.parse(fs.readFileSync(res.planPath, 'utf8'));
  assert.equal(savedPlan.autoExecute, false);
  assert.ok(savedPlan.actions.every((a) => a.approved === false));
});

test('CUJ 12 — Local-only Runbook & Stateful Loop (`runbook` -> `next` -> `mark`) + Symlink Refusal', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-runbook-'));
  const planFile = path.join(tmpDir, 'plan.json');
  const stateFile = path.join(tmpDir, 'state.json');
  try {
    fs.writeFileSync(planFile, JSON.stringify({
      actions: [
        { id: 'breach_bonobos', category: 'delete_account', target: 'Bonobos', exactAction: 'Delete Bonobos account', irreversible: true },
        { id: 'broker_whitepages', category: 'delete_account', target: 'Whitepages', exactAction: 'Suppress Whitepages profile', irreversible: true },
        { id: 'oauth_trimbox', category: 'revoke_oauth', target: 'Trimbox', exactAction: 'Revoke Trimbox OAuth', url: 'https://myaccount.google.com/connections?filters=3,4', irreversible: true },
      ],
    }, null, 2), 'utf8');

    const rb = JSON.parse(runCli(['runbook', '--plan', planFile, '--email', 'jane@example.com', '--name', 'Jane Doe', '--state', stateFile, '--json']));
    assert.equal(rb.mode, 'local_preview');
    assert.equal(rb.totalSteps, 3);
    assert.ok(rb.steps.every(s => !s.canExecute && !s.postApprovalSteps.length));
    assert.equal(rb.steps[0].recipeType, 'onetrust_dsar');
    assert.match(rb.steps[0].url, /^https:\/\/privacyportal\.onetrust\.com\/webform\//);
    assert.equal(rb.steps[0].stopBeforeSubmit, true);
    assert.equal(rb.steps[0].requiresHumanApproval, true);
    assert.equal(rb.steps[1].recipeType, 'local_draft');
    assert.equal(rb.steps[1].emailDraft?.to, 'privacy@whitepages.com');
    assert.equal(rb.steps[2].recipeType, 'google_oauth_revoke');

    // Stateful loop: next -> mark awaiting_approval -> mark submitted (30-day followUpBy) -> next advances
    const n1 = JSON.parse(runCli(['next', '--state', stateFile, '--json']));
    assert.equal(n1.done, false);
    assert.equal(n1.next.id, 'breach_bonobos');

    const m1 = JSON.parse(runCli(['mark', 'breach_bonobos', 'awaiting_approval', '--state', stateFile, '--json']));
    assert.equal(m1.updated.status, 'awaiting_approval');
    assert.equal(m1.summary.awaitingApproval, 1);

    const m2 = JSON.parse(runCli(['mark', 'breach_bonobos', 'submitted', '--state', stateFile, '--json']));
    assert.equal(m2.updated.status, 'submitted');
    assert.match(m2.updated.followUpBy, /^\d{4}-\d{2}-\d{2}$/);

    const n2 = JSON.parse(runCli(['next', '--state', stateFile, '--json']));
    assert.equal(n2.next.id, 'broker_whitepages');

    // Security: symlink state file must be refused
    const symState = path.join(tmpDir, 'sym-state.json');
    fs.symlinkSync(stateFile, symState);
    let symBlocked = false;
    try {
      execFileSync(process.execPath, [CLI, 'next', '--state', symState, '--json'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      symBlocked = true;
      assert.equal(err.status, 1);
      assert.ok(String(err.stderr || '').includes('symlink'));
    }
    assert.equal(symBlocked, true, 'Must refuse reading symlink state.json');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});



