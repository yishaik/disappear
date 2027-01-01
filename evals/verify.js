import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';

import { DATA_BROKERS, SERVICE_DIRECTORY, enrichServiceInfo, classifySeverity, dedupeBreachesByDomain } from '../backend/directory.js';
import { loadPlaybooks, findPlaybook } from '../backend/playbooks.js';
import { buildRiskGraph } from '../backend/riskGraph.js';
import { buildMentionDorks, classifyMentionUrl, DARK_WEB_NEUTRALIZATION_KIT } from '../backend/mentionsRadar.js';
import { parseRfc4180Csv, extractRegistrableDomain, sanitizeExternalUrl } from '../shared/csv.js';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'cli', 'disappear.js');

// Never stage plans or audit records in the developer's real home directory.
const testHome = fs.mkdtempSync(path.join(os.tmpdir(), 'disappear-test-home-'));
process.env.HOME = process.env.USERPROFILE = testHome;
test.after(() => fs.rmSync(testHome, { recursive: true, force: true }));

function runCli(args) {
  return execFileSync(process.execPath, [CLI, ...args], { cwd: ROOT, encoding: 'utf8' });
}

test('Zero-Dependency Invariant: package.json has zero external dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
});

test('Latency Budget: disappear doctor --json & help complete in < 250ms cold start', () => {
  const t0 = performance.now();
  const doc = JSON.parse(runCli(['doctor', '--json']));
  const doctorMs = performance.now() - t0;
  assert.ok(Array.isArray(doc.tools) && doc.tools.length >= 6);
  assert.ok(doctorMs < 250, `disappear doctor --json took ${doctorMs.toFixed(0)}ms (budget < 250ms)`);

  const t1 = performance.now();
  const helpOut = runCli(['help']);
  const helpMs = performance.now() - t1;
  assert.ok(helpOut.includes('DISAPPEAR'));
  assert.ok(helpMs < 250, `disappear help took ${helpMs.toFixed(0)}ms (budget < 250ms)`);

  const manifest = JSON.parse(runCli(['help', '--json']));
  assert.equal(manifest.name, 'disappear');
  assert.ok(Array.isArray(manifest.commands) && manifest.commands.length >= 10);
  assert.equal(manifest.commands.find((c) => c.command === 'act')?.tier, 'human_gated');
});

test('Zero-Bounce Directory: never fabricates privacy@<unknown>, separates combo-lists & dedupes domains', () => {
  for (const dump of ['Cit0day', 'ExploitIN', 'Collection-1', '1.4BillionRecords', 'Naz.API']) {
    const info = enrichServiceInfo(dump, '');
    assert.equal(info.isComboList, true);
    assert.equal(info.privacyEmail, '');
  }
  const unknown = enrichServiceInfo('UnknownStartup', 'unknownstartup.example');
  assert.equal(unknown.privacyEmail, '', 'Must never guess privacy@<domain>');
  assert.equal(unknown.removalChannel, 'portal_only');

  assert.equal(enrichServiceInfo('LuminPDF', 'luminpdf.com').privacyEmail, 'support@luminpdf.com');
  assert.equal(enrichServiceInfo('Promo', 'promo.com').privacyEmail, 'support@promo.com');
  const bonobos = enrichServiceInfo('Bonobos', 'bonobos.com');
  assert.equal(bonobos.privacyEmail, '');
  assert.match(bonobos.deleteUrl, /^https:\/\/privacyportal\.onetrust\.com\/webform\//, 'Bonobos must point to its actionable OneTrust DSAR webform');
  assert.equal(enrichServiceInfo('Drizly', 'drizly.com').privacyEmail, '');
  assert.equal(enrichServiceInfo('Radaris', 'radaris.com').privacyEmail, '');
  assert.ok(!unknown.deleteUrl.endsWith('/privacy'), 'Unknown domains must not blindly guess passive /privacy pages');

  assert.equal(classifySeverity(['Email addresses', 'Names']), 'low');
  assert.equal(classifySeverity(['Physical addresses']), 'medium');
  assert.equal(classifySeverity(['Passwords']), 'high');

  const deduped = dedupeBreachesByDomain([
    { serviceName: 'Twitter-Scraped', domain: 'x.com', breachDate: '2021', severity: 'medium', exposedData: ['Usernames'], isComboList: false },
    { serviceName: 'Twitter', domain: 'x.com', breachDate: '2022', severity: 'medium', exposedData: ['Phone numbers'], isComboList: false },
  ]);
  assert.equal(deduped.length, 1);
  assert.equal(DATA_BROKERS.length, 12);
});

test('Playbooks Registry: all curated sites use HTTPS URLs, valid weights and contact warnings', () => {
  const { sites } = loadPlaybooks();
  assert.ok(sites.length >= 35);
  const PASSIVE_POLICY_RE = /\/(privacy[-_]?policy|privacy[-_]?notice|privacypolicy)(\.html)?\/?$/i;
  for (const s of sites) {
    assert.equal(s.requiresRecipientVerification, true);
    assert.ok(s.domain && s.name && s.riskWeight >= 10 && s.riskWeight <= 100);
    for (const f of ['passkeyUrl', 'changePasswordUrl', 'deleteUrl']) {
      if (s[f]) assert.match(s[f], /^https:\/\//);
    }
    if (s.deleteUrl) assert.doesNotMatch(s.deleteUrl, PASSIVE_POLICY_RE, `Playbook ${s.domain} deleteUrl must be an actionable portal, not a passive policy page`);
  }
  for (const [k, v] of Object.entries(SERVICE_DIRECTORY)) {
    if (v.deleteUrl) assert.doesNotMatch(v.deleteUrl, PASSIVE_POLICY_RE, `Directory ${k} deleteUrl must be an actionable portal, not a passive policy page`);
  }
  assert.equal(findPlaybook('https://twitter.com/login')?.domain, 'x.com');
  assert.equal(findPlaybook('trello.com')?.domain, 'atlassian.com');
});

test('Stress & Zero-Password-Leak: 1,000-row hostile RFC 4180 CSV audit + Minimum-Cut Risk Graph', () => {
  const tmpFile = path.join(os.tmpdir(), `disappear-stress-${Date.now()}.csv`);
  const secretA = 'CrownBankPass_2027!';
  const secretB = ' leading_space_pw ';
  const rows = [
    '\uFEFFname,url,username,password,notes',
    `Chase Bank,https://secure.chase.com,u@e.com,"${secretA}","multi\nline"`,
    `GitHub,https://github.com,u@e.com,"${secretA}",""`,
    `MyFitnessPal,https://myfitnesspal.com,u@e.com,"${secretA}",""`,
    `SpaceSite,https://space.example,u@e.com,"${secretB}","quoted""note"`,
    `Router,http://192.168.1.1,admin,routerpass,local`,
  ];
  for (let i = 0; i < 995; i += 1) {
    rows.push(`Site${i},https://s${i}.example,u@e.com,UniquePass_${i}_Strong15!,ok`);
  }
  const csvText = rows.join('\r\n');
  fs.writeFileSync(tmpFile, csvText, 'utf8');
  try {
    const out = runCli(['audit-csv', tmpFile, '--offline', '--json']);
    for (const pw of [secretA, secretB, 'routerpass', 'UniquePass_0_Strong15!']) {
      assert.ok(!out.includes(pw), 'Raw password leaked in audit-csv!');
    }
    const rg = buildRiskGraph({ csvText, breachedDomains: ['myfitnesspal.com'] });
    const rgStr = JSON.stringify(rg);
    assert.ok(!rgStr.includes(secretA) && !rgStr.includes('routerpass'));
    assert.equal(rg.summary.pruneNoiseCount, 1);
    assert.equal(rg.summary.fixTodayCount, 2);
    assert.ok(rg.summary.queueWeightPct >= 80);
  } finally {
    fs.rmSync(tmpFile, { force: true });
  }
});

test('3-Tier Safety Gate: plan defaults approved=false, non-TTY act refuses (exit 2), dry-run executes 0', () => {
  const planFile = path.join(os.tmpdir(), `disappear-plan-${Date.now()}.json`);
  try {
    const plan = JSON.parse(runCli(['plan', '--oauth', 'Trimbox,Mine', '--out', planFile, '--json']));
    assert.equal(plan.autoExecute, false);
    assert.equal(plan.totalActions, 2);
    assert.ok(plan.actions.every((a) => a.approved === false && a.tier === 3 && a.irreversible === true));

    const dry = JSON.parse(runCli(['act', '--plan', planFile, '--dry-run', '--json']));
    assert.equal(dry.dryRun, true);
    assert.equal(dry.executed, 0);

    let refused = false;
    try {
      execFileSync(process.execPath, [CLI, 'act', '--plan', planFile], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      refused = true;
      assert.equal(err.status, 2);
      assert.ok(String(err.stderr || '').includes('confirmation_required'));
    }
    assert.equal(refused, true, 'Non-TTY act must refuse silently executing mutations');
  } finally {
    fs.rmSync(planFile, { force: true });
  }
});

test('Web Mentions, Autopilot, Draft, Prompt & URL/CSV Sanitization', async () => {
  assert.equal(sanitizeExternalUrl('javascript:alert(1)'), '');
  assert.equal(extractRegistrableDomain('https://www.mail.example.co.uk/path'), 'example.co.uk');
  assert.equal(parseRfc4180Csv('a,b\r\n"1,2","3""4"\r\n')[1][1], '3"4');

  const dorks = buildMentionDorks({ fullName: 'Jane Doe', email: 'jane@example.com', city: 'NYC' });
  assert.ok(dorks.length >= 6 && DARK_WEB_NEUTRALIZATION_KIT.length >= 5);
  const brokerHit = await classifyMentionUrl('https://www.whitepages.com/name/Jane-Doe');
  assert.equal(brokerHit.primaryChannel, 'google_results_about_you');
  assert.equal((await classifyMentionUrl('http://insecure.example')).valid, false);

  const ap = JSON.parse(runCli(['autopilot', '--domains', 'github.com,localhost:3000', '--dry-run', '--json']));
  assert.equal(ap.totalSteps, 1);
  assert.equal(ap.autoSubmit, false);

  const draft = JSON.parse(runCli(['draft', '--service', 'Whitepages', '--email', 'u@e.com', '--json']));
  assert.equal(draft.to, 'privacy@whitepages.com');

  const promptTxt = runCli(['prompt']);
  assert.ok(promptTxt.includes('local preview') && promptTxt.includes('Never use a browser'));
});
