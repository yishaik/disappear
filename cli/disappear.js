#!/usr/bin/env node
/** Disappear local fork. No dependencies required for the default CLI. */
import fs from 'node:fs';
import { readPrivate, writePrivate } from '../shared/privateFiles.js';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const rawCmd = args[0] || '';
const command = rawCmd || 'help';
const summaryOnly = args.includes('--summary-only');
const jsonMode = args.includes('--json') || summaryOnly;
const offlineMode = args.includes('--offline');
const liveMode = args.includes('--live') && !offlineMode;
const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

function getVersion() {
  try { return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version || 'unknown'; }
  catch { return 'unknown'; }
}

/** Supports both `--name value` and `--name=value`. */
function flag(name, fb = '') {
  const prefix = `--${name}=`;
  const eq = args.find((a) => a.startsWith(prefix));
  if (eq) return eq.slice(prefix.length);
  const i = args.indexOf(`--${name}`);
  return i !== -1 && args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : fb;
}

const positional = (idx = 1) => (args[idx] && !args[idx].startsWith('-') ? args[idx] : '');

async function out(data, humanFn) {
  if (summaryOnly) {
    if (command === 'triage-csv') data = data.summary;
    else if (command === 'audit-csv') {
      const { reusedClusters, compromisedClusters, totalAccounts, uniquePasswords, weakPasswordGroups,
        checkedUnique, attemptedUnique, failedChecks, skippedUnique } = data;
      data = { totalAccounts, uniquePasswords, weakPasswordGroups, checkedUnique, attemptedUnique, failedChecks,
        skippedUnique, reusedGroups: reusedClusters.length, compromisedGroups: compromisedClusters.length };
    } else if (command === 'workspace') {
      data = Object.fromEntries(['gmail', 'drive', 'calendar'].map(name => {
        const section = data[name];
        const counts = Object.fromEntries(Object.keys(section.queries).map(k => [k, section[k]?.length ?? null]));
        return [name, { status: section.status, counts }];
      }));
    }
  }
  if (jsonMode) process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
  else await humanFn(data);
}

function die(msg, code = 1, errorCode = 'invalid_usage') {
  if (jsonMode) process.stderr.write(`${JSON.stringify({ error: errorCode, message: msg })}\n`);
  else console.error(msg);
  process.exit(code);
}

function readFileSafe(filePath, label = 'file') {
  if (!filePath) die(`Missing ${label} path.`);
  try {
    const st = fs.lstatSync(filePath);
    if (!st.isFile()) die(`Path is not a regular file: ${filePath}`, 1, 'invalid_file');
    return fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    die(`Unable to read ${label} (${filePath}): ${err.message}`, 1, 'file_read_error');
  }
}

function readJsonSafe(filePath, label = 'JSON file') {
  let raw;
  try { raw = readPrivate(filePath); } catch (err) { die(err.message, 1, 'invalid_file'); }
  if (raw === null) die('Missing ' + label, 1, 'invalid_file');
  try { return JSON.parse(raw); }
  catch (err) { die(`Invalid JSON in ${label}`, 1, 'invalid_json'); }
}

const MANIFEST = [
  { command: 'access', tier: 'opt_in', args: '<preview|start|run|mcp-config|mcp|status|stop> [options]', summary: 'Grant time-limited, scoped agent access. Disabled by default. See access --help.' },
  { command: 'onboard', tier: 'human_gated', args: '[--offline | --live]', summary: 'Interactive review. Live checks require opt-in.' },
  { command: 'start', tier: 'human_gated', args: '[--offline | --live]', summary: 'Alias for onboard' },
  { command: 'doctor', tier: 'read', args: '[--live] [--json]', summary: 'Detect local tools. Optionally query GitHub.' },
  { command: 'workspace', tier: 'read', args: '[--live] [--json | --summary-only]', summary: 'Detect tools. Live mode queries Gmail, Drive and Calendar.' },
  { command: 'audit', tier: 'read', args: '[--live] [--json]', summary: 'Review local hygiene. Live mode can query GitHub and macOS settings.' },
  { command: 'scan', tier: 'network', args: '<email> --live [--json]', summary: 'Send the full email address to XposedOrNot' },
  { command: 'triage-csv', tier: 'read', args: '<file.csv> [--breached a,b] [--json | --summary-only]', summary: 'Rank entries by local priority weights' },
  { command: 'audit-csv', tier: 'read', args: '<file.csv> [--live | --offline] [--json | --summary-only]', summary: 'Check locally. Live mode sends up to 40 password hash prefixes to HIBP.' },
  { command: 'plan', tier: 'state', args: '[--csv f] [--oauth "A,B"] [--out f] [--json]', summary: 'Preview or save a plan with every action unapproved' },
  { command: 'runbook', tier: 'state', args: '[--plan f] [--state f] [--json]', summary: 'Prepare a local preview and sync the active plan tracker' },
  { command: 'next', tier: 'state', args: '[--state f] [--json]', summary: 'Show queue metadata and purge expired state' },
  { command: 'mark', tier: 'state', args: '<id> <status> [--state f] [--json]', summary: 'Record self-reported progress. Never grants permission.' },
  { command: 'act', tier: 'human_gated', args: '--plan f [--playwright] [--dry-run] [--json]', summary: 'Review handoffs or the local SSH directory fix. TTY required for changes.' },
  { command: 'autopilot', tier: 'human_gated', args: '(--domains a,b | --csv f) [--dry-run]', summary: 'Review password and passkey links one at a time' },
  { command: 'playbooks', tier: 'read', args: '[domain] [--json]', summary: 'Look up local reference data. Verify before use.' },
  { command: 'mentions', tier: 'read', args: '--name "Name" [--urls "..."] [--verify --live]', summary: 'Build search links locally. Contact lookup needs both flags.' },
  { command: 'prompt', tier: 'read', args: '[--track master|roles]', summary: 'Print local preview instructions for assistants' },
  { command: 'brokers', tier: 'read', args: '[--json]', summary: 'List candidate broker portals from local data' },
  { command: 'draft', tier: 'read', args: '--service <n> --email <e> [--compose-link] [--json]', summary: 'Prepare local text. Optional Gmail URL includes personal data.' },
];

async function cmdVersion() {
  const version = getVersion();
  await out({ name: 'disappear-cli', version }, () => console.log(`disappear-cli v${version}`));
}

async function cmdHelp(subEntry = null) {
  const version = getVersion();
  if (subEntry) {
    return out(subEntry, async (c) => {
      const { style } = await import('./tui.js');
      console.log(`${style.bold(`disappear-local ${c.command}`)} ${c.args}\n  Tier: ${c.tier}\n  ${c.summary}`);
    });
  }
  if (jsonMode) {
    return process.stdout.write(`${JSON.stringify({
      name: 'disappear',
      package: 'disappear-cli',
      version,
      positioning: 'Local privacy review with optional live checks',
      invariants: ['--offline overrides --live', 'agents preview locally unless the owner starts a scoped access session', 'interactive approval for browser and local actions'],
      commands: MANIFEST,
    }, null, 2)}\n`);
  }
  const { renderCloakBanner, renderCard, style } = await import('./tui.js');
  console.log(renderCloakBanner() + renderCard('Local fork · Use --offline to block live checks and browser handoffs', MANIFEST.map((c) => {
    const plain = `disappear-local ${c.command} ${c.args}`;
    const pad = ' '.repeat(Math.max(2, 65 - plain.length));
    return `${style.bold(`disappear-local ${c.command}`)} ${c.args}${pad}${c.summary}`;
  })));
}

async function cmdDoctor() {
  const { runDoctorAndDevAudit } = await import('../backend/auditors.js');
  await out(await runDoctorAndDevAudit({ live: liveMode }), async (r) => {
    const { renderCloakBanner, renderCard, badge, style } = await import('./tui.js');
    console.log(renderCloakBanner({ subtitle: 'LOCAL TOOL DETECTION' }) + renderCard('Detected Local Tools', [
      ...r.tools.map((t) => `${badge(t.status === 'ready' ? 'pass' : 'info', t.status)}  ${style.bold(t.name)}`),
      ...(r.liveGithub ? ['', `${badge('pass', 'GitHub Live')}  @${r.liveGithub.login} · 2FA=${r.liveGithub.twoFactorEnabled} · ${r.liveGithub.publicRepos} public / ${r.liveGithub.privateRepos} private · ${r.liveGithub.sshKeyCount} SSH keys`] : []),
    ]));
  });
}

async function cmdWorkspace() {
  const { auditGoogleWorkspace } = await import('../backend/auditors.js');
  await out(await auditGoogleWorkspace({ live: liveMode }), async (r) => {
    const { renderCloakBanner, renderCard, badge, style } = await import('./tui.js');
    const summaryLines = r.liveMode
      ? ['Gmail: ' + r.gmail.status + ' · OAuth alerts: ' + (r.gmail.oauthAlerts?.length ?? 'unknown'),
         'Drive: ' + r.drive.status + ' · Matches: ' + (r.drive.sensitiveFiles?.length ?? 'unknown'),
         'Calendar: ' + r.calendar.status + ' · Events: ' + (r.calendar.upcomingEvents?.length ?? 'unknown')]
      : [style.ochre('Live scan skipped (offline default). Run `node cli/disappear.js workspace --live` to query Gmail, Drive & Calendar.')];
    console.log(renderCloakBanner({ subtitle: 'GOOGLE WORKSPACE ONBOARDING · GMAIL, DRIVE & CALENDAR' }) + renderCard('Google CLI detection and query status', [
      ...['gmail', 'drive', 'calendar'].map((k) => `${badge('info', r.onboarding[k].status === 'ready' ? 'detected' : 'missing')}  ${style.bold(k)} — ${r.onboarding[k].requiredScope}`),
      '', ...summaryLines,
    ]));
  });
}

async function cmdAudit() {
  const { auditLocalMachine, runDoctorAndDevAudit } = await import('../backend/auditors.js');
  const allowLive = liveMode;
  const [local, dev] = await Promise.all([auditLocalMachine({ live: allowLive }), runDoctorAndDevAudit({ live: allowLive })]);
  await out({ local, dev }, async (r) => {
    const { renderCloakBanner, renderCard, renderRiskBar, badge, style } = await import('./tui.js');
    console.log(renderCloakBanner({ subtitle: 'GROUNDED LOCAL & DEVELOPER STACK AUDIT' }) + renderCard(`Local Shield Score: ${renderRiskBar(r.local.score)}`, r.local.checks.map((c) => `${badge(c.status, c.status)}  ${style.bold(c.title)} ${style.dim('— ' + c.detail)}`)));
  });
}

async function cmdScan() {
  if (offlineMode) die('`node cli/disappear.js scan` requires network access to query XposedOrNot; disabled by --offline.', 1, 'offline_mode');
  if (!liveMode) die('Scan sends your full email to XposedOrNot. Use --live to opt in.', 1, 'consent_required');
  const email = (positional(1) || flag('email')).trim().toLowerCase();
  if (!EMAIL_RE.test(email)) die('Usage: node cli/disappear.js scan <email> --live [--json]');
  const [{ enrichServiceInfo, classifySeverity, dedupeBreachesByDomain }, { findPlaybook }] = await Promise.all([import('../backend/directory.js'), import('../backend/playbooks.js')]);
  const map = new Map(), sources = [], errors = [];
  try {
    const resp = await fetch(`https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(email)}`, {
      redirect: 'error', signal: AbortSignal.timeout(8000),
      headers: { 'User-Agent': 'DisappearCLI/2.0', Accept: 'application/json' },
    });
    if (resp.ok) {
      const items = (await resp.json())?.ExposedBreaches?.breaches_details;
      if (!Array.isArray(items)) throw new Error('Unexpected breach response');
      for (const item of items) {
        const name = String(item.breach || 'Unknown').trim();
        const exposedData = String(item.xposed_data || '').split(/[;,]/).map((s) => s.trim()).filter(Boolean);
        const pb = findPlaybook(item.domain || name);
        const e = enrichServiceInfo(name, item.domain || '');
        const privacyEmail = pb ? (pb.privacyContactCandidate || '') : e.privacyEmail;
        map.set(name.toLowerCase(), { serviceName: name, domain: pb?.domain || e.domain, isComboList: Boolean(e.isComboList), note: e.note || '', breachDate: item.xposed_date || 'Unknown', exposedData, severity: classifySeverity(exposedData), deleteUrl: pb?.deleteUrl || e.deleteUrl, privacyEmail, requiresRecipientVerification: true });
      }
      sources.push('XposedOrNot');
    } else if (resp.status === 404) sources.push('XposedOrNot');
    else errors.push(`XposedOrNot returned HTTP ${resp.status}`);
  } catch (err) { errors.push(`XposedOrNot unreachable: ${err.message}`); }

  const degraded = sources.length === 0;
  const breaches = dedupeBreachesByDomain(Array.from(map.values())), actionable = breaches.filter((b) => !b.isComboList);
  await out({ email, scannedAt: new Date().toISOString(), sources, degraded, errors, breachCount: breaches.length, actionableCount: actionable.length, comboListCount: breaches.length - actionable.length, breaches }, (r) => {
    if (r.degraded) console.error(`Warning: All breach sources failed (${r.errors.join('; ')})`);
    console.log(`\nDisappear Breach Scan — ${r.email} (${r.actionableCount} actionable, ${r.comboListCount} compilations)\n`);
    for (const b of r.breaches) console.log(`- [${b.severity.toUpperCase()}] ${b.serviceName} (${b.breachDate}) · ${b.privacyEmail || b.deleteUrl || 'compilation'}`);
  });
  if (degraded) process.exit(1);
}

async function cmdTriageCsv() {
  const filePath = positional(1) || flag('csv');
  if (!filePath) die('Usage: node cli/disappear.js triage-csv <passwords.csv> [--breached a,b] [--json]');
  const csvText = readFileSafe(filePath, 'CSV file');
  const { buildRiskGraph } = await import('../backend/riskGraph.js');
  const breachedDomains = flag('breached').split(',').map((s) => s.trim()).filter(Boolean);
  await out(buildRiskGraph({ csvText, breachedDomains }), (r) => {
    console.log(`\nMinimum-Cut Risk Graph — ${r.summary.headline}\nTotal: ${r.summary.totalAccounts} | Fix Today: ${r.summary.fixTodayCount} | Passkeys: ${r.summary.passkeyUpgradeCount} | Review: ${r.summary.reviewCount} | Weak: ${r.summary.weakAccounts} | Weak outside queue: ${r.summary.weakOutsideQueue} | Prune: ${r.summary.pruneNoiseCount}\n`);
    for (const i of r.minimumCutQueue.slice(0, 12)) console.log(`  #${i.rank} [${i.action}] ${i.name} (${i.domain}) · queue weight: ${i.cumulativeWeightPct}%`);
  });
}

async function mapWithConcurrency(items, limit, fn) {
  let idx = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (idx < items.length) { const cur = idx++; await fn(items[cur], cur); }
  });
  await Promise.all(workers);
}

async function cmdAuditCsv() {
  const filePath = positional(1) || flag('csv');
  if (!filePath) die('Usage: node cli/disappear.js audit-csv <passwords.csv> [--live | --offline] [--json]');
  const csvText = readFileSafe(filePath, 'CSV file');
  const [crypto, { passwordRows, extractRegistrableDomain }, { isWeakPassword }] = await Promise.all([
    import('node:crypto'), import('../shared/csv.js'), import('../backend/riskGraph.js'),
  ]);
  const groups = new Map();
  let total = 0;
  for (const { password: pw, url } of passwordRows(csvText)) {
    total++;
    const hash = crypto.createHash('sha1').update(pw).digest('hex').toUpperCase();
    const rawSite = extractRegistrableDomain(url) || 'Entry ' + total;
    if (!groups.has(hash)) groups.set(hash, { isWeak: isWeakPassword(pw), pwnCount: 0, sites: [] });
    groups.get(hash).sites.push(rawSite);
  }
  const all = Array.from(groups.values()), toCheck = !liveMode ? [] : Array.from(groups.entries()).slice(0, 40);
  let failedChecks = 0;
  if (toCheck.length) {
    await mapWithConcurrency(toCheck, 8, async ([hash, info]) => {
      try {
        const resp = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, {
          redirect: 'error', signal: AbortSignal.timeout(8000),
          headers: { 'Add-Padding': 'true' },
        });
        if (!resp.ok) { failedChecks += 1; return; }
        const suffix = hash.slice(5);
        const body = await resp.text();
        if (!/^[0-9a-f]{35}:\d+\r?$/im.test(body)) { failedChecks++; return; }
        for (const line of body.split(/\r?\n/)) {
          const [k, c] = line.split(':');
          if (k && k.trim().toUpperCase() === suffix) { const count = Number(c); if (Number.isSafeInteger(count) && count > 0) { info.pwnCount = count; break; } }
        }
      } catch { failedChecks += 1; }
    });
  }
  await out({ totalAccounts: total, uniquePasswords: all.length, checkedUnique: toCheck.length - failedChecks, attemptedUnique: toCheck.length, failedChecks, skippedUnique: Math.max(0, all.length - toCheck.length), compromisedClusters: all.filter((g) => g.pwnCount > 0).map((g) => ({ pwnCount: g.pwnCount, sites: g.sites })), reusedClusters: all.filter((g) => g.sites.length > 1).map((g) => ({ count: g.sites.length, sites: g.sites })), weakPasswordGroups: all.filter((g) => g.isWeak).length },
    (r) => console.log(`Accounts: ${r.totalAccounts} | Unique: ${r.uniquePasswords} | Reused: ${r.reusedClusters.length} | Weak: ${r.weakPasswordGroups} | HIBP checked: ${r.checkedUnique} | Skipped: ${r.skippedUnique} | Failed: ${r.failedChecks} | Listed groups: ${r.compromisedClusters.length}`));
}

async function cmdPlan() {
  const [{ auditLocalMachine }, { buildActionPlan }, { GOOGLE_REMOVAL_TOOLS }] = await Promise.all([import('../backend/auditors.js'), import('../backend/executor.js'), import('../backend/mentionsRadar.js')]);
  const csvPath = flag('csv'), oauthFlag = flag('oauth'), outPath = flag('out'), actions = [];
  for (const c of (await auditLocalMachine()).checks) {
    if (c.id === 'ssh_dir_perms' && c.status === 'fail') actions.push({ id: 'fix_ssh_perms', category: 'fix_ssh_perms', target: '~/.ssh', exactAction: 'Tighten ~/.ssh permissions to 0700', irreversible: false });
  }
  if (csvPath) {
    const csvText = readFileSafe(csvPath, 'CSV file');
    const { buildRiskGraph } = await import('../backend/riskGraph.js');
    for (const i of buildRiskGraph({ csvText }).minimumCutQueue.slice(0, 10)) {
      actions.push({ id: `pw_${i.rank}`, category: i.action, target: i.domain || i.name, exactAction: `${i.action.replace(/_/g, ' ')} on ${i.domain || i.name} (queue weight ${i.cumulativeWeightPct}%)`, url: i.targetUrl || '', irreversible: i.action === 'delete_account' });
    }
  }
  for (const app of oauthFlag.split(',').map((s) => s.trim()).filter(Boolean)) {
    actions.push({ id: 'oauth_' + (actions.length + 1), category: 'revoke_oauth', target: app, exactAction: `Open Google Connections (?filters=3,4) and revoke OAuth access for "${app}"`, url: 'https://myaccount.google.com/connections?filters=3,4', irreversible: true });
  }
  if (!actions.length) actions.push({ id: 'google_results_about_you', category: 'deindex_google', target: 'Google Results About You', exactAction: 'Review monitoring settings for Google Results About You', url: GOOGLE_REMOVAL_TOOLS.resultsAboutYou, irreversible: false });
  const plan = buildActionPlan({ actions });
  if (outPath && csvPath && path.resolve(outPath) === path.resolve(csvPath)) die('Use a separate output path');
  if (outPath) {
    const resolved = path.resolve(outPath);
    try {
      writePrivate(resolved, plan);
    } catch (err) { die(`Unable to write plan file (${resolved}): ${err.message}`, 1, 'file_write_error'); }
  }
  await out({ ...plan, planFile: outPath ? path.resolve(outPath) : null }, async (r) => {
    const { renderCloakBanner, renderCard, badge, style } = await import('./tui.js');
    console.log(renderCloakBanner({ subtitle: 'APPROVAL-GATED ACTION PLAN (ZERO AUTO-EXECUTE)' }) + renderCard(`Grounded Plan · ${r.totalActions} Actions (all approved=false)`, r.actions.map((a) => `${style.bold(`#${a.rank}`)} ${a.irreversible ? badge('irreversible', 'Tier 3') : badge('warn', 'Tier 2')}  ${style.bold(a.target)} ${style.dim('— ' + a.exactAction)}`)));
  });
}

async function cmdAct() {
  const planPath = flag('plan');
  if (!planPath) die('Usage: node cli/disappear.js act --plan <plan.json> [--playwright] [--dry-run] [--json]');
  if (offlineMode && !args.includes('--dry-run')) die('Only dry runs are allowed offline.', 1, 'offline_mode');
  const planObj = readJsonSafe(planPath, 'plan file');
  const { executeActionPlan } = await import('../backend/executor.js');
  const res = await executeActionPlan(planObj, { dryRun: args.includes('--dry-run'), usePlaywright: args.includes('--playwright') });
  if (res.error === 'confirmation_required') { process.stderr.write(`${JSON.stringify({ error: res.error, message: res.message })}\n`); process.exit(2); }
  await out(res, (r) => console.log(`Local fixes: ${r.executed} | Browser handoffs: ${r.browserHandoffs} | Skipped: ${r.skipped} | Aborted: ${r.aborted} | Dry-Run: ${r.dryRun}`));
}

async function cmdAutopilot() {
  if (offlineMode && !args.includes('--dry-run')) die('Only dry runs are allowed offline.', 1, 'offline_mode');
  const { buildAutopilotPlan, runAutopilot } = await import('./autopilot.js');
  const csvPath = flag('csv'), domainsFlag = flag('domains'), limit = parseInt(flag('limit', '15'), 10) || 15;
  let plan;
  if (csvPath) {
    const csvText = readFileSafe(csvPath, 'CSV file');
    const { buildRiskGraph } = await import('../backend/riskGraph.js');
    plan = buildAutopilotPlan({ queue: buildRiskGraph({ csvText }).minimumCutQueue, limit });
  } else if (domainsFlag) plan = buildAutopilotPlan({ domains: domainsFlag.split(',').map((s) => s.trim()).filter(Boolean), limit });
  else die('Usage: node cli/disappear.js autopilot (--csv <file> | --domains <a,b>) [--limit 15] [--playwright] [--dry-run] [--json]');
  const res = await runAutopilot(plan, { dryRun: args.includes('--dry-run'), usePlaywright: args.includes('--playwright') });
  if (res.error === 'confirmation_required') { process.stderr.write(`${JSON.stringify({ error: res.error, message: res.message })}\n`); process.exit(2); }
  await out(res, (r) => console.log(`Autopilot Plan: ${r.totalSteps} steps (autoSubmit=${r.autoSubmit})`));
}

async function cmdPlaybooks() {
  const { loadPlaybooks, findPlaybook } = await import('../backend/playbooks.js');
  const domain = positional(1);
  if (domain) {
    const pb = findPlaybook(domain);
    if (!pb) die(`No playbook found for ${domain}`, 1, 'not_found');
    return out({ found: true, playbook: pb }, (r) => console.log(`${r.playbook.name} (${r.playbook.domain}) · ${r.playbook.privacyContactCandidate || r.playbook.removalChannel}`));
  }
  const { schemaVersion, license, sites } = loadPlaybooks();
  await out({ schemaVersion, license, count: sites.length, sites }, (r) => console.log(`Local site references (verify before use): ${r.count} sites (v${r.schemaVersion})`));
}

async function cmdMentions() {
  const { buildMentionDorks, classifyMentionUrl, DARK_WEB_NEUTRALIZATION_KIT, GOOGLE_REMOVAL_TOOLS } = await import('../backend/mentionsRadar.js');
  const fullName = flag('name'), email = flag('email'), city = flag('city'), company = flag('company'), urlsFlag = flag('urls');
  if (!fullName && !email && !urlsFlag) die('Usage: node cli/disappear.js mentions --name "Name" [--email <e>] [--city <c>] [--urls "https://..."] [--verify --live] [--json]');
  const verifyContact = args.includes('--verify') && liveMode;
  const dorks = buildMentionDorks({ fullName, email, city, company });
  const urls = urlsFlag ? urlsFlag.split(',').map((u) => u.trim()).filter(Boolean) : [];
  const mentions = await Promise.all(urls.slice(0, 20).map((u) => classifyMentionUrl(u, { email, fullName, hasPii: args.includes('--pii'), isDeletedOnSource: args.includes('--deleted'), verifyContact })));
  await out({ dorks, mentions, googleTools: GOOGLE_REMOVAL_TOOLS, darkWebNeutralization: DARK_WEB_NEUTRALIZATION_KIT }, (r) => {
    console.log(`\nWeb Mentions Radar (${r.dorks.length} queries, ${r.mentions.length} URLs classified)\n`);
    for (const d of r.dorks) console.log(`- ${d.title}: ${d.googleUrl}`);
  });
}

async function cmdBrokers() {
  const { DATA_BROKERS } = await import('../backend/directory.js');
  await out({ count: DATA_BROKERS.length, requiresRecipientVerification: true, brokers: DATA_BROKERS }, (r) => { for (const b of r.brokers) console.log(`- ${b.serviceName} (${b.domain}) | ${b.deleteUrl} | ${b.privacyEmail || 'portal-only'}`); });
}

async function cmdDraft() {
  const serviceName = flag('service'), email = flag('email').trim().toLowerCase(), framework = flag('framework', 'combined').toLowerCase();
  if (!serviceName || !EMAIL_RE.test(email)) die('Usage: node cli/disappear.js draft --service <name> --email <valid-email> [--framework combined|gdpr|ccpa] [--compose-link] [--json]');
  if (!['combined', 'gdpr', 'ccpa'].includes(framework)) die(`Invalid --framework "${framework}". Use combined, gdpr, or ccpa.`);
  const [{ enrichServiceInfo }, { findPlaybook }] = await Promise.all([import('../backend/directory.js'), import('../backend/playbooks.js')]);
  const pb = findPlaybook(serviceName);
  const e = enrichServiceInfo(serviceName, pb?.domain || '');
  const to = pb ? (pb.privacyContactCandidate || '') : e.privacyEmail;
  const deleteUrl = pb?.deleteUrl || e.deleteUrl;
  const cit = framework === 'gdpr'
    ? 'GDPR Article 17(1) (with downstream notification under Article 19) within the statutory 1-month period (Article 12(3))'
    : framework === 'ccpa'
      ? 'CCPA/CPRA §1798.105 (including service-provider propagation under §1798.105(c)) within the statutory 45-day period (§1798.130)'
      : 'GDPR Article 17(1)/19 (1-month statutory period, Art. 12(3)) and CCPA/CPRA §1798.105 (45-day statutory period, §1798.130)';
  const subject = `Formal Data Deletion Request — ${email}`;
  const body = `To the Privacy Team at ${serviceName},\n\nPursuant to ${cit}, please permanently delete all personal data associated with ${email} and confirm in writing.\n\nThank you,\n${email}`;
  const gmailComposeUrl = to && args.includes('--compose-link') && !offlineMode ? `https://mail.google.com/mail/?${new URLSearchParams({ view: 'cm', fs: '1', to, su: subject, body }).toString()}` : '';
  await out({ serviceName, email, framework, to, requiresRecipientVerification: true,
    contactSource: pb?.contactSource || e.contactSource, contactReviewedAt: null, deleteUrl, subject, body, gmailComposeUrl }, (r) => console.log(`Verify the address on the service website before sending.\nTo: ${r.to || '(portal-only)'}\nPortal: ${r.deleteUrl}\nSubject: ${r.subject}\n\n${r.body}`));
}

async function cmdPrompt() {
  const track = flag('track', 'master').toLowerCase(), file = track === 'roles' ? 'PROMPTS_BY_ROLE.md' : 'PROMPT.md';
  await out({ track, file, content: fs.readFileSync(path.join(ROOT, file), 'utf8') }, (r) => process.stdout.write(`${r.content}\n`));
}

async function cmdOnboard() {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    die('Guided onboarding requires a live terminal TTY. For non-interactive agents, run `node cli/disappear.js help --json` or `node cli/disappear.js doctor --json`.', 2, 'confirmation_required');
  }
  const { runOnboard } = await import('./onboard.js');
  await runOnboard({ offline: !liveMode });
}

async function cmdRunbook() {
  const { compileRunbook, syncRunbookToState, defaultStatePath } = await import('../backend/runbook.js');
  const planPath = flag('plan') || path.join(os.homedir(), '.disappear-local', 'plan.json');
  const statePath = flag('state') || defaultStatePath();
  const email = flag('email').trim().toLowerCase();
  const fullName = flag('name').trim();
  const framework = flag('framework', 'combined').toLowerCase();
  if (email && !EMAIL_RE.test(email)) die('Invalid --email address.', 1, 'invalid_email');
  if (!['combined', 'gdpr', 'ccpa'].includes(framework)) die(`Invalid --framework "${framework}". Use combined, gdpr, or ccpa.`);
  const planObj = readJsonSafe(planPath, 'plan file');
  const runbook = compileRunbook(planObj, { email, fullName, framework });
  if (path.resolve(statePath) === path.resolve(planPath)) die('Use a separate path for state.');
  const synced = syncRunbookToState(runbook, statePath);
  await out({ ...runbook, statePath: synced.statePath, summary: synced.summary }, async (r) => {
    const { renderCloakBanner, renderCard, badge, style } = await import('./tui.js');
    console.log(renderCloakBanner({ subtitle: 'LOCAL PREVIEW · HUMAN EXECUTION ONLY' }) + renderCard(`Compiled Runbook · ${r.totalSteps} Steps (state: ${r.statePath})`, r.steps.map((s) => `${style.bold(`#${s.rank}`)} ${badge('info', s.recipeType)}  ${style.bold(s.target)} ${style.dim(`(${s.id})`)}`)));
  });
}

async function cmdNext() {
  const { getNextAction, defaultStatePath } = await import('../backend/runbook.js');
  const statePath = flag('state') || defaultStatePath();
  let res;
  try { res = getNextAction(statePath); } catch (err) { die(err.message, 1, 'state_error'); }
  await out(res, async (r) => {
    const { renderCard } = await import('./tui.js');
    const state = r.missing ? 'No queue' : r.expired ? 'Expired' : r.done ? 'Complete' : r.next ? 'Local preview' : 'Blocked';
    console.log(renderCard('Queue · ' + state, [
      'Remaining: ' + r.remaining + ' · Blocked: ' + r.summary.blocked,
      ...(r.next ? ['Item #' + r.next.rank + ' · ' + r.next.id + ' · ' + r.next.status] : []),
      'Use the local plan to review details. Status never grants approval.',
    ]));
  });
}

async function cmdMark() {
  const { markActionStatus, defaultStatePath } = await import('../backend/runbook.js');
  const id = positional(1), status = positional(2), statePath = flag('state') || defaultStatePath();
  if (args.some(a => a === '--note' || a.startsWith('--note='))) die('Free-text notes are disabled for privacy.');
  if (!id || !status) die('Usage: node cli/disappear.js mark <id> <pending|prefilled|awaiting_approval|submitted|blocked_captcha|blocked_auth|skipped|done> [--state <state.json>] [--json]');
  let res;
  try { res = markActionStatus(statePath, id, status); } catch (err) { die(err.message, 1, 'state_error'); }
  await out(res, (r) => console.log(`Marked ${r.updated.id} → ${r.updated.status}${r.updated.followUpBy ? ` (suggested follow-up by ${r.updated.followUpBy})` : ''}`));
}

async function cmdAccess() {
  const access = await import('./access.js');
  return access.cmdAccess(args.slice(1), die);
}

const ROUTES = {
  access: cmdAccess,
  onboard: cmdOnboard,
  start: cmdOnboard,
  doctor: cmdDoctor, workspace: cmdWorkspace, audit: cmdAudit, scan: cmdScan,
  'triage-csv': cmdTriageCsv, 'audit-csv': cmdAuditCsv, plan: cmdPlan,
  runbook: cmdRunbook, next: cmdNext, mark: cmdMark,
  act: cmdAct, autopilot: cmdAutopilot, playbooks: cmdPlaybooks, mentions: cmdMentions,
  brokers: cmdBrokers, draft: cmdDraft, prompt: cmdPrompt,
  help: () => cmdHelp(), '-h': () => cmdHelp(), '--help': () => cmdHelp(),
  '-v': cmdVersion, '--version': cmdVersion, version: cmdVersion,
};

if (rawCmd && rawCmd !== 'help' && rawCmd !== '-h' && rawCmd !== '--help' && args.slice(1).some((a) => a === '--help' || a === '-h')) {
  const entry = MANIFEST.find((c) => c.command === rawCmd);
  if (entry && command === 'access') {
    const { accessHelp } = await import('./access.js');
    await out({ ...entry, usage: accessHelp }, () => console.log(accessHelp));
    process.exit(0);
  }
  if (entry) { await cmdHelp(entry); process.exit(0); }
}

if (summaryOnly && !['triage-csv', 'audit-csv', 'workspace'].includes(command)) {
  die('Summary output is available for triage-csv, audit-csv and workspace only.');
}

if (rawCmd && !Object.hasOwn(ROUTES, rawCmd)) {
  die(`Unknown command "${rawCmd}". Run \`node cli/disappear.js help --json\` to see available commands.`, 1, 'unknown_command');
}

// Bare `disappear` in an interactive human terminal launches guided onboarding
if (!rawCmd && !jsonMode && process.stdin.isTTY && process.stdout.isTTY) {
  await cmdOnboard();
} else {
  try {
    await ROUTES[command]();
  } catch (err) { die(err.message, 1, 'operation_failed'); }
}
