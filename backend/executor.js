import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as defaultInput, stdout as defaultOutput } from 'node:process';
import { openBrowser, sanitizeExternalUrl, stripAnsi } from '../shared/csv.js';
import { badge, style, renderCard } from '../cli/tui.js';

import { resolveAction } from './actions.js';
import { logDecision } from '../shared/privateFiles.js';

export function buildActionPlan({ actions = [] } = {}) {
  if (!Array.isArray(actions)) throw new Error('Expected a list of actions');
  const seen = new Set();
  const normalized = actions.map((a, idx) => {
    const { category, target, exactAction, irreversible, url, reviewOnly } = resolveAction(a);
    const id = stripAnsi(a.id || `act_${idx + 1}`).trim();
    if (!/^[a-zA-Z0-9_.-]{1,200}$/.test(id) || seen.has(id)) throw new Error('Action IDs must be unique and valid');
    seen.add(id);
    return {
      id, rank: idx + 1, tier: irreversible ? 3 : 2, category, target, exactAction, url, reviewOnly,
      impact: reviewOnly ? 'No automatic action.' : irreversible ? 'Potentially irreversible. Verify the account and destination.' : 'Review before continuing.',
      reversible: !irreversible, irreversible, humanApprovalRequired: true, approved: false,
    };
  });
  return {
    schemaVersion: '1.0.0',
    createdAt: new Date().toISOString(),
    approvalPolicy: 'three_tier_risk_scaled_human_confirmation',
    autoExecute: false,
    totalActions: normalized.length,
    actions: normalized,
  };
}

function appendAuditLog(e) {
  logDecision(path.join(os.homedir(), '.disappear-local', 'audit.log'), {
    ts: new Date().toISOString(), rank: e.rank, tier: e.tier, category: e.category, decision: e.decision,
  });
}

/** Declarative local remediation only — never executes arbitrary commands from plan.json. */
function runDeclarativeLocalFix(category) {
  if (category !== 'fix_ssh_perms') return { ok: false, reason: `Unsupported local remediation category: ${category}` };
  if (process.platform === 'win32') return { ok: false, reason: 'POSIX chmod 0700 is not applicable on Windows.' };
  const sshDir = path.join(os.homedir(), '.ssh');
  try {
    const st = fs.lstatSync(sshDir);
    if (st.isSymbolicLink() || !st.isDirectory()) return { ok: false, reason: 'Refusing to chmod symlink or non-directory ~/.ssh' };
    fs.chmodSync(sshDir, 0o700);
    return { ok: true };
  } catch (err) {
    return { ok: false, reason: err.message };
  }
}

export async function executeActionPlan(
  plan,
  {
    dryRun = false,
    usePlaywright = false,
    isInteractiveTty = Boolean(process.stdin.isTTY && process.stdout.isTTY),
    input = defaultInput,
    output = defaultOutput,
  } = {}
) {
  const validated = buildActionPlan({ actions: plan?.actions || [] });
  if (dryRun) return { ...validated, dryRun: true, executed: 0, browserHandoffs: 0, skipped: 0, aborted: false };
  if (!isInteractiveTty) {
    return {
      ...validated,
      error: 'confirmation_required',
      message: 'Refusing to execute mutations without an interactive human TTY. Run `node cli/disappear.js act --plan <plan.json>` in an interactive terminal or pass `--dry-run --json` to preview.',
      dryRun: false,
      executed: 0,
      skipped: 0,
      aborted: true,
    };
  }

  let browser = null, page = null;
  if (usePlaywright && validated.actions.some((a) => a.url)) {
    try {
      const pw = await import('playwright');
      browser = await pw.chromium.launch({ headless: false });
      page = await (await browser.newContext()).newPage();
    } catch { console.error('Playwright not installed — opening links in default browser.'); }
  }

  const rl = readline.createInterface({ input, output });
  let executed = 0, browserHandoffs = 0, skipped = 0, aborted = false;
  try {
    console.log(renderCard(`Approval-Gated Executor (${validated.totalActions} actions · Default = Skip)`, [
      `${badge('safe', 'Tier 2')} Reversible actions require explicit ${style.bold('y')} (Enter skips).`,
      `${badge('irreversible', 'Tier 3')} Irreversible actions require typing the ${style.bold('exact target name')}.`,
    ]));
    for (const act of validated.actions) {
      const target = stripAnsi(act.target);
      const exactAction = stripAnsi(act.exactAction);
      const impact = stripAnsi(act.impact);
      console.log(`  ${style.bold(`[${act.rank}/${validated.totalActions}] ${target}`)}  ${act.irreversible ? badge('irreversible', 'Tier 3 · Irreversible') : badge('warn', 'Tier 2 · Reversible')}`);
      console.log(`  ${style.dim('Action:')}  ${exactAction}\n  ${style.dim('Impact:')}  ${impact}`);
      if (act.url) console.log(`  ${style.dim('URL:')}     ${act.url}`);
      if (act.category === 'fix_ssh_perms') console.log(`  ${style.dim('Local:')}   chmod 0700 ~/.ssh (native, symlink-safe)`);

      if (act.reviewOnly || (!act.url && act.category !== 'fix_ssh_perms')) {
        skipped++;
        appendAuditLog({ ...act, decision: 'review_only' });
        continue;
      }
      let ans = '';
      try {
        ans = (await rl.question(act.irreversible ? `  Type "${target}" to approve, [Enter] to skip, or [q] to abort: ` : '  Approve? [y] Yes / [Enter] Skip / [q] Abort all: ')).trim();
      } catch {
        aborted = true;
        appendAuditLog({ ...act, decision: 'aborted' });
        break;
      }
      if (ans.toLowerCase() === 'q') { aborted = true; appendAuditLog({ ...act, decision: 'aborted' }); break; }
      const ok = act.irreversible ? ans === target : /^(y|yes)$/i.test(ans);
      if (!ok) { skipped += 1; appendAuditLog({ ...act, decision: 'skipped' }); console.log(`  ${style.muted('→ Skipped.')}\n`); continue; }

      appendAuditLog({ ...act, decision: 'confirmed' });
      act.approved = true;
      if (act.category === 'fix_ssh_perms') {
        const res = runDeclarativeLocalFix(act.category);
        console.log(res.ok ? `  ${style.pineBold('✓ Local fix applied.')}\n` : `  ${style.crimsonBold(`! Blocked/Failed: ${res.reason}`)}\n`);
        appendAuditLog({ ...act, decision: res.ok ? 'executed_local' : 'failed_local' });
        if (res.ok) executed += 1;
        continue;
      }
      if (act.url) {
        if (page) await page.goto(act.url, { waitUntil: 'domcontentloaded' });
        else openBrowser(act.url);
        await rl.question('  Sign in / confirm in browser, then press [Enter] for next: ');
        appendAuditLog({ ...act, decision: 'browser_handoff_only' });
        browserHandoffs += 1;
      }
    }
  } finally {
    rl.close();
    if (browser) await browser.close().catch(() => {});
  }
  return { ...validated, dryRun: false, executed, browserHandoffs, skipped, aborted };
}
