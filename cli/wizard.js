import fs from 'node:fs';
import { writePrivate } from '../shared/privateFiles.js';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as defaultInput, stdout as defaultOutput } from 'node:process';
import { renderCloakBanner, renderCard, renderRiskBar, badge, style } from './tui.js';
import { auditLocalMachine, runDoctorAndDevAudit, auditGoogleWorkspace } from '../backend/auditors.js';
import { buildActionPlan, executeActionPlan } from '../backend/executor.js';
import { GOOGLE_REMOVAL_TOOLS } from '../backend/mentionsRadar.js';

const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

async function ask(rl, prompt) {
  try { return (await rl.question(prompt)).trim(); }
  catch { return null; }
}

/**
 * Pure-CLI Swiss-styled interactive step-by-step privacy wizard.
 * Zero HTML, zero local server, zero forced steps (Enter skips any optional step).
 */
export async function runWizard({
  offline = true,
  input = defaultInput,
  output = defaultOutput,
  isInteractiveTty = Boolean(process.stdin.isTTY && process.stdout.isTTY),
} = {}) {
  const rl = readline.createInterface({ input, output });
  const actions = [];
  const summary = { completedSteps: 0, plannedActions: 0, aborted: false };

  try {
    console.log(renderCloakBanner({ subtitle: 'INTERACTIVE PRIVACY WIZARD' }));

    // STEP 1 / 5 — Local Machine & Key Hygiene
    const local = await auditLocalMachine({ live: !offline && process.platform === 'darwin' });
    console.log(renderCard(`STEP 1 / 5 · Local Machine Shield Score: ${renderRiskBar(local.score)}`, local.checks.map((c) =>
      `${badge(c.status, c.status)}  ${style.bold(c.title)} ${style.dim('— ' + c.detail)}`
    )));
    for (const c of local.checks) {
      if (c.id === 'ssh_dir_perms' && c.status === 'fail') {
        actions.push({ id: 'fix_ssh_perms', category: 'fix_ssh_perms', target: '~/.ssh', exactAction: 'Tighten ~/.ssh permissions to 0700', irreversible: false });
      }
    }
    summary.completedSteps = 1;

    // STEP 2 / 5 — Connected CLIs & Google Workspace
    const [dev, ws] = await Promise.all([runDoctorAndDevAudit({ live: false }), auditGoogleWorkspace({ live: false })]);
    const readyTools = dev.tools.filter((t) => t.status === 'ready').map((t) => t.id);
    console.log(renderCard('STEP 2 / 5 · Connected Local Data Sources (All Optional)', [
      `${badge(readyTools.length ? 'pass' : 'info', `${readyTools.length}/${dev.tools.length} ready`)}  ${readyTools.length ? readyTools.join(', ') : 'None detected (zero-auth fallbacks active)'}`,
      `${style.dim('Google Workspace:')} Gmail=${ws.onboarding.gmail.status} · Drive=${ws.onboarding.drive.status} · Calendar=${ws.onboarding.calendar.status}`,
      `${style.dim('Tip:')} Run \`node cli/disappear.js workspace --live\` anytime to scan connected Google accounts.`,
    ]));
    summary.completedSteps = 2;

    // STEP 3 / 5 — Breach Scan (Optional)
    console.log(renderCard('STEP 3 / 5 · Public Breach Scan (Optional)', [
      'Check if your email appears in known breaches (deduped, combo-lists separated, zero guessed privacy@ emails).',
    ]));
    const email = await ask(rl, offline ? '  Offline. Email scan skipped. Press [Enter] to continue: ' : '  Send email address to XposedOrNot (or [Enter] to skip): ');
    if (email === null) { summary.aborted = true; return summary; }
    if (email && !offline && EMAIL_RE.test(email)) {
      const { enrichServiceInfo, classifySeverity, dedupeBreachesByDomain } = await import('../backend/directory.js');
      try {
        const resp = await fetch(`https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(email.toLowerCase())}`, {
          redirect: 'error', signal: AbortSignal.timeout(8000),
          headers: { 'User-Agent': 'DisappearCLI/2.0', Accept: 'application/json' },
        });
        if (resp.ok) {
          const items = (await resp.json()).ExposedBreaches.breaches_details.map((it) => {
            const name = String(it.breach || 'Unknown').trim();
            const exposedData = String(it.xposed_data || '').split(/[;,]/).map((s) => s.trim()).filter(Boolean);
            const e = enrichServiceInfo(name, it.domain || '');
            return { serviceName: name, domain: e.domain, isComboList: Boolean(e.isComboList), breachDate: it.xposed_date || 'Unknown', exposedData, severity: classifySeverity(exposedData), deleteUrl: e.deleteUrl, privacyEmail: e.privacyEmail };
          });
          const deduped = dedupeBreachesByDomain(items);
          const actionable = deduped.filter((b) => !b.isComboList);
          console.log(`  ${badge(actionable.length ? 'warn' : 'pass', `${actionable.length} actionable`)}  Found ${actionable.length} company breaches (${deduped.length - actionable.length} combo-lists separated).\n`);
          for (const b of actionable.slice(0, 5)) {
            actions.push({ id: 'breach_' + (actions.length + 1), category: 'manual_review', target: b.domain || b.serviceName, exactAction: `Review breach report for ${b.serviceName}`, url: b.deleteUrl, irreversible: true });
          }
        } else if (resp.status === 404) {
          console.log(`  ${badge('pass', 'clean')}  No public breaches found for ${email}.\n`);
        }
      } catch {
        console.log(`  ${badge('warn', 'offline')}  Could not reach XposedOrNot — skipped cleanly.\n`);
      }
    } else if (email && !EMAIL_RE.test(email)) {
      console.log(`  ${style.muted('→ Not a valid email format — skipped.')}\n`);
    } else {
      console.log(`  ${style.muted('→ Skipped.')}\n`);
    }
    summary.completedSteps = 3;

    // STEP 4 / 5 — Minimum-Cut Password Triage (Optional)
    console.log(renderCard('STEP 4 / 5 · Local password review', [
      'Prioritize short, reused and potentially exposed passwords.',
    ]));
    const csvInput = await ask(rl, '  Path to exported passwords.csv (or press [Enter] to skip): ');
    if (csvInput === null) { summary.aborted = true; return summary; }
    if (csvInput) {
      const resolved = path.resolve(csvInput.replace(/^~/, os.homedir()));
      if (fs.existsSync(resolved) && fs.lstatSync(resolved).isFile()) {
        const { buildRiskGraph } = await import('../backend/riskGraph.js');
        const rg = buildRiskGraph({ csvText: fs.readFileSync(resolved, 'utf8') });
        console.log(`  ${badge('pass', 'triaged')}  ${rg.summary.headline}\n`);
        for (const i of rg.minimumCutQueue.slice(0, 8)) {
          actions.push({ id: `pw_${i.rank}`, category: i.action, target: i.domain || i.name, exactAction: `${i.action.replace(/_/g, ' ')} on ${i.domain || i.name} (queue weight ${i.cumulativeWeightPct}%)`, url: i.targetUrl || '', irreversible: i.action === 'delete_account' });
        }
      } else {
        console.log(`  ${badge('warn', 'not found')}  File not found (${resolved}) — skipped.\n`);
      }
    } else {
      console.log(`  ${style.muted('→ Skipped.')}\n`);
    }
    summary.completedSteps = 4;

    // STEP 5 / 5 — Unused Google OAuth Apps + Action Plan Approval
    console.log(renderCard('STEP 5 / 5 · Unused OAuth Apps & Human-Gated Action Plan', [
      'Stage any unused third-party Google OAuth apps for Tier-3 exact-name confirmation.',
    ]));
    const oauthInput = await ask(rl, '  Unused OAuth apps to revoke, comma-separated (or [Enter] to skip): ');
    if (oauthInput === null) { summary.aborted = true; return summary; }
    for (const app of oauthInput.split(',').map((s) => s.trim()).filter(Boolean)) {
      actions.push({ id: 'oauth_' + (actions.length + 1), category: 'revoke_oauth', target: app, exactAction: `Open Google Connections (?filters=3,4) and revoke "${app}"`, url: 'https://myaccount.google.com/connections?filters=3,4', irreversible: true });
    }
    if (!actions.length) {
      actions.push({ id: 'google_results_about_you', category: 'deindex_google', target: 'Google Results About You', exactAction: 'Review Google Results About You monitoring settings', url: GOOGLE_REMOVAL_TOOLS.resultsAboutYou, irreversible: false });
    }

    const plan = buildActionPlan({ actions });
    summary.plannedActions = plan.totalActions;
    const planDir = path.join(os.homedir(), '.disappear-local');
    fs.mkdirSync(planDir, { recursive: true, mode: 0o700 });
    const planPath = path.join(planDir, 'plan.json');
    writePrivate(planPath, plan);

    console.log(renderCard(`Staged Action Plan · ${plan.totalActions} Actions (all approved=false)`, [
      ...plan.actions.map((a) => `${style.bold(`#${a.rank}`)} ${a.irreversible ? badge('irreversible', 'Tier 3') : badge('warn', 'Tier 2')}  ${style.bold(a.target)} ${style.dim('— ' + a.exactAction)}`),
      '', `${style.dim('Saved to:')} ${planPath} (0600)`,
    ]));
    summary.completedSteps = 5;

    const go = await ask(rl, offline ? '  Saved offline. Press [Enter] to finish: ' : '  Review & approve actions step-by-step now? [y] Yes / [Enter] Finish: ');
    rl.close();
    if (!offline && go && /^(y|yes)$/i.test(go)) {
      await executeActionPlan(plan, { isInteractiveTty, input, output });
    } else {
      console.log(`\n  ${style.pineBold('✓ Done.')} Run ${style.bold(`node cli/disappear.js act --plan ${planPath}`)} whenever you're ready.\n`);
    }
    return summary;
  } finally {
    try { rl.close(); } catch { /* already closed */ }
  }
}
