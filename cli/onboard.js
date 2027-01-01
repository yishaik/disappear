import fs from 'node:fs';
import { writePrivate } from '../shared/privateFiles.js';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as defaultInput, stdout as defaultOutput } from 'node:process';
import { renderCloakBanner, renderCard, renderRiskBar, badge, style } from './tui.js';
import { multiSelect, singleSelect } from './prompt.js';
import { auditLocalMachine, runDoctorAndDevAudit, auditGoogleWorkspace } from '../backend/auditors.js';
import { buildActionPlan, executeActionPlan } from '../backend/executor.js';
import { GOOGLE_REMOVAL_TOOLS } from '../backend/mentionsRadar.js';

const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

const DATA_SOURCES = [
  { value: 'local', label: 'Local Machine, SSH & Git Hygiene', hint: '0 auth · FileVault, ~/.ssh, .env, git secrets', checked: true },
  { value: 'breaches', label: 'Public Breach Scan (Email)', hint: 'Requires --live and sends your email to XposedOrNot', checked: true },
  { value: 'passwords', label: 'Password Manager CSV Triage', hint: 'Local analysis of a sensitive export', checked: false },
  { value: 'google', label: 'Google Workspace (Gmail · Drive · Calendar)', hint: 'optional CLI · zero-auth fallbacks included', checked: false },
  { value: 'dev', label: 'GitHub & Developer CLIs (gh / cloud / stripe)', hint: 'optional read-only `gh` check + key playbooks', checked: false },
  { value: 'mentions', label: 'Data Brokers & Web Mentions Radar', hint: '0 auth · 12 brokers + Google Results About You', checked: false },
];

async function ask(rl, prompt) {
  try { return (await rl.question(prompt)).trim(); }
  catch { return null; }
}

/**
 * Full 5-Phase Guided CLI Onboarding:
 * 1) Multi-select data sources -> 2) Onboard each selected source ->
 * 3) Grounded findings -> 4) Multi-select removals & choose HOW -> 5) Stage plan & optional act.
 */
export async function runOnboard({
  offline = true,
  input = defaultInput,
  output = defaultOutput,
  isInteractiveTty = Boolean(process.stdin.isTTY && process.stdout.isTTY),
  useLinePrompts = false,
} = {}) {
  const summary = { selectedSources: [], findingsCount: 0, selectedRemovals: 0, removalMethod: '', planPath: '', aborted: false };
  console.log(renderCloakBanner({ subtitle: 'GUIDED ONBOARDING · LOCAL PREVIEW' }));

  const sharedRl = useLinePrompts ? readline.createInterface({ input, output }) : null;
  const getRl = () => sharedRl || readline.createInterface({ input, output });

  try {
    // PHASE 1: Multi-select data sources
    console.log(renderCard('PHASE 1 / 4 · Choose Data Sources to Integrate', [
      'Every integration is optional — pick only what you want to audit today.',
    ]));
    const selectedSources = await multiSelect({
      title: 'Select data sources:',
      options: DATA_SOURCES,
      input,
      output,
      rl: sharedRl,
    });
    summary.selectedSources = selectedSources;
    if (!selectedSources.length) {
      console.log(`  ${style.muted('No sources selected. Run `node cli/disappear.js onboard` anytime.')}\n`);
      return summary;
    }

    // PHASE 2: Onboard & collect findings for each selected source
    const rl = getRl();
    const candidates = []; // { id, category, target, exactAction, url, privacyEmail, irreversible, source }
    const findingLines = [];
    let userEmail = '';

    try {
      if (selectedSources.includes('local')) {
        const local = await auditLocalMachine({ live: !offline && process.platform === 'darwin' });
        findingLines.push(`${badge(local.score >= 80 ? 'pass' : 'warn', `Shield ${local.score}%`)}  Local Machine: ${renderRiskBar(local.score)}`);
        for (const c of local.checks) {
          if (c.status === 'fail' || c.status === 'warn') {
            findingLines.push(`  ${badge(c.status, c.status)} ${c.title} — ${c.detail}`);
          }
          if (c.id === 'ssh_dir_perms' && c.status === 'fail') {
            candidates.push({ id: 'fix_ssh_perms', category: 'fix_ssh_perms', target: '~/.ssh', exactAction: 'Tighten ~/.ssh directory permissions to 0700', url: '', privacyEmail: '', irreversible: false, source: 'local' });
          }
        }
      }

      if (selectedSources.includes('breaches')) {
        console.log(renderCard('ONBOARD · Public Breach Scan (0 Auth)', [
          'Queries XposedOrNot for public breaches, dedupes by domain, and separates uncontactable combo-lists.',
        ]));
        const email = await ask(rl, offline ? '  Offline. Email scan skipped. Press [Enter] to continue: ' : '  Send email address to XposedOrNot (or [Enter] to skip): ');
        if (email === null) { summary.aborted = true; return summary; }
        if (email && !offline && EMAIL_RE.test(email)) {
          userEmail = email.toLowerCase();
          const [{ enrichServiceInfo, classifySeverity, dedupeBreachesByDomain }, { findPlaybook }] = await Promise.all([
            import('../backend/directory.js'),
            import('../backend/playbooks.js'),
          ]);
          try {
            const resp = await fetch(`https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(userEmail)}`, {
              redirect: 'error', signal: AbortSignal.timeout(8000),
              headers: { 'User-Agent': 'DisappearCLI/2.0', Accept: 'application/json' },
            });
            if (resp.ok) {
              const items = (await resp.json()).ExposedBreaches.breaches_details.map((it) => {
                const name = String(it.breach || 'Unknown').trim();
                const exposedData = String(it.xposed_data || '').split(/[;,]/).map((s) => s.trim()).filter(Boolean);
                const pb = findPlaybook(it.domain || name);
                const e = enrichServiceInfo(name, it.domain || '');
                return { serviceName: name, domain: pb?.domain || e.domain, isComboList: Boolean(e.isComboList), breachDate: it.xposed_date || 'Unknown', exposedData, severity: classifySeverity(exposedData), deleteUrl: pb?.deleteUrl || e.deleteUrl, privacyEmail: pb ? (pb.privacyContactCandidate || '') : e.privacyEmail };
              });
              const deduped = dedupeBreachesByDomain(items);
              const actionable = deduped.filter((b) => !b.isComboList);
              findingLines.push(`${badge(actionable.length ? 'warn' : 'pass', `${actionable.length} breaches`)}  Email scan (${userEmail}): ${actionable.length} actionable (${deduped.length - actionable.length} combo-lists separated)`);
              for (const b of actionable.slice(0, 8)) {
                candidates.push({ id: 'breach_' + (candidates.length + 1), category: 'manual_review', target: b.domain || b.serviceName, exactAction: `Review breach report for ${b.serviceName}`, url: b.deleteUrl, privacyEmail: b.privacyEmail, irreversible: true, source: 'breaches' });
              }
            } else if (resp.status === 404) {
              findingLines.push(`${badge('pass', 'clean')}  Email scan (${userEmail}): 0 public breaches found`);
            } else throw new Error('Provider unavailable');
          } catch {
            findingLines.push(`${badge('warn', 'offline')}  Email scan skipped (XposedOrNot unreachable)`);
          }
        }
      }

      if (selectedSources.includes('passwords')) {
        console.log(renderCard('ONBOARD · Password Manager CSV Triage (local)', [
          'Use a private local terminal. Keep the export and output away from chat and shared drives.',
          '',
          `${style.bold('How to export your passwords CSV (takes ~15 sec):')}`,
          `  ${style.bold('Chrome:')}          Open chrome://password-manager/settings → Export passwords → Download file`,
          `  ${style.bold('Apple Passwords:')} Open Passwords app (Mac) → File → Export All Passwords to File…`,
          `  ${style.bold('1Password:')}       Open 1Password desktop → File → Export → All Items → CSV`,
          `  ${style.bold('Bitwarden:')}       Settings / Tools → Export Vault → Format: .csv`,
          `  ${style.bold('Firefox:')}         Open about:logins → ⋯ menu (top-right) → Export Logins…`,
          '',
          `${style.dim('Tip:')} Drag & drop the exported .csv straight into this terminal window (delete the CSV after!).`,
        ]));
        const csvIn = await ask(rl, '  Path to passwords.csv (or [Enter] to skip): ');
        if (csvIn === null) { summary.aborted = true; return summary; }
        if (csvIn) {
          const cleaned = csvIn.trim().replace(/^['"]+|['"]+$/g, '').replace(/\\([ ()'"&])/g, '$1').trim();
          const resolved = path.resolve(cleaned.replace(/^~/, os.homedir()));
          if (fs.existsSync(resolved) && fs.lstatSync(resolved).isFile()) {
            const { buildRiskGraph } = await import('../backend/riskGraph.js');
            const rg = buildRiskGraph({ csvText: fs.readFileSync(resolved, 'utf8') });
            findingLines.push(`${badge('warn', `${rg.summary.minimumCutCount} priority items`)}  Password Triage: ${rg.summary.headline}`);
            for (const i of rg.minimumCutQueue.slice(0, 8)) {
              candidates.push({ id: `pw_${i.rank}`, category: i.action, target: i.domain || i.name, exactAction: `${i.action.replace(/_/g, ' ')} on ${i.domain || i.name} (queue weight ${i.cumulativeWeightPct}%)`, url: i.targetUrl || '', privacyEmail: i.privacyContactCandidate || '', irreversible: i.action === 'delete_account', source: 'passwords' });
            }
            console.log(`  ${badge('pass', 'triaged')}  ${rg.summary.headline}`);
            console.log(`  ${style.ochre('Reminder:')} Delete ${resolved} (and empty Trash) once you finish!\n`);
          } else {
            findingLines.push(`${badge('warn', 'skipped')}  CSV not found: ${resolved}`);
          }
        }
      }

      if (selectedSources.includes('google')) {
        const ws = await auditGoogleWorkspace({ live: !offline });
        const ready = ['gmail', 'drive', 'calendar'].filter((k) => ws.onboarding[k].status === 'ready');
        console.log(renderCard('ONBOARD · Google Workspace (Gmail · Drive · Calendar)', [
          `Detected local CLIs: ${ready.length ? ready.join(', ') : 'None (zero-auth fallbacks active)'}`,
          `OAuth Alerts: ${ws.gmail.oauthAlerts?.length ?? 'unknown'} · Sensitive Drive Files: ${ws.drive.sensitiveFiles?.length ?? 'unknown'} · Calendar Events: ${ws.calendar.upcomingEvents?.length ?? 'unknown'}`,
          `Google connections URL: ${ws.gmail.fallbackUrl}`,
        ]));
        findingLines.push(`${badge('info', 'Google')}  CLIs detected: ${ready.join(', ') || 'none'} · OAuth alerts: ${ws.gmail.oauthAlerts?.length ?? 'unknown'} · Drive files: ${ws.drive.sensitiveFiles?.length ?? 'unknown'}`);
        const oauthIn = await ask(rl, '  Unused Google OAuth apps to revoke, comma-separated (or [Enter] to skip): ');
        if (oauthIn === null) { summary.aborted = true; return summary; }
        for (const app of oauthIn.split(',').map((s) => s.trim()).filter(Boolean)) {
          candidates.push({ id: 'oauth_' + (candidates.length + 1), category: 'revoke_oauth', target: app, exactAction: `Revoke Google OAuth access for "${app}"`, url: 'https://myaccount.google.com/connections?filters=3,4', privacyEmail: '', irreversible: true, source: 'google' });
        }
      }

      if (selectedSources.includes('dev')) {
        const dev = await runDoctorAndDevAudit({ live: !offline });
        const ready = dev.tools.filter((t) => t.status === 'ready').map((t) => t.id);
        findingLines.push(`${badge(ready.length ? 'pass' : 'info', `${ready.length}/8 CLIs`)}  Dev Stack: ${ready.join(', ') || 'none detected'}`);
        if (dev.liveGithub) {
          findingLines.push(`  GitHub @${dev.liveGithub.login} · 2FA=${dev.liveGithub.twoFactorEnabled} · SSH keys=${dev.liveGithub.sshKeyCount}`);
        }
        candidates.push({ id: 'dev_github_keys', category: 'rotate_key', target: 'GitHub Security & PATs', exactAction: 'Verify Passkey 2FA & rotate stale PATs / SSH keys', url: 'https://github.com/settings/security', privacyEmail: '', irreversible: false, source: 'dev' });
      }

      if (selectedSources.includes('mentions')) {
        console.log(renderCard('ONBOARD · Data Brokers & Web Mentions Radar (0 Auth)', [
          'Enables Google Results About You (home address, phone, Gov IDs) + 12 people-search broker opt-outs.',
        ]));
        const fullName = await ask(rl, '  Your full name for OSINT dorks (or [Enter] to skip): ');
        if (fullName === null) { summary.aborted = true; return summary; }
        if (fullName) {
          const { buildMentionDorks } = await import('../backend/mentionsRadar.js');
          const dorks = buildMentionDorks({ fullName, email: userEmail });
          findingLines.push(`${badge('info', `${dorks.length} dorks`)}  Web Mentions Radar ready for "${fullName}"`);
        }
        candidates.push(
          { id: 'google_results_about_you', category: 'deindex_google', target: 'Google Results About You', exactAction: 'Review Google Results About You monitoring settings', url: GOOGLE_REMOVAL_TOOLS.resultsAboutYou, privacyEmail: '', irreversible: false, source: 'mentions' },
          { id: 'broker_whitepages', category: 'delete_account', target: 'Whitepages', exactAction: 'Review Whitepages suppression options', url: 'https://www.whitepages.com/suppression-requests', privacyEmail: 'privacy@whitepages.com', irreversible: true, source: 'mentions' },
        );
      }
    } finally {
      if (!sharedRl) rl.close();
    }

    // PHASE 3: Findings Summary
    summary.findingsCount = candidates.length;
    console.log(renderCard(`PHASE 2 / 4 · Grounded Findings (${candidates.length} actionable items)`, findingLines.length ? findingLines : ['No findings returned.']));

    if (!candidates.length) {
      console.log(`  ${style.pineBold('No items queued. Check for skipped or failed sources.')}\n`);
      return summary;
    }

    // PHASE 4: Multi-select WHICH data to remove & choose HOW
    console.log(renderCard('PHASE 3 / 4 · Select What to Remove & How', [
      'Choose the exact items you want in your Action Plan (nothing executes without your approval).',
    ]));
    const pickedIds = await multiSelect({
      title: 'Select items to remediate / remove:',
      options: candidates.map((c) => ({
        value: c.id,
        label: `${c.irreversible ? '[TIER 3]' : '[TIER 2]'} ${c.target}`,
        hint: c.exactAction,
        checked: true,
      })),
      input,
      output,
      rl: sharedRl,
    });

    const chosen = candidates.filter((c) => pickedIds.includes(c.id));
    summary.selectedRemovals = chosen.length;
    if (!chosen.length) {
      console.log(`  ${style.muted('No items selected — exiting cleanly with 0 changes.')}\n`);
      return summary;
    }

    const method = await singleSelect({
      title: 'How would you like to process selected removals?',
      options: [
        { value: 'portal_and_act', label: offline ? 'Save plan (offline)' : 'Review now in your terminal', hint: offline ? 'No browser actions' : 'Confirm each action separately' },
        { value: 'gdpr_drafts', label: 'Show candidate contacts and save plan.json', hint: 'Confirm each recipient independently before using it' },
        { value: 'plan_only', label: 'Save to ~/.disappear-local/plan.json for later', hint: 'Run `node cli/disappear.js act --plan ~/.disappear-local/plan.json` whenever ready' },
      ],
      defaultIndex: offline ? 2 : 0,
      input,
      output,
      rl: sharedRl,
    });
    summary.removalMethod = method;

    const plan = buildActionPlan({ actions: chosen });
    const planDir = path.join(os.homedir(), '.disappear-local');
    fs.mkdirSync(planDir, { recursive: true, mode: 0o700 });
    const planPath = path.join(planDir, 'plan.json');
    writePrivate(planPath, plan);
    summary.planPath = planPath;

    if (method === 'gdpr_drafts') {
      const draftLines = chosen.map((c) =>
        c.privacyEmail
          ? `${badge('info', 'check recipient')}  ${style.bold(c.target)} → ${c.privacyEmail} (GDPR Art. 17 / CCPA §1798.105)`
          : `${badge('info', 'portal only')}     ${style.bold(c.target)} → ${c.url || 'Manual portal'}`
      );
      console.log(renderCard('PHASE 4 / 4 · Candidate Channels & Plan Saved', [...draftLines, '', `Plan saved: ${planPath} (0600)`]));
      if (!offline && !sharedRl) {
        const confirmRl = readline.createInterface({ input, output });
        const runNow = await ask(confirmRl, '  Run `node cli/disappear.js act` step-by-step right now? [y/N]: ');
        confirmRl.close();
        if (!offline && runNow && /^(y|yes)$/i.test(runNow)) {
          if (typeof input.resume === 'function') input.resume();
          await executeActionPlan(plan, { isInteractiveTty, input, output });
        }
      }
    } else if (!offline && method === 'portal_and_act') {
      console.log(renderCard('PHASE 4 / 4 · Running `node cli/disappear.js act` (3-Tier Human Approval Gate)', [`Plan saved: ${planPath} (0600)`]));
      if (typeof input.resume === 'function') input.resume();
      await executeActionPlan(plan, { isInteractiveTty, input, output });
    } else {
      console.log(renderCard('PHASE 4 / 4 · Action Plan Staged (0 Mutations Executed)', [
        `Saved ${plan.totalActions} actions (all approved=false) to: ${planPath}`,
        `Run ${style.bold(`node cli/disappear.js act --plan ${planPath}`)} whenever you're ready to approve step-by-step.`,
      ]));
    }
    return summary;
  } finally {
    if (sharedRl) try { sharedRl.close(); } catch { /* closed */ }
  }
}
