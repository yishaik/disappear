import readline from 'node:readline/promises';
import { stdin as defaultInput, stdout as defaultOutput } from 'node:process';
import { resolveAction } from '../backend/actions.js';
import { findPlaybook, inferDomainTier } from '../backend/playbooks.js';
import { openBrowser, sanitizeExternalUrl, stripAnsi } from '../shared/csv.js';

export function buildAutopilotPlan({ queue = [], domains = [], limit = 15 } = {}) {
  const rawSteps = [];
  if (Array.isArray(queue) && queue.length) {
    for (const item of queue) {
      if (!['rotate_password', 'upgrade_passkey'].includes(item.action)) continue;
      const { url: targetUrl } = resolveAction({ category: item.action, target: item.domain, url: item.targetUrl });
      const playbook = findPlaybook(item.domain);
      if (!targetUrl || !playbook) continue;
      rawSteps.push({
        name: stripAnsi(playbook.name),
        domain: stripAnsi(item.domain),
        action: item.action || 'rotate_password',
        targetUrl,
        steps: playbook.steps?.length ? playbook.steps.map(stripAnsi) : ['Complete action and confirm with Passkey/2FA'],
        cumulativeWeightPct: item.cumulativeWeightPct ?? null,
      });
    }
  } else if (Array.isArray(domains) && domains.length) {
    for (const rawDomain of domains) {
      const pb = findPlaybook(rawDomain);
      const tier = inferDomainTier(rawDomain);
      const domain = pb?.domain || tier.domain;
      if (!pb || !domain || tier.tier === 'local_noise') continue;
      if (!pb.supportsPasskey && !pb.changePasswordUrl) continue;
      const action = pb.supportsPasskey ? 'upgrade_passkey' : 'rotate_password';
      const targetUrl = sanitizeExternalUrl(pb?.supportsPasskey ? pb.passkeyUrl : pb.changePasswordUrl);
      if (!targetUrl) continue;
      rawSteps.push({
        name: stripAnsi(pb?.name || domain),
        domain,
        action,
        targetUrl,
        steps: (pb?.steps || ['Verify login, then rotate password or enable Passkey']).map(stripAnsi),
        cumulativeWeightPct: null,
      });
    }
  }
  const steps = rawSteps.slice(0, Math.max(1, Number(limit) || 15)).map((s, i) => ({ rank: i + 1, ...s, humanConfirmRequired: true, autoSubmit: false }));
  return { mode: 'human_in_the_loop', autoSubmit: false, totalSteps: steps.length, steps };
}

export async function runAutopilot(
  plan,
  {
    dryRun = false,
    usePlaywright = false,
    isInteractiveTty = Boolean(process.stdin.isTTY && process.stdout.isTTY),
    input = defaultInput,
    output = defaultOutput,
  } = {}
) {
  if (dryRun) return { ...plan, executed: 0, browserHandoffs: 0, skipped: 0, aborted: false, dryRun: true };
  if (!isInteractiveTty) {
    return {
      ...plan,
      error: 'confirmation_required',
      message: 'Refusing to launch browser autopilot without an interactive human TTY. Pass --dry-run --json to preview.',
      executed: 0,
      skipped: 0,
      aborted: true,
      dryRun: false,
    };
  }
  let browser = null, page = null;
  if (usePlaywright) {
    try {
      const pw = await import('playwright');
      browser = await pw.chromium.launch({ headless: false });
      page = await (await browser.newContext()).newPage();
    } catch { console.error('Playwright not installed — falling back to default browser.'); }
  }
  const rl = readline.createInterface({ input, output });
  let browserHandoffs = 0, skipped = 0, aborted = false;
  try {
    console.log(`\nDisappear Local Browser Autopilot — ${plan.totalSteps} human-in-the-loop steps (Default = Skip)\n`);
    for (const step of plan.steps) {
      const risk = step.cumulativeWeightPct != null ? ` · Cumulative queue weight: ${step.cumulativeWeightPct}%` : '';
      console.log(`[${step.rank}/${plan.totalSteps}] ${stripAnsi(step.name)} (${step.action})${risk}\n  URL: ${step.targetUrl}`);
      for (const s of step.steps) console.log(`  • ${stripAnsi(s)}`);
      const ans = (await rl.question('  Open in browser? [y] Yes / [Enter] Skip / [q] Quit: ')).trim().toLowerCase();
      if (ans === 'q') { aborted = true; break; }
      if (!/^(y|yes)$/.test(ans)) { skipped += 1; continue; }
      if (page) await page.goto(step.targetUrl, { waitUntil: 'domcontentloaded' });
      else openBrowser(step.targetUrl);
      await rl.question('  Done with this site? Press [Enter] for next: ');
      browserHandoffs += 1;
    }
  } finally {
    rl.close();
    if (browser) await browser.close().catch(() => {});
  }
  return { ...plan, executed: 0, browserHandoffs, skipped, aborted, dryRun: false };
}
