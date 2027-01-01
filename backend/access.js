// An access session is a separate, owner-started process. A saved plan or status
// can never grant access. The caller can only request a subset of the owner's list.
import { DATA_BROKERS } from './directory.js';

const permissions = {
  gmail: 'Count messages matching two fixed security searches (Gmail read access).',
  drive: 'Check sharing on a sample of sensitive file names (Drive metadata read access).',
  calendar: 'Check visibility on upcoming primary-calendar events (event read access).',
  drafts: 'Create unsent, unaddressed Gmail drafts for the selected brokers once. Google also grants send permission to the application with gmail.compose.',
  github: 'Read repository counts and two-factor status with the active GitHub CLI account.',
};
export const brokerIds = DATA_BROKERS.map(b => b.id);

function bounded(value, fallback, max, option) {
  if (value === undefined) return fallback;
  if (!/^[1-9]\d*$/.test(value) || Number(value) > max) throw new Error(option + ' must be between 1 and ' + max);
  return Number(value);
}

function list(value, valid, option) {
  const values = typeof value === 'string' ? value.split(',').map(v => v.trim()) : [];
  if (!values.length || new Set(values).size !== values.length || values.some(v => !valid.includes(v))) {
    throw new Error('Choose distinct ' + option + ' values from ' + valid.join(', '));
  }
  return values;
}

export function accessPolicy({ allow, minutes, maxRuns, draftFor } = {}) {
  const allowed = list(allow, Object.keys(permissions), '--allow');
  const github = allowed.includes('github');
  if (github && allowed.length !== 1) throw new Error('Use a separate session for each provider.');
  if (allowed.includes('drafts') !== (draftFor !== undefined)) {
    throw new Error('Gmail drafts require both drafts in --allow and an explicit --draft-for list.');
  }
  const targets = draftFor === undefined ? [] : list(draftFor, brokerIds, '--draft-for');
  return Object.freeze({
    provider: github ? 'github' : 'google',
    allowed: Object.freeze(allowed),
    minutes: bounded(minutes, 15, 60, '--minutes'),
    maxRuns: bounded(maxRuns, 10, 100, '--max-runs'),
    targets: Object.freeze(targets),
    descriptions: allowed.map(k => permissions[k]),
  });
}

export function approvedDraft(id, account) {
  const broker = DATA_BROKERS.find(b => b.id === id);
  if (!broker) throw new Error('Unknown broker');
  const subject = 'Privacy request for ' + broker.serviceName;
  const body = [
    'Hello ' + broker.serviceName + ' privacy team,', '',
    'Please remove my public listing and suppress further publication of my personal information.',
    'Please tell me how to verify my identity using your official request process.', '',
    'Thank you.',
  ].join('\r\n');
  return ['From: ' + account, 'Subject: ' + subject, 'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8', '', body].join('\r\n');
}

export function selectActions(policy, only) {
  const requested = only === undefined ? policy.allowed.filter(k => k !== 'drafts') : list(only, policy.allowed, '--only');
  if (!requested.length) throw new Error('Select --only drafts explicitly.');
  return requested;
}

export function createSession(policy, provider, log, now = Date.now) {
  const startedAt = now();
  const expiresAt = Math.min(startedAt + policy.minutes * 60_000, provider.expiresAt);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= startedAt) throw new Error('Provider authorization has expired.');
  const controller = new AbortController();
  let runs = 0, busy = false, draftsAttempted = false;
  const close = () => controller.abort();
  function expired() {
    const time = now();
    if (time >= expiresAt || time < startedAt) close();
    return controller.signal.aborted;
  }
  const status = () => ({
    active: !expired() && runs < policy.maxRuns, provider: policy.provider, allowed: policy.allowed,
    expiresAt: new Date(expiresAt).toISOString(), remainingRuns: policy.maxRuns - runs,
    busy, draftsAttempted, draftLimit: policy.targets.length,
  });
  async function run(only) {
    if (expired() || runs >= policy.maxRuns) return { error: 'session_closed' };
    if (busy) return { error: 'busy' };
    let selected;
    try { selected = selectActions(policy, only); } catch { return { error: 'not_granted' }; }
    if (draftsAttempted && selected.includes('drafts')) return { error: 'drafts_already_attempted' };
    busy = true;
    runs++;
    const results = {};
    try {
      for (const action of selected) {
        if (expired()) return { error: 'session_closed' };
        // Reserve before dispatch. Never retry a write after an ambiguous response.
        if (action === 'drafts') draftsAttempted = true;
        log({ event: 'requested', action, run: runs });
        try {
          results[action] = await provider.perform(action, controller.signal);
        } catch {
          results[action] = { status: action === 'drafts' ? 'outcome_unknown' : 'failed' };
        }
        log({ event: 'result', action, run: runs, status: results[action].status });
        if (expired()) return { error: 'session_closed' };
      }
      return { ...status(), busy: false, results };
    } catch {
      close();
      return { error: 'audit_failed' };
    } finally { busy = false; }
  }
  return { expiresAt, run, status, close };
}
