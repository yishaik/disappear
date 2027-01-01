import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { buildActionPlan } from './executor.js';
import { resolveAction } from './actions.js';
import { readPrivate, writePrivate } from '../shared/privateFiles.js';

export const VALID_STATUSES = new Set([
  'pending', 'prefilled', 'awaiting_approval', 'submitted', 'blocked_captcha', 'blocked_auth', 'skipped', 'done',
]);
const TERMINAL = new Set(['submitted', 'skipped', 'done']);
const TTL = 60 * 86400_000;
const digest = data => createHash('sha256').update(JSON.stringify(data)).digest('hex');

export function defaultStatePath() {
  return path.join(os.homedir(), '.disappear-local', 'state.json');
}

// This is a preview, not an execution channel. Never emit instructions to act as the user.
export function compileRunbook(plan, { email = '', fullName = '', framework = 'combined' } = {}) {
  const validated = buildActionPlan({ actions: plan.actions });
  const steps = validated.actions.map(act => {
    const { recipe, recipient } = resolveAction(act);
    return {
      id: act.id, rank: act.rank, tier: act.tier, category: act.category,
      target: act.target, irreversible: act.irreversible, exactAction: act.exactAction,
      recipeType: recipe, url: act.url, reviewOnly: act.reviewOnly,
      requiresHumanApproval: true, stopBeforeSubmit: true, canExecute: false,
      prepSteps: ['Show this local preview to the user. Leave external tools closed.'],
      approvalPrompt: act.reviewOnly ? 'Manual review only' : 'For the account holder to review in person: ' + act.exactAction,
      postApprovalSteps: [],
      emailDraft: recipe === 'local_draft' ? { to: recipient, requiresRecipientVerification: true } : null,
      statutoryDeadlineDays: framework === 'ccpa' ? 45 : 30,
    };
  });
  return {
    schemaVersion: '2.0.0', mode: 'local_preview', generatedAt: new Date().toISOString(),
    planKey: digest([plan.createdAt || null, steps, email, fullName, framework]),
    totalSteps: steps.length, steps,
  };
}

// Persist only queue metadata. No URL, email, name, free text, or executable instructions.
function project(item) {
  if (!/^[a-zA-Z0-9_.-]{1,200}$/.test(item.id) || !VALID_STATUSES.has(item.status) ||
      !Number.isSafeInteger(item.rank) || ![2, 3].includes(item.tier)) throw new Error('Invalid queue metadata');
  return {
    id: item.id, rank: item.rank, tier: item.tier, status: item.status,
    updatedAt: item.updatedAt, followUpBy: item.followUpBy || null,
    statutoryDeadlineDays: item.statutoryDeadlineDays === 45 ? 45 : 30,
  };
}

export function loadState(file = defaultStatePath()) {
  const raw = readPrivate(file);
  if (raw === null) return { items: [], missing: true };
  let state;
  try { state = JSON.parse(raw); } catch { throw new Error('Invalid state file'); }
  if (state.schemaVersion !== '2.0.0') {
    throw new Error('Legacy state cannot authorize work. Archive it and compile with a fresh --state path.');
  }
  if (!Array.isArray(state.items) || !Number.isFinite(state.expiresAt)) throw new Error('Invalid queue');
  if (state.expired === true) return { items: [], expired: true };
  if (state.expiresAt <= Date.now()) {
    writePrivate(file, { schemaVersion: '2.0.0', expiresAt: 0, expired: true, items: [] });
    return { items: [], expired: true };
  }
  return { planKey: state.planKey, expiresAt: state.expiresAt, items: state.items.map(project) };
}

function saveState(file, planKey, items) {
  return writePrivate(file, { schemaVersion: '2.0.0', planKey, expiresAt: Date.now() + TTL, items: items.map(project) });
}

export function summarizeState(items = []) {
  const totals = { total: items.length, pending: 0, prefilled: 0, awaitingApproval: 0, submitted: 0, blocked: 0, skipped: 0, done: 0 };
  for (const { status } of items) {
    if (status.startsWith('blocked_')) totals.blocked++;
    else if (status === 'awaiting_approval') totals.awaitingApproval++;
    else totals[status]++;
  }
  return totals;
}

export function syncRunbookToState(runbook, file = defaultStatePath()) {
  const previous = loadState(file);
  const prior = new Map(previous.planKey === runbook.planKey ? previous.items.map(it => [it.id, it]) : []);
  const items = runbook.steps.map(step => project({
    status: 'pending', updatedAt: new Date().toISOString(), ...prior.get(step.id), ...step,
  }));
  const statePath = saveState(file, runbook.planKey, items);
  return { statePath, summary: summarizeState(items), items };
}

export function getNextAction(file = defaultStatePath()) {
  const state = loadState(file);
  const summary = summarizeState(state.items);
  const item = ['pending', 'prefilled', 'awaiting_approval'].map(status => state.items.find(it => it.status === status)).find(Boolean);
  const remaining = state.items.filter(it => !TERMINAL.has(it.status)).length;
  return {
    statePath: path.resolve(file), done: remaining === 0 && !state.expired && !state.missing, expired: !!state.expired, missing: !!state.missing,
    remaining, summary, next: item ? { ...item, canExecute: false, requiresHumanApproval: true } : null,
  };
}

// Self-reported tracking is never consumed by the executor as authorization.
export function markActionStatus(file = defaultStatePath(), id, status) {
  if (!VALID_STATUSES.has(status)) throw new Error('Invalid tracking status');
  const state = loadState(file);
  const item = state.items.find(it => it.id === id);
  if (!item) throw new Error('Action is not part of this active plan');
  item.status = status;
  item.updatedAt = new Date().toISOString();
  if (status === 'submitted') item.followUpBy ||= new Date(Date.now() + item.statutoryDeadlineDays * 86400_000).toISOString().slice(0, 10);
  else if (status !== 'done') item.followUpBy = null;
  return { statePath: saveState(file, state.planKey, state.items), updated: item, summary: summarizeState(state.items), selfReported: true };
}
