import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { approvedDraft } from './access.js';
import { projectDrive } from './auditors.js';

const execute = promisify(execFile);
const googleScopes = {
  gmail: 'gmail.readonly', drive: 'drive.metadata.readonly', calendar: 'calendar.events.readonly', drafts: 'gmail.compose',
};
export function requestedScopes(policy) {
  return ['openid', 'email', ...policy.allowed.map(k => 'https://www.googleapis.com/auth/' + googleScopes[k])];
}

export function checkAccount(provider, value) {
  if (typeof value !== 'string' || value.length > 254 || value !== value.trim()) throw new Error('Invalid account');
  const rule = provider === 'github' ? /^[a-z\d][a-z\d-]{0,38}$/i : /^[a-z\d._%+-]+@[a-z\d.-]+\.[a-z]{2,}$/i;
  if (!rule.test(value)) throw new Error('Enter the expected primary email or GitHub login.');
  return value.toLowerCase();
}

export async function githubProvider(account, exec = execute) {
  const expected = checkAccount('github', account);
  const user = async signal => {
    const { stdout } = await exec('gh', ['api', '--hostname', 'github.com', '--method', 'GET', 'user',
      '--jq', '{id, login, two_factor_authentication, public_repos, owned_private_repos}'], {
      encoding: 'utf8', timeout: 10000, maxBuffer: 16384, signal, windowsHide: true,
      env: { ...process.env, GH_PROMPT_DISABLED: '1', GH_NO_UPDATE_NOTIFIER: '1' },
    });
    const u = JSON.parse(stdout);
    if (!Number.isSafeInteger(u.id) || u.id <= 0 || checkAccount('github', u.login) !== expected) throw new Error('Account mismatch');
    return u;
  };
  const { id } = await user();
  const count = value => Number.isSafeInteger(value) && value >= 0 ? value : null;
  return {
    expiresAt: Number.MAX_SAFE_INTEGER,
    async perform(action, signal) {
      if (action !== 'github') throw new Error('Not granted');
      const u = await user(signal);
      if (u.id !== id) throw new Error('Account changed');
      return {
        status: 'queried', twoFactorEnabled: typeof u.two_factor_authentication === 'boolean' ? u.two_factor_authentication : null,
        publicRepos: count(u.public_repos), privateRepos: count(u.owned_private_repos),
      };
    },
  };
}

function page(data, key) {
  const rows = data[key] ?? (key === 'messages' && data.resultSizeEstimate === 0 ? [] : null);
  if (!Array.isArray(rows) || rows.length > 20 || !rows.every(row => row && typeof row === 'object' && !Array.isArray(row))) {
    throw new Error('Invalid provider response');
  }
  return { rows, sampled: Boolean(data.nextPageToken || data.incompleteSearch) };
}

export async function googleProvider(policy, account, token, request = fetch) {
  const expected = checkAccount('google', account);
  const granted = new Set(String(token.scope).split(' ').map(s => s === 'https://www.googleapis.com/auth/userinfo.email' ? 'email' : s));
  const required = requestedScopes(policy);
  if (required.length !== granted.size || !required.every(scope => granted.has(scope)) ||
      typeof token.access_token !== 'string' || !token.access_token || token.token_type !== 'Bearer' ||
      !Number.isInteger(token.expires_in) || token.expires_in <= 30) throw new Error('Unexpected Google grant');
  const expiresAt = Date.now() + (token.expires_in - 30) * 1000;
  const bearer = 'Bearer ' + token.access_token;
  async function google(url, params, signal, payload) {
    signal?.throwIfAborted();
    const endpoint = new URL(url);
    endpoint.search = new URLSearchParams(params).toString();
    const timeout = AbortSignal.timeout(10000);
    const response = await request(endpoint.href, {
      redirect: 'error', signal: signal ? AbortSignal.any([timeout, signal]) : timeout,
      method: payload ? 'POST' : 'GET',
      headers: { Authorization: bearer, ...(payload && { 'Content-Type': 'application/json' }) },
      body: payload && JSON.stringify(payload),
    });
    if (!response.ok) throw new Error('Google request failed');
    return response.json();
  }
  const identity = await google('https://openidconnect.googleapis.com/v1/userinfo', {});
  if (!identity.sub || identity.email_verified !== true || checkAccount('google', identity.email) !== expected) {
    throw new Error('Google account mismatch');
  }

  const messages = async (q, signal) => {
    const data = await google('https://gmail.googleapis.com/gmail/v1/users/me/messages',
      { q, maxResults: 20, fields: 'messages(id),nextPageToken,resultSizeEstimate' }, signal);
    const { rows, sampled } = page(data, 'messages');
    return { count: rows.length, sampled };
  };
  const operations = {
    async gmail(signal) {
      const [oauth, breaches] = await Promise.all([
        messages('subject:"was granted access to your Google Account"', signal),
        messages('{subject:"data breach" subject:"security incident" subject:"unauthorized access"}', signal),
      ]);
      return { status: 'queried', oauth, breaches };
    },
    async drive(signal) {
      const data = await google('https://www.googleapis.com/drive/v3/files', {
        spaces: 'drive', pageSize: 20,
        q: "trashed = false and (name contains 'passport' or name contains 'password' or name contains 'recovery' or name contains '.env')",
        fields: 'nextPageToken,incompleteSearch,files(shared,permissions(type,role,deleted))',
      }, signal);
      const { rows, sampled } = page(data, 'files');
      const audience = { anyone: 0, domain: 0, restricted: 0, private: 0, unknown: 0 };
      for (const row of rows) audience[projectDrive(row).audience]++;
      return { status: 'queried', matches: rows.length, sampled, audience };
    },
    async calendar(signal) {
      const now = Date.now();
      const data = await google('https://www.googleapis.com/calendar/v3/calendars/primary/events', {
        singleEvents: true, orderBy: 'startTime', maxResults: 20,
        timeMin: new Date(now).toISOString(), timeMax: new Date(now + 30 * 86400_000).toISOString(),
        fields: 'nextPageToken,items(visibility)',
      }, signal);
      const { rows, sampled } = page(data, 'items');
      return { status: 'queried', events: rows.length, sampled, explicitlyPublic: rows.filter(e => e.visibility === 'public').length };
    },
    async drafts(signal) {
      let created = 0;
      for (const id of policy.targets) {
        try {
          const raw = Buffer.from(approvedDraft(id, expected)).toString('base64url');
          const draft = await google('https://gmail.googleapis.com/gmail/v1/users/me/drafts', { fields: 'id' }, signal, { message: { raw } });
          if (!draft.id) throw new Error('Unconfirmed draft');
          created++;
        } catch {
          return { status: 'outcome_unknown', confirmed: created, unattempted: policy.targets.length - created - 1 };
        }
      }
      return { status: 'created', confirmed: created };
    },
  };
  return {
    expiresAt,
    async perform(action, signal) {
      if (!policy.allowed.includes(action) || !Object.hasOwn(operations, action)) throw new Error('Not granted');
      return operations[action](signal);
    },
  };
}
