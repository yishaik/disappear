import net from 'node:net';
import { execFile } from 'node:child_process';

const TWO_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'com.au', 'net.au', 'org.au', 'edu.au',
  'co.il', 'org.il', 'ac.il', 'gov.il', 'net.il', 'co.jp', 'ne.jp', 'or.jp', 'ac.jp',
  'com.br', 'net.br', 'org.br', 'co.nz', 'org.nz', 'govt.nz', 'co.za', 'org.za',
  'com.mx', 'org.mx', 'com.sg', 'com.hk', 'com.tw', 'com.cn', 'co.in', 'net.in', 'org.in', 'co.kr', 'com.tr', 'com.ar',
]);

const PRIVATE_HOST_RE = /(^localhost$|\.(local|localhost|internal|lan|home|corp|ts\.net|home\.arpa)$)/i;

export function isPrivateOrReservedIp(ip) {
  const s = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!s) return true;
  if (s.startsWith('::ffff:')) return isPrivateOrReservedIp(s.slice(7));
  if (net.isIPv4(s)) {
    const [a, b] = s.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
  }
  if (net.isIPv6(s)) {
    return s === '::' || s === '::1' || /^(fc|fd|fe[89ab]|ff)/i.test(s);
  }
  return true;
}

export function extractRegistrableDomain(rawHost) {
  const host = String(rawHost || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '').replace(/^www\./, '');
  if (!host || !host.includes('.')) return host;
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  return TWO_PART_SUFFIXES.has(lastTwo) && parts.length >= 3 ? parts.slice(-3).join('.') : lastTwo;
}

/** Validates public external HTTPS URLs; rejects userinfo, IPs, localhost, single-label, .local/.ts.net. */
export function sanitizeExternalUrl(raw, { allowHttp = false } = {}) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || /[\r\n\0]/.test(trimmed)) return '';
  try {
    const u = new URL(trimmed);
    if (u.protocol !== 'https:' && !(allowHttp && u.protocol === 'http:')) return '';
    if (u.username || u.password) return '';
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!host || !host.includes('.') || net.isIP(host) || PRIVATE_HOST_RE.test(host)) return '';
    return u.toString();
  } catch { return ''; }
}

/** Strips ANSI CSI/OSC escape sequences and C0/C1 control characters from untrusted terminal strings. */
export function stripAnsi(str) {
  return String(str ?? '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, '');
}

/** Cross-platform safe browser launcher (no cmd.exe shell interpolation on Windows). */
export function openBrowser(url) {
  const safe = sanitizeExternalUrl(url);
  if (!safe) return false;
  if (process.platform === 'darwin') {
    execFile('open', [safe], () => {});
  } else if (process.platform === 'win32') {
    execFile('rundll32.exe', ['url.dll,FileProtocolHandler', safe], () => {});
  } else if (process.env.WSL_DISTRO_NAME) {
    execFile('wslview', [safe], (err) => { if (err) execFile('xdg-open', [safe], () => {}); });
  } else {
    execFile('xdg-open', [safe], () => {});
  }
  return true;
}

/** RFC 4180 CSV parser (strips BOM, preserves multiline/spaces, unescapes ""). */
export function parseRfc4180Csv(rawText) {
  const text = String(rawText || '').replace(/^\uFEFF/, '');
  const rows = [];
  let row = [], field = '', inQuotes = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') { field += '"'; i += 1; }
        else inQuotes = false;
      } else field += ch;
    } else if (ch === '"' && !field.length) {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field); field = '';
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && text[i + 1] === '\n') i += 1;
      row.push(field);
      if (row.some((c) => c.length > 0)) rows.push(row);
      row = []; field = '';
    } else field += ch;
  }
  if (inQuotes) throw new Error('Unterminated CSV field');
  if (field.length || row.length) {
    row.push(field);
    if (row.some((c) => c.length > 0)) rows.push(row);
  }
  return rows;
}

// Share the schema between both commands. Titles, usernames, notes and URL paths
// may contain identifiers and never serve as labels for agent output.
export function passwordRows(text) {
  const [head, ...rows] = parseRfc4180Csv(text);
  if (!head || !rows.length) throw new Error('Expected an export header and at least one login');
  const names = head.map(h => h.trim().toLowerCase().replace(/[ -]+/g, '_'));
  const columns = choices => names.flatMap((name, i) => choices.includes(name) ? [i] : []);
  const password = columns(['password', 'login_password']);
  const url = columns(['url', 'website', 'origin', 'login_uri', 'login_url', 'uri', 'hostname']);
  if (password.length !== 1 || url.length > 1) throw new Error('Missing or ambiguous password export columns');
  const result = [];
  for (const row of rows) {
    if (row.length !== names.length) throw new Error('Password export row does not match the header');
    if (!row[password[0]]) continue;
    const raw = row[url[0]]?.trim() || '';
    let hostname = '';
    try {
      const parsed = new URL(raw.includes('://') ? raw : 'https://' + raw);
      if (['http:', 'https:'].includes(parsed.protocol) && !parsed.username && !parsed.password) {
        hostname = parsed.hostname.replace(/\.$/, '');
      }
    } catch { /* retain the password check without a site identifier */ }
    result.push({ url: hostname, password: row[password[0]] });
  }
  if (!result.length) throw new Error('No logins with a password were found');
  return result;
}
