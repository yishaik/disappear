import dns from 'node:dns/promises';
import net from 'node:net';
import { extractRegistrableDomain, isPrivateOrReservedIp, sanitizeExternalUrl } from '../shared/csv.js';

const PRIVACY_PATHS = ['/privacy', '/privacy-policy', '/legal/privacy-policy'];
const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const MAX_BODY_BYTES = 512 * 1024;
const MAX_REDIRECTS = 3;

function normalizePublicDomain(domain) {
  const clean = String(domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  if (!clean || !clean.includes('.') || net.isIP(clean)) return '';
  if (!/^[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]$/.test(clean)) return '';
  if (/(^localhost$|\.(local|internal|localhost|ts\.net|home\.arpa)$)/i.test(clean)) return '';
  return clean;
}

async function assertPublicHost(hostname) {
  const clean = normalizePublicDomain(hostname);
  if (!clean) return false;
  try {
    const addrs = await dns.lookup(clean, { all: true });
    if (!addrs.length) return false;
    return addrs.every((a) => !isPrivateOrReservedIp(a.address));
  } catch { return false; }
}

async function readBoundedText(res, maxBytes = MAX_BODY_BYTES) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) { chunks.push(value.subarray(0, value.byteLength - (total - maxBytes))); break; }
      chunks.push(value);
    }
  } finally { reader.cancel().catch(() => {}); }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

async function safeFetchHttps(startUrl, timeoutMs) {
  let current = sanitizeExternalUrl(startUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS && current; hop += 1) {
    const u = new URL(current);
    if (!(await assertPublicHost(u.hostname))) return null;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(current, {
        redirect: 'manual',
        signal: ctrl.signal,
        headers: { 'User-Agent': 'DisappearCLI/2.0 (Privacy Contact Verifier)', Accept: 'text/html,text/plain' },
      });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        res.body?.cancel().catch(() => {});
        if (!loc) return null;
        const next = new URL(loc, current);
        if (next.origin !== u.origin) return null;
        current = sanitizeExternalUrl(next.toString());
        continue;
      }
      if (!res.ok) { res.body?.cancel().catch(() => {}); return null; }
      const html = await readBoundedText(res);
      return { url: current, html };
    } catch { return null; }
    finally { clearTimeout(timer); }
  }
  return null;
}

const scoreEmail = (e) => (/^(privacy|dpo|dataprotection|gdpr|ccpa)@/.test(e) ? 0 : /^(legal|security|compliance)@/.test(e) ? 1 : /^(support|help|contact)@/.test(e) ? 2 : 3);

/**
 * Suggests a candidate privacy contact for a public domain via MX + bounded HTTPS privacy page lookup.
 * Never fabricates `privacy@<domain>` and rejects cross-domain regulator/vendor emails.
 */
export async function verifyPrivacyContact(rawDomain, { timeoutMs = 4500 } = {}) {
  const domain = normalizePublicDomain(rawDomain);
  if (!domain) return { domain: '', hasMx: false, verifiedEmail: '', candidates: [], sourceUrl: '', channel: 'portal_only' };
  const targetRegDomain = extractRegistrableDomain(domain);

  let hasMx = false;
  try { hasMx = (await dns.resolveMx(domain)).length > 0; } catch { hasMx = false; }
  if (!hasMx) return { domain, hasMx: false, verifiedEmail: '', candidates: [], sourceUrl: '', channel: 'portal_only' };

  for (const p of PRIVACY_PATHS) {
    const page = await safeFetchHttps(`https://${domain}${p}`, timeoutMs);
    if (!page) continue;
    const found = Array.from(new Set(
      (page.html.match(EMAIL_RE) || [])
        .map((e) => e.toLowerCase())
        .filter((e) => !/(example\.com|sentry\.io|w3\.org|schema\.org|\.(png|jpg|svg|webp|js|css)$)/.test(e))
        .filter((e) => extractRegistrableDomain(e.split('@')[1]) === targetRegDomain)
    )).sort((a, b) => scoreEmail(a) - scoreEmail(b));
    if (found.length) {
      return { domain, hasMx: true, candidate: found[0], verifiedEmail: '', candidates: found.slice(0, 5), sourceUrl: page.url, channel: 'manual_review' };
    }
  }
  return { domain, hasMx, verifiedEmail: '', candidates: [], sourceUrl: '', channel: 'portal_only' };
}
