import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractRegistrableDomain } from '../shared/csv.js';

const PLAYBOOKS_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'playbooks', 'sites.json');
const ALIASES = { 'twitter.com': 'x.com', 'trello.com': 'atlassian.com', 'drizly.com': 'uber.com', 'gmail.com': 'google.com', 'youtube.com': 'google.com', 'icloud.com': 'apple.com' };
let _cache = null;

export function loadPlaybooks() {
  if (_cache) return _cache;
  const raw = JSON.parse(fs.readFileSync(PLAYBOOKS_PATH, 'utf8'));
  const sites = (raw.sites || []).map(site => ({
    ...site, requiresRecipientVerification: true, contactSource: 'local_playbook', contactReviewedAt: null,
  }));
  const byDomain = new Map(sites.map((s) => [s.domain.toLowerCase(), s]));
  return (_cache = { schemaVersion: raw.schemaVersion || '1.0.0', license: raw.license || 'MIT', sites, byDomain });
}

export function findPlaybook(urlOrDomain) {
  const { byDomain } = loadPlaybooks();
  const domain = extractRegistrableDomain(urlOrDomain);
  if (!domain) return null;
  return byDomain.get(domain) || byDomain.get(ALIASES[domain]) || null;
}

export function inferDomainTier(rawUrlOrDomain) {
  const raw = String(rawUrlOrDomain || '').trim().toLowerCase();
  if (!raw || /^(https?:\/\/)?(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|\[::1\])(?::\d+)?(\/|$)/.test(raw) || /\.(local|lan|home|internal|corp)(\/|:|$)/.test(raw)) {
    return { tier: 'local_noise', riskWeight: 0, domain: raw };
  }
  const pb = findPlaybook(raw);
  if (pb) return { tier: pb.tier, riskWeight: pb.riskWeight, domain: pb.domain, playbook: pb };
  const domain = extractRegistrableDomain(raw);
  if (!domain) return { tier: 'local_noise', riskWeight: 0, domain: '' };
  if (/bank|chase|citi|wellsfargo|amex|americanexpress|capitalone|fidelity|schwab|vanguard|interactivebrokers|leumi|hapoalim|discount|max\.co\.il|isracard|cal-online|visa|mastercard|venmo|wise|revolut|robinhood|kraken|binance|coinbase|paypal|irs\.gov|gov\.il/.test(domain)) return { tier: 'financial', riskWeight: 95, domain };
  if (/mail|proton|fastmail|icloud|outlook|live\.com|okta|auth0|1password|bitwarden|dashlane|lastpass|aws\.amazon|azure|heroku|vercel|netlify|digitalocean|namecheap|godaddy/.test(domain)) return { tier: 'crown_jewel', riskWeight: 90, domain };
  if (/shop|store|amazon|ebay|etsy|walmart|target|bestbuy|instacart|doordash|ubereats|shopify|walgreens|cvs|nike|adidas|booking|airbnb|expedia|delta|united|aa\.com|elal/.test(domain)) return { tier: 'commerce', riskWeight: 60, domain };
  if (/gov|edu|health|medical|maccabi|clalit|meuhedet|kaiser|mychart|insurance/.test(domain)) return { tier: 'crown_jewel', riskWeight: 85, domain };
  return { tier: 'standard', riskWeight: 20, domain };
}
