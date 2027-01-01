import { extractRegistrableDomain, sanitizeExternalUrl } from '../shared/csv.js';
import { findPlaybook } from './playbooks.js';
import { DATA_BROKERS } from './directory.js';
import { verifyPrivacyContact } from './privacyVerifier.js';

export const GOOGLE_REMOVAL_TOOLS = {
  resultsAboutYou: 'https://myactivity.google.com/results-about-you',
  contentRemovalForm: 'https://support.google.com/websearch/contact/content_removal_form',
  refreshOutdatedContent: 'https://search.google.com/search-console/remove-outdated-content',
  rightToBeForgottenInfo: 'https://support.google.com/legal/answer/10769224',
};

export const DARK_WEB_NEUTRALIZATION_KIT = [
  { id: 'google_results_about_you', title: 'Enable Google "Results About You" (Expanded 2026)', description: 'Auto-monitors Google Search for your home address, phone, email, and Gov IDs (SSN/passport/license) with 1-click de-indexing.', url: GOOGLE_REMOVAL_TOOLS.resultsAboutYou, priority: 'critical' },
  { id: 'freeze_equifax', title: 'Freeze Credit at Equifax (Free)', description: 'Neutralizes leaked SSN/DOB from dark web dumps so attackers cannot open credit lines in your name.', url: 'https://www.equifax.com/personal/credit-report-services/credit-freeze/', priority: 'critical' },
  { id: 'freeze_experian', title: 'Freeze Credit at Experian (Free)', description: 'Blocks unauthorized hard credit pulls even if your full identity is circulating in breach compilations.', url: 'https://www.experian.com/freeze/center.html', priority: 'critical' },
  { id: 'freeze_transunion', title: 'Freeze Credit at TransUnion (Free)', description: 'Completes the 3-bureau credit freeze (takes ~5 minutes total and can be thawed anytime).', url: 'https://www.transunion.com/credit-freeze', priority: 'critical' },
  { id: 'email_alias_firewall', title: 'Swap Non-Critical Logins to Per-Site Email Aliases', description: 'Use Apple Hide My Email, DuckDuckGo @duck.com, or Fastmail Masked Email so future breaches can be killed in 1 click.', url: 'https://duckduckgo.com/email/', priority: 'high' },
];

const BROKER_DOMAINS = new Set(DATA_BROKERS.map((b) => b.domain.toLowerCase()));

export function buildMentionDorks({ fullName = '', email = '', city = '', company = '', username = '' } = {}) {
  const name = String(fullName || '').trim(), mail = String(email || '').trim().toLowerCase();
  const loc = String(city || '').trim(), org = String(company || '').trim(), handle = String(username || '').trim().replace(/^@/, '');
  const dorks = [];
  const push = (id, category, title, query, hint) => dorks.push({ id, category, title, query, hint, googleUrl: `https://www.google.com/search?q=${encodeURIComponent(query)}`, ddgUrl: `https://duckduckgo.com/?q=${encodeURIComponent(query)}` });

  if (name) {
    push('brokers_core', 'data_brokers', 'People-Search & Data Broker Profiles', `"${name}" (site:whitepages.com OR site:spokeo.com OR site:truepeoplesearch.com OR site:fastpeoplesearch.com OR site:radaris.com OR site:beenverified.com OR site:mylife.com)`, 'Flag hits in Google Results About You AND submit the broker opt-out portal.');
    if (loc) push('name_city_pii', 'pii_contact', 'Home Address & Phone Mentions', `"${name}" "${loc}" ("phone" OR "address" OR "age" OR "relatives")`, 'Pages showing personal address or phone qualify for fast Google Search de-indexing.');
    push('public_pdfs', 'documents', 'Public PDFs, Resumes & Spreadsheets', `"${name}" (filetype:pdf OR filetype:doc OR filetype:xlsx)`, 'Old conference rosters, resumes, or directories often leak personal phones and emails.');
    push('articles_blogs', 'articles', 'Articles, Blogs & Press Mentions', `"${name}"${org ? ` "${org}"` : ''} (site:medium.com OR site:substack.com OR site:wordpress.com OR inurl:blog OR inurl:news)`, 'Ask the site owner to anonymize/remove your name, then refresh Google cache.');
    push('forums_archives', 'forums', 'Forums, Q&A & Web Archives', `"${name}"${handle ? ` OR "${handle}"` : ''} (site:reddit.com OR site:quora.com OR site:news.ycombinator.com OR site:web.archive.org)`, 'Delete your own posts or email site privacy teams to anonymize old threads.');
  }
  if (mail) {
    push('email_mentions', 'pii_contact', 'Direct Public Email Mentions', `"${mail}"`, 'Third-party pages exposing your personal email can be de-indexed via Google Results About You.');
    push('paste_leaks', 'dark_web_mirrors', 'Public Paste Sites & Code Leaks', `"${mail}" (site:pastebin.com OR site:gist.github.com OR site:github.com)`, 'If found in a public paste or repo, rotate credentials immediately.');
  }
  if (handle && !name) push('handle_footprint', 'forums', 'Username Footprint Across Web', `"${handle}" (site:reddit.com OR site:github.com OR site:medium.com OR site:x.com)`, 'Identify forgotten accounts sharing your primary handle.');
  return dorks;
}

export async function classifyMentionUrl(rawUrl, { email = '', fullName = '', hasPii = false, isDeletedOnSource = false, verifyContact = false } = {}) {
  const safeUrl = sanitizeExternalUrl(rawUrl);
  if (!safeUrl) return { valid: false, url: '', error: 'URL must be a valid public https:// address.' };
  const domain = extractRegistrableDomain(safeUrl);
  const playbook = findPlaybook(domain);
  const isBroker = BROKER_DOMAINS.has(domain) || playbook?.tier === 'broker';
  let candidate = playbook?.privacyContactCandidate || '', contactSourceUrl = '';
  if (!candidate && verifyContact && domain) {
    const check = await verifyPrivacyContact(domain, { timeoutMs: 4500 });
    if (check.candidate) { contactSourceUrl = check.sourceUrl; candidate = check.candidate; }
  }
  const actions = [];
  let primaryChannel = 'site_owner_erasure';
  if (isDeletedOnSource) {
    primaryChannel = 'google_outdated_content';
    actions.push({ type: 'google_refresh_outdated', label: 'Ask Google to Drop Cached Snippet', url: GOOGLE_REMOVAL_TOOLS.refreshOutdatedContent });
  } else if (isBroker || hasPii) {
    primaryChannel = 'google_results_about_you';
    actions.push(
      { type: 'google_results_about_you', label: 'Ask Google to De-Index (Results About You)', url: GOOGLE_REMOVAL_TOOLS.resultsAboutYou },
      { type: 'google_content_removal', label: 'Google Personal Info / Doxxing Form', url: GOOGLE_REMOVAL_TOOLS.contentRemovalForm },
    );
  }
  if (playbook?.deleteUrl) actions.push({ type: 'source_portal', label: isBroker ? 'Broker Opt-Out Portal' : 'Site Privacy / Deletion Portal', url: playbook.deleteUrl });

  const subject = `Request to Remove or Anonymize Personal Mention — ${fullName || email || domain}`;
  const body = `Hello ${domain} Editorial / Privacy Team,\n\nI am writing to respectfully request the removal or anonymization of my personal information appearing on:\n${safeUrl}\n\nUnder applicable data protection principles (including GDPR Article 17 / CCPA Right to Delete where applicable), please remove my name${email ? ` and email (${email})` : ''} from this page or apply a "noindex" meta tag.\n\nThank you,\n${fullName || email || 'Account Holder'}`;
  return {
    valid: true, url: safeUrl, domain, isBroker, primaryChannel, candidate, contactSourceUrl,
    requiresRecipientVerification: true, actions, draftLetter: { to: '', subject, body },
  };
}
