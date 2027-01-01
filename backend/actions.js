// Plans carry intentions, never permission. Resolve destinations from local policy.
import { findPlaybook, loadPlaybooks } from './playbooks.js';
import { enrichServiceInfo } from './directory.js';
import { sanitizeExternalUrl, stripAnsi } from '../shared/csv.js';
import { GOOGLE_REMOVAL_TOOLS } from './mentionsRadar.js';

const GOOGLE_CONNECTIONS = 'https://myaccount.google.com/connections?filters=3,4';
const label = value => stripAnsi(value).replace(/[\r\n\t\u202a-\u202e\u2066-\u2069]/g, ' ').trim().slice(0, 120);
const destructive = new Set(['delete_account', 'revoke_oauth', 'revoke_token', 'delete_file', 'wipe_local']);

export function resolveAction(raw) {
  const category = label(raw.category || 'manual_review');
  const target = label(raw.target || '') || 'Unknown Target';
  const irreversible = destructive.has(category) || Boolean(raw.irreversible);
  const pb = loadPlaybooks().sites.find(site => site.name.toLowerCase() === target.toLowerCase()) ||
    (/^[a-z0-9.-]+$/i.test(target) ? findPlaybook(target) : null);
  const entry = enrichServiceInfo(target, pb?.domain || '');
  const requested = sanitizeExternalUrl(raw.url || '');
  let destination = '', recipe = 'manual_review', exactAction = 'Review this item manually';
  let recipient = '';
  switch (category) {
    case 'deindex_google':
      recipe = 'google_monitoring';
      destination = GOOGLE_REMOVAL_TOOLS.resultsAboutYou;
      exactAction = 'Review monitoring settings for Google Results About You';
      break;
    case 'revoke_oauth':
      recipe = 'google_oauth_revoke';
      destination = GOOGLE_CONNECTIONS;
      exactAction = 'Review Google access for ' + target + ' and revoke it only if intended';
      break;
    case 'fix_ssh_perms':
      if (target === '~/.ssh') {
        recipe = 'local_fix';
        exactAction = 'Set your local ~/.ssh directory permissions to 0700';
      }
      break;
    case 'upgrade_passkey':
    case 'rotate_password':
      destination = category === 'upgrade_passkey' ? pb?.passkeyUrl : pb?.changePasswordUrl;
      if (destination) {
        recipe = 'passkey_or_password';
        exactAction = (category === 'upgrade_passkey' ? 'Set up a passkey for ' : 'Change the password for ') + target;
      }
      break;
    case 'rotate_key':
      if (target === 'GitHub Security & PATs') {
        recipe = 'key_review';
        destination = 'https://github.com/settings/security';
        exactAction = 'Review GitHub security settings and key rotation';
      }
      break;
    case 'delete_account': {
      destination = pb?.deleteUrl || entry.deleteUrl;
      recipient = pb ? pb.privacyContactCandidate : entry.privacyEmail;
      const link = sanitizeExternalUrl(destination);
      if (link && new URL(link).hostname === 'privacyportal.onetrust.com') recipe = 'onetrust_dsar';
      else if (recipient) recipe = 'local_draft';
      else if (link) recipe = 'web_portal_dsar';
      if (recipe !== 'manual_review') exactAction = 'Review a deletion or opt-out request for ' + target;
      break;
    }
  }
  const url = sanitizeExternalUrl(destination || '');
  // A supplied URL is a consistency check. It can never add a destination.
  if ((raw.url && (!requested || requested !== url)) || raw.reviewOnly || !raw.target) recipe = 'manual_review';
  const reviewOnly = recipe === 'manual_review';
  return {
    category, target, irreversible, recipe, reviewOnly,
    exactAction: reviewOnly ? 'Manual review required for ' + category + '. No action is available.' : exactAction,
    url: reviewOnly ? '' : url,
    recipient: reviewOnly ? '' : (recipient || ''),
  };
}
