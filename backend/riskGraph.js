import crypto from 'node:crypto';
import { passwordRows, extractRegistrableDomain, sanitizeExternalUrl } from '../shared/csv.js';
import { inferDomainTier } from './playbooks.js';
import { enrichServiceInfo } from './directory.js';

const CROWN_TIERS = new Set(['identity', 'financial', 'crown_jewel']);

function makeClusterIdGenerator() {
  const ephemeralKey = crypto.randomBytes(32);
  const digestToOpaque = new Map();
  return (pw) => {
    const digest = crypto.createHmac('sha256', ephemeralKey).update(String(pw)).digest('hex');
    let id = digestToOpaque.get(digest);
    if (!id) {
      id = `cluster_${digestToOpaque.size + 1}`;
      digestToOpaque.set(digest, id);
    }
    return id;
  };
}

export function isWeakPassword(pw) {
  const s = String(pw || '');
  if (s.length < 15) return true;
  if (/^(password|123456|qwerty|admin|letmein|welcome)/i.test(s)) return true;
  return false;
}

/**
 * Group passwords locally. Raw values exist in process memory during parsing.
 * Return only opaque, per-run cluster IDs.
 */
export function buildRiskGraph({ csvText = '', accounts = null, breachedDomains = [] } = {}) {
  const rawAccounts = Array.isArray(accounts) ? accounts : passwordRows(csvText);
  const breachedSet = new Set(
    (breachedDomains || []).map((d) => extractRegistrableDomain(d) || String(d).toLowerCase()).filter(Boolean)
  );

  // Pass 1: Hash passwords into opaque per-run reuse clusters & classify every account tier
  const nextClusterId = makeClusterIdGenerator();
  const clusterMap = new Map();
  const normalized = rawAccounts.map((acc, idx) => {
    const tierInfo = acc.url ? inferDomainTier(acc.url) : { tier: 'standard', domain: '', riskWeight: 20 };
    const domain = tierInfo.tier === 'local_noise' ? '' : tierInfo.domain || '';
    const clusterId = nextClusterId(acc.password);
    const weak = isWeakPassword(acc.password);
    const breached = Boolean(domain && breachedSet.has(domain));

    if (!clusterMap.has(clusterId)) {
      clusterMap.set(clusterId, {
        clusterId,
        count: 0,
        touchesCrownJewel: false,
        hasBreachedSite: false,
        weak,
        domains: new Set(),
      });
    }
    const cluster = clusterMap.get(clusterId);
    cluster.count += 1;
    if (CROWN_TIERS.has(tierInfo.tier)) cluster.touchesCrownJewel = true;
    if (breached) cluster.hasBreachedSite = true;
    if (domain) cluster.domains.add(domain);

    const pb = tierInfo.playbook || null;
    const dirInfo = domain && tierInfo.tier !== 'local_noise' ? enrichServiceInfo(acc.name || domain, domain) : null;

    return {
      id: `acc_${idx}`,
      name: pb?.name || domain || 'Entry ' + (idx + 1),
      domain,
      tier: tierInfo.tier,
      baseWeight: tierInfo.riskWeight,
      clusterId,
      weak,
      breached,
      supportsPasskey: Boolean(pb?.supportsPasskey),
      passkeyUrl: sanitizeExternalUrl(pb?.passkeyUrl || ''),
      changePasswordUrl: sanitizeExternalUrl(
        pb?.changePasswordUrl || ''
      ),
      deleteUrl: sanitizeExternalUrl(pb?.deleteUrl || dirInfo?.deleteUrl || ''),
      privacyContactCandidate: pb?.privacyContactCandidate || dirInfo?.privacyEmail || '',
      steps: pb?.steps || [],
    };
  });

  // Pass 2: Score every account by real-world blast radius and bucket into 4 actionable tiers
  const buckets = {
    fixToday: [],       // Crown jewels, financial, identity, or reused-with-crown-jewel bridges
    passkeyUpgrade: [], // Active work/commerce sites supporting 1-click Passkeys
    review: [],  // Other breached, weak or reused accounts
    pruneNoise: [],     // Local/router/intranet entries -> remove from password manager
    lowPriority: [],    // Unique strong passwords on non-breached standard sites
  };

  let totalRiskPoints = 0;

  for (const item of normalized) {
    const cluster = clusterMap.get(item.clusterId);
    const reused = cluster.count > 1;

    if (item.tier === 'local_noise') {
      buckets.pruneNoise.push({
        ...item,
        reusedCount: cluster.count,
        action: 'prune_noise',
        riskPoints: 0,
        reason: 'Local account. Review separately and keep recovery access.',
      });
      continue;
    }

    let riskPoints = 0;
    const reasons = [];

    // Heuristic priority weights. These are not measured probabilities.
    if (CROWN_TIERS.has(item.tier)) {
      riskPoints += Math.round((item.baseWeight * item.baseWeight) / 4); // 90..100 -> 2025..2500
      reasons.push(`High-value ${item.tier.replace('_', ' ')} account`);
    } else if (item.tier === 'work' || item.tier === 'commerce') {
      riskPoints += Math.round((item.baseWeight * item.baseWeight) / 10); // 55..80 -> 302..640
    } else {
      riskPoints += Math.max(8, Math.round(item.baseWeight * 0.5)); // standard -> 10
    }

    if (reused && cluster.touchesCrownJewel) {
      riskPoints += CROWN_TIERS.has(item.tier) ? 900 : 120;
      reasons.push(`Reused password shared with a Crown Jewel (${cluster.count} sites)`);
    } else if (reused) {
      riskPoints += CROWN_TIERS.has(item.tier) ? 400 : 12;
      reasons.push(`Password reused across ${cluster.count} sites`);
    }

    if (item.breached) {
      riskPoints += CROWN_TIERS.has(item.tier) ? 800 : 40;
      reasons.push('Domain appeared in known data breach');
    }

    if (item.weak) {
      riskPoints += CROWN_TIERS.has(item.tier) ? 300 : 5;
      reasons.push('Short or matches a common password pattern');
    }

    if (item.supportsPasskey) {
      riskPoints += CROWN_TIERS.has(item.tier) ? 200 : 60;
      reasons.push('Supports 1-click Passkey upgrade');
    }

    // Determine optimal action bucket
    const enriched = {
      ...item,
      reusedCount: cluster.count,
      touchesCrownJewel: cluster.touchesCrownJewel,
      riskPoints,
      reasons,
    };

    if (CROWN_TIERS.has(item.tier) && (reused || item.weak || item.breached || item.supportsPasskey)) {
      enriched.action = item.supportsPasskey ? 'upgrade_passkey' : 'rotate_password';
      enriched.targetUrl = item.supportsPasskey ? item.passkeyUrl : item.changePasswordUrl;
      buckets.fixToday.push(enriched);
      totalRiskPoints += riskPoints;
    } else if ((item.tier === 'work' || item.tier === 'commerce') && item.supportsPasskey) {
      enriched.action = 'upgrade_passkey';
      enriched.targetUrl = item.passkeyUrl;
      buckets.passkeyUpgrade.push(enriched);
      totalRiskPoints += riskPoints;
    } else if (reused || item.breached) {
      enriched.action = item.changePasswordUrl ? 'rotate_password' : 'manual_review';
      enriched.targetUrl = item.changePasswordUrl;
      buckets.review.push(enriched);
      totalRiskPoints += riskPoints;
    } else if (item.weak) {
      enriched.action = 'rotate_password';
      enriched.targetUrl = item.changePasswordUrl;
      if (!item.changePasswordUrl) enriched.action = 'manual_review';
      buckets.review.push(enriched);
      totalRiskPoints += riskPoints;
    } else {
      enriched.action = 'keep';
      enriched.targetUrl = '';
      buckets.lowPriority.push(enriched);
    }
  }

  // Sort every bucket by highest riskPoints first
  buckets.fixToday.sort((a, b) => b.riskPoints - a.riskPoints);
  buckets.passkeyUpgrade.sort((a, b) => b.riskPoints - a.riskPoints);
  buckets.review.sort((a, b) => b.riskPoints - a.riskPoints);

  // Report cumulative share of weight among queued items only.
  const orderedActions = [
    ...buckets.fixToday,
    ...buckets.passkeyUpgrade,
    ...buckets.review,
  ].sort((a, b) => b.riskPoints - a.riskPoints);

  let cumulative = 0;
  let cutoffCount = 0;
  let cutoffPct = 0;
  const minimumCutQueue = orderedActions.map((act, i) => {
    cumulative += act.riskPoints;
    const pct = totalRiskPoints > 0 ? Math.min(100, Math.round((cumulative / totalRiskPoints) * 100)) : 100;
    if (cutoffCount === 0 && (pct >= 80 || i === orderedActions.length - 1)) {
      cutoffCount = i + 1;
      cutoffPct = pct;
    }
    return {
      rank: i + 1,
      name: act.name,
      domain: act.domain,
      tier: act.tier,
      action: act.action,
      targetUrl: act.targetUrl,
      privacyContactCandidate: act.privacyContactCandidate,
      supportsPasskey: act.supportsPasskey,
      clusterId: act.clusterId,
      reusedCount: act.reusedCount,
      riskPoints: act.riskPoints,
      cumulativeWeightPct: pct,
      reasons: act.reasons,
      steps: act.steps,
    };
  });

  const reusedClusters = Array.from(clusterMap.values())
    .filter((c) => c.count > 1)
    .map((c) => ({
      clusterId: c.clusterId,
      count: c.count,
      touchesCrownJewel: c.touchesCrownJewel,
      hasBreachedSite: c.hasBreachedSite,
      weak: c.weak,
      domains: Array.from(c.domains),
    }))
    .sort((a, b) => Number(b.touchesCrownJewel) - Number(a.touchesCrownJewel) || b.count - a.count);

  return {
    generatedAt: new Date().toISOString(),
    summary: {
      totalAccounts: normalized.length,
      weakAccounts: normalized.filter(i => i.weak).length,
      weakOutsideQueue: buckets.pruneNoise.filter(i => i.weak).length,
      queuedAccounts: orderedActions.length,
      fixTodayCount: buckets.fixToday.length,
      passkeyUpgradeCount: buckets.passkeyUpgrade.length,
      reviewCount: buckets.review.length,
      pruneNoiseCount: buckets.pruneNoise.length,
      reusedClusterCount: reusedClusters.length,
      minimumCutCount: cutoffCount,
      queueWeightPct: cutoffPct,
      headline:
        cutoffCount > 0
          ? `The first ${cutoffCount} items cover ${cutoffPct}% of queue weight, an estimate for prioritization only.`
          : 'No items in the prioritized queue. Review excluded local entries separately.',
    },
    reusedClusters,
    buckets,
    minimumCutQueue,
  };
}
