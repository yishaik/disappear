import fs from 'node:fs';

/** Swiss-Editorial Terminal UI (TUI) for Disappear CLI (respects NO_COLOR & non-TTY). */
const PKG_VERSION = (() => {
  try { return JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version || 'unknown'; }
  catch { return 'unknown'; }
})();

export const supportsColor = () => process.env.NO_COLOR === undefined && process.env.TERM !== 'dumb' && Boolean(process.stdout.isTTY);
const c = (code, t) => (supportsColor() ? `\x1b[${code}m${t}\x1b[0m` : String(t));

export const style = {
  bold: (t) => c('1', t), dim: (t) => c('2', t), ink: (t) => c('1;37', t),
  pine: (t) => c('32', t), pineBold: (t) => c('1;32', t),
  crimson: (t) => c('31', t), crimsonBold: (t) => c('1;31', t),
  ochre: (t) => c('33', t), ochreBold: (t) => c('1;33', t), muted: (t) => c('90', t),
};

export function badge(level, label) {
  const up = String(label || level).toUpperCase();
  if (!supportsColor()) return `[${up}]`;
  const l = String(level || '').toLowerCase();
  const code = /^(pass|low|safe|ready)$/.test(l) ? '42;30;1' : /^(fail|high|critical|irreversible)$/.test(l) ? '41;37;1' : /^(warn|medium)$/.test(l) ? '43;30;1' : '100;37';
  return `\x1b[${code}m ${up} \x1b[0m`;
}

export function renderCloakBanner({ subtitle = 'LOCAL PREVIEWS · HUMAN REVIEW' } = {}) {
  const rule = style.muted('───────────────────────────────────────────────────────────────');
  return [
    '', `  ${style.muted('┌')} ${style.bold('DISAPPEAR')} ${style.muted('·')} ${style.dim(`v${PKG_VERSION} · PRIVACY CLI · LOCAL FORK`)}           ${style.muted('+')}`, `  ${rule}`,
    `       ${style.bold('▄▄▄▄▄')}     ${style.crimsonBold('●')}       ${style.bold('Review your footprint')}`,
    `     ${style.bold('▄█▀   ▀█▄')}           ${style.dim('and choose what to change.')}`,
    `     ${style.bold('██     ██')}`,
    `    ${style.bold('▄█▀     ▀█▄')}          ${style.muted(subtitle)}`,
    `   ${style.bold('▄██   ▄   ██▄')}         ${style.pine('● Offline by default')}  ${style.muted('·')}  ${style.dim('0 Dependencies')}  ${style.muted('·')}  ${style.dim('Human-Gated')}`,
    `  ${style.bold('████  ███  ████')}`, `     ${style.pineBold('━━━━━━━━━━━')}`, `       ${style.pine('━━━━━━━')}`, `         ${style.dim('━━━')}`, `  ${rule}`, '',
  ].join('\n');
}

export const renderCard = (title, lines = []) => [`  ${style.bold(title)}`, `  ${style.muted('───────────────────────────────────────────────────────────────')}`, ...lines.map((l) => `  ${l}`), ''].join('\n');

export function renderRiskBar(pct) {
  if (pct == null) return 'No checks scored';
  const n = Math.max(0, Math.min(100, Math.round(pct))), f = Math.round(n / 5);
  const bar = '█'.repeat(f) + '░'.repeat(20 - f);
  return `${(n >= 80 ? style.pineBold : n >= 50 ? style.ochreBold : style.crimsonBold)(bar)} ${style.bold(`${n}%`)}`;
}
