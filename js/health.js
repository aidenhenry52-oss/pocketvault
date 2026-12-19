// Password health: weak, reused and breached passwords.
import { estimateBits } from './generator.js';
import { sha1Hex } from './crypto.js';

export function healthReport(entries) {
  const live = entries.filter(e => !e.deleted && e.password);
  const counts = new Map();
  for (const e of live) counts.set(e.password, (counts.get(e.password) || 0) + 1);
  return live
    .map(e => {
      const issues = [];
      const bits = estimateBits(e.password);
      if (bits < 50) issues.push('weak');
      if (counts.get(e.password) > 1) issues.push(`reused ${counts.get(e.password)}x`);
      if (e.breachCount) issues.push(`seen in ${e.breachCount.toLocaleString()} breaches`);
      return { entry: e, issues, bits };
    })
    .filter(x => x.issues.length)
    .sort((a, b) => b.issues.length - a.issues.length || a.bits - b.bits);
}

/**
 * Have I Been Pwned k-anonymity check: only the first 5 hex chars of the SHA-1 hash are sent.
 * Returns how many times the password appears in known breaches (0 = not found).
 */
export async function breachCount(password, fetchImpl = fetch) {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5), suffix = hash.slice(5);
  const res = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { 'Add-Padding': 'true' },
  });
  if (!res.ok) throw new Error(`Breach check failed (${res.status})`);
  for (const line of (await res.text()).split('\n')) {
    const [s, n] = line.trim().split(':');
    if (s === suffix) return Number(n);
  }
  return 0;
}

/*
 * Reused-password plan: every login whose password is also used somewhere else, most important
 * first. Email comes first because it can reset everything else, then money, then big accounts.
 */
const PRIORITY = [
  ['critical', /(^|\.)(gmail|google|outlook|hotmail|live|icloud|apple|yahoo|proton|aol)\.|(^|\.)(paypal|venmo|chase|bankofamerica|wellsfargo|capitalone|americanexpress|amex|citi|discover|schwab|fidelity|vanguard|robinhood|coinbase|cash\.app|zelle|usbank|ally|sofi|chime)\.|bank|credit|irs\.gov|ssa\.gov/i],
  ['important', /(^|\.)(amazon|microsoft|facebook|instagram|twitter|x|tiktok|snapchat|whatsapp|github|linkedin|dropbox|ebay|walmart|target|costco|uber|lyft|doordash|airbnb|steam|epicgames|playstation|xbox|nintendo|att|verizon|t-mobile|tmobile|comcast|xfinity|spotify|netflix)\./i],
];

export function priorityOf(entry) {
  const host = `${entry.domain || ''}.`;
  for (const [level, re] of PRIORITY) if (re.test(host)) return level;
  return 'normal';
}

/** The standard "change password" address. Sites that support it send you straight to their change page. */
export function changePasswordUrl(entry) {
  const d = entry.domain;
  return d && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(d) ? `https://${d}/.well-known/change-password` : null;
}

export function reusedPlan(entries) {
  const live = entries.filter(e => !e.deleted && e.password);
  const counts = new Map();
  for (const e of live) counts.set(e.password, (counts.get(e.password) || 0) + 1);
  const rank = { critical: 0, important: 1, normal: 2 };
  return live
    .filter(e => counts.get(e.password) > 1)
    .map(e => ({ entry: e, sharedWith: counts.get(e.password) - 1, priority: priorityOf(e), changeUrl: changePasswordUrl(e) }))
    .sort((a, b) => rank[a.priority] - rank[b.priority] || b.sharedWith - a.sharedWith || a.entry.name.localeCompare(b.entry.name));
}
