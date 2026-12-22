// Fast ranked search over name, domain, username, tags and notes.
// Every query token must match somewhere; better matches (prefix, domain) rank higher,
// then favorites and recently used logins.
import { isLogin } from './addresses.js';

export function domainOf(url) {
  if (!url) return '';
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`);
    return u.hostname.replace(/^www\./, '').toLowerCase();
  } catch {
    return '';
  }
}

function fieldScore(text, token) {
  if (!text) return 0;
  const t = text.toLowerCase();
  if (t === token) return 100;
  if (t.startsWith(token)) return 80;
  // word boundary match: "bank" in "chase-bank" or "my bank"
  if (new RegExp(`(^|[\\s._@/-])${token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`).test(t)) return 60;
  if (t.includes(token)) return 40;
  // fuzzy subsequence: "gml" -> "gmail"
  if (token.length >= 2) {
    let i = 0;
    for (const ch of t) if (ch === token[i]) i++;
    if (i === token.length) return 15;
  }
  return 0;
}

const WEIGHTS = { name: 1.0, domain: 0.95, username: 0.7, tags: 0.6, notes: 0.2 };

export function scoreEntry(entry, tokens) {
  let total = 0;
  for (const token of tokens) {
    const best = Math.max(
      fieldScore(entry.name, token) * WEIGHTS.name,
      fieldScore(entry.domain, token) * WEIGHTS.domain,
      fieldScore(entry.username, token) * WEIGHTS.username,
      fieldScore((entry.tags || []).join(' '), token) * WEIGHTS.tags,
      fieldScore(entry.notes, token) * WEIGHTS.notes,
    );
    if (best === 0) return 0;
    total += best;
  }
  return total;
}

function recencyBoost(entry, now) {
  if (!entry.lastUsed) return 0;
  const days = (now - entry.lastUsed) / 86_400_000;
  return Math.max(0, 10 - days); // up to +10 for something used today
}

export function search(entries, query, now = Date.now()) {
  const live = entries.filter(isLogin); // addresses have their own list
  const tokens = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  if (!tokens.length) {
    return live.slice().sort((a, b) =>
      (b.favorite - a.favorite) || ((b.lastUsed || 0) - (a.lastUsed || 0)) ||
      a.name.localeCompare(b.name));
  }
  return live
    .map(e => ({ e, s: scoreEntry(e, tokens) }))
    .filter(x => x.s > 0)
    .map(x => ({ e: x.e, s: x.s + (x.e.favorite ? 8 : 0) + recencyBoost(x.e, now) }))
    .sort((a, b) => b.s - a.s || a.e.name.localeCompare(b.e.name))
    .map(x => x.e);
}
