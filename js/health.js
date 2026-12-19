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
