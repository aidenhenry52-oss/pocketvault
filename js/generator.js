// Password generator using crypto.getRandomValues with rejection sampling (no modulo bias).

const SETS = {
  lower: 'abcdefghijkmnopqrstuvwxyz',
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
  digits: '23456789',
  symbols: '!@#$%^&*-_=+?',
};
const AMBIGUOUS = { lower: 'l', upper: 'IO', digits: '01' };

export function randomInt(max) {
  const limit = Math.floor(0x1_0000_0000 / max) * max;
  const buf = new Uint32Array(1);
  do crypto.getRandomValues(buf); while (buf[0] >= limit);
  return buf[0] % max;
}

export function generatePassword({
  length = 20, lower = true, upper = true, digits = true, symbols = true, avoidAmbiguous = true,
} = {}) {
  const chosen = Object.entries({ lower, upper, digits, symbols })
    .filter(([, on]) => on)
    .map(([k]) => (avoidAmbiguous ? SETS[k] : SETS[k] + (AMBIGUOUS[k] || '')));
  if (!chosen.length) throw new Error('Pick at least one character type');
  const pool = chosen.join('');
  length = Math.max(length, chosen.length);
  // Retry until every chosen class is present (expected tries is ~1 for length >= 12).
  for (;;) {
    let out = '';
    for (let i = 0; i < length; i++) out += pool[randomInt(pool.length)];
    if (chosen.every(set => [...out].some(c => set.includes(c)))) return out;
  }
}

/** Rough strength estimate in bits, with penalties for common weak patterns. */
export function estimateBits(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 20;
  let bits = pw.length * Math.log2(Math.max(pool, 1));
  if (/(.)\1{2,}/.test(pw)) bits *= 0.8;
  if (/^(?:[a-z]+|[A-Z][a-z]+)\d{0,4}[!@#$.]?$/.test(pw)) bits *= 0.5; // "Password123!" shape
  if (/(password|qwerty|letmein|welcome|admin|1234|abc)/i.test(pw)) bits *= 0.4;
  return Math.round(bits);
}

export function strengthLabel(bits) {
  if (bits < 40) return { label: 'Weak', level: 0 };
  if (bits < 64) return { label: 'Fair', level: 1 };
  if (bits < 90) return { label: 'Strong', level: 2 };
  return { label: 'Very strong', level: 3 };
}
