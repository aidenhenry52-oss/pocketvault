// RFC 6238 TOTP (the 6-digit 2FA codes from authenticator apps).

function base32Decode(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error('Invalid 2FA secret');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** Accepts a raw base32 secret or an otpauth:// URI. */
export function parseTotp(input) {
  const s = (input || '').trim();
  if (!s) return null;
  if (s.startsWith('otpauth://')) {
    const u = new URL(s);
    return {
      secret: u.searchParams.get('secret') || '',
      digits: Number(u.searchParams.get('digits') || 6),
      period: Number(u.searchParams.get('period') || 30),
      algorithm: (u.searchParams.get('algorithm') || 'SHA1').toUpperCase().replace('SHA', 'SHA-'),
    };
  }
  return { secret: s, digits: 6, period: 30, algorithm: 'SHA-1' };
}

export async function totpCode(input, now = Date.now()) {
  const cfg = parseTotp(input);
  if (!cfg) return null;
  const counter = Math.floor(now / 1000 / cfg.period);
  const msg = new ArrayBuffer(8);
  const view = new DataView(msg);
  view.setUint32(0, Math.floor(counter / 0x1_0000_0000));
  view.setUint32(4, counter >>> 0);
  const key = await crypto.subtle.importKey(
    'raw', base32Decode(cfg.secret), { name: 'HMAC', hash: cfg.algorithm }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const offset = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  const code = String(bin % 10 ** cfg.digits).padStart(cfg.digits, '0');
  const remaining = cfg.period - (Math.floor(now / 1000) % cfg.period);
  return { code, remaining, period: cfg.period };
}
