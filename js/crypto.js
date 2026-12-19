// All cryptography uses the browser's built-in WebCrypto API. No custom crypto.
//
// Key hierarchy:
//   master password --PBKDF2-SHA256--> password KEK --wraps--> vault key (AES-256-GCM)
//   Face ID passkey PRF output --HKDF-SHA256--> biometric KEK --wraps--> same vault key
//   vault key --encrypts--> the vault JSON (entries, settings)

const enc = new TextEncoder();
const dec = new TextDecoder();

export const PBKDF2_ITERATIONS = 600_000; // OWASP 2023+ recommendation for PBKDF2-SHA256
const AAD = enc.encode('pocketvault/v1');

export const b64 = {
  encode(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  },
  decode(str) {
    const s = atob(str);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  },
};

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

/** Derive a key-encryption key from the master password. */
export async function kekFromPassword(password, salt, iterations = PBKDF2_ITERATIONS) {
  const base = await crypto.subtle.importKey(
    'raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}

/** Derive a key-encryption key from a WebAuthn PRF output (Face ID / Touch ID). */
export async function kekFromPrf(prfOutput, salt) {
  const base = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('pocketvault biometric kek v1') },
    base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}

export function newVaultKey() {
  // Extractable only so it can be wrapped right after creation.
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function wrapKey(vaultKey, kek) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.wrapKey('raw', vaultKey, kek, { name: 'AES-GCM', iv, additionalData: AAD });
  return { iv: b64.encode(iv), ct: b64.encode(ct) };
}

/**
 * Unwrap the vault key. Throws if the KEK is wrong (AES-GCM authentication fails).
 * Pass extractable=true only when the key must be re-wrapped (e.g. enrolling Face ID).
 */
export function unwrapKey(wrapped, kek, extractable = false) {
  return crypto.subtle.unwrapKey(
    'raw', b64.decode(wrapped.ct), kek,
    { name: 'AES-GCM', iv: b64.decode(wrapped.iv), additionalData: AAD },
    { name: 'AES-GCM', length: 256 }, extractable, ['encrypt', 'decrypt']);
}

export async function encryptJSON(key, value) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: AAD }, key, enc.encode(JSON.stringify(value)));
  return { iv: b64.encode(iv), ct: b64.encode(ct) };
}

export async function decryptJSON(key, box) {
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64.decode(box.iv), additionalData: AAD }, key, b64.decode(box.ct));
  return JSON.parse(dec.decode(pt));
}

export async function sha1Hex(text) {
  const digest = await crypto.subtle.digest('SHA-1', enc.encode(text));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}
