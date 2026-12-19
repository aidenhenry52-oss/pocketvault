// Vault lifecycle: create, unlock (password or biometric), save, merge.
// The stored record never contains plaintext secrets.
import {
  PBKDF2_ITERATIONS, b64, randomBytes, kekFromPassword, kekFromPrf, newVaultKey,
  wrapKey, unwrapKey, encryptJSON, decryptJSON,
} from './crypto.js';

export const RECORD_VERSION = 1;

export function emptyVaultData() {
  return { entries: [], settings: { autoLockMinutes: 5, clipboardSeconds: 30 } };
}

/** Create a brand new vault record. Returns { record, key, data }. */
export async function createVault(masterPassword, iterations = PBKDF2_ITERATIONS) {
  const salt = randomBytes(16);
  const kek = await kekFromPassword(masterPassword, salt, iterations);
  const extractableKey = await newVaultKey();
  const wrappedPw = await wrapKey(extractableKey, kek);
  // Re-import as non-extractable for day-to-day use.
  const key = await unwrapKey(wrappedPw, kek, false);
  const data = emptyVaultData();
  const record = {
    v: RECORD_VERSION,
    vaultId: crypto.randomUUID(), // same on every device that shares this vault
    keyUpdatedAt: Date.now(),     // bumps when the master password changes
    kdf: { name: 'PBKDF2-SHA256', iterations, salt: b64.encode(salt) },
    wrapped: { password: wrappedPw, biometric: null },
    data: await encryptJSON(key, data),
    updatedAt: Date.now(),
  };
  await signKeyWrap(record, key);
  return { record, key, data };
}

async function passwordKek(record, masterPassword) {
  return kekFromPassword(masterPassword, b64.decode(record.kdf.salt), record.kdf.iterations);
}

/** Unlock with the master password. Throws 'WRONG_PASSWORD' on failure. */
export async function unlockWithPassword(record, masterPassword, { extractable = false } = {}) {
  const kek = await passwordKek(record, masterPassword);
  let key;
  try {
    key = await unwrapKey(record.wrapped.password, kek, extractable);
  } catch {
    throw new Error('WRONG_PASSWORD');
  }
  const data = await decryptJSON(key, record.data);
  return { key, data };
}

/** Unlock with a PRF output produced by the Face ID / Touch ID passkey. */
export async function unlockWithPrf(record, prfOutput, { extractable = false } = {}) {
  const bio = record.wrapped.biometric;
  if (!bio) throw new Error('NO_BIOMETRIC');
  const kek = await kekFromPrf(prfOutput, b64.decode(bio.hkdfSalt));
  const key = await unwrapKey(bio.key, kek, extractable);
  const data = await decryptJSON(key, record.data);
  return { key, data };
}

/** Wrap an extractable vault key for biometric unlock and attach it to the record. */
export async function attachBiometric(record, extractableKey, { credentialId, prfSalt, prfOutput }) {
  const hkdfSalt = randomBytes(16);
  const kek = await kekFromPrf(prfOutput, hkdfSalt);
  record.wrapped.biometric = {
    credentialId, // base64
    prfSalt,      // base64
    hkdfSalt: b64.encode(hkdfSalt),
    key: await wrapKey(extractableKey, kek),
  };
  return record;
}

export function detachBiometric(record) {
  record.wrapped.biometric = null;
  return record;
}

/** Re-encrypt the vault data under the existing key. */
export async function sealData(record, key, data) {
  record.data = await encryptJSON(key, data);
  record.updatedAt = Date.now();
  return record;
}

/** Change the master password: re-wrap the same vault key under a new password KEK. */
export async function changeMasterPassword(record, oldPassword, newPassword) {
  const { key: extractable } = await unlockWithPassword(record, oldPassword, { extractable: true });
  return setMasterPassword(record, extractable, newPassword);
}

/** Wrap an extractable vault key under a new master password (used by change and by recovery). */
export async function setMasterPassword(record, extractable, newPassword) {
  const salt = randomBytes(16);
  const kek = await kekFromPassword(newPassword, salt, PBKDF2_ITERATIONS);
  record.kdf = { name: 'PBKDF2-SHA256', iterations: PBKDF2_ITERATIONS, salt: b64.encode(salt) };
  record.wrapped.password = await wrapKey(extractable, kek);
  record.updatedAt = record.keyUpdatedAt = Date.now();
  await signKeyWrap(record, extractable);
  return record;
}

/*
 * Key-wrap check. When the master password changes on one device, other devices take the new
 * password wrapping from the server. Without a check, anyone who could write to the server (a
 * stolen sync login, or the server itself) could push a bogus wrapping and lock you out of your
 * own vault. keyCheck is the wrapping's details sealed with the vault key itself, which only your
 * devices have, so a device only accepts a new wrapping that one of your devices made.
 */
const keyCheckText = r => [r.kdf.name, r.kdf.iterations, r.kdf.salt, r.wrapped.password.iv,
  r.wrapped.password.ct, r.keyUpdatedAt == null ? '' : Math.trunc(r.keyUpdatedAt)].join('|');

export async function signKeyWrap(record, key) {
  record.keyCheck = await encryptJSON(key, keyCheckText(record));
  return record;
}

export async function verifyKeyWrap(record, key) {
  if (!record.keyCheck) return false;
  try {
    return (await decryptJSON(key, record.keyCheck)) === keyCheckText(record);
  } catch {
    return false;
  }
}

/*
 * Recovery code. A printable code you keep at home, for when you forget the master password.
 * It is 160 random bits, so unlike a security question it can't be guessed or looked up. It wraps
 * the same vault key a second time (HKDF, because the code is already random), and it syncs so a
 * brand new device can use it. `check` is sealed with the vault key, like keyCheck, so a device
 * only takes a newer recovery wrapping that one of your devices made.
 */
const RECOVERY_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32: no I, L, O, U

export function newRecoveryCode() {
  const bytes = randomBytes(20);
  let bits = 0, val = 0, out = '';
  for (const b of bytes) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += RECOVERY_ALPHABET[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  return out.match(/.{4}/g).join('-'); // 32 characters, shown as 8 groups of 4
}

/** Accepts the code typed any way: lower case, spaces or dashes, O for 0, I or L for 1. */
export function normalizeRecoveryCode(code) {
  const c = String(code).toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (c.length !== 32 || [...c].some(ch => !RECOVERY_ALPHABET.includes(ch))) throw new Error('BAD_RECOVERY_CODE');
  return c;
}

async function recoveryKek(code, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(normalizeRecoveryCode(code)), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('pocketvault recovery kek v1') },
    base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}

const recoveryCheckText = r => ['recovery', r.hkdfSalt, r.key.iv, r.key.ct, Math.trunc(r.createdAt)].join('|');

/** Make a new recovery code for an unlocked vault. Replaces any older code. Returns the code. */
export async function attachRecovery(record, extractableKey) {
  const code = newRecoveryCode();
  const salt = randomBytes(16);
  const rec = {
    hkdfSalt: b64.encode(salt),
    key: await wrapKey(extractableKey, await recoveryKek(code, salt)),
    createdAt: Date.now(),
  };
  rec.check = await encryptJSON(extractableKey, recoveryCheckText(rec));
  record.recovery = rec;
  record.updatedAt = Date.now();
  return code;
}

export async function verifyRecovery(record, key) {
  const r = record.recovery;
  if (!r?.check) return false;
  try { return (await decryptJSON(key, r.check)) === recoveryCheckText(r); } catch { return false; }
}

/** Unlock with the recovery code. Throws 'WRONG_RECOVERY_CODE' if it doesn't match. */
export async function unlockWithRecovery(record, code, { extractable = false } = {}) {
  const r = record.recovery;
  if (!r) throw new Error('NO_RECOVERY_CODE');
  let key;
  try {
    key = await unwrapKey(r.key, await recoveryKek(code, b64.decode(r.hkdfSalt)), extractable);
  } catch (e) {
    throw new Error(e.message === 'BAD_RECOVERY_CODE' ? e.message : 'WRONG_RECOVERY_CODE');
  }
  // The vault data only opens with the real vault key, so a tampered recovery wrapping fails here.
  const data = await decryptJSON(key, record.data).catch(() => { throw new Error('WRONG_RECOVERY_CODE'); });
  return { key, data };
}

/** Forgot the master password: unlock with the recovery code and set a new master password. */
export async function recoverWithCode(record, code, newPassword) {
  const { key: extractable } = await unlockWithRecovery(record, code, { extractable: true });
  await setMasterPassword(record, extractable, newPassword);
  return unlockWithPassword(record, newPassword);
}

/**
 * Merge two entry lists (e.g. local + backup/sync). Newest updatedAt wins per id.
 * Deleted entries are kept as tombstones { id, deleted: true, updatedAt } so deletions sync.
 */
export function mergeEntries(a, b) {
  const byId = new Map();
  for (const e of [...a, ...b]) {
    const cur = byId.get(e.id);
    if (!cur || (e.updatedAt || 0) > (cur.updatedAt || 0)) byId.set(e.id, e);
  }
  return [...byId.values()];
}
