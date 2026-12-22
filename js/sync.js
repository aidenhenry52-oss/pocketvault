// Two-way sync of the *encrypted* vault record through Supabase (Auth + one RLS-protected row).
// The server only ever receives ciphertext. Merging happens on the device after decryption.
import { SYNC } from './config.js';
import { store } from './store.js';
import { decryptJSON, encryptJSON } from './crypto.js';
import { unlockWithPassword, mergeEntries, signKeyWrap, verifyKeyWrap, verifyRecovery } from './vault.js';
import { isLogin } from './addresses.js';

const TABLE = 'pocketvault_vaults';
export const syncEnabled = () => !!(SYNC.url && SYNC.key);

let session = null; // { access_token, refresh_token, expires_at, user: { id, email } }

async function loadSession() {
  if (!session) session = (await store.get('session')) || null;
  return session;
}
async function saveSession(s) {
  session = s ? { ...s, expires_at: s.expires_at || Math.floor(Date.now() / 1000) + (s.expires_in || 3600) } : null;
  if (s) await store.put('session', session); else await store.del('session');
}

async function authFetch(path, body) {
  const res = await fetch(`${SYNC.url}/auth/v1/${path}`, {
    method: 'POST',
    headers: { apikey: SYNC.key, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.msg || json.error_description || json.message || `Sign-in failed (${res.status})`);
  return json;
}

export async function currentUser() {
  return (await loadSession())?.user || null;
}

/** Create a sync account. Returns 'CONFIRM_EMAIL' if Supabase wants the email confirmed first. */
export async function signUp(email, password) {
  const json = await authFetch('signup', { email, password });
  if (!json.access_token) return 'CONFIRM_EMAIL';
  await saveSession(json);
  return 'OK';
}

export async function signIn(email, password) {
  await saveSession(await authFetch('token?grant_type=password', { email, password }));
}

export async function signOut() {
  await saveSession(null);
}

async function accessToken() {
  const s = await loadSession();
  if (!s) throw new Error('NOT_SIGNED_IN');
  if (s.expires_at - 60 < Date.now() / 1000) {
    try {
      await saveSession(await authFetch('token?grant_type=refresh_token', { refresh_token: s.refresh_token }));
    } catch {
      await saveSession(null);
      throw new Error('NOT_SIGNED_IN');
    }
  }
  return session.access_token;
}

async function rest(method, query, body, prefer) {
  const res = await fetch(`${SYNC.url}/rest/v1/${TABLE}${query}`, {
    method,
    headers: {
      apikey: SYNC.key,
      Authorization: `Bearer ${await accessToken()}`,
      'Content-Type': 'application/json',
      ...(prefer ? { Prefer: prefer } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`Sync failed (${res.status})`);
  return res.status === 204 ? null : res.json();
}

export async function pull() {
  const rows = await rest('GET', '?select=record,rev');
  return rows[0] || null;
}

/** What leaves the device: the record minus this device's Face ID wrap. */
function shareable(record) {
  return { ...record, wrapped: { password: record.wrapped.password, biometric: null } };
}

async function push(record, rev) {
  if (rev == null) {
    await rest('POST', '', { record: shareable(record), rev: 1 }, 'return=minimal');
    return 1;
  }
  const rows = await rest('PATCH', `?rev=eq.${rev}`, { record: shareable(record), rev: rev + 1 }, 'return=representation');
  if (!rows.length) return null; // someone else wrote first
  return rev + 1;
}

/**
 * Sync the unlocked vault with the server.
 * state: { record, key, data }. Mutates state on success.
 * Throws Error('DIFFERENT_VAULT') when the account holds another vault: call adoptRemote() with its password.
 */
export async function syncNow(state) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const remote = await pull();
    if (!remote) {
      if (await push(state.record, null)) return { status: 'uploaded' };
      continue;
    }
    if (remote.record.vaultId !== state.record.vaultId) throw new Error('DIFFERENT_VAULT');
    const theirs = await decryptJSON(state.key, remote.record.data);
    state.data.entries = mergeEntries(state.data.entries, theirs.entries);
    // Master password changed on another device: take its newer key wrapping, but only if one of
    // our devices made it (keyCheck is sealed with the vault key). Anything else is ignored.
    if ((remote.record.keyUpdatedAt || 0) > (state.record.keyUpdatedAt || 0)) {
      if (await verifyKeyWrap(remote.record, state.key)) {
        state.record.kdf = remote.record.kdf;
        state.record.wrapped.password = remote.record.wrapped.password;
        state.record.keyUpdatedAt = remote.record.keyUpdatedAt;
        state.record.keyCheck = remote.record.keyCheck;
      } else {
        console.warn('PocketVault: ignored a master password change that none of your devices made');
      }
    }
    // A newer recovery code made on another device: same rule, only if it's sealed with our key.
    if ((remote.record.recovery?.createdAt || 0) > (state.record.recovery?.createdAt || 0)
        && await verifyRecovery(remote.record, state.key)) {
      state.record.recovery = remote.record.recovery;
    }
    // Vaults made before keyCheck existed: add it now that the vault is unlocked.
    if (!(await verifyKeyWrap(state.record, state.key))) await signKeyWrap(state.record, state.key);
    state.record.data = await encryptJSON(state.key, state.data);
    state.record.updatedAt = Date.now();
    await store.put('vault', state.record);
    if (await push(state.record, remote.rev)) {
      await store.put('lastSync', Date.now());
      return { status: 'synced', count: state.data.entries.filter(isLogin).length };
    }
  }
  throw new Error('Sync conflict, try again');
}

/**
 * This device has a different vault than the account. Unlock the account's vault with ITS master
 * password, fold this device's logins into it, and switch this device to that vault.
 */
export async function adoptRemote(state, remoteMasterPassword) {
  const remote = await pull();
  const { key, data } = await unlockWithPassword(remote.record, remoteMasterPassword);
  const local = state.data?.entries || [];
  data.entries = mergeEntries(data.entries, local);
  state.record = { ...remote.record, wrapped: { ...remote.record.wrapped, biometric: null } };
  state.key = key;
  state.data = data;
  state.record.data = await encryptJSON(key, data);
  await store.put('vault', state.record);
  return syncNow(state);
}

/** Fresh device: download the account's encrypted vault so it can be unlocked locally. */
export async function downloadVault() {
  const remote = await pull();
  if (!remote) return null;
  const record = { ...remote.record, wrapped: { ...remote.record.wrapped, biometric: null } };
  await store.put('vault', record);
  return record;
}
