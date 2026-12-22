// PocketVault UI. All user data is rendered with textContent (never innerHTML) so imported
// CSV content cannot inject markup.
import { store } from './store.js';
import {
  createVault, unlockWithPassword, unlockWithPrf, attachBiometric, detachBiometric,
  sealData, changeMasterPassword, mergeEntries, attachRecovery, recoverWithCode,
} from './vault.js';
import { decryptJSON, kekFromPassword, unwrapKey, b64 } from './crypto.js';
import { platformAuthenticatorAvailable, enrollBiometric, biometricPrf } from './webauthn.js';
import { search, domainOf } from './search.js';
import { brandFor, brandSvg } from './brands.js';
import { generatePassword, estimateBits, strengthLabel } from './generator.js';
import { totpCode } from './totp.js';
import { csvToEntries, dedupe, newId, parsePastedList } from './importers.js';
import { ADDRESS_FIELDS, isLogin, listAddresses, addressFields, addressSummary, envelope, fullName, cleanFields, newAddress, writeAddress, countryList, countryName } from './addresses.js';
import { healthReport, breachCount, reusedPlan } from './health.js';
import {
  syncEnabled, currentUser, signIn, signUp, signOut, syncNow, adoptRemote, downloadVault,
} from './sync.js';

const RECORD_KEY = 'vault';
const app = document.getElementById('app');
const sheet = document.getElementById('sheet');
const backdrop = document.getElementById('sheet-backdrop');
const toastEl = document.getElementById('toast');

const state = {
  record: null,   // encrypted record as stored
  key: null,      // CryptoKey (non-extractable) while unlocked
  data: null,     // decrypted vault data while unlocked
  query: '',
  filter: 'all',
  lastActivity: Date.now(),
  hiddenAt: 0,
  sheetTimer: null,
};

/* ---------- tiny DOM helpers ---------- */
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k === 'style') el.style.cssText = v; // CSSOM is allowed under our strict CSP
    else if (k in el && typeof v !== 'string') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
const ICONS = {
  search: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  plus: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 5v14M5 12h14"/></svg>',
  menu: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
  lock: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
};
function icon(name) {
  const span = h('span', { 'aria-hidden': 'true' });
  span.innerHTML = ICONS[name]; // constant markup only
  return span;
}
/** Company logo when we have one bundled, else a colored initial. */
function avatar(e) {
  const brand = brandFor(e.domain, e.name);
  if (brand) return h('div', { class: 'avatar brand', style: `background:#${brand.hex}`, title: brand.title }, brandSvg(brand, 22));
  return h('div', { class: 'avatar', style: `background:${avatarColor(e.domain || e.name)}`, text: (e.name || '?')[0] });
}
function avatarColor(s) {
  let hsh = 0;
  for (const ch of s) hsh = (hsh * 31 + ch.charCodeAt(0)) >>> 0;
  return `hsl(${hsh % 360} 55% 45%)`;
}
function toast(msg) {
  toastEl.textContent = msg;
  toastEl.hidden = false;
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { toastEl.hidden = true; }, 1800);
}

/* ---------- persistence ---------- */
async function persist() {
  await sealData(state.record, state.key, state.data);
  await store.put(RECORD_KEY, state.record);
  scheduleSync();
}

/* ---------- sync ---------- */
let syncTimer = null, syncing = false;
function scheduleSync(delay = 1500) {
  if (!syncEnabled()) return;
  clearTimeout(syncTimer);
  syncTimer = setTimeout(runSync, delay);
}
async function runSync({ manual = false } = {}) {
  if (!state.key || syncing || !navigator.onLine) return;
  if (!(await currentUser())) { if (manual) toast('Sign in to sync first'); return; }
  syncing = true;
  try {
    const res = await syncNow(state);
    if (manual) toast(res.status === 'uploaded' ? 'Vault uploaded' : `Synced ${res.count} logins`);
    if (document.getElementById('search')) renderVault({ focus: sheet.hidden });
  } catch (e) {
    if (e.message === 'DIFFERENT_VAULT') askAdopt();
    else if (manual || e.message !== 'NOT_SIGNED_IN') toast(e.message === 'NOT_SIGNED_IN' ? 'Signed out of sync' : 'Sync failed, will retry');
  } finally {
    syncing = false;
  }
}
setInterval(() => scheduleSync(0), 60_000);
addEventListener('online', () => scheduleSync(0));

function askAdopt() {
  const pw = h('input', { type: 'password', placeholder: 'Master password of the synced vault', id: 'adopt-pw' });
  const err = h('p', { class: 'error' });
  openSheet('Join your synced vault',
    h('p', { class: 'sub', text: 'Your sync account already holds a vault from another device. Enter that vault\'s master password. This device\'s logins will be merged into it and this device will use it from now on.' }),
    pw, err,
    h('button', { class: 'btn primary wide section', text: 'Merge and switch', id: 'adopt-go', onclick: async () => {
      try {
        await adoptRemote(state, pw.value);
        closeSheet(); renderVault(); toast('Joined your synced vault. Turn Face ID back on in Settings.');
      } catch (e) {
        err.textContent = e.message === 'WRONG_PASSWORD' ? 'Wrong master password.' : e.message;
      }
    } }));
}

/** Sign-in form used on the setup screen and in Settings. onDone(user) after success. */
function syncAccountForm(onDone, { allowSignUp = true } = {}) {
  const email = h('input', { type: 'text', inputmode: 'email', autocomplete: 'username', placeholder: 'Email', id: 'sync-email', autocapitalize: 'off' });
  const pw = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Sync account password', id: 'sync-pw', style: 'margin-top:8px' });
  const err = h('p', { class: 'error' });
  const guard = async () => {
    if (pw.value.length < 10) throw new Error('Use at least 10 characters for the sync account password.');
    // The sync password is sent to the server, so it must never be the master password.
    if (state.record) {
      const same = await unlockWithPassword(state.record, pw.value).then(() => true, () => false);
      if (same) throw new Error('Do not reuse your master password here. Pick a different password.');
    }
  };
  const run = async mode => {
    err.textContent = '';
    try {
      await guard();
      if (mode === 'up') {
        if ((await signUp(email.value.trim(), pw.value)) === 'CONFIRM_EMAIL') {
          err.textContent = 'Check your email to confirm the account, then sign in here.';
          return;
        }
      } else await signIn(email.value.trim(), pw.value);
      await onDone(await currentUser());
    } catch (e) { err.textContent = e.message; }
  };
  return h('div', {},
    email, pw, err,
    h('div', { class: 'row section' },
      allowSignUp ? h('button', { class: 'btn grow', text: 'Create account', id: 'sync-signup', onclick: () => run('up') }) : null,
      h('button', { class: 'btn primary grow', text: 'Sign in', id: 'sync-signin', onclick: () => run('in') })),
    h('p', { class: 'hint', text: 'This account only stores your encrypted vault. Use a different password from your master password.' }));
}

/* ---------- clipboard ---------- */
let clipTimer = null;
async function copy(text, label, entry) {
  try {
    if (typeof text === 'string') await navigator.clipboard.writeText(text);
    // A value still being worked out (a 2FA code): hand the clipboard a promise right away, so
    // Safari still counts it as part of your tap.
    else if (window.ClipboardItem) await navigator.clipboard.write([new ClipboardItem({ 'text/plain': text.then(t => new Blob([t], { type: 'text/plain' })) })]);
    else await navigator.clipboard.writeText(await text);
  } catch {
    toast('Copy blocked by the browser');
    return;
  }
  toast(`${label} copied`);
  if (entry) { entry.lastUsed = Date.now(); persist(); }
  const secs = state.data?.settings.clipboardSeconds ?? 30;
  clearTimeout(clipTimer);
  if (secs > 0) {
    clipTimer = setTimeout(() => {
      // Browsers only allow clipboard writes while the page has focus; best effort.
      if (document.hasFocus()) navigator.clipboard.writeText('').catch(() => {});
    }, secs * 1000);
  }
}

/* ---------- lock / auto-lock ---------- */
function lock() {
  state.key = null;
  state.data = null;
  state.query = '';
  closeSheet();
  renderLocked();
}
function touch() { state.lastActivity = Date.now(); }
['pointerdown', 'keydown', 'touchstart'].forEach(ev => addEventListener(ev, touch, { passive: true }));
setInterval(() => {
  if (!state.key) return;
  const mins = state.data.settings.autoLockMinutes;
  if (mins > 0 && Date.now() - state.lastActivity > mins * 60_000) lock();
}, 10_000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) state.hiddenAt = Date.now();
  else if (state.key) {
    const mins = state.data.settings.autoLockMinutes;
    if (mins === 0 || Date.now() - state.hiddenAt > Math.max(mins * 60_000, 60_000)) lock();
  }
});

/* ---------- screens ---------- */
function renderSetup() {
  app.replaceChildren();
  const pw = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'Master password', id: 'setup-pw' });
  const pw2 = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'Confirm master password', id: 'setup-pw2' });
  const bar = h('span');
  const label = h('p', { class: 'hint' });
  const err = h('p', { class: 'error' });
  const btn = h('button', { class: 'btn primary wide', text: 'Create vault', id: 'setup-create' });
  pw.addEventListener('input', () => {
    const s = strengthLabel(estimateBits(pw.value));
    bar.className = pw.value ? `lvl-${s.level}` : '';
    label.textContent = pw.value ? `${s.label}. A long phrase of 4+ random words is easy to remember and hard to crack.` : '';
  });
  const create = async () => {
    err.textContent = '';
    if (pw.value.length < 10) return (err.textContent = 'Use at least 10 characters.');
    if (estimateBits(pw.value) < 50) return (err.textContent = 'That password is too easy to guess. Make it longer.');
    if (pw.value !== pw2.value) return (err.textContent = 'The two passwords do not match.');
    btn.disabled = true; btn.textContent = 'Creating…';
    const { record, key, data } = await createVault(pw.value);
    await store.put(RECORD_KEY, record);
    Object.assign(state, { record, key, data });
    renderVault();
    // Offer the recovery code right away, while the new password is still at hand.
    const { key: extractable } = await unlockWithPassword(record, pw.value, { extractable: true });
    const code = await attachRecovery(record, extractable);
    await store.put(RECORD_KEY, record);
    showRecoveryCode(code, { first: true });
  };
  btn.addEventListener('click', create);
  pw2.addEventListener('keydown', e => e.key === 'Enter' && create());
  app.append(h('div', { class: 'auth' },
    h('div', { class: 'logo', text: '🔐' }),
    h('h1', { text: 'Create your vault' }),
    h('p', { class: 'sub', text: 'Your master password encrypts everything on this device. It is never stored or sent anywhere. Next you\'ll get a recovery code to print, in case you ever forget it.' }),
    pw, h('div', { class: 'meter' }, bar), label, pw2, err, btn,
    syncEnabled() ? h('button', { class: 'btn ghost', id: 'setup-sync', text: 'Already use PocketVault on another device? Sign in to sync', onclick: () =>
      openSheet('Sign in to sync', syncAccountForm(async () => {
        const record = await downloadVault();
        if (!record) { closeSheet(); toast('No vault on this account yet. Create one here.'); return; }
        state.record = record;
        closeSheet(); renderLocked(); toast('Vault downloaded. Unlock with your master password.');
      }, { allowSignUp: false })) }) : null,
  ));
  pw.focus();
}

async function renderLocked() {
  app.replaceChildren();
  const pw = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Master password', id: 'unlock-pw' });
  const err = h('p', { class: 'error' });
  const btn = h('button', { class: 'btn primary wide', text: 'Unlock', id: 'unlock-btn' });
  const bio = state.record.wrapped.biometric;
  const bioBtn = bio ? h('button', { class: 'btn wide', text: 'Unlock with Face ID / Touch ID', id: 'unlock-bio' }) : null;

  const done = ({ key, data }) => {
    Object.assign(state, { key, data, lastActivity: Date.now() });
    if (!state.record.vaultId) { state.record.vaultId = crypto.randomUUID(); persist(); }
    renderVault();
    scheduleSync(0);
  };
  const unlock = async () => {
    err.textContent = '';
    btn.disabled = true; btn.textContent = 'Unlocking…';
    try {
      done(await unlockWithPassword(state.record, pw.value));
    } catch (e) {
      err.textContent = e.message === 'WRONG_PASSWORD' ? 'Wrong master password.' : `Could not unlock: ${e.message}`;
      btn.disabled = false; btn.textContent = 'Unlock';
      pw.select();
    }
  };
  btn.addEventListener('click', unlock);
  pw.addEventListener('keydown', e => e.key === 'Enter' && unlock());
  bioBtn?.addEventListener('click', async () => {
    err.textContent = '';
    try {
      done(await unlockWithPrf(state.record, await biometricPrf(bio)));
    } catch (e) {
      err.textContent = e.name === 'NotAllowedError' ? 'Face ID was cancelled.' : 'Face ID unlock failed. Use your master password.';
    }
  });
  const forgot = state.record.recovery
    ? h('button', { class: 'btn link', text: 'Forgot master password? Use your recovery code', id: 'forgot-pw', onclick: () => openRecover(done) })
    : null;
  app.append(h('div', { class: 'auth' },
    h('div', { class: 'logo', text: '🔐' }),
    h('h1', { text: 'PocketVault is locked' }),
    bioBtn, pw, err, btn, forgot,
  ));
  if (!bio) pw.focus();
}

/** Forgot the master password: recovery code + a new master password. */
function openRecover(done) {
  const code = h('input', { type: 'text', placeholder: 'Recovery code (XXXX-XXXX-…)', id: 'recover-code', autocapitalize: 'characters', autocomplete: 'off', spellcheck: false });
  const newPw = h('input', { type: 'password', placeholder: 'New master password', autocomplete: 'new-password', id: 'recover-pw', style: 'margin-top:8px' });
  const newPw2 = h('input', { type: 'password', placeholder: 'Confirm new master password', autocomplete: 'new-password', id: 'recover-pw2', style: 'margin-top:8px' });
  const err = h('p', { class: 'error' });
  const go = h('button', { class: 'btn primary wide section', text: 'Unlock and set new password', id: 'recover-go' });
  go.addEventListener('click', async () => {
    err.textContent = '';
    if (newPw.value.length < 10 || estimateBits(newPw.value) < 50) return (err.textContent = 'New password is too weak. Make it longer.');
    if (newPw.value !== newPw2.value) return (err.textContent = 'The two new passwords do not match.');
    go.disabled = true;
    try {
      const unlocked = await recoverWithCode(state.record, code.value, newPw.value);
      // Face ID was tied to the old unlock; the user can turn it back on in Settings.
      await store.put(RECORD_KEY, state.record);
      closeSheet();
      done(unlocked);
      toast('New master password set. Your recovery code still works.');
    } catch (e) {
      err.textContent = {
        BAD_RECOVERY_CODE: 'That doesn\'t look like a recovery code. It has 32 letters and numbers.',
        WRONG_RECOVERY_CODE: 'That recovery code doesn\'t match this vault.',
      }[e.message] || `Could not recover: ${e.message}`;
      go.disabled = false;
    }
  });
  openSheet('Use your recovery code',
    h('p', { class: 'sub', text: 'Type the code from your printed recovery sheet, then choose a new master password. Your logins stay exactly as they are.' }),
    code, newPw, newPw2, err, go);
  code.focus();
}

/** Show a freshly made recovery code with print and done buttons. */
function showRecoveryCode(code, { first = false } = {}) {
  const codeEl = h('div', { class: 'recovery-code', id: 'recovery-code', text: code });
  const printIt = () => {
    const area = h('div', { id: 'print-area' },
      h('h1', { text: 'PocketVault recovery code' }),
      h('p', { text: `Made ${new Date().toLocaleDateString()}` }),
      h('div', { class: 'recovery-code', text: code }),
      h('p', { text: 'If you forget your master password, open PocketVault, choose "Forgot master password?" and type this code.' }),
      h('p', { text: 'Anyone with this code and your sync login can open your vault. Keep it somewhere safe at home, not in your email, photos or notes app.' }));
    document.body.append(area);
    document.body.classList.add('printing');
    const cleanup = () => { area.remove(); document.body.classList.remove('printing'); };
    addEventListener('afterprint', cleanup, { once: true });
    print();
    setTimeout(cleanup, 1000);
  };
  openSheet(first ? 'Save your recovery code' : 'Your new recovery code',
    h('p', { class: 'sub', text: 'If you ever forget your master password, this code gets you back in. Print it or write it down and keep it somewhere safe at home.' }),
    codeEl,
    h('p', { class: 'hint', text: 'Don\'t save it in email, photos or a notes app. Anyone with this code and your sync login could open your vault. You can make a new code any time in Settings, which turns this one off.' }),
    h('div', { class: 'row section' },
      h('button', { class: 'btn grow', text: '🖨  Print', id: 'recovery-print', onclick: printIt }),
      h('button', { class: 'btn primary grow', text: 'I\'ve saved it', id: 'recovery-done', onclick: () => { closeSheet(); scheduleSync(0); } })));
}

function entryMeta(e) {
  return [e.username, e.domain].filter(Boolean).join(' · ') || ' ';
}

function filtered() {
  let list = search(state.data.entries, state.query);
  if (state.filter === 'favorites') list = list.filter(e => e.favorite);
  if (state.filter === 'totp') list = list.filter(e => e.totp);
  if (state.filter.startsWith('tag:')) {
    const t = state.filter.slice(4);
    list = list.filter(e => (e.tags || []).includes(t));
  }
  return list;
}

function renderVault({ focus = true } = {}) {
  app.replaceChildren();
  const input = h('input', {
    type: 'search', placeholder: 'Search sites, apps, usernames…', id: 'search',
    autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', value: state.query, enterkeyhint: 'go',
  });
  const list = h('ul', { class: 'list', id: 'list' });
  const chips = h('div', { class: 'chips' });

  const tags = [...new Set(state.data.entries.filter(isLogin).flatMap(e => e.tags || []))].sort();
  const filters = [['all', 'All'], ['favorites', '★ Favorites'], ['totp', '2FA codes'], ['addresses', '🏠 Addresses'], ...tags.map(t => [`tag:${t}`, `#${t}`])];
  const drawChips = () => chips.replaceChildren(...filters.map(([k, label]) =>
    h('button', { class: `chip${state.filter === k ? ' on' : ''}`, text: label, onclick: () => { state.filter = k; drawChips(); drawList(); } })));

  const drawList = () => {
    if (state.filter === 'addresses') return list.replaceChildren(...addressRows());
    const results = filtered();
    if (!results.length) {
      list.replaceChildren(h('li', { class: 'empty' },
        state.data.entries.some(isLogin)
          ? `No matches for “${state.query}”.`
          : 'No logins yet. Tap + to add one, or import from Chrome in the menu.'));
      return;
    }
    list.replaceChildren(...results.slice(0, 200).map((e, i) => h('li', { class: `item${i === 0 && state.query ? ' top' : ''}` },
      avatar(e),
      h('div', { class: 'main', onclick: () => openDetail(e) },
        h('div', { class: 'name', text: `${e.favorite ? '★ ' : ''}${e.name}` }),
        h('div', { class: 'meta', text: entryMeta(e) })),
      e.username ? h('button', { class: 'copy', text: 'User', onclick: () => copy(e.username, 'Username', e) }) : null,
      h('button', { class: 'copy', text: 'Pass', onclick: () => copy(e.password, 'Password', e) }),
    )));
  };

  input.addEventListener('input', () => { state.query = input.value; drawList(); });
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter' && state.filter !== 'addresses') {
      const top = filtered()[0];
      if (top) copy(top.password, `${top.name} password`, top);
    } else if (e.key === 'Escape') {
      input.value = state.query = ''; drawList();
    }
  });

  app.append(
    h('div', { class: 'topbar' },
      h('div', { class: 'row searchbar' },
        h('div', { class: 'search' }, icon('search'), input),
        h('button', { class: 'iconbtn primary', 'aria-label': 'Add login', id: 'add', onclick: () => (state.filter === 'addresses' ? openAddressEdit() : openEdit()) }, icon('plus')),
        h('button', { class: 'iconbtn', 'aria-label': 'Menu', id: 'menu', onclick: openMenu }, icon('menu')),
      ),
      chips),
    list,
    h('p', { class: 'kbd' }, h('kbd', { text: '/' }), ' search  ', h('kbd', { text: 'Enter' }), ' copy top password  ',
      h('kbd', { text: 'Ctrl/⌘ L' }), ' lock'),
  );
  drawChips();
  drawList();
  if (focus && matchMedia('(pointer:fine)').matches) input.focus();
}

/* ---------- sheet ---------- */
function openSheet(title, ...content) {
  clearInterval(state.sheetTimer);
  sheet.replaceChildren(
    h('div', { class: 'sheet-head' }, h('h2', { text: title }), h('button', { class: 'btn ghost', text: 'Close', onclick: closeSheet })),
    ...content.filter(c => c != null && c !== false));
  sheet.hidden = backdrop.hidden = false;
}
function closeSheet() {
  clearInterval(state.sheetTimer);
  sheet.hidden = backdrop.hidden = true;
  sheet.replaceChildren();
}
backdrop.addEventListener('click', closeSheet);

function field(k, v, { secret = false, plain = false, onCopy } = {}) {
  const val = h('div', { class: `v${plain ? ' plain' : ''}`, text: secret ? '••••••••••••' : v });
  let shown = !secret;
  return h('div', { class: 'field' },
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('div', { class: 'k', text: k }), val),
      secret ? h('button', { class: 'btn ghost', text: 'Show', onclick: ev => {
        shown = !shown; val.textContent = shown ? v : '••••••••••••'; ev.target.textContent = shown ? 'Hide' : 'Show';
      } }) : null,
      onCopy ? h('button', { class: 'copy', text: 'Copy', onclick: onCopy }) : null));
}

/** A safe web link for a saved address: "netflix.com" becomes https://netflix.com; anything else is refused. */
function siteLink(url) {
  if (!url) return null;
  const u = /^https?:\/\//i.test(url) ? url : /^[a-z][a-z0-9+.-]*:/i.test(url) ? null : `https://${url}`;
  try { return u && domainOf(u) ? new URL(u).href : null; } catch { return null; }
}

function openDetail(e) {
  const totpBox = e.totp ? h('div', { class: 'field' },
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('div', { class: 'k', text: '2FA code' }), h('div', { class: 'v totp', id: 'totp', text: '······' })),
      h('button', { class: 'copy', text: 'Copy', onclick: async () => {
        copy(totpCode(e.totp).then(c => c?.code || ''), '2FA code', e);
      } }))) : null;
  const strength = strengthLabel(estimateBits(e.password));
  openSheet(e.name,
    e.username ? field('Username', e.username, { onCopy: () => copy(e.username, 'Username', e) }) : null,
    field('Password', e.password, { secret: true, onCopy: () => copy(e.password, 'Password', e) }),
    e.pendingPassword ? field('New password (not confirmed yet)', e.pendingPassword, { secret: true, onCopy: () => copy(e.pendingPassword, 'New password', e) }) : null,
    h('p', { class: 'hint', text: `Strength: ${strength.label}${e.breachCount ? ` · found in ${e.breachCount.toLocaleString()} breaches` : ''}` }),
    totpBox,
    e.url ? field('Website', e.url, { plain: true }) : null,
    e.notes ? field('Notes', e.notes, { plain: true }) : null,
    (e.tags || []).length ? field('Tags', e.tags.map(t => `#${t}`).join(' '), { plain: true }) : null,
    h('div', { class: 'row section' },
      siteLink(e.url) ? h('a', { class: 'btn', href: siteLink(e.url), target: '_blank', rel: 'noopener noreferrer', text: 'Open site' }) : null,
      h('button', { class: 'btn', text: e.favorite ? '★ Unfavorite' : '☆ Favorite', onclick: async () => {
        e.favorite = !e.favorite; e.updatedAt = Date.now(); await persist(); renderVault(); openDetail(e);
      } }),
      h('button', { class: 'btn primary grow', text: 'Edit', onclick: () => openEdit(e) })),
    (e.history || []).length ? h('details', { class: 'section' }, h('summary', { text: `Password history (${e.history.length})` }),
      ...e.history.slice().reverse().map(p => field(new Date(p.changedAt).toLocaleString(), p.password, { secret: true }))) : null,
  );
  if (totpBox) {
    const tick = async () => {
      const c = await totpCode(e.totp).catch(() => null);
      const el = document.getElementById('totp');
      if (el) el.textContent = c ? `${c.code.slice(0, 3)} ${c.code.slice(3)}  ·  ${c.remaining}s` : 'Invalid secret';
    };
    tick();
    state.sheetTimer = setInterval(tick, 1000);
  }
}

function openEdit(existing) {
  const e = existing ? { ...existing } : {
    id: newId(), name: '', url: '', username: '', password: generatePassword(), totp: '', notes: '', tags: [],
    favorite: false, createdAt: Date.now(), history: [],
  };
  const inp = (name, props = {}) => h('input', { type: 'text', value: e[name] || '', id: `f-${name}`, autocomplete: 'off', autocapitalize: 'off', ...props });
  const name = inp('name', { placeholder: 'e.g. Gmail, Netflix, Chase', autocapitalize: 'words' });
  const url = inp('url', { type: 'url', placeholder: 'https://…' });
  const username = inp('username', { placeholder: 'email or username' });
  const password = inp('password', { type: 'text', spellcheck: 'false' });
  const totp = inp('totp', { placeholder: 'Optional: 2FA secret or otpauth:// link' });
  const tags = h('input', { type: 'text', id: 'f-tags', value: (e.tags || []).join(', '), placeholder: 'work, bank, streaming' });
  const notes = h('textarea', { id: 'f-notes' });
  notes.value = e.notes || '';
  const meter = h('span');
  const updateMeter = () => { meter.className = `lvl-${strengthLabel(estimateBits(password.value)).level}`; };
  password.addEventListener('input', updateMeter);
  updateMeter();
  // Suggest a name from the website until the user types their own.
  let nameTouched = !!e.name;
  name.addEventListener('input', () => { nameTouched = true; });
  url.addEventListener('input', () => {
    if (nameTouched) return;
    const base = domainOf(url.value).split('.').slice(-2, -1)[0] || '';
    name.value = base ? base[0].toUpperCase() + base.slice(1) : '';
  });
  const err = h('p', { class: 'error' });

  const save = async () => {
    if (!name.value.trim() && !url.value.trim()) return (err.textContent = 'Give it a name or a website.');
    if (!password.value) return (err.textContent = 'Password is empty.');
    if (totp.value.trim()) {
      try { await totpCode(totp.value.trim()); } catch { return (err.textContent = 'That 2FA secret is not valid.'); }
    }
    const now = Date.now();
    if (existing && existing.password !== password.value) {
      e.history = [...(existing.history || []), { password: existing.password, changedAt: now }].slice(-10);
      delete e.breachCount;
    }
    Object.assign(e, {
      name: name.value.trim() || domainOf(url.value),
      url: url.value.trim(), domain: domainOf(url.value),
      username: username.value.trim(), password: password.value,
      totp: totp.value.trim(), notes: notes.value,
      tags: tags.value.split(',').map(t => t.trim().toLowerCase()).filter(Boolean),
      updatedAt: now,
    });
    const list = state.data.entries;
    const idx = list.findIndex(x => x.id === e.id);
    if (idx >= 0) list[idx] = e; else list.push(e);
    await persist();
    closeSheet();
    renderVault();
    toast('Saved');
  };

  openSheet(existing ? 'Edit login' : 'New login',
    h('label', { text: 'Name', for: 'f-name' }), name,
    h('label', { text: 'Website or app', for: 'f-url' }), url,
    h('label', { text: 'Username / email', for: 'f-username' }), username,
    h('label', { text: 'Password', for: 'f-password' }),
    h('div', { class: 'row' }, h('div', { class: 'grow' }, password),
      h('button', { class: 'btn', text: 'Generate', onclick: () => { password.value = generatePassword(generatorOptions()); updateMeter(); } })),
    h('div', { class: 'meter' }, meter),
    h('label', { text: '2FA (TOTP)', for: 'f-totp' }), totp,
    h('label', { text: 'Tags', for: 'f-tags' }), tags,
    h('label', { text: 'Notes', for: 'f-notes' }), notes,
    err,
    h('div', { class: 'row section' },
      existing ? h('button', { class: 'btn danger', text: 'Delete', onclick: async () => {
        const list = state.data.entries;
        const idx = list.findIndex(x => x.id === e.id);
        list[idx] = { id: e.id, deleted: true, updatedAt: Date.now() }; // tombstone so deletions sync
        await persist(); closeSheet(); renderVault(); toast('Deleted');
      } }) : null,
      h('button', { class: 'btn primary grow', text: 'Save', id: 'f-save', onclick: save })),
  );
  if (!existing) name.focus();
}

/* ---------- addresses ---------- */
function addressRows() {
  const all = listAddresses(state.data.entries);
  const q = state.query.trim().toLowerCase();
  const found = all.filter(e => !q || `${e.name} ${Object.values(addressFields(e)).join(' ')}`.toLowerCase().includes(q));
  if (!found.length) return [h('li', { class: 'empty' }, all.length ? `No addresses match “${state.query}”.`
    : 'No addresses yet. Tap + to add your name, email, phone and address. The Chrome extension then fills them on checkout and contact forms.')];
  return found.map(e => {
    const f = addressFields(e);
    return h('li', { class: 'item' },
      h('div', { class: 'avatar', style: 'background:#5b8cff', text: '🏠' }),
      h('div', { class: 'main', onclick: () => openAddress(e) },
        h('div', { class: 'name', text: fullName(f) || e.name }), h('div', { class: 'meta', text: addressSummary(f) || ' ' })),
      h('button', { class: 'copy', text: 'Copy', onclick: () => copy(envelope(f), 'Address') }));
  });
}
function openAddress(e) {
  const f = addressFields(e);
  openSheet(e.name,
    ...ADDRESS_FIELDS.filter(([k]) => f[k]).map(([k, label]) => {
      const v = k === 'country' ? countryName(f[k]) : f[k], name = label.replace(' (optional)', '');
      return field(name, v, { plain: true, onCopy: () => copy(v, name) });
    }),
    h('div', { class: 'row section' },
      h('button', { class: 'btn', text: 'Copy whole address', onclick: () => copy(envelope(f), 'Address') }),
      h('button', { class: 'btn primary grow', text: 'Edit', id: 'a-edit', onclick: () => openAddressEdit(e) })));
}
function openAddressEdit(existing) {
  const f = existing ? addressFields(existing) : { country: 'US' };
  // Lets the phone's own keyboard and contact card help while you type your details in here.
  const hints = { first: 'given-name', last: 'family-name', email: 'email', phone: 'tel', org: 'organization', line1: 'address-line1',
    line2: 'address-line2', city: 'address-level2', state: 'address-level1', zip: 'postal-code', country: 'country' };
  const inputs = {};
  const rows = ADDRESS_FIELDS.flatMap(([k, label]) => {
    let el;
    if (k === 'country') {
      const known = countryList();
      el = h('select', { id: `a-${k}`, class: 'btn wide', autocomplete: hints[k] }, h('option', { value: '', text: 'No country' }),
        f.country && !known.some(([c]) => c === f.country) ? h('option', { value: f.country, text: f.country }) : null,
        ...known.map(([c, n]) => h('option', { value: c, text: n })));
      el.value = f.country || '';
    } else {
      el = h('input', { type: k === 'phone' ? 'tel' : 'text', inputmode: k === 'email' ? 'email' : null, id: `a-${k}`, value: f[k] || '',
        autocomplete: hints[k], autocapitalize: k === 'email' ? 'off' : 'words' });
    }
    inputs[k] = el;
    return [h('label', { text: label, for: `a-${k}` }), el];
  });
  const auto = existing && [f.line1, fullName(f), f.email].includes(existing.name);
  const label = h('input', { type: 'text', id: 'a-label', value: existing && !auto ? existing.name : '', placeholder: 'Home, Work, Mom\'s house…', autocomplete: 'off' });
  const err = h('p', { class: 'error' });
  const save = async () => {
    const fields = Object.fromEntries(Object.entries(inputs).map(([k, el]) => [k, el.value]));
    if (!Object.keys(cleanFields({ ...fields, country: '' })).length) return (err.textContent = 'Fill in at least one box.');
    // Look it up again: a sync may have replaced it while this form was open.
    const now = existing && state.data.entries.find(x => x.id === existing.id);
    if (now && !now.deleted) writeAddress(now, fields, label.value); else state.data.entries.push(newAddress(fields, label.value));
    await persist();
    state.filter = 'addresses';
    closeSheet(); renderVault({ focus: false }); toast('Address saved');
  };
  openSheet(existing ? 'Edit address' : 'New address',
    ...rows, h('label', { text: 'Name for this address (optional)', for: 'a-label' }), label, err,
    h('div', { class: 'row section' },
      existing ? h('button', { class: 'btn danger', text: 'Delete', id: 'a-delete', onclick: async ev => {
        if (ev.target.textContent === 'Delete') { ev.target.textContent = 'Really delete?'; return; }
        const i = state.data.entries.findIndex(x => x.id === existing.id);
        if (i >= 0) state.data.entries[i] = { id: existing.id, deleted: true, updatedAt: Date.now() };
        await persist(); closeSheet(); renderVault({ focus: false }); toast('Address deleted');
      } }) : null,
      h('button', { class: 'btn primary grow', text: 'Save', id: 'a-save', onclick: save })));
  if (!existing) inputs.first.focus();
}

/* ---------- menu & tools ---------- */
function openMenu() {
  const item = (text, fn, id) => h('button', { class: 'btn wide', style: 'margin-top:8px;text-align:left', text, onclick: fn, id });
  openSheet('Menu',
    item('🏠  Addresses', () => { state.filter = 'addresses'; state.query = ''; closeSheet(); renderVault({ focus: false }); }, 'm-addresses'),
    item('🎲  Password generator', openGenerator, 'm-gen'),
    item('🔁  Fix reused passwords', openFixReused, 'm-reused'),
    item('🩺  Password health', openHealth, 'm-health'),
    item('📥  Import from Chrome (CSV)', openImport, 'm-import'),
    item('📋  Paste a list (Notes, Reminders…)', openPasteImport, 'm-paste'),
    item('⚙️  Settings & security', openSettings, 'm-settings'),
    item('🔒  Lock now', lock, 'm-lock'));
}

const CHAR_TYPES = ['lower', 'upper', 'digits', 'symbols'];
/** Generator settings, repaired if every character type was somehow turned off. */
function generatorOptions() {
  const opts = { length: 20, lower: true, upper: true, digits: true, symbols: true, avoidAmbiguous: true, ...(state.data.settings.generator || {}) };
  if (!CHAR_TYPES.some(k => opts[k])) opts.lower = opts.upper = opts.digits = opts.symbols = true;
  return opts;
}

function openGenerator() {
  const opts = generatorOptions();
  const out = h('div', { class: 'v', id: 'gen-out', style: 'font-size:20px' });
  const info = h('p', { class: 'hint' });
  const lenLabel = h('span');
  const regen = () => {
    out.textContent = generatePassword(opts);
    info.textContent = `${strengthLabel(estimateBits(out.textContent)).label} · about ${estimateBits(out.textContent)} bits`;
    lenLabel.textContent = `Length: ${opts.length}`;
  };
  const save = () => { state.data.settings.generator = { ...opts }; persist(); };
  const check = (k, label) => h('div', { class: 'toggle' }, h('span', { text: label }),
    h('input', { type: 'checkbox', checked: opts[k], onchange: ev => {
      if (!ev.target.checked && CHAR_TYPES.includes(k) && CHAR_TYPES.filter(t => opts[t]).length === 1) {
        ev.target.checked = true;
        toast('Keep at least one kind of character');
        return;
      }
      opts[k] = ev.target.checked; save(); regen();
    } }));
  openSheet('Password generator',
    h('div', { class: 'field' }, out),
    info,
    h('div', { class: 'row section' },
      h('button', { class: 'btn grow', text: 'Regenerate', onclick: regen }),
      h('button', { class: 'btn primary grow', text: 'Copy', onclick: () => copy(out.textContent, 'Password') })),
    h('div', { class: 'section' }, lenLabel,
      h('input', { type: 'range', min: 8, max: 64, value: opts.length, oninput: ev => { opts.length = +ev.target.value; save(); regen(); } })),
    check('lower', 'Lowercase (a-z)'), check('upper', 'Uppercase (A-Z)'), check('digits', 'Numbers (2-9)'),
    check('symbols', 'Symbols (!@#…)'), check('avoidAmbiguous', 'Avoid look-alikes (l, 1, O, 0)'),
  );
  regen();
}

function openHealth() {
  const body = h('div');
  const draw = () => {
    const report = healthReport(state.data.entries);
    const live = state.data.entries.filter(isLogin).length;
    body.replaceChildren(
      h('p', { class: 'sub', text: report.length ? `${report.length} of ${live} logins need attention.` : `All ${live} logins look healthy.` }),
      h('ul', { class: 'list' }, ...report.map(r => h('li', { class: 'item' },
        h('div', { class: 'main', onclick: () => openEdit(r.entry) },
          h('div', { class: 'name', text: r.entry.name }),
          h('div', { class: 'issue', text: r.issues.join(' · ') })),
        h('button', { class: 'copy', text: 'Fix', onclick: () => openEdit(r.entry) })))));
  };
  const btn = h('button', { class: 'btn wide section', text: 'Check for breached passwords', id: 'breach-btn' });
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    const live = state.data.entries.filter(e => !e.deleted && e.password);
    let done = 0, hits = 0;
    const cache = new Map();
    for (const e of live) {
      btn.textContent = `Checking ${++done} of ${live.length}…`;
      try {
        if (!cache.has(e.password)) cache.set(e.password, await breachCount(e.password));
        e.breachCount = cache.get(e.password);
        if (e.breachCount) hits++;
      } catch {
        toast('Breach check is offline. Try again later.');
        break;
      }
    }
    await persist();
    btn.textContent = `Done: ${hits} breached`;
    draw();
  });
  openSheet('Password health',
    h('button', { class: 'btn primary wide', text: '🔁  Fix reused passwords step by step', onclick: () => openFixReused() }),
    h('p', { class: 'hint', text: 'The breach check sends only the first 5 characters of each password\'s SHA-1 hash to Have I Been Pwned. Your passwords never leave this device.' }),
    btn, body);
  draw();
}

/* ---------- fix reused passwords, one site at a time ---------- */
let fixedThisSession = 0;
const PRIORITY_LABEL = {
  critical: ['Do these first', 'Email and money accounts. Someone who gets into your email can reset everything else.'],
  important: ['Next', 'Big accounts that hold your personal info or payment details.'],
  normal: ['Everything else', 'Lower risk. Do these when you have time, or delete logins you no longer use.'],
};

function openFixReused() {
  const plan = reusedPlan(state.data.entries);
  if (!plan.length) {
    openSheet('Fix reused passwords', h('p', { class: 'sub', text: fixedThisSession
      ? `All done. You changed ${fixedThisSession} password${fixedThisSession === 1 ? '' : 's'}, and no password is shared between sites anymore.`
      : 'Nice: none of your passwords are used on more than one site.' }));
    return;
  }
  const groups = ['critical', 'important', 'normal'].map(level => {
    const items = plan.filter(p => p.priority === level);
    if (!items.length) return null;
    const [title, why] = PRIORITY_LABEL[level];
    return h('div', { class: 'section' },
      h('div', { class: 'k', text: `${title} (${items.length})` }),
      h('p', { class: 'hint', text: why }),
      h('ul', { class: 'list' }, ...items.map(p => h('li', { class: 'item' },
        avatar(p.entry),
        h('div', { class: 'main', onclick: () => openChangeOne(p) },
          h('div', { class: 'name', text: p.entry.name }),
          h('div', { class: 'issue', text: `${entryMeta(p.entry)} · same password as ${p.sharedWith} other site${p.sharedWith === 1 ? '' : 's'}` })),
        h('button', { class: 'copy', text: 'Change', onclick: () => openChangeOne(p) })))));
  });
  openSheet('Fix reused passwords',
    h('p', { class: 'sub', text: `${plan.length} logins share a password with another site.${fixedThisSession ? ` You've fixed ${fixedThisSession} so far.` : ''} Each one has to be changed on its own website, but PocketVault opens the right page and makes the new password for you, so each takes about a minute.` }),
    ...groups);
}

function openChangeOne(p) {
  const e = p.entry;
  const fresh = h('div', { class: 'v', id: 'new-pw', style: 'font-family:ui-monospace,Menlo,monospace;word-break:break-all' });
  let newPw = e.pendingPassword || '';
  const regen = () => { newPw = generatePassword(generatorOptions()); fresh.textContent = newPw; };
  if (newPw) fresh.textContent = newPw; else regen();
  // Saved the moment it's copied, so closing the page halfway through never loses a password
  // the site may already have accepted.
  const keepPending = async () => { e.pendingPassword = newPw; e.updatedAt = Date.now(); await persist(); };
  const err = h('p', { class: 'error' });
  const step = (n, text, ...rest) => h('div', { class: 'field' }, h('div', { class: 'k', text: `Step ${n}` }), h('div', { text }), ...rest);
  openSheet(`Change ${e.name}`,
    e.username ? h('p', { class: 'hint', text: `Signed in as ${e.username}` }) : null,
    step(1, 'Open the site\'s change-password page and sign in if it asks. The PocketVault extension can fill your current password.',
      h('div', { class: 'row section' },
        p.changeUrl ? h('a', { class: 'btn primary', href: p.changeUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Open change-password page ↗', id: 'open-change' }) : null,
        siteLink(e.url) ? h('a', { class: 'btn', href: siteLink(e.url), target: '_blank', rel: 'noopener noreferrer', text: 'Open site' }) : null,
        h('button', { class: 'copy', text: 'Copy current password', onclick: () => copy(e.password, 'Current password', e) })),
      h('p', { class: 'hint', text: 'If the page doesn\'t go straight to a password form, look under Settings, Security or Account.' })),
    step(2, 'Paste this new password into the "new password" boxes on the site.',
      h('div', { class: 'row section' }, h('div', { class: 'grow' }, fresh),
        h('button', { class: 'btn', text: 'New one', onclick: regen }),
        h('button', { class: 'copy', text: 'Copy', id: 'copy-new', onclick: async () => { copy(newPw, 'New password', e); await keepPending(); } })),
      e.pendingPassword ? h('p', { class: 'hint', text: 'This is the new password you copied last time. If the site didn\'t accept it, tap "New one".' }) : null),
    step(3, 'Once the site says your password was changed, save it here. Your old password is kept in this login\'s history.',
      err,
      h('div', { class: 'row section' },
        h('button', { class: 'btn', text: 'Skip for now', onclick: openFixReused }),
        h('button', { class: 'btn primary grow', text: 'I changed it, save', id: 'save-new', onclick: async () => {
          const now = Date.now();
          e.history = [...(e.history || []), { password: e.password, changedAt: now }].slice(-10);
          e.password = newPw;
          delete e.pendingPassword;
          delete e.breachCount;
          e.updatedAt = now;
          fixedThisSession++;
          await persist();
          renderVault();
          toast(`${e.name} updated`);
          openFixReused();
        } }))));
}

/* ---------- paste a list: free-form text from Reminders / Notes, read on this device ---------- */
function openPasteImport() {
  const box = h('textarea', { id: 'paste-box', rows: 10, spellcheck: false, autocapitalize: 'off', autocomplete: 'off',
    placeholder: 'Paste your list here, for example:\nNetflix - me@mail.com - mypassword\nChase: myname / password123' });
  const err = h('p', { class: 'error' });
  openSheet('Paste a list',
    h('p', { class: 'sub', text: 'Copy your password list from Reminders or Notes and paste it below. PocketVault reads it on this device and shows you a preview before anything is saved. Nothing is sent anywhere.' }),
    h('p', { class: 'hint', text: 'In Reminders: open the list, tap Edit or select the items, then Copy. Any layout is fine: one login per line, or the site name with the username and password on the lines under it.' }),
    box, err,
    h('button', { class: 'btn primary wide section', text: 'Preview', id: 'paste-preview', onclick: () => {
      const { entries, unread } = parsePastedList(box.value);
      box.value = ''; // don't leave the plain-text list sitting on the page
      if (!entries.length && !unread.length) return (err.textContent = 'Paste your list first.');
      openPastePreview(entries, unread);
    } }));
  box.focus();
}

function openPastePreview(entries, unread) {
  let reveal = false;
  const rows = [];
  const list = h('div', { id: 'paste-rows' });
  const addRow = e => {
    const inp = (v, ph, cls = '') => h('input', { type: 'text', value: v || '', placeholder: ph, class: cls, autocomplete: 'off', autocapitalize: 'off', spellcheck: false });
    const keep = h('input', { type: 'checkbox', checked: true, title: 'Import this one' });
    const name = inp(e.name, 'Name'), url = inp(e.url || e.domain, 'Website (optional)'),
      user = inp(e.username, 'Username / email'), pw = inp(e.password, 'Password', 'pw');
    pw.type = reveal ? 'text' : 'password';
    const row = h('div', { class: 'paste-row' },
      h('div', { class: 'row' }, keep, h('div', { class: 'grow' }, name),
        h('button', { class: 'btn ghost', text: '✕', title: 'Remove', onclick: () => { row.remove(); rows.splice(rows.indexOf(r), 1); count(); } })),
      url, user, pw);
    const r = { keep, name, url, user, pw, row };
    rows.push(r);
    keep.addEventListener('change', count);
    pw.addEventListener('input', count);
    list.append(row);
  };
  const saveBtn = h('button', { class: 'btn primary wide section', id: 'paste-save' });
  function count() {
    const n = rows.filter(r => r.keep.checked && r.pw.value).length;
    saveBtn.textContent = `Save ${n} login${n === 1 ? '' : 's'}`;
    saveBtn.disabled = !n;
  }
  entries.forEach(addRow);
  const unreadBox = unread.length ? h('details', { class: 'section', id: 'paste-unread' },
    h('summary', { text: `${unread.length} line${unread.length === 1 ? '' : 's'} I couldn't read` }),
    h('p', { class: 'hint', text: 'Headings and notes usually land here. If one is a login, tap it to add it to the list and fill in the rest.' }),
    ...unread.map(line => h('button', { class: 'btn wide', style: 'margin-top:6px;text-align:left', text: `＋ ${line}`, onclick: ev => {
      addRow({ name: line }); ev.target.remove(); count();
    } }))) : null;
  saveBtn.addEventListener('click', async () => {
    const now = Date.now();
    const picked = rows.filter(r => r.keep.checked && r.pw.value).map(r => {
      const raw = r.url.value.trim();
      const url = raw && !/^https?:\/\//i.test(raw) && !/^[a-z][a-z0-9+.-]*:/i.test(raw) ? `https://${raw}` : raw;
      const domain = domainOf(url);
      return { id: newId(), name: r.name.value.trim() || domain || 'Untitled', url, domain,
        username: r.user.value.trim(), password: r.pw.value, totp: '', notes: '', tags: ['imported'],
        favorite: false, createdAt: now, updatedAt: now, lastUsed: 0, history: [] };
    });
    const fresh = dedupe(state.data.entries, picked);
    state.data.entries.push(...fresh);
    await persist();
    renderVault();
    openSheet('Imported',
      h('p', { class: 'sub', text: `Saved ${fresh.length} login${fresh.length === 1 ? '' : 's'}${picked.length > fresh.length ? ` (${picked.length - fresh.length} were already in your vault)` : ''}. They're encrypted and syncing to your other devices.` }),
      h('p', { class: 'sub', text: 'Now delete the list from Reminders (and from Recently Deleted), since it holds your passwords in plain text.' }),
      h('button', { class: 'btn primary wide section', text: 'Done', onclick: closeSheet }));
  });
  openSheet('Check before saving',
    h('p', { class: 'sub', text: `Found ${entries.length} login${entries.length === 1 ? '' : 's'}. Fix anything that looks wrong, untick ones you don't want, then save.` }),
    h('div', { class: 'row' },
      h('button', { class: 'btn', text: 'Show passwords', id: 'paste-reveal', onclick: ev => {
        reveal = !reveal; rows.forEach(r => { r.pw.type = reveal ? 'text' : 'password'; });
        ev.target.textContent = reveal ? 'Hide passwords' : 'Show passwords';
      } }),
      h('button', { class: 'btn', text: '＋ Add a login', onclick: () => { addRow({}); count(); } })),
    list, unreadBox, saveBtn);
  count();
}

function openImport() {
  const fileInput = h('input', { type: 'file', accept: '.csv,text/csv', id: 'import-file' });
  const status = h('p', { class: 'hint' });
  fileInput.addEventListener('change', async () => {
    const file = fileInput.files[0];
    if (!file) return;
    try {
      const incoming = dedupe(state.data.entries, csvToEntries(await file.text()));
      state.data.entries.push(...incoming);
      await persist();
      renderVault();
      status.textContent = `Imported ${incoming.length} logins. Now delete the CSV file: it holds your passwords in plain text.`;
      toast(`Imported ${incoming.length}`);
    } catch (e) {
      status.textContent = `Import failed: ${e.message}`;
    }
    fileInput.value = '';
  });
  openSheet('Import passwords',
    h('ol', { class: 'sub' },
      h('li', { text: 'In Chrome, open chrome://password-manager/settings' }),
      h('li', { text: 'Choose "Export passwords" and save the CSV file.' }),
      h('li', { text: 'Pick that file below. It is read on this device only.' }),
      h('li', { text: 'Delete the CSV file afterwards.' })),
    h('p', { class: 'hint', text: 'CSV exports from Bitwarden, 1Password, LastPass, Firefox and Apple Passwords also work.' }),
    h('div', { class: 'section' }, fileInput),
    status);
}

async function openSettings() {
  const s = state.data.settings;
  const bioOn = !!state.record.wrapped.biometric;
  const bioSupported = await platformAuthenticatorAvailable();
  const msg = h('p', { class: 'hint' });

  const askPassword = (title, onOk) => {
    const pw = h('input', { type: 'password', placeholder: 'Master password', autocomplete: 'current-password', id: 'confirm-pw' });
    const err = h('p', { class: 'error' });
    const go = async () => {
      try { await onOk(pw.value); } catch (e) {
        err.textContent = e.message === 'WRONG_PASSWORD' ? 'Wrong master password.' : `Failed: ${e.message}`;
      }
    };
    pw.addEventListener('keydown', ev => ev.key === 'Enter' && go());
    openSheet(title, pw, err, h('button', { class: 'btn primary wide section', text: 'Continue', onclick: go }));
    pw.focus();
  };

  const enableBio = () => askPassword('Turn on Face ID', async pw => {
    const { key: extractable } = await unlockWithPassword(state.record, pw, { extractable: true });
    let enrolled;
    try {
      enrolled = await enrollBiometric();
    } catch (e) {
      throw new Error(e.message === 'PRF_UNSUPPORTED'
        ? 'This browser can\'t do biometric unlock yet (needs iOS 18+ Safari or Chrome 116+).'
        : 'Face ID setup was cancelled.');
    }
    await attachBiometric(state.record, extractable, enrolled);
    await store.put(RECORD_KEY, state.record);
    toast('Face ID unlock is on');
    openSettings();
  });

  const makeRecovery = () => askPassword(state.record.recovery ? 'Make a new recovery code' : 'Create a recovery code', async pw => {
    const { key: extractable } = await unlockWithPassword(state.record, pw, { extractable: true });
    const code = await attachRecovery(state.record, extractable);
    await store.put(RECORD_KEY, state.record);
    showRecoveryCode(code);
  });
  const rec = state.record.recovery;

  const exportBackup = () => {
    const blob = new Blob([JSON.stringify({ format: 'pocketvault-backup', ...state.record }, null, 2)], { type: 'application/json' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `pocketvault-backup-${new Date().toISOString().slice(0, 10)}.json` });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    toast('Encrypted backup downloaded');
  };

  const backupInput = h('input', { type: 'file', accept: '.json,application/json', hidden: true });
  backupInput.addEventListener('change', async () => {
    const file = backupInput.files[0];
    if (!file) return;
    const other = JSON.parse(await file.text());
    askPassword('Backup\'s master password', async pw => {
      // A tampered file could ask for billions of rounds and freeze the app.
      const iters = other.kdf?.iterations;
      if (!Number.isInteger(iters) || iters < 1 || iters > 10_000_000) throw new Error('This is not a PocketVault backup.');
      const kek = await kekFromPassword(pw, b64.decode(other.kdf.salt), iters);
      let key;
      try { key = await unwrapKey(other.wrapped.password, kek); } catch { throw new Error('WRONG_PASSWORD'); }
      const theirs = await decryptJSON(key, other.data);
      const before = state.data.entries.filter(e => !e.deleted).length;
      state.data.entries = mergeEntries(state.data.entries, theirs.entries);
      await persist();
      closeSheet(); renderVault();
      toast(`Merged: ${state.data.entries.filter(e => !e.deleted).length - before} new`);
    });
  });

  const changePw = () => {
    const oldPw = h('input', { type: 'password', placeholder: 'Current master password', autocomplete: 'current-password' });
    const newPw = h('input', { type: 'password', placeholder: 'New master password', autocomplete: 'new-password', style: 'margin-top:8px' });
    const newPw2 = h('input', { type: 'password', placeholder: 'Confirm new master password', autocomplete: 'new-password', style: 'margin-top:8px' });
    const err = h('p', { class: 'error' });
    openSheet('Change master password', oldPw, newPw, newPw2, err, h('button', { class: 'btn primary wide section', text: 'Change', onclick: async () => {
      if (newPw.value.length < 10 || estimateBits(newPw.value) < 50) return (err.textContent = 'New password is too weak.');
      if (newPw.value !== newPw2.value) return (err.textContent = 'The two new passwords do not match.');
      try {
        await changeMasterPassword(state.record, oldPw.value, newPw.value);
        await store.put(RECORD_KEY, state.record);
        closeSheet(); toast('Master password changed');
      } catch (e) { err.textContent = e.message === 'WRONG_PASSWORD' ? 'Current password is wrong.' : e.message; }
    } }));
  };

  const wipe = () => {
    const confirmIn = h('input', { type: 'text', placeholder: 'Type DELETE to confirm' });
    openSheet('Delete vault on this device',
      h('p', { class: 'sub', text: 'This erases every login stored on this device. Download a backup first if you need one.' }),
      confirmIn,
      h('button', { class: 'btn danger wide section', text: 'Delete everything', onclick: async () => {
        if (confirmIn.value !== 'DELETE') return;
        await store.del(RECORD_KEY);
        Object.assign(state, { record: null, key: null, data: null });
        closeSheet(); renderSetup();
      } }));
  };

  const lockSel = h('select', { class: 'btn', onchange: async ev => { s.autoLockMinutes = +ev.target.value; await persist(); } },
    ...[[0, 'When I leave the app'], [1, '1 minute'], [5, '5 minutes'], [15, '15 minutes'], [60, '1 hour']].map(([v, t]) =>
      h('option', { value: v, text: t, selected: s.autoLockMinutes === v })));

  const user = syncEnabled() ? await currentUser() : null;
  const lastSync = await store.get('lastSync');
  const syncBlock = !syncEnabled() ? null : user
    ? h('div', { class: 'section' },
        h('div', { text: `Sync: signed in as ${user.email}` }),
        h('p', { class: 'hint', text: lastSync ? `Last synced ${new Date(lastSync).toLocaleString()}` : 'Not synced yet' }),
        h('div', { class: 'row' },
          h('button', { class: 'btn primary grow', text: 'Sync now', id: 'sync-now', onclick: async () => { await runSync({ manual: true }); if (!sheet.hidden && document.getElementById('sync-now')) openSettings(); } }),
          h('button', { class: 'btn grow', text: 'Sign out', onclick: async () => { await signOut(); openSettings(); } })))
    : h('div', { class: 'section' },
        h('div', { text: 'Sync between your devices' }),
        syncAccountForm(async () => {
          await runSync({ manual: true });
          // If the account holds another vault, runSync opened the "Join your synced vault" sheet: keep it.
          if (!document.getElementById('adopt-pw')) openSettings();
        }));

  openSheet('Settings & security',
    syncBlock,
    h('div', { class: 'toggle' },
      h('div', {}, h('div', { text: 'Face ID / Touch ID unlock' }),
        h('div', { class: 'hint', text: bioSupported ? 'Unlock with a passkey on this device.' : 'Not available in this browser.' })),
      bioOn
        ? h('button', { class: 'btn', text: 'Turn off', onclick: async () => { detachBiometric(state.record); await store.put(RECORD_KEY, state.record); openSettings(); } })
        : h('button', { class: 'btn primary', text: 'Turn on', disabled: !bioSupported, onclick: enableBio })),
    h('div', { class: 'toggle' },
      h('div', {}, h('div', { text: 'Recovery code' }),
        h('div', { class: 'hint', id: 'recovery-status', text: rec ? `Made ${new Date(rec.createdAt).toLocaleDateString()}. Gets you in if you forget your master password.` : 'Not set up. Without it, a forgotten master password means a lost vault.' })),
      h('button', { class: rec ? 'btn' : 'btn primary', text: rec ? 'New code' : 'Create', id: 'recovery-make', onclick: makeRecovery })),
    h('div', { class: 'toggle' }, h('span', { text: 'Auto-lock' }), lockSel),
    h('div', { class: 'toggle' }, h('span', { text: `Clear clipboard after ${s.clipboardSeconds}s` }),
      h('input', { type: 'checkbox', checked: s.clipboardSeconds > 0, onchange: async ev => { s.clipboardSeconds = ev.target.checked ? 30 : 0; await persist(); } })),
    h('div', { class: 'section' },
      h('button', { class: 'btn wide', text: 'Download encrypted backup', onclick: exportBackup }),
      h('button', { class: 'btn wide', style: 'margin-top:8px', text: 'Restore / merge a backup', onclick: () => backupInput.click() }),
      h('button', { class: 'btn wide', style: 'margin-top:8px', text: 'Change master password', onclick: changePw }),
      h('button', { class: 'btn danger wide', style: 'margin-top:8px', text: 'Delete vault on this device', onclick: wipe }),
      backupInput),
    msg);
}

/* ---------- global keys ---------- */
addEventListener('keydown', e => {
  if (!state.key) return;
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'l') { e.preventDefault(); lock(); return; }
  if (e.key === 'Escape' && !sheet.hidden) { closeSheet(); return; }
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
  if (e.key === '/' && !typing && sheet.hidden) { e.preventDefault(); document.getElementById('search')?.focus(); }
});

/* ---------- on-screen keyboard: keep the bottom search bar just above it ---------- */
if (window.visualViewport) {
  const fit = () => {
    const vv = window.visualViewport;
    const kb = Math.max(0, Math.round(innerHeight - vv.height - vv.offsetTop));
    document.documentElement.style.setProperty('--kb', `${kb}px`);
  };
  visualViewport.addEventListener('resize', fit);
  visualViewport.addEventListener('scroll', fit);
}

/* ---------- boot ---------- */
(async function boot() {
  if ('serviceWorker' in navigator && location.protocol !== 'file:') {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
  state.record = await store.get(RECORD_KEY);
  if (state.record) renderLocked(); else renderSetup();
})();
