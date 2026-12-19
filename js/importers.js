// CSV import for Chrome (and most other managers: Bitwarden, 1Password, LastPass, Apple, Firefox).
// Chrome export: chrome://password-manager/settings -> Export passwords -> CSV with
// columns name,url,username,password,note
import { domainOf } from './search.js';
import { domainForName } from './brands.js';

export function parseCsv(text) {
  const rows = [];
  let row = [], field = '', inQuotes = false;
  text = text.replace(/^\uFEFF/, '');
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') inQuotes = false;
      else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); rows.push(row); row = []; field = '';
    } else field += c;
  }
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter(r => r.some(v => v !== ''));
}

const COLUMNS = {
  name: ['name', 'title', 'login_name'],
  url: ['url', 'login_uri', 'website', 'web site', 'hostname', 'origin'],
  username: ['username', 'login_username', 'user name', 'login', 'email'],
  password: ['password', 'login_password'],
  notes: ['note', 'notes', 'extra', 'comments'],
  totp: ['totp', 'login_totp', 'otpauth', 'one-time password'],
};

export function newId() {
  return crypto.randomUUID();
}

export function csvToEntries(text, now = Date.now()) {
  const [header, ...rows] = parseCsv(text);
  if (!header) return [];
  const h = header.map(x => x.trim().toLowerCase());
  const col = {};
  for (const [field, names] of Object.entries(COLUMNS)) col[field] = h.findIndex(x => names.includes(x));
  if (col.password < 0) throw new Error('No password column found in this CSV');
  return rows
    .map(r => {
      const get = f => (col[f] >= 0 ? (r[col[f]] || '').trim() : '');
      const url = get('url');
      const domain = domainOf(url);
      return {
        id: newId(),
        name: get('name') || domain || 'Untitled',
        url, domain,
        username: get('username'),
        password: r[col.password] || '',
        totp: get('totp'),
        notes: get('notes'),
        tags: ['imported'],
        favorite: false,
        createdAt: now, updatedAt: now, lastUsed: 0,
        history: [],
      };
    })
    .filter(e => e.password || e.username);
}

/** Skip rows that are already in the vault (same domain + username + password). */
export function dedupe(existing, incoming) {
  const key = e => `${e.domain}\u0000${e.username}\u0000${e.password}`;
  const seen = new Set(existing.filter(e => !e.deleted).map(key));
  return incoming.filter(e => {
    const k = key(e);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/*
 * "Paste a list": turn a free-form list (copied from Reminders, Notes, a text file) into logins.
 * Runs only on this device. Understands, one per line:
 *   Netflix - me@mail.com - hunter2      Netflix: me@mail.com / hunter2      Netflix | me | hunter2
 *   netflix.com me@mail.com hunter2      Netflix hunter2                      Chase<TAB>me<TAB>pw
 * and blocks like:
 *   Netflix                              Netflix
 *   Username: me@mail.com                me@mail.com
 *   Password: hunter2                    hunter2
 * Anything it can't read comes back in `unread` so the person can fix it in the preview.
 */
const BULLET = /^\s*(?:[-*•◦▪︎·–—]|\[\s?[xX]?\s?\]|[☐☑✓✔]|\d+[.)])\s+/;
const KEY = /^\s*(user\s*name|username|user|login|email|e-mail|account|id|pass\s*word|password|pass|pw|pwd|site|website|url|web|link|notes?|pin)\s*[:=-]\s*(.*)$/i;
const SEPARATOR = /\t+|\s+\|\s+|\s+[-–—]\s+|\s+\/\s+|:\s+|\s+;\s+|,\s+/;

function siteFields(site) {
  const s = site.trim().replace(/[:\-–—|]+$/, '').trim();
  const looksLikeDomain = /^(https?:\/\/)?[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(s);
  if (looksLikeDomain) {
    const url = /^https?:\/\//i.test(s) ? s : `https://${s}`;
    const domain = domainOf(url);
    const base = domain.split('.').slice(-2, -1)[0] || domain;
    return { name: base ? base[0].toUpperCase() + base.slice(1) : s, url, domain };
  }
  const guess = domainForName(s);
  return { name: s, url: guess ? `https://${guess}` : '', domain: guess };
}

function keyOf(k) {
  k = k.toLowerCase().replace(/\s+/g, '');
  if (/^(username|user|login|email|e-mail|account|id)$/.test(k)) return 'username';
  if (/^(password|pass|pw|pwd|pin)$/.test(k)) return 'password';
  if (/^(site|website|url|web|link)$/.test(k)) return 'site';
  return 'notes';
}

function splitLine(line) {
  const parts = line.split(SEPARATOR).map(p => p.trim()).filter(Boolean);
  if (parts.length >= 2) return parts;
  // Only spaces between the pieces: accept it only if the last piece looks like a password, so a
  // heading such as "My passwords" or a stray note isn't read as a login.
  const words = line.trim().split(/\s+/);
  const last = words[words.length - 1];
  const pwLike = /[0-9]/.test(last) || /[^A-Za-z0-9]/.test(last) || /[a-z][A-Z]|[A-Z]{2}[a-z]/.test(last);
  return words.length >= 2 && words.length <= 3 && pwLike ? words : [line.trim()];
}

function lineToFields(parts) {
  // site, then (username), then password. Extra middle pieces are joined into the username;
  // a password can contain the separator, so only the first and second split points are trusted.
  if (parts.length === 2) {
    const [site, x] = parts;
    return /@/.test(x) ? { site, username: x, password: '' } : { site, username: '', password: x };
  }
  const [site, username, ...rest] = parts;
  return { site, username, password: rest.join(' ') };
}

export function parsePastedList(text, now = Date.now()) {
  const lines = String(text).replace(/\r/g, '').split('\n').map(l => l.replace(BULLET, '').trimEnd());
  const entries = [], unread = [];
  const make = f => {
    const { name, url, domain } = siteFields(f.site || '');
    return {
      id: newId(), name: name || domain || 'Untitled', url, domain,
      username: (f.username || '').trim(), password: f.password || '',
      totp: '', notes: (f.notes || '').trim(), tags: ['imported'], favorite: false,
      createdAt: now, updatedAt: now, lastUsed: 0, history: [],
    };
  };

  // Block style: a title line followed by key: value lines, or by bare username/password lines.
  const blocks = [];
  let cur = null;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) { cur = null; continue; }
    const kv = line.match(KEY);
    if (kv && cur) { cur.kv.push([keyOf(kv[1]), kv[2].trim()]); continue; }
    if (kv && !cur) { cur = { title: '', kv: [[keyOf(kv[1]), kv[2].trim()]], bare: [] }; blocks.push(cur); continue; }
    if (cur && cur.single && cur.kv.length === 0 && splitLine(line).length === 1 && cur.bare.length < 2) { cur.bare.push(line); continue; }
    cur = { title: line, kv: [], bare: [], single: splitLine(line).length === 1 };
    blocks.push(cur);
  }

  for (const b of blocks) {
    if (b.kv.length) {
      const f = { site: b.title, notes: '' };
      for (const [k, v] of b.kv) {
        if (k === 'notes') f.notes += (f.notes ? '\n' : '') + v;
        else if (!f[k]) f[k] = v;
      }
      if (!f.site && f.username && !f.password) { unread.push(b.title || f.username); continue; }
      if (f.password || f.username) entries.push(make(f)); else unread.push(b.title);
      continue;
    }
    if (b.bare.length) {
      // Title, then one or two bare lines: (username,) password.
      const [a, c] = b.bare;
      const f = c != null ? { site: b.title, username: a, password: c }
        : /@/.test(a) ? { site: b.title, username: a, password: '' } : { site: b.title, username: '', password: a };
      entries.push(make(f));
      continue;
    }
    const parts = splitLine(b.title);
    if (parts.length < 2) { unread.push(b.title); continue; }
    entries.push(make(lineToFields(parts)));
  }
  return { entries, unread };
}
