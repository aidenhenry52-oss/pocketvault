// CSV import for Chrome (and most other managers: Bitwarden, 1Password, LastPass, Apple, Firefox).
// Chrome export: chrome://password-manager/settings -> Export passwords -> CSV with
// columns name,url,username,password,note
import { domainOf } from './search.js';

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
