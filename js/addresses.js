// Saved addresses (name, email, phone, street address), for filling checkout and contact forms.
//
// An address is stored as an ordinary vault entry whose id starts with "address-" and whose details
// are JSON in `notes`. Every version of PocketVault keeps those two fields when it syncs, including
// ones from before addresses existed, so an older copy can never drop or damage an address. Older
// copies just show it as a login without a password.

const PREFIX = 'address-';
export const isAddress = e => String(e?.id || '').startsWith(PREFIX);
export const isLogin = e => !e.deleted && !isAddress(e);

/** The boxes on an address, in the order they are shown. */
export const ADDRESS_FIELDS = [
  ['first', 'First name'], ['last', 'Last name'], ['email', 'Email'], ['phone', 'Phone'], ['org', 'Company (optional)'],
  ['line1', 'Street address'], ['line2', 'Apt, suite, unit (optional)'], ['city', 'City'], ['state', 'State or province'],
  ['zip', 'ZIP or postal code'], ['country', 'Country'],
];
const KEYS = ADDRESS_FIELDS.map(([k]) => k);

const REGIONS = {
  US: 'AL:Alabama,AK:Alaska,AZ:Arizona,AR:Arkansas,CA:California,CO:Colorado,CT:Connecticut,DE:Delaware,DC:District of Columbia,FL:Florida,GA:Georgia,HI:Hawaii,ID:Idaho,IL:Illinois,IN:Indiana,IA:Iowa,KS:Kansas,KY:Kentucky,LA:Louisiana,ME:Maine,MD:Maryland,MA:Massachusetts,MI:Michigan,MN:Minnesota,MS:Mississippi,MO:Missouri,MT:Montana,NE:Nebraska,NV:Nevada,NH:New Hampshire,NJ:New Jersey,NM:New Mexico,NY:New York,NC:North Carolina,ND:North Dakota,OH:Ohio,OK:Oklahoma,OR:Oregon,PA:Pennsylvania,PR:Puerto Rico,RI:Rhode Island,SC:South Carolina,SD:South Dakota,TN:Tennessee,TX:Texas,UT:Utah,VT:Vermont,VA:Virginia,WA:Washington,WV:West Virginia,WI:Wisconsin,WY:Wyoming',
  CA: 'AB:Alberta,BC:British Columbia,MB:Manitoba,NB:New Brunswick,NL:Newfoundland and Labrador,NS:Nova Scotia,NT:Northwest Territories,NU:Nunavut,ON:Ontario,PE:Prince Edward Island,QC:Quebec,SK:Saskatchewan,YT:Yukon',
};
for (const c in REGIONS) REGIONS[c] = REGIONS[c].split(',').map(r => r.split(':'));

let countries = null; // [[code, name]], sorted by name
export function countryList() {
  if (countries) return countries;
  const names = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' });
  countries = [];
  // Codes that aren't places you can ship to, or are retired.
  const skip = new Set(['EU', 'EZ', 'UN', 'ZZ', 'XA', 'XB', 'QO', 'AC', 'CP', 'CQ', 'DG', 'EA', 'IC', 'TA']);
  const seen = new Set();
  for (let a = 65; a <= 90; a++) for (let b = 65; b <= 90; b++) {
    const raw = String.fromCharCode(a, b);
    const code = Intl.getCanonicalLocales(`und-${raw}`)[0].split('-')[1]; // UK becomes GB
    if (code !== raw || skip.has(code) || seen.has(code)) continue;
    const name = names.of(code);
    if (name) { seen.add(code); countries.push([code, name]); }
  }
  return countries.sort((x, y) => x[1].localeCompare(y[1]));
}

const plain = s => String(s ?? '').normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const COUNTRY_ALIASES = { usa: 'US', 'united states of america': 'US', 'u s a': 'US', 'u s': 'US', uk: 'GB', 'great britain': 'GB', england: 'GB' };

/** "United States", "usa" and "US" all become "US". Something unknown is kept as typed. */
export function countryCode(text) {
  const t = plain(text);
  if (!t) return '';
  if (COUNTRY_ALIASES[t]) return COUNTRY_ALIASES[t];
  const hit = countryList().find(([code, name]) => code.toLowerCase() === t || plain(name) === t);
  return hit ? hit[0] : String(text).trim();
}
export const countryName = code => countryList().find(([c]) => c === code)?.[1] || code || '';

/** [short, long] for a US state or Canadian province, however it was typed; null for anywhere else. */
function region(state, country) {
  const t = plain(state);
  if (!t) return null;
  for (const c of country ? [country] : ['US', 'CA']) {
    const hit = (REGIONS[c] || []).find(([s, n]) => s.toLowerCase() === t || plain(n) === t);
    if (hit) return hit;
  }
  return null;
}

/** Keep only the known boxes, as trimmed text of a sane length. */
export function cleanFields(raw) {
  const out = {};
  for (const k of KEYS) {
    const v = typeof raw?.[k] === 'string' ? raw[k].replace(/\s+/g, ' ').trim().slice(0, 200) : '';
    if (v) out[k] = v;
  }
  if (out.country) out.country = countryCode(out.country);
  const r = region(out.state, out.country);
  if (r) out.state = r[0];
  return out;
}

export function addressFields(entry) {
  try {
    const f = JSON.parse(entry.notes);
    return f && typeof f === 'object' ? f : {};
  } catch { return {}; }
}
export const fullName = f => [f.first, f.last].filter(Boolean).join(' ');
export const cityLine = f => [f.city, [f.state, f.zip].filter(Boolean).join(' ')].filter(Boolean).join(', ');
/** One line for lists: "12 Oak St, San Diego, CA 92101". */
export const addressSummary = f => [f.line1, f.line2, cityLine(f)].filter(Boolean).join(', ') || f.email || f.phone || '';
/** The whole thing as you'd write it on an envelope. */
export const envelope = f => [fullName(f), f.org, f.line1, f.line2, cityLine(f), f.country ? countryName(f.country) : '']
  .filter(Boolean).join('\n');

export function newAddress(fields, label = '', now = Date.now()) {
  // Every login field is present (empty), so older versions can list and sort it.
  return writeAddress({
    id: PREFIX + crypto.randomUUID(), url: '', domain: '', username: '', password: '', totp: '', tags: [],
    favorite: false, createdAt: now, lastUsed: 0, history: [],
  }, fields, label, now);
}
/** Replace an address's details. Boxes this version doesn't know about are kept. */
export function writeAddress(entry, fields, label = '', now = Date.now()) {
  const unknown = Object.fromEntries(Object.entries(addressFields(entry)).filter(([k]) => !KEYS.includes(k)));
  const f = cleanFields(fields);
  entry.notes = JSON.stringify({ ...unknown, ...f });
  entry.name = String(label).trim().slice(0, 80) || f.line1 || fullName(f) || f.email || 'Address';
  entry.updatedAt = now;
  return entry;
}

/** Saved addresses, the most recently used first. */
export function listAddresses(entries) {
  return entries.filter(e => !e.deleted && isAddress(e))
    .sort((a, b) => (b.lastUsed || 0) - (a.lastUsed || 0) || (a.createdAt || 0) - (b.createdAt || 0));
}

/**
 * What to put in each kind of box, best first. Several spellings, because a site's State or Country
 * menu may list "CA" or "California", "US" or "United States".
 */
export function fillValues(f) {
  const r = region(f.state, f.country);
  const digits = (f.phone || '').replace(/\D/g, '');
  const national = digits.length === 11 && digits[0] === '1' ? digits.slice(1) : digits;
  const country = f.country ? [countryName(f.country), f.country] : [];
  if (f.country === 'US') country.push('United States of America', 'USA');
  if (f.country === 'GB') country.push('UK', 'Great Britain');
  const v = {
    name: [fullName(f)], first: [f.first], last: [f.last], email: [f.email], phone: [f.phone, national], org: [f.org],
    line1: [f.line1], line2: [f.line2], city: [f.city], state: r ? [r[0], r[1]] : [f.state], zip: [f.zip], country,
  };
  for (const k in v) { v[k] = v[k].filter(Boolean); if (!v[k].length) delete v[k]; }
  return v;
}

/* ---------- noticing a new address you typed ---------- */
const sameValue = (k, a, b) => {
  if (k === 'phone') return a.replace(/\D/g, '').slice(-10) === b.replace(/\D/g, '').slice(-10);
  if (k === 'zip') return plain(a).split(' ')[0] === plain(b).split(' ')[0]; // 92101 and 92101-1234
  return plain(a) === plain(b);
};
/** Worth offering to save: a person and a real street address. */
export const worthSaving = f => !!((f.first || f.last) && f.line1 && (f.city || f.zip));

/**
 * Compare what was typed with the saved addresses.
 * known: already saved. update: a saved address at the same street, or for the same person with no
 * street yet, that this would complete or correct.
 */
export function compareAddress(entries, typed) {
  let update = null;
  for (const e of listAddresses(entries)) {
    const f = addressFields(e);
    const changed = KEYS.filter(k => typed[k] && !(f[k] && sameValue(k, typed[k], f[k])));
    if (!changed.length) return { known: true, update: null };
    const samePerson = plain(fullName(f)) === plain(fullName(typed));
    const samePlace = f.line1 && sameValue('line1', f.line1, typed.line1) && !(f.zip && typed.zip && !sameValue('zip', f.zip, typed.zip));
    if (!update && samePerson && (samePlace || !f.line1)) update = e;
  }
  return { known: false, update };
}
