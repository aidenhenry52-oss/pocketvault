// Minimal IndexedDB key-value store. Only encrypted records are written here.
const DB = 'pocketvault';
const STORE = 'kv';

function open() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx(mode, fn) {
  const db = await open();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => { db.close(); resolve(req?.result); };
    t.onerror = () => { db.close(); reject(t.error); };
  });
}

export const store = {
  get: key => tx('readonly', s => s.get(key)),
  put: (key, value) => tx('readwrite', s => s.put(value, key)),
  del: key => tx('readwrite', s => s.delete(key)),
};
