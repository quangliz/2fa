// Encrypted vault: PBKDF2-SHA256 (600k iterations) -> AES-256-GCM.
// The passphrase never leaves the browser and is never stored.

const ITER = 600_000;
const STORAGE_KEY = "otp-vault-v1";
const enc = new TextEncoder();
const dec = new TextDecoder();

const toB64 = (u8) => btoa(String.fromCharCode(...u8));
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function deriveKey(passphrase, salt, iterations = ITER) {
  const base = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
}

export async function seal(key, salt, iterations, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(data))));
  return { v: 1, kdf: "PBKDF2-SHA256", iter: iterations, salt: toB64(salt), iv: toB64(iv), ct: toB64(ct) };
}

export async function open(blob, passphrase) {
  if (!blob || blob.v !== 1) throw new Error("Định dạng vault không hợp lệ");
  const salt = fromB64(blob.salt);
  const key = await deriveKey(passphrase, salt, blob.iter);
  let pt;
  try {
    pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(blob.iv) }, key, fromB64(blob.ct));
  } catch {
    throw new Error("Sai mật khẩu");
  }
  return { key, salt, iter: blob.iter, data: JSON.parse(dec.decode(pt)) };
}

export const store = {
  exists: () => localStorage.getItem(STORAGE_KEY) !== null,
  read: () => JSON.parse(localStorage.getItem(STORAGE_KEY)),
  write: (blob) => localStorage.setItem(STORAGE_KEY, JSON.stringify(blob)),
  wipe: () => localStorage.removeItem(STORAGE_KEY),
};

/** A live, unlocked session. Holds the derived key in memory only. */
export class Session {
  constructor(key, salt, iter, data) {
    Object.assign(this, { key, salt, iter, data });
  }
  static async create(passphrase) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(passphrase, salt);
    const s = new Session(key, salt, ITER, { accounts: [] });
    await s.save();
    return s;
  }
  static async unlock(passphrase) {
    const { key, salt, iter, data } = await open(store.read(), passphrase);
    return new Session(key, salt, iter, data);
  }
  async save() {
    store.write(await this.export());
  }
  export() {
    return seal(this.key, this.salt, this.iter, this.data);
  }
  async changePassphrase(passphrase) {
    this.salt = crypto.getRandomValues(new Uint8Array(16));
    this.iter = ITER;
    this.key = await deriveKey(passphrase, this.salt);
    await this.save();
  }
}
