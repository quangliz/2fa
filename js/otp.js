// OTP core: HOTP (RFC 4226), TOTP (RFC 6238), base32, otpauth:// URIs,
// and Google Authenticator "otpauth-migration://" export decoding.
// Pure ES module, no dependencies. Works in browsers and Node 18+.

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const HASH = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

export function normalizeSecret(s) {
  return String(s || "").toUpperCase().replace(/[\s=-]/g, "");
}

export function base32Decode(str) {
  const clean = normalizeSecret(str);
  if (!clean) throw new Error("Secret trống");
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error(`Ký tự không hợp lệ trong secret: "${ch}"`);
    value = ((value << 5) | idx) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function base32Encode(bytes) {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = ((value << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

const keyCache = new Map();
async function hmacKey(secretB32, algorithm) {
  const id = algorithm + ":" + secretB32;
  if (!keyCache.has(id)) {
    keyCache.set(id, crypto.subtle.importKey(
      "raw", base32Decode(secretB32), { name: "HMAC", hash: HASH[algorithm] || "SHA-1" }, false, ["sign"]
    ));
  }
  return keyCache.get(id);
}

async function hotpRaw(key, counter, digits) {
  const msg = new Uint8Array(8);
  let c = BigInt(counter);
  for (let i = 7; i >= 0; i--) { msg[i] = Number(c & 0xffn); c >>= 8n; }
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const off = h[h.length - 1] & 0x0f;
  const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % 10 ** digits).padStart(digits, "0");
}

/** HOTP from a raw key (Uint8Array). Used by tests against RFC vectors. */
export async function hotpBytes(secretBytes, counter, { digits = 6, algorithm = "SHA1" } = {}) {
  const key = await crypto.subtle.importKey(
    "raw", secretBytes, { name: "HMAC", hash: HASH[algorithm] || "SHA-1" }, false, ["sign"]
  );
  return hotpRaw(key, counter, digits);
}

export async function totpBytes(secretBytes, { time = Date.now() / 1000, period = 30, ...o } = {}) {
  return hotpBytes(secretBytes, Math.floor(time / period), o);
}

/** Generate the current code for an account object. */
export async function generate(acc, time = Date.now() / 1000) {
  const algorithm = acc.algorithm || "SHA1";
  const digits = acc.digits || 6;
  const key = await hmacKey(normalizeSecret(acc.secret), algorithm);
  if (acc.type === "hotp") return hotpRaw(key, acc.counter || 0, digits);
  return hotpRaw(key, Math.floor(time / (acc.period || 30)), digits);
}

export function remaining(acc, time = Date.now() / 1000) {
  const p = acc.period || 30;
  return p - (time % p);
}

/** Parse otpauth://totp/Issuer:account?secret=...&issuer=...&algorithm=&digits=&period= */
export function parseOtpauth(uri) {
  const m = /^otpauth:\/\/(totp|hotp)\/([^?]*)\??(.*)$/i.exec(String(uri).trim());
  if (!m) throw new Error("Không phải URI otpauth:// hợp lệ");
  const type = m[1].toLowerCase();
  const label = decodeURIComponent(m[2]);
  const p = new URLSearchParams(m[3]);
  let issuer = "", account = label;
  const colon = label.indexOf(":");
  if (colon >= 0) { issuer = label.slice(0, colon).trim(); account = label.slice(colon + 1).trim(); }
  const acc = {
    type,
    issuer: (p.get("issuer") || issuer).trim(),
    account: account.trim(),
    secret: normalizeSecret(p.get("secret")),
    algorithm: (p.get("algorithm") || "SHA1").toUpperCase().replace("-", ""),
    digits: parseInt(p.get("digits") || "6", 10),
    period: parseInt(p.get("period") || "30", 10),
    counter: parseInt(p.get("counter") || "0", 10),
  };
  return validate(acc);
}

export function buildOtpauth(acc) {
  const label = encodeURIComponent(acc.issuer ? `${acc.issuer}:${acc.account}` : acc.account);
  const q = new URLSearchParams({ secret: normalizeSecret(acc.secret) });
  if (acc.issuer) q.set("issuer", acc.issuer);
  if ((acc.algorithm || "SHA1") !== "SHA1") q.set("algorithm", acc.algorithm);
  if ((acc.digits || 6) !== 6) q.set("digits", acc.digits);
  if (acc.type === "hotp") q.set("counter", acc.counter || 0);
  else if ((acc.period || 30) !== 30) q.set("period", acc.period);
  return `otpauth://${acc.type || "totp"}/${label}?${q}`;
}

export function validate(acc) {
  acc.secret = normalizeSecret(acc.secret);
  base32Decode(acc.secret); // throws on bad secret
  if (!HASH[acc.algorithm]) throw new Error("Thuật toán không hỗ trợ: " + acc.algorithm);
  if (![6, 7, 8].includes(acc.digits)) throw new Error("Số chữ số phải là 6, 7 hoặc 8");
  if (!(acc.period >= 1 && acc.period <= 300)) throw new Error("Chu kỳ không hợp lệ");
  if (acc.type !== "hotp") acc.type = "totp";
  return acc;
}

// ---- Google Authenticator export (otpauth-migration://offline?data=BASE64 protobuf) ----

function readVarint(buf, pos) {
  let result = 0n, shift = 0n, b;
  do {
    if (pos.i >= buf.length) throw new Error("Protobuf bị cắt cụt");
    b = buf[pos.i++];
    result |= BigInt(b & 0x7f) << shift;
    shift += 7n;
  } while (b & 0x80);
  return result;
}

function* fields(buf) {
  const pos = { i: 0 };
  while (pos.i < buf.length) {
    const tag = Number(readVarint(buf, pos));
    const field = tag >>> 3, wire = tag & 7;
    if (wire === 0) yield [field, readVarint(buf, pos)];
    else if (wire === 2) {
      const len = Number(readVarint(buf, pos));
      yield [field, buf.subarray(pos.i, pos.i + len)];
      pos.i += len;
    } else if (wire === 1) pos.i += 8;
    else if (wire === 5) pos.i += 4;
    else throw new Error("Wire type không hỗ trợ: " + wire);
  }
}

function b64ToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function parseMigration(uri) {
  const m = /^otpauth-migration:\/\/offline\?(.*)$/i.exec(String(uri).trim());
  if (!m) throw new Error("Không phải URI otpauth-migration://");
  const data = new URLSearchParams(m[1]).get("data");
  if (!data) throw new Error("Thiếu tham số data");
  const td = new TextDecoder();
  const out = [];
  for (const [f, v] of fields(b64ToBytes(data))) {
    if (f !== 1) continue;
    const acc = { type: "totp", issuer: "", account: "", algorithm: "SHA1", digits: 6, period: 30, counter: 0 };
    for (const [g, w] of fields(v)) {
      if (g === 1) acc.secret = base32Encode(w);
      else if (g === 2) acc.account = td.decode(w);
      else if (g === 3) acc.issuer = td.decode(w);
      else if (g === 4) acc.algorithm = { 1: "SHA1", 2: "SHA256", 3: "SHA512" }[Number(w)] || "SHA1";
      else if (g === 5) acc.digits = Number(w) === 2 ? 8 : 6;
      else if (g === 6) acc.type = Number(w) === 1 ? "hotp" : "totp";
      else if (g === 7) acc.counter = Number(w);
    }
    const colon = acc.account.indexOf(":");
    if (colon >= 0 && !acc.issuer) { acc.issuer = acc.account.slice(0, colon).trim(); acc.account = acc.account.slice(colon + 1).trim(); }
    else if (colon >= 0 && acc.account.slice(0, colon).trim() === acc.issuer) acc.account = acc.account.slice(colon + 1).trim();
    out.push(validate(acc));
  }
  if (!out.length) throw new Error("Không tìm thấy tài khoản nào trong mã xuất");
  return out;
}

/** Accepts otpauth://, otpauth-migration://, or a bare base32 secret. Returns an array. */
export function parseAny(text) {
  const t = String(text).trim();
  if (/^otpauth-migration:/i.test(t)) return parseMigration(t);
  if (/^otpauth:/i.test(t)) return [parseOtpauth(t)];
  throw new Error("Không nhận ra định dạng. Cần otpauth:// hoặc otpauth-migration://");
}

export function randomSecret(bytes = 20) {
  return base32Encode(crypto.getRandomValues(new Uint8Array(bytes)));
}
