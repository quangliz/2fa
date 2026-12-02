import { test } from "node:test";
import assert from "node:assert/strict";
import {
  hotpBytes, totpBytes, generate, base32Decode, base32Encode,
  parseOtpauth, buildOtpauth, parseMigration, parseAny, randomSecret,
} from "../js/otp.js";
import { deriveKey, seal, open } from "../js/vault.js";

const enc = (s) => new TextEncoder().encode(s);
const seeds = {
  SHA1: enc("12345678901234567890"),
  SHA256: enc("12345678901234567890123456789012"),
  SHA512: enc("1234567890123456789012345678901234567890123456789012345678901234"),
};

test("RFC 4226 Appendix D (HOTP)", async () => {
  const want = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
  for (let i = 0; i < want.length; i++) assert.equal(await hotpBytes(seeds.SHA1, i), want[i]);
});

test("RFC 6238 Appendix B (TOTP, SHA1/256/512)", async () => {
  const rows = [
    [59, "94287082", "46119246", "90693936"],
    [1111111109, "07081804", "68084774", "25091201"],
    [1111111111, "14050471", "67062674", "99943326"],
    [1234567890, "89005924", "91819424", "93441116"],
    [2000000000, "69279037", "90698825", "38618901"],
    [20000000000, "65353130", "77737706", "47863826"],
  ];
  for (const [time, a, b, c] of rows) {
    assert.equal(await totpBytes(seeds.SHA1, { time, digits: 8, algorithm: "SHA1" }), a);
    assert.equal(await totpBytes(seeds.SHA256, { time, digits: 8, algorithm: "SHA256" }), b);
    assert.equal(await totpBytes(seeds.SHA512, { time, digits: 8, algorithm: "SHA512" }), c);
  }
});

test("generate() from base32 account matches RFC", async () => {
  const acc = { type: "totp", secret: base32Encode(seeds.SHA1), digits: 8, period: 30, algorithm: "SHA1" };
  assert.equal(await generate(acc, 1111111109), "07081804");
  assert.equal(await generate({ ...acc, type: "hotp", digits: 6, counter: 3 }), "969429");
});

test("base32 round-trip, spaces and lowercase", () => {
  assert.equal(base32Encode(base32Decode("jbsw y3dp ehpk 3pxp")), "JBSWY3DPEHPK3PXP");
  const s = randomSecret();
  assert.equal(s.length, 32);
  assert.equal(base32Encode(base32Decode(s)), s);
  assert.throws(() => base32Decode("ABC1"), /không hợp lệ/);
});

test("otpauth:// parse and build", () => {
  const a = parseOtpauth("otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60");
  assert.deepEqual(
    { i: a.issuer, a: a.account, al: a.algorithm, d: a.digits, p: a.period },
    { i: "ACME Co", a: "john.doe@email.com", al: "SHA256", d: 8, p: 60 },
  );
  const b = parseOtpauth(buildOtpauth(a));
  assert.deepEqual(b, a);
  assert.throws(() => parseAny("hello"), /Không nhận ra/);
});

// Minimal protobuf encoder to build a Google Authenticator export payload.
function varint(n) { const o = []; n = BigInt(n); do { let b = Number(n & 0x7fn); n >>= 7n; if (n) b |= 0x80; o.push(b); } while (n); return o; }
const bytesField = (f, b) => [...varint((f << 3) | 2), ...varint(b.length), ...b];
const intField = (f, n) => [...varint(f << 3), ...varint(n)];

test("Google Authenticator otpauth-migration:// import", () => {
  const p1 = [...bytesField(1, base32Decode("JBSWY3DPEHPK3PXP")), ...bytesField(2, enc("GitHub:alice")), ...bytesField(3, enc("GitHub")),
    ...intField(4, 1), ...intField(5, 1), ...intField(6, 2)];
  const p2 = [...bytesField(1, seeds.SHA1), ...bytesField(2, enc("bob@x.com")), ...intField(4, 3), ...intField(5, 2), ...intField(6, 1), ...intField(7, 42)];
  const payload = Uint8Array.from([...bytesField(1, p1), ...bytesField(1, p2), ...intField(2, 1), ...intField(3, 1)]);
  const uri = "otpauth-migration://offline?data=" + encodeURIComponent(Buffer.from(payload).toString("base64"));
  const [a, b] = parseMigration(uri);
  assert.deepEqual([a.issuer, a.account, a.secret, a.type, a.digits], ["GitHub", "alice", "JBSWY3DPEHPK3PXP", "totp", 6]);
  assert.deepEqual([b.account, b.algorithm, b.digits, b.type, b.counter], ["bob@x.com", "SHA512", 8, "hotp", 42]);
});

test("vault seal/open round-trip and wrong password", async () => {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey("correct horse", salt, 1000);
  const blob = await seal(key, salt, 1000, { accounts: [{ secret: "JBSWY3DPEHPK3PXP" }] });
  assert.ok(!JSON.stringify(blob).includes("JBSWY3DP"));
  assert.equal((await open(blob, "correct horse")).data.accounts[0].secret, "JBSWY3DPEHPK3PXP");
  await assert.rejects(open(blob, "wrong"), /Sai mật khẩu/);
});
