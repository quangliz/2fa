import { generate, remaining, parseAny, parseOtpauth, validate, buildOtpauth } from "./otp.js";
import { Session, store, open as openBlob } from "./vault.js";
import { fetchMailCode } from "./combo.js";

const $ = (s) => document.querySelector(s);
const PREFS_KEY = "otp-prefs-v1";
const prefs = { autoLock: 300, hideCodes: false, ...JSON.parse(localStorage.getItem(PREFS_KEY) || "{}") };
const savePrefs = () => localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));

let session = null;
let revealed = new Set();
let editingId = null;

// ---------------- helpers ----------------
function show(screen) {
  for (const id of ["lockScreen", "quickScreen", "comboScreen", "mainScreen"]) $("#" + id).hidden = id !== screen;
}
let toastTimer;
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 1800);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Đã copy " + text); }
  catch { toast("Không copy được"); }
}
function fmt(code) {
  if (code.length === 6) return code.slice(0, 3) + " " + code.slice(3);
  if (code.length === 8) return code.slice(0, 4) + " " + code.slice(4);
  return code;
}
function hue(str) {
  let h = 0;
  for (const c of str) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return h % 360;
}
function download(name, text) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const uid = () => crypto.randomUUID?.() ?? String(Date.now()) + Math.random().toString(16).slice(2);

// ---------------- lock / unlock ----------------
function showLock() {
  session = null;
  revealed.clear();
  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  stopCamera();
  $("#list").replaceChildren();
  const has = store.exists();
  $("#setupForm").hidden = has;
  $("#unlockForm").hidden = !has;
  $("#lockError").textContent = "";
  $("#unlockPass").value = "";
  show("lockScreen");
  (has ? $("#unlockPass") : $("#setupPass")).focus();
}

$("#setupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const a = $("#setupPass").value, b = $("#setupPass2").value;
  if (a.length < 8) return ($("#lockError").textContent = "Mật khẩu tối thiểu 8 ký tự");
  if (a !== b) return ($("#lockError").textContent = "Hai mật khẩu không khớp");
  busy(e.submitter, true);
  session = await Session.create(a);
  busy(e.submitter, false);
  $("#setupPass").value = $("#setupPass2").value = "";
  enterMain();
});

$("#unlockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  busy(e.submitter, true);
  try {
    session = await Session.unlock($("#unlockPass").value);
    enterMain();
  } catch (err) {
    $("#lockError").textContent = err.message;
    $("#unlockPass").select();
  } finally {
    busy(e.submitter, false);
    $("#unlockPass").value = session ? "" : $("#unlockPass").value;
  }
});

function busy(btn, on) {
  if (!btn) return;
  btn.disabled = on;
  btn.dataset.label ??= btn.textContent;
  btn.textContent = on ? "Đang xử lý…" : btn.dataset.label;
}

function enterMain() {
  show("mainScreen");
  $("#search").value = "";
  render();
  resetIdle();
}

$("#lockBtn").onclick = showLock;

// auto-lock on idle
let idleTimer;
function resetIdle() {
  clearTimeout(idleTimer);
  if (session && prefs.autoLock > 0) idleTimer = setTimeout(showLock, prefs.autoLock * 1000);
}
for (const ev of ["pointerdown", "keydown", "scroll"]) addEventListener(ev, resetIdle, { passive: true });
let hiddenAt = 0;
document.addEventListener("visibilitychange", () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (session && prefs.autoLock > 0 && Date.now() - hiddenAt > prefs.autoLock * 1000) showLock();
});

// ---------------- quick mode ----------------
$("#toQuick").onclick = () => { show("quickScreen"); $("#quickInput").focus(); };
$("#quickBack").onclick = () => { $("#quickInput").value = ""; $("#quickOut").hidden = true; showLock(); };
let quickAcc = null;
$("#quickInput").addEventListener("input", () => {
  const v = $("#quickInput").value.trim();
  $("#quickError").textContent = "";
  quickAcc = null;
  if (!v) { $("#quickOut").hidden = true; return; }
  try {
    quickAcc = /^otpauth:/i.test(v)
      ? parseOtpauth(v)
      : validate({ type: "totp", secret: v, algorithm: "SHA1", digits: 6, period: 30 });
  } catch (err) {
    $("#quickError").textContent = err.message;
  }
  $("#quickOut").hidden = !quickAcc;
  tick();
});
$("#quickCode").onclick = (e) => e.currentTarget.dataset.raw && copy(e.currentTarget.dataset.raw);

// ---------------- lấy mã từ combo ----------------
$("#toCombo").onclick = () => { show("comboScreen"); $("#comboInput").focus(); };
$("#comboBack").onclick = () => {
  $("#comboInput").value = "";
  $("#comboOut").hidden = true;
  $("#comboError").textContent = "";
  showLock();
};
$("#comboCode").onclick = (e) => e.currentTarget.dataset.raw && copy(e.currentTarget.dataset.raw);

async function runCombo() {
  const line = $("#comboInput").value.trim();
  const clientId = $("#comboClient").value.trim();
  const sender = $("#comboSender").value.trim().toLowerCase();
  $("#comboError").textContent = "";
  $("#comboOut").hidden = true;
  if (!line) return ($("#comboError").textContent = "Dán một dòng combo vào ô trên.");
  const btn = $("#comboGo");
  busy(btn, true);
  try {
    const r = await fetchMailCode(line, { clientId: clientId || undefined, sender: sender || "tiktok" });
    const el = $("#comboCode");
    el.textContent = fmt(r.code);
    el.dataset.raw = r.code;
    const when = r.received ? new Date(r.received).toLocaleString("vi-VN") : "";
    $("#comboMeta").textContent =
      `${r.mail || ""}  ·  từ ${r.from || "?"}` + (when ? `  ·  ${when}` : "");
    $("#comboOut").hidden = false;
  } catch (err) {
    $("#comboError").textContent = err.message;
  } finally {
    busy(btn, false);
  }
}
$("#comboGo").onclick = runCombo;
$("#comboInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runCombo(); }
});

// ---------------- list ----------------
function accounts() { return session?.data.accounts ?? []; }

function render() {
  const q = $("#search").value.trim().toLowerCase();
  const list = $("#list");
  const tpl = $("#itemTpl");
  const items = accounts().filter((a) => !q || `${a.issuer} ${a.account}`.toLowerCase().includes(q));
  list.replaceChildren(...items.map((a) => {
    const li = tpl.content.firstElementChild.cloneNode(true);
    li.dataset.id = a.id;
    const name = a.issuer || a.account || "?";
    const av = li.querySelector(".avatar");
    av.textContent = name.trim()[0]?.toUpperCase() || "?";
    av.style.background = `hsl(${hue(name)} 55% 48%)`;
    li.querySelector(".issuer").textContent = a.issuer || a.account;
    li.querySelector(".account").textContent = a.issuer ? a.account : "";
    const isHotp = a.type === "hotp";
    li.querySelector(".ring").hidden = isHotp;
    li.querySelector(".next").hidden = !isHotp;
    return li;
  }));
  $("#empty").hidden = accounts().length > 0;
  tick();
}

$("#list").addEventListener("click", async (e) => {
  const li = e.target.closest(".item");
  const acc = li && accounts().find((a) => a.id === li.dataset.id);
  if (!acc) return;
  if (e.target.closest(".code")) {
    if (prefs.hideCodes && !revealed.has(acc.id)) { revealed.add(acc.id); tick(); return; }
    copy(await generate(acc));
  } else if (e.target.closest(".next")) {
    acc.counter = (acc.counter || 0) + 1;
    await session.save();
    tick();
  } else if (e.target.closest(".edit")) {
    openEdit(acc);
  }
});

$("#search").addEventListener("input", render);

let ticking = false;
async function tick() {
  if (ticking) return;
  ticking = true;
  try {
    const now = Date.now() / 1000;
    if (session) {
      for (const li of $("#list").children) {
        const acc = accounts().find((a) => a.id === li.dataset.id);
        if (!acc) continue;
        const codeEl = li.querySelector(".code");
        const masked = prefs.hideCodes && !revealed.has(acc.id);
        let code = "";
        try { code = await generate(acc, now); } catch { code = "lỗi"; }
        codeEl.textContent = masked ? "••• •••" : fmt(code);
        codeEl.classList.toggle("masked", masked);
        if (acc.type !== "hotp") {
          const left = remaining(acc, now);
          const low = left < 6;
          li.classList.toggle("low", low);
          codeEl.classList.toggle("low", low && !masked);
          li.querySelector(".arc").style.strokeDashoffset = (94.25 * (1 - left / (acc.period || 30))).toFixed(2);
        }
      }
    }
    if (quickAcc && !$("#quickScreen").hidden) {
      const code = await generate(quickAcc, now);
      $("#quickCode").textContent = fmt(code);
      $("#quickCode").dataset.raw = code;
      $("#quickBar").style.width = (100 * remaining(quickAcc, now) / (quickAcc.period || 30)) + "%";
    }
  } finally {
    ticking = false;
  }
}
setInterval(tick, 1000);

// ---------------- add ----------------
const addDlg = $("#addDlg");
function openAdd() {
  $("#addError").textContent = "";
  $("#scanMsg").textContent = "";
  addDlg.showModal();
}
$("#addBtn").onclick = openAdd;
document.querySelector("[data-open-add]").onclick = openAdd;
addDlg.addEventListener("close", stopCamera);

for (const tab of addDlg.querySelectorAll("[role=tab]")) {
  tab.onclick = () => {
    for (const t of addDlg.querySelectorAll("[role=tab]")) {
      t.setAttribute("aria-selected", t === tab);
      $("#" + t.dataset.pane).hidden = t !== tab;
    }
    if (tab.dataset.pane !== "paneScan") stopCamera();
    $("#addError").textContent = "";
  };
}

async function addAccounts(list) {
  let added = 0, dup = 0;
  for (const a of list) {
    const exists = accounts().some((x) => x.secret === a.secret && x.issuer === a.issuer && x.account === a.account);
    if (exists) { dup++; continue; }
    accounts().push({ id: uid(), added: Date.now(), ...a });
    added++;
  }
  await session.save();
  addDlg.close();
  render();
  toast(`Đã thêm ${added} tài khoản` + (dup ? `, bỏ qua ${dup} trùng` : ""));
}

function addFromText(text) {
  try { return addAccounts(parseAny(text)); }
  catch (err) { $("#addError").textContent = err.message; }
}

$("#uriAdd").onclick = () => {
  const lines = $("#uriInput").value.split(/\s+/).filter(Boolean);
  try {
    const all = lines.flatMap(parseAny);
    if (!all.length) throw new Error("Chưa nhập URI");
    addAccounts(all);
    $("#uriInput").value = "";
  } catch (err) { $("#addError").textContent = err.message; }
};

$("#manualAdd").onclick = () => {
  try {
    const acc = validate({
      type: $("#mType").value,
      issuer: $("#mIssuer").value.trim(),
      account: $("#mAccount").value.trim(),
      secret: $("#mSecret").value,
      algorithm: $("#mAlgo").value,
      digits: +$("#mDigits").value,
      period: +$("#mPeriod").value || 30,
      counter: 0,
    });
    if (!acc.issuer && !acc.account) throw new Error("Nhập tên dịch vụ hoặc tài khoản");
    addAccounts([acc]);
    for (const id of ["mIssuer", "mAccount", "mSecret"]) $("#" + id).value = "";
  } catch (err) { $("#addError").textContent = err.message; }
};

// QR scanning (native BarcodeDetector — Chrome, Edge, Android, Safari 17+ on some platforms)
const detector = "BarcodeDetector" in window ? new BarcodeDetector({ formats: ["qr_code"] }) : null;
let stream = null;
function noDetector() {
  $("#scanMsg").textContent = "Trình duyệt này chưa hỗ trợ đọc QR (BarcodeDetector). Dùng Chrome/Edge, hoặc mở ảnh QR bằng app khác rồi dán URI.";
}
async function detectFrom(source) {
  const codes = await detector.detect(source);
  const hit = codes.find((c) => /^otpauth/i.test(c.rawValue));
  return hit?.rawValue ?? null;
}
$("#imgBtn").onclick = () => (detector ? $("#imgFile").click() : noDetector());
$("#imgFile").onchange = async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (file) scanFile(file);
};
async function scanFile(file) {
  if (!detector) return noDetector();
  try {
    const raw = await detectFrom(await createImageBitmap(file));
    raw ? addFromText(raw) : ($("#scanMsg").textContent = "Không thấy mã QR 2FA trong ảnh.");
  } catch (err) { $("#scanMsg").textContent = "Không đọc được ảnh: " + err.message; }
}
document.addEventListener("paste", (e) => {
  if (!addDlg.open) return;
  const img = [...e.clipboardData.items].find((i) => i.type.startsWith("image/"));
  if (img) { e.preventDefault(); scanFile(img.getAsFile()); }
});
$("#camBtn").onclick = async () => {
  if (!detector) return noDetector();
  if (stream) return stopCamera();
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
  } catch (err) {
    $("#scanMsg").textContent = "Không mở được camera: " + err.message;
    return;
  }
  const v = $("#video");
  v.srcObject = stream;
  v.hidden = false;
  $("#camBtn").textContent = "■ Dừng";
  await v.play();
  const loop = async () => {
    if (!stream) return;
    const raw = await detectFrom(v).catch(() => null);
    if (raw) { stopCamera(); addFromText(raw); }
    else setTimeout(loop, 200);
  };
  loop();
};
function stopCamera() {
  stream?.getTracks().forEach((t) => t.stop());
  stream = null;
  const v = $("#video");
  v.srcObject = null;
  v.hidden = true;
  $("#camBtn").textContent = "📷 Camera";
}

// ---------------- edit ----------------
const editDlg = $("#editDlg");
function openEdit(acc) {
  editingId = acc.id;
  $("#eIssuer").value = acc.issuer;
  $("#eAccount").value = acc.account;
  $("#eUri").textContent = buildOtpauth(acc);
  editDlg.querySelector("details").open = false;
  editDlg.showModal();
}
$("#eSave").onclick = async () => {
  const acc = accounts().find((a) => a.id === editingId);
  acc.issuer = $("#eIssuer").value.trim();
  acc.account = $("#eAccount").value.trim();
  await session.save();
  editDlg.close();
  render();
};
$("#eDelete").onclick = async () => {
  const acc = accounts().find((a) => a.id === editingId);
  if (!confirm(`Xoá "${acc.issuer || acc.account}"?\nHãy chắc bạn đã tắt 2FA hoặc còn cách đăng nhập khác.`)) return;
  session.data.accounts = accounts().filter((a) => a.id !== editingId);
  await session.save();
  editDlg.close();
  render();
  toast("Đã xoá");
};

// ---------------- settings ----------------
const menuDlg = $("#menuDlg");
$("#menuBtn").onclick = () => {
  $("#autoLock").value = String(prefs.autoLock);
  $("#hideCodes").checked = prefs.hideCodes;
  menuDlg.showModal();
};
$("#autoLock").onchange = (e) => { prefs.autoLock = +e.target.value; savePrefs(); resetIdle(); };
$("#hideCodes").onchange = (e) => { prefs.hideCodes = e.target.checked; savePrefs(); revealed.clear(); tick(); };

const stamp = () => new Date().toISOString().slice(0, 10);
$("#exportEnc").onclick = async () => {
  download(`otp-vault-${stamp()}.json`, JSON.stringify(await session.export(), null, 2));
  toast("Đã tải bản sao lưu (dùng mật khẩu hiện tại)");
};
$("#importEnc").onclick = () => $("#importFile").click();
$("#importFile").onchange = async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  try {
    const blob = JSON.parse(await file.text());
    const pass = prompt("Mật khẩu của bản sao lưu này:");
    if (pass === null) return;
    const { data } = await openBlob(blob, pass);
    menuDlg.close();
    await addAccounts(data.accounts.map(({ id, ...rest }) => validate(rest)));
  } catch (err) { alert("Nhập thất bại: " + err.message); }
};
$("#exportPlain").onclick = () => {
  if (!confirm("File này chứa secret KHÔNG mã hoá. Ai có file là tạo được mã 2FA của bạn. Tiếp tục?")) return;
  download(`otp-uris-${stamp()}.txt`, accounts().map(buildOtpauth).join("\n") + "\n");
};
$("#changePass").onclick = async () => {
  const a = prompt("Mật khẩu chính mới (tối thiểu 8 ký tự):");
  if (a === null) return;
  if (a.length < 8) return alert("Quá ngắn");
  if (prompt("Nhập lại mật khẩu mới:") !== a) return alert("Không khớp");
  await session.changePassphrase(a);
  toast("Đã đổi mật khẩu");
};
$("#wipe").onclick = () => {
  if (prompt('Gõ "XOA" để xoá vĩnh viễn toàn bộ tài khoản trên trình duyệt này:') !== "XOA") return;
  store.wipe();
  showLock();
};

// ---------------- keyboard ----------------
addEventListener("keydown", (e) => {
  if (!session || document.querySelector("dialog[open]")) return;
  if (e.target.matches("input, textarea, select")) {
    if (e.key === "Escape") e.target.blur();
    return;
  }
  if (e.key === "/") { e.preventDefault(); $("#search").focus(); }
  else if (e.key === "n") { e.preventDefault(); openAdd(); }
  else if (e.key === "l") showLock();
});

// ---------------- boot ----------------
if ("serviceWorker" in navigator && location.protocol === "https:") {
  navigator.serviceWorker.register("sw.js").catch(() => {});
}
showLock();
