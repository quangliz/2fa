// Lấy mã OTP trong hộp thư (Outlook/Hotmail) từ một dòng combo.
// Combo dạng: user|pass|mail|mailpass|token|id|MailKP|cookie
// Trường "token" là refresh token Microsoft, dùng để xin access token rồi đọc mail qua Graph.
// Chạy hoàn toàn trong trình duyệt — cần CSP cho phép login.microsoftonline.com + graph.microsoft.com,
// và Microsoft phải trả CORS cho các endpoint này (thường có với client Office công khai).

const TOKEN_URL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token";
const GRAPH_URL =
  "https://graph.microsoft.com/v1.0/me/messages" +
  "?$top=10&$select=subject,from,receivedDateTime,bodyPreview&$orderby=receivedDateTime%20desc";

// Client ID Office công khai, dùng khi combo không kèm client id riêng.
export const DEFAULT_CLIENT_ID = "9e5f94bc-e8a4-4e73-b8be-63364c29d753";

// Tách combo ra các trường. Bám theo thứ tự cố định, nhưng tự dò lại
// mail (trường có "@") và token (trường dài, kiểu "M.xxx") để chịu được combo lệch cột.
export function parseCombo(line) {
  const f = line.trim().split("|").map((s) => s.trim());
  const out = {
    user: f[0] || "",
    pass: f[1] || "",
    mail: f[2] || "",
    mailpass: f[3] || "",
    token: f[4] || "",
    id: f[5] || "",
    mailkp: f[6] || "",
    cookie: f[7] || "",
    fields: f,
  };
  if (!out.mail.includes("@")) {
    const m = f.find((x) => x.includes("@") && !x.includes(" "));
    if (m) out.mail = m;
  }
  const looksToken = (x) => x && (/^(M\.|1\.|0\.A|EwA|eyJ)/.test(x) || x.length > 120);
  if (!looksToken(out.token)) {
    // chọn trường dài nhất trông giống token
    const cand = f.filter(looksToken).sort((a, b) => b.length - a.length)[0];
    if (cand) out.token = cand;
  }
  return out;
}

async function getAccessToken(refreshToken, clientId) {
  const body = new URLSearchParams({
    client_id: clientId,
    grant_type: "refresh_token",
    refresh_token: refreshToken,
  });
  let resp;
  try {
    resp = await fetch(TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
  } catch (e) {
    throw new Error(
      "Không gọi được Microsoft (CORS hoặc mạng). Combo-reader trên trình duyệt phụ thuộc Microsoft trả CORS; nếu bị chặn thì phải chạy bằng script/CLI."
    );
  }
  let data = {};
  try { data = await resp.json(); } catch {}
  if (!resp.ok) {
    const d = (data.error_description || data.error || `HTTP ${resp.status}`).toString().split(/\r?\n/)[0];
    throw new Error("Token lỗi: " + d);
  }
  if (!data.access_token) throw new Error("Không nhận được access_token.");
  return data.access_token;
}

function pickCode(messages, { sender = "tiktok" } = {}) {
  const re = /\b(\d{6})\b/;
  const scan = (list) => {
    for (const m of list) {
      const text = `${m.subject || ""}  ${m.bodyPreview || ""}`;
      const hit = text.match(re);
      if (hit) return { code: hit[1], msg: m };
    }
    return null;
  };
  const from = (m) =>
    (m.from?.emailAddress?.address || "").toLowerCase() + " " + (m.subject || "").toLowerCase();
  const preferred = messages.filter((m) => from(m).includes(sender));
  return scan(preferred) || scan(messages);
}

// Trả về { code, mail, from, subject, received } hoặc ném lỗi.
export async function fetchMailCode(line, { clientId = DEFAULT_CLIENT_ID, sender = "tiktok" } = {}) {
  const acc = parseCombo(line);
  if (!acc.token) throw new Error("Không tìm thấy token trong combo.");
  const access = await getAccessToken(acc.token, clientId);

  let resp;
  try {
    resp = await fetch(GRAPH_URL, { headers: { Authorization: `Bearer ${access}` } });
  } catch (e) {
    throw new Error("Không gọi được Graph (CORS hoặc mạng).");
  }
  if (!resp.ok) {
    let d = `HTTP ${resp.status}`;
    try { d = (await resp.json()).error?.message || d; } catch {}
    throw new Error("Graph lỗi: " + d);
  }
  const messages = (await resp.json()).value || [];
  if (!messages.length) throw new Error("Hộp thư trống / không đọc được thư.");

  const found = pickCode(messages, { sender });
  if (!found) {
    const latest = messages[0];
    throw new Error(
      "Không thấy mã 6 số. Thư mới nhất: " +
        (latest.from?.emailAddress?.address || "?") + " — " + (latest.subject || "")
    );
  }
  return {
    code: found.code,
    mail: acc.mail,
    from: found.msg.from?.emailAddress?.address || "",
    subject: found.msg.subject || "",
    received: found.msg.receivedDateTime || "",
  };
}
