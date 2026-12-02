# OTP Vault

Trình tạo mã 2FA (TOTP/HOTP) chạy **100% trong trình duyệt**, host miễn phí trên GitHub Pages.
Không server, không thư viện ngoài, không analytics. Tương thích Google Authenticator, Authy, GitHub, AWS, Google, Microsoft…

## Tính năng

- Tạo mã TOTP / HOTP chuẩn RFC 6238 / RFC 4226 (SHA1, SHA256, SHA512; 6–8 chữ số; chu kỳ tuỳ chỉnh)
- Thêm tài khoản bằng **quét QR** (camera, chọn ảnh, hoặc Ctrl+V ảnh chụp màn hình), dán URI `otpauth://`, hoặc nhập secret tay
- **Nhập hàng loạt từ Google Authenticator** (Chuyển tài khoản → Xuất → quét mã `otpauth-migration://`)
- Vault **mã hoá AES-256-GCM**, khoá dẫn xuất từ mật khẩu chính bằng PBKDF2-SHA256 600.000 vòng
- Tự khoá khi không dùng, tuỳ chọn ẩn mã, tìm kiếm, sửa/xoá
- Sao lưu & khôi phục file mã hoá; xuất danh sách URI để chuyển sang app khác
- **Tạo mã nhanh**: dán secret là ra mã ngay, không lưu gì
- PWA: cài lên màn hình chính, chạy offline
- Content-Security-Policy chặt: chỉ chạy script của chính site

## Deploy lên GitHub Pages

```bash
git init && git add . && git commit -m "OTP Vault"
git branch -M main
git remote add origin https://github.com/<user>/<repo>.git
git push -u origin main
```

Sau đó vào **Settings → Pages → Build and deployment → Source: GitHub Actions**.
Workflow `.github/workflows/pages.yml` sẽ chạy test rồi deploy. Site có ở `https://<user>.github.io/<repo>/`.

> Không muốn dùng Actions? Chọn Source: *Deploy from a branch* → `main` / `(root)` cũng chạy được.

## Chạy cục bộ

```bash
npm start      # python3 -m http.server 8080 → http://localhost:8080
npm test       # test theo vector chính thức của RFC + vault + import Google
```

Phải mở qua HTTP(S), không mở trực tiếp file:// (ES module và camera cần origin).

## Bảo mật: nên biết

- Dữ liệu nằm trong `localStorage` của **trình duyệt và tên miền này**. Xoá dữ liệu trình duyệt = mất vault. **Hãy xuất bản sao lưu.**
- Quên mật khẩu chính thì không ai khôi phục được, kể cả bạn.
- Mã hoá bảo vệ khi ai đó đọc được ổ đĩa/trình duyệt lúc vault đang khoá. Nó **không** bảo vệ khỏi mã độc/extension chạy trong trình duyệt khi bạn đang mở khoá.
- Ai có quyền push vào repo có thể sửa code để lấy secret. Fork về tài khoản của bạn, bật 2FA cho GitHub (đừng lưu mã GitHub chỉ trong chính app này), và đọc code trước khi dùng — khoảng 1.000 dòng.
- Giữ 2FA và mật khẩu ở hai nơi khác nhau nếu có thể, và luôn giữ mã khôi phục (recovery codes) của từng dịch vụ.

## Cấu trúc

```
index.html            giao diện
css/style.css
js/otp.js             HOTP/TOTP, base32, otpauth://, giải mã protobuf Google Authenticator
js/vault.js           PBKDF2 + AES-GCM, lưu localStorage
js/app.js             logic giao diện
sw.js                 cache offline
test/otp.test.mjs     node --test
```

## Thuật toán TOTP tóm tắt

```
counter = floor(unix_time / 30)
h       = HMAC-SHA1(secret, counter as 8-byte big-endian)
offset  = h[19] & 0x0f
code    = (h[offset..offset+4] & 0x7fffffff) % 10^6
```
