# نقشه راه و پلن پیاده‌سازی فیچرهای HelmX

این سند فقط فیچرهای باقی‌مانده و پیشنهادی برای توسعه HelmX را در فازهای اولویت‌بندی‌شده فهرست می‌کند.

> این پلن منطبق با معماری فعلی HelmX (`Rust 2024`، `eframe/egui 0.38.1`، `sing-box v1.14.11`، جداسازی کامل `config_gen.rs` از UI و عدم ذخیره هیچ مقدار پیش‌فرض پروکسی) طراحی شده است.

---

## نمای کلی فازها

```mermaid
flowchart LR
    P2["فاز 2: پروفایل‌ها<br/>Profiles"]
    P4["فاز 4: cross-platform<br/>System Tray (Linux / macOS)"]
    P2 --> P4
```

| فاز | فیچر | اولویت | فایل‌های اصلی درگیر |
|---|---|---|---|
| **فاز 2** | پروفایل‌های چندگانه (Profiles) | متوسط | `src/models.rs`, `src/app.rs` |
| **فاز 4** | System Tray در Linux/macOS | پایین | `src/tray.rs`, `.github/workflows/release.yml`, `src/app.rs` |

---

## جزئیات فیچرهای باقی‌مانده

### فاز 2 — پروفایل‌ها

#### 2.1 پروفایل‌های چندگانه (`Profiles`)
- ذخیره پروفایل‌ها در `config/profiles/<name>.json` با حفظ سازگاری کامل با `config/rules.json`.
- ComboBox در هدر برای سوییچ سریع + ساخت/تغییرنام/حذف پروفایل در Settings.
- **فایل‌ها:** `src/models.rs`, `src/app.rs`.

---

### فاز 4 — cross-platform

#### 4.1 System Tray برای Linux / macOS
- تکمیل `src/tray.rs` روی Linux و macOS.
- نصب پیش‌نیازهای لازم (مثل `libayatana-appindicator3-dev`) در `.github/workflows/release.yml` و اسکریپت‌های setup لینوکس.
- **فایل‌ها:** `src/tray.rs`, `.github/workflows/release.yml`, `src/app.rs`.

---

## چک‌لیست اجرا و گیت (مطابق `AGENTS.md`)

- [ ] هیچ credential، لاگ واقعی یا فایل `/config/` در git کامیت نشود.
- [ ] تمام تغییرات `config_gen.rs` دارای unit test باشند.
- [ ] پیش از پایان هر فاز:
  ```powershell
  $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
  cargo test
  cargo build --release
  .\core\sing-box.exe check -c .\dist\config\singbox-runtime.json
  ```
- [ ] خروجی بیلد بدون warning و error باشد (`0 warnings / 0 errors`).
- [ ] قبل از هر `git commit` یا `git push` از کاربر تأیید گرفته شود.
