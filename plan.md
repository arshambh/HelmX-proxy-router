# نقشه راه و پلن پیاده‌سازی فیچرهای HelmX

این سند فیچرهای جدید و پیشنهادی برای توسعهٔ HelmX را در فازهای اولویت‌بندی‌شده فهرست می‌کند.

> منطبق با معماری فعلی HelmX (`Rust 2024`، `eframe/egui 0.38.1`، `sing-box 1.14+` با تشخیص خودکار در CI، جداسازی کامل `config_gen.rs` از UI، عدم ذخیرهٔ IP/پورت پیش‌فرض پروکسی، و رعایت `AGENTS.md`).

---

## نمای کلی فازها

```mermaid
flowchart LR
    P1["فاز 1: تب اختصاصی پروکسی‌ها<br/>Proxies Tab · Live Test · Selector"]
    P2["فاز 2: عیب‌یابی و کنترل سریع<br/>Rule Tester · Quick Rules · Tray Controls · Speed Graph"]
    P3["فاز 3: تجربه کاربری و بک‌آپ<br/>Start Minimized · Theme · Import Backup"]
    P4["فاز 4: قابلیت‌های پیشرفته<br/>Profiles · OS-level Kill Switch"]
    P1 --> P2 --> P3 --> P4
```

| فاز | فیچر | اولویت | فایل‌های اصلی درگیر |
|---|---|---|---|
| **فاز 1** | **تب اختصاصی `Proxies` + تست زنده + انتخاب پروکسی فعال** | بالا | `src/models.rs`, `src/config_gen.rs`, `src/updater.rs`, `src/connections.rs`, `src/app.rs` |
| **فاز 2** | تستر قانون (`Rule Tester / Who Matches?`) | بالا | `src/config_gen.rs`, `src/app.rs` |
| **فاز 2** | ساخت سریع هوشمند رول از تب `Connections` (`Host only` / `App only` / `Exact`) | متوسط | `src/app.rs` |
| **فاز 2** | کنترل سریع از منوی System Tray (`Start/Stop TUN`, `Whitelist/Blacklist`) | متوسط | `src/tray.rs`, `src/app.rs` |
| **فاز 2** | نمودار زندهٔ سرعت (`Speed Graph`) در تب `Connections` | پایین | `src/app.rs` |
| **فاز 3** | `Start minimized to tray` + تم (`Dark / Light`) + یادآوری ابعاد پنجره | متوسط | `src/models.rs`, `src/app.rs` |
| **فاز 3** | بک‌آپ خودکار قبل از `Import JSON` (`rules.json.bak`) و بازیابی | پایین | `src/models.rs`, `src/app.rs` |
| **فاز 4** | پروفایل‌های چندگانه (`Profiles`) | پایین | `src/models.rs`, `src/app.rs` |
| **فاز 4** | Kill Switch واقعی سطح سیستم‌عامل (WFP / `nftables` / `pf`) | پایین | ماژول جدید فایروال OS، `src/runner.rs`, `src/app.rs` |

---

## جزئیات فیچرها

### فاز 1 — مدیریت یکپارچه و تب اختصاصی پروکسی‌ها (اولویت بالا)

#### 1.1 تب اختصاصی `Proxies` (مدیریت نامحدود پروکسی‌ها)
- انتقال بخش وارد کردن پروکسی (پروکسی اصلی + `extra_proxies` + تنظیمات Failover) از هدر / `Settings & Exclusions` به یک تب/منوی مستقل **`Proxies`**.
- کاربر بتواند **هر تعداد پروکسی** (SOCKS5 / HTTP / HTTPS با auth اختیاری) اضافه، ویرایش، کپی، فعال/غیرفعال یا حذف کند.
- امکان **چسباندن مستقیم لینک پروکسی (`Paste URI`)** مثل `socks5://user:pass@host:port` یا `https://host:port` برای پر کردن خودکار فیلدها.
- حفظ **سازگاری کامل با `config/rules.json` قبلی** (migrate خودکار پروکسی اصلی فعلی به لیست پروکسی‌ها در زمان بارگذاری).
- در هدر برنامه، نمایش یک انتخابگر جمع‌وجور یا برچسب زندهٔ پروکسی فعال (مثلاً `Active: Germany · 42 ms` یا `Auto-Failover -> Germany`).
- **تست زنده (Live Test) برای هر پروکسی و گروهی:**
  - دکمهٔ **`Test`** کنار هر ردیف و دکمهٔ **`Test All`** در بالای تب (موازی در پس‌زمینه با `NativeTls`) با نمایش وضعیت (`OK` / `407 Auth Failed` / `Timeout`)، تأخیر (`ms`) و `Exit IP`.
  - در هنگام اجرای TUN، خواندن زندهٔ وضعیت واقعی گروه `urltest` / `selector` از `clash_api` (`/proxies`) برای نشان دادن اینکه **الان دقیقاً کدام پروکسی فعال است**.
- **انتخاب پروکسی فعال (`Manual Select` + `Auto-Failover`):**
  - امکان انتخاب یکی از سه حالت برای `proxy-out`:
    1. **Manual Select:** کاربر یک پروکسی مشخص را به‌عنوان پروکسی فعال انتخاب کند (حتی بدون تغییر تک‌تک رول‌ها).
    2. **Auto-Failover (`urltest`):** انتخاب خودکار سریع‌ترین پروکسی سالم بین پروکسی‌های فعال.
    3. **Per-rule Override:** حفظ امکان انتخاب پروکسی اختصاصی (`outbound_id`) روی هر رول در `Host & Port`، `Rule Sets` و `Process Rules`.
- **امنیت و بهداشت Import/Export:**
  - پاک‌سازی خودکار `username`/`password` از **تمام** پروکسی‌ها در `export_settings_json(settings, false)`.
- **فایل‌ها:** `src/models.rs`, `src/config_gen.rs`, `src/updater.rs`, `src/connections.rs`, `src/app.rs`.

---

### فاز 2 — عیب‌یابی و کنترل سریع

#### 2.1 تستر قانون (`Rule Tester / Who Matches?`)
- فرم کوچک (در تب `Host & Port` یا پنجرهٔ مودال): ورود `Process` + `Host/IP` + `Port` + `Protocol`.
- شبیه‌سازی دقیق ترتیب `route.rules` و `dns.rules` بدون تغییر تنظیمات یا نیاز به مرورگر؛ نمایش قانون مچ‌شده، خروجی (`Direct` / `Proxy` / `Block` و نام پروکسی) و سرور DNS.
- **فایل‌ها:** `src/config_gen.rs` (تابع خالص + unit test)، `src/app.rs`.

#### 2.2 ساخت سریع هوشمند رول از تب `Connections`
- جایگزینی یا تکمیل دکمهٔ `+ Rule` با گزینه‌های سریع:
  - `+ Host only` (فقط دامنه/IP، مثل `*.example.com` برای همهٔ مرورگرها)
  - `+ App only` (فقط پروسس)
  - `+ Exact` (مشابه رفتار فعلی: پروسس + هاست + پورت + پروتکل)
- **فایل‌ها:** `src/app.rs`.

#### 2.3 کنترل سریع از منوی System Tray
- افزودن `Start TUN` / `Stop TUN` و نمایش وضعیت فعلی در منوی راست‌کلیک Tray (ویندوز، لینوکس `ksni` و مک `NSStatusItem`).
- گزینهٔ سوییچ سریع بین `Whitelist` و `Blacklist`.
- **فایل‌ها:** `src/tray.rs`, `src/app.rs`.

#### 2.4 نمودار زندهٔ سرعت (`Speed Graph`) در تب `Connections`
- نگهداری تاریخچهٔ ۶۰ ثانیهٔ اخیر آپلود/دانلود و رسم نمودار ساده با `egui::Painter` (بدون افزودن crate جدید).
- **فایل‌ها:** `src/app.rs`.

---

### فاز 3 — تجربهٔ کاربری و امنیت بک‌آپ

#### 3.1 `Start minimized to tray` + تم + یادآوری ابعاد پنجره
- گزینهٔ `Start minimized to tray` در بخش `Startup` (مخصوصاً کاربردی همراه با Task Scheduler در لاگین ویندوز).
- انتخاب تم `Dark / Light / System` و ذخیرهٔ آخرین اندازهٔ پنجره.
- **فایل‌ها:** `src/models.rs`, `src/app.rs`, `src/tray.rs`.

#### 3.2 بک‌آپ خودکار قبل از `Import JSON`
- قبل از اعمال هر `Import JSON`، ذخیرهٔ نسخهٔ فعلی در `config/rules.json.bak` و افزودن دکمهٔ `Restore Last Backup`.
- **فایل‌ها:** `src/models.rs`, `src/app.rs`.

---

### فاز 4 — قابلیت‌های پیشرفته (اختیاری)

#### 4.1 پروفایل‌های چندگانه (`Profiles`)
- ذخیرهٔ چند مجموعه تنظیمات/رول در `config/profiles/<name>.json` و سوییچ سریع از هدر.
- **فایل‌ها:** `src/models.rs`, `src/app.rs`.

#### 4.2 Kill Switch سطح سیستم‌عامل
- مسدودسازی واقعی حتی وقتی `HelmX` / `sing-box` بسته است (Windows WFP / Linux `nftables` / macOS `pf`).
- **فایل‌ها:** ماژول اختصاصی OS firewall، `src/runner.rs`, `src/app.rs`.

---

## چک‌لیست اجرا و گیت (مطابق `AGENTS.md`)

- [ ] هیچ credential، لاگ واقعی یا فایل `/config/` در git کامیت نشود.
- [ ] تمام تغییرات منطق `config_gen.rs` و `models.rs` دارای unit test باشند.
- [ ] پیش از پایان هر فاز:
  ```powershell
  $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
  cargo test
  cargo build --release
  .\core\sing-box.exe check -c .\dist\config\singbox-runtime.json
  ```
- [ ] خروجی بیلد بدون warning و error باشد (`0 warnings / 0 errors`).
- [ ] قبل از هر `git commit` یا `git push` از کاربر تأیید گرفته شود.
