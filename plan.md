# نقشه راه و پلن پیاده‌سازی فیچرهای HelmX

این سند همه فیچرهای پیشنهادی برای توسعه HelmX را در فازهای اولویت‌بندی‌شده فهرست می‌کند و برای **بخش احراز هویت پروکسی (Username / Password)** یک طرح اجرایی دقیق ارائه می‌دهد.

> این پلن منطبق با معماری فعلی HelmX (`Rust 2024`، `eframe/egui 0.38.1`، `sing-box v1.14.11`، جداسازی کامل `config_gen.rs` از UI و عدم ذخیره هیچ مقدار پیش‌فرض پروکسی) طراحی شده است.

---

## نمای کلی فازها

```mermaid
flowchart LR
    P1["فاز 1: Quick Wins<br/>Auth پروکسی · Test Proxy<br/>Pending Changes"]
    P2["فاز 2: مدیریت و بکاپ<br/>Import/Export · Profiles<br/>جستجو و فیلتر رول‌ها"]
    P3["فاز 3: قدرت Proxifier<br/>Live Connections · Speed<br/>Quick Rule از لاگ"]
    P4["فاز 4: شبکه پیشرفته<br/>Multi-Proxy · Rule-Set (.srs)<br/>TUN/IPv6 · Kill Switch · Tray"]
    P1 --> P2 --> P3 --> P4
```

| فاز | فیچر | اولویت | فایل‌های اصلی درگیر |
|---|---|---|---|
| **فاز 1** | **Proxy Username / Password** | بالا | `src/models.rs`, `src/config_gen.rs`, `src/updater.rs`, `src/app.rs` |
| **فاز 1** | Test Proxy & Exit IP Check | بالا | `src/updater.rs` (یا ماژول جدید `src/proxy_check.rs`), `src/app.rs` |
| **فاز 1** | نشانگر تغییرات اعمال‌نشده (Pending Changes) | بالا | `src/app.rs` |
| **فاز 2** | Import / Export تنظیمات و رول‌ها | متوسط | `src/models.rs`, `src/app.rs` |
| **فاز 2** | پروفایل‌های چندگانه (Profiles) | متوسط | `src/models.rs`, `src/app.rs` |
| **فاز 2** | جستجو/فیلتر و جابه‌جایی سریع رول‌ها | متوسط | `src/app.rs` |
| **فاز 3** | مانیتور زنده اتصال‌ها و سرعت (`clash_api`) | بالا | `src/config_gen.rs`, `src/runner.rs`, ماژول `src/connections.rs`, `src/app.rs` |
| **فاز 3** | ساخت سریع Rule از روی لاگ یا اتصال زنده | متوسط | `src/app.rs` |
| **فاز 4** | چند پروکسی (Multiple Outbounds) + Failover | متوسط | `src/models.rs`, `src/config_gen.rs`, `src/app.rs` |
| **فاز 4** | پشتیبانی از `rule_set` (`.srs` / GeoIP / GeoSite) | متوسط | `src/models.rs`, `src/config_gen.rs`, `src/updater.rs`, `src/app.rs` |
| **فاز 4** | تنظیمات پیشرفته TUN، IPv6 و `log.level` | متوسط | `src/models.rs`, `src/config_gen.rs`, `src/app.rs` |
| **فاز 4** | Kill Switch اختیاری | پایین | `src/models.rs`, `src/config_gen.rs`, `src/app.rs` |
| **فاز 4** | Auto-start با سیستم + Tray در Linux/macOS | پایین | `src/tray.rs`, ماژول `src/autostart.rs`, `src/app.rs` |

---

## طرح اجرایی دقیق: Proxy Username & Password

تصمیم تأییدشده: ذخیره محلی `proxy_username` و `proxy_password` در `config/rules.json` (gitignored)، بدون هیچ وابستگی جدید در `Cargo.toml`.

### 1. مدل داده — [src/models.rs](src/models.rs)
افزودن دو فیلد جدید در `AppSettings` با مقدار پیش‌فرض خالی (`#[serde(default)]` فعال است تا فایل‌های قدیمی بدون خطا بارگذاری شوند):

```rust
pub proxy_username: String,
pub proxy_password: String,
```

- در `AppSettings::default()` هر دو با `String::new()` مقداردهی شوند.
- افزودن متد کمکی `has_proxy_auth(&self) -> bool`.
- `username` هنگام تولید کانفیگ/URL `trim` می‌شود، اما `password` نباید `trim` شود تا فاصله‌های عمدی ابتدا/انتها حفظ شوند.

> **نکته امنیتی:** `proxy_password` به‌صورت محلی در `config/rules.json` ذخیره می‌شود. این فایل در `.gitignore` است و هیچ‌گاه نباید کامیت شود. همچنین `proxy_password` یا URL کامل حاوی `user:pass` نباید در لاگ‌ها یا پیام‌های خطا نمایش داده شود.

### 2. تولید کانفیگ `sing-box` — [src/config_gen.rs](src/config_gen.rs)
در `generate_singbox_config` هنگام ساخت `proxy_outbound`:

- اگر `proxy_password` غیرخالی باشد ولی `proxy_username.trim()` خالی باشد → خطای واضح برگردانده شود:
  `"Proxy username is required when proxy password is set."`
- اگر `proxy_username.trim()` غیرخالی باشد:
  - فیلد `"username"` به outbound (`socks` یا `http`) اضافه می‌شود.
  - اگر `proxy_password` نیز غیرخالی باشد، فیلد `"password"` اضافه می‌شود.
- وقتی auth تنظیم نشده باشد، هیچ فیلد اضافه‌ای در JSON تولید نمی‌شود.

### 3. آپدیتر و دانلودر — [src/updater.rs](src/updater.rs)
- افزودن `username: String` و `password: String` به `ProxyConfig`.
- افزودن تابع `percent_encode_userinfo(&str)` برای کدگذاری کاراکترهای خاص (مثل `@`, `:`, `/`, `?`, `#`, `%`, `+`, فاصله) مطابق RFC 3986.
- تولید URL به شکل `{scheme}://{enc_user}:{enc_pass}@{host}:{port}` (یا `{scheme}://{enc_user}@{host}:{port}` اگر password خالی باشد).
- عدم نمایش URL حاوی credential در پیام خطای `build_agent`.

### 4. رابط کاربری — [src/app.rs](src/app.rs)
- افزودن `show_proxy_password: bool` در `HelmXApp` (پیش‌فرض `false`).
- به‌روزرسانی `proxy_config(&self)` و `validate_proxy_input(&mut self)`.
- دکمه کوچک `Auth` / `Auth ✓` کنار فیلد `Port` در هدر برای دسترسی سریع به تب `Settings & Exclusions`.
- سکشن `Proxy Authentication (Optional)` در تب `Settings & Exclusions` شامل:
  - `Username` (`TextEdit::singleline`)
  - `Password` (`TextEdit::singleline` با `.password(!self.show_proxy_password)`) + دکمه `Show` / `Hide`
  - دکمه `Clear` برای پاک‌کردن سریع
  - توضیح کوتاه امنیتی و یادآوری `Apply & Restart`.

### 5. تست‌های واحد و اعتبارسنجی
- تست‌های `config_gen.rs`: SOCKS5 با auth، HTTP با auth، بدون auth، و خطای password بدون username.
- تست‌های `updater.rs`: percent-encoding کاراکترهای خاص، بدون auth، و فقط username.
- اجرای `.\core\sing-box.exe check`، `cargo test` و `cargo build --release` با `0 warnings / 0 errors`.

---

## جزئیات سایر فیچرهای نقشه راه

### فاز 1 — Quick Wins (تکمیل‌کننده تجربه پایه)

#### 1.1 تست اتصال پروکسی و بررسی IP خروجی (`Test Proxy`)
- **هدف:** اطمینان از سلامت پروکسی قبل از استارت TUN.
- **طراحی:** استفاده از `ureq` + `NativeTls` + `ProxyConfig` (شامل username/password) روی یک thread جدا با تایم‌اوت حدود `6s` و نمایش نتیجه (`OK · 142 ms · Exit IP: x.x.x.x` یا پیام خطای واضح).
- **فایل‌ها:** `src/updater.rs`, `src/app.rs`.

#### 1.2 نشانگر تغییرات اعمال‌نشده (`Pending Changes`)
- **هدف:** آگاهی کاربر از تفاوت تنظیمات ذخیره‌شده با کانفیگ در حال اجرای `sing-box`.
- **طراحی:** نگهداری snapshot از `AppSettings` هنگام آخرین `start`/`restart` موفق و نمایش بج زرد `Pending Changes` + هایلایت `Apply & Restart` وقتی TUN فعال است.
- **فایل‌ها:** `src/app.rs`.

---

### فاز 2 — مدیریت قوانین، بکاپ و بهره‌وری

#### 2.1 Import / Export قوانین و تنظیمات
- دو دکمه `Export...` و `Import...` در تب `Settings & Exclusions` با `rfd` file dialog.
- امکان خروجی گرفتن فقط از رول‌ها یا کل تنظیمات (با حذف پیش‌فرض credential یا هشدار صریح قبل از Export).
- اعتبارسنجی JSON پیش از جایگزینی/Merge.
- **فایل‌ها:** `src/models.rs`, `src/app.rs`.

#### 2.2 پروفایل‌های چندگانه (`Profiles`)
- ذخیره پروفایل‌ها در `config/profiles/<name>.json` با حفظ سازگاری کامل با `config/rules.json`.
- ComboBox در هدر برای سوییچ سریع + ساخت/تغییرنام/حذف پروفایل در Settings.
- **فایل‌ها:** `src/models.rs`, `src/app.rs`.

#### 2.3 جستجو، فیلتر و مرتب‌سازی سریع رول‌ها
- باکس جستجو و فیلتر اکشن (`All` / `Proxy` / `Direct` / `Block` / `Disabled`) در تب‌های `Process Rules` و `Host & Port`.
- دکمه‌های `Top` / `Bottom` (و در ادامه Drag & Drop) برای مرتب‌سازی اولویت در `Host & Port`.
- **فایل‌ها:** `src/app.rs`.

---

### فاز 3 — قابلیت‌های سطح Proxifier

#### 3.1 مانیتور زنده اتصال‌ها و سرعت (`Live Connections`)
- فعال‌سازی اختیاری `experimental.clash_api` روی `127.0.0.1:<port>` با `secret` تصادفی در هر نشست.
- Polling سبک از `/connections` و `/traffic` (فقط وقتی تب باز است یا برای tooltip تِری).
- تب جدید `Connections`: نام پروسس، مقصد (`host:port`)، پروتکل، Rule/Outbound، مصرف آپلود/دانلود، سرعت لحظه‌ای و دکمه بستن اتصال.
- **فایل‌ها:** `src/models.rs`, `src/config_gen.rs`, `src/connections.rs` (جدید), `src/runner.rs`, `src/app.rs`.

#### 3.2 ساخت سریع Rule از روی لاگ یا اتصال زنده
- منوی راست‌کلیک یا دکمه `+ Rule` روی ردیف‌های `Connections` و `Logs` برای باز کردن دیالوگ `TrafficRule` با مقادیر پیش‌پر‌شده.
- **فایل‌ها:** `src/app.rs`.

---

### فاز 4 — شبکه پیشرفته و cross-platform

#### 4.1 چند پروکسی (`Multiple Outbounds`) و Failover
- مدل `ProxyEndpoint { id, name, host, port, protocol, username, password }` + فیلد اختیاری `outbound_id` روی `TrafficRule`.
- migrate خودکار `proxy_host`/`proxy_port` فعلی به اولین endpoint.
- در ادامه: افزودن گروه `urltest` / `fallback` در `config_gen.rs`.
- **فایل‌ها:** `src/models.rs`, `src/config_gen.rs`, `src/app.rs`.

#### 4.2 پشتیبانی از `rule_set` (`.srs` / GeoIP / GeoSite)
- گزینه آماده (مثلاً بایپس ایران) یا لیست `rule_set` محلی/دور (`.srs`).
- تولید بلوک `route.rule_set` مطابق `sing-box 1.14+` و استفاده در `route.rules` و `dns.rules`.
- **فایل‌ها:** `src/models.rs`, `src/config_gen.rs`, `src/updater.rs`, `src/app.rs`.

#### 4.3 تنظیمات پیشرفته TUN، IPv6 و `log.level`
- قابل‌تنظیم‌کردن `log_level` (`debug` / `info` / `warn` / `error`)، `tun_stack` (`mixed` / `system` / `gvisor`)، `tun_mtu` (`1280..=9000`)، `dns_strategy` و گزینه اختیاری IPv6 روی TUN.
- **فایل‌ها:** `src/models.rs`, `src/config_gen.rs`, `src/app.rs`.

#### 4.4 Kill Switch اختیاری
- در سطح `sing-box`: مسدودکردن مسیر مستقیم برای برنامه‌ها/ترافیک هدف هنگام قطعی پروکسی.
- مستندسازی محدودیت (Kill Switch کامل هنگام بسته بودن `sing-box` نیازمند فایروال سیستم‌عامل مثل WFP / `nftables` / `pf` است).
- **فایل‌ها:** `src/models.rs`, `src/config_gen.rs`, `src/app.rs`.

#### 4.5 Auto-start و System Tray برای Linux / macOS
- گزینه `Start HelmX on OS login` و `Auto-start TUN on launch`.
- تکمیل `src/tray.rs` روی Linux و macOS.
- **فایل‌ها:** `src/tray.rs`, `src/autostart.rs` (جدید), `src/models.rs`, `src/app.rs`.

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
