<p align="center">
  <img src="assets/helmx.png" alt="HelmX Icon" width="96" height="96" />
</p>

<p align="center">
  <a href="README.en.md">English</a> | <strong>فارسی</strong>
</p>

<div dir="rtl">

# HelmX

یک ابزار دسکتاپ سبک و مستقل نوشته‌شده با **Rust (`eframe`/`egui`)** برای مسیریابی قانون‌محور ترافیک از طریق پروکسی SOCKS5 یا HTTP (محلی یا از راه دور)، مبتنی بر هسته **`sing-box` TUN**.

`HelmX` برای **Windows**، **Linux** و **macOS** (Apple Silicon و Intel) به‌صورت یک فایل اجرایی native ساخته می‌شود و **هیچ نیازی به .NET Runtime یا WebView2 ندارد**. مدیریت کارت شبکه مجازی TUN، دریافت بسته‌ها، DNS hijacking و فوروارد به پروکسی بالادستی همگی بر عهده **`sing-box`** است تا عملکردی سریع، پایدار و کاملاً جدا از رابط گرافیکی داشته باشد.

---

## قابلیت‌ها

- **قوانین Host & Port به سبک Proxifier (تب `Host & Port`):**
  - تطبیق هر ترکیبی از **Applications**، **Target Hosts** (دامنه دقیق، پسوند `*.domain.com`، کلیدواژه `*keyword*`، IPv4/IPv6، CIDR مثل `10.0.0.0/8`، بازه IPv4 مثل `10.0.0.0-10.255.255.255` و wildcard انتهایی IPv4 مثل `10.*.*.*`)، **Target Ports** (مثلاً `80; 443; 8000-9000`) و **Protocol** (`Any` / `TCP` / `UDP`).
  - عملیات: **Proxy**، **Direct** یا **Block** (`reject`).
  - ارزیابی از بالا به پایین (اولین قانون منطبق اجرا می‌شود) با دکمه‌های اولویت **↑ / ↓** و اولویت بالاتر از لیست ساده Process Rules.
  - قوانین `Direct` فقط سطح IP در ابتدای لیست (بدون برنامه، بدون پورت و با `Protocol: Any`) به‌صورت خودکار در `tun-in.route_exclude_address` آینه می‌شوند تا ترافیک شبکه داخلی اصلاً وارد TUN نشود (مقادیر `/0` و ساب‌نت `172.19.0.0/30` رد می‌شوند و با رسیدن به اولین قانون فعال `Proxy`/`Block` متوقف می‌شود).
- **خروج مستقیم در سطح سیستم‌عامل (`Route Exclude Addresses`):**
  - بخش اختصاصی چندخطی در تب **Settings & Exclusions** (جداکننده: Enter، کاما `,` یا سیمی‌کالن `;`) برای وارد کردن IPv4/IPv6، CIDR، بازه IPv4 و wildcard انتهایی IPv4 جهت دور زدن کامل `HelmXTun`. *(نام و وایلدکارت دامنه در این بخش پشتیبانی نمی‌شود و باید در `Host & Port` با اکشن `Direct` تعریف شود.)*
- **مسیریابی مبتنی بر پردازش (`Whitelist` و `Blacklist`):**
  - **حالت Whitelist (پیش‌فرض):** فقط برنامه‌های فعال‌شده داخل لیست از پروکسی عبور می‌کنند؛ سایر ترافیک مستقیم متصل می‌شود.
  - **حالت Blacklist:** کل ترافیک سیستم از پروکسی عبور می‌کند *به‌جز* برنامه‌های فعال‌شده در لیست که مستقیم متصل می‌شوند.
- **تطبیق انعطاف‌پذیر:** بر اساس **نام** فایل اجرایی (مثل `chrome.exe`) یا **مسیر کامل (Full Path)**.
- **انتخابگر پردازش‌های در حال اجرا:** مرور لیست قابل جست‌وجو و گروه‌بندی‌شده پردازش‌های فعال (با نمایش تعداد نمونه‌ها)، انتخاب فایل از دیسک یا افزودن دستی.
- **نمایش مرتب مسیرهای طولانی:** مسیرهای طولانی از وسط کوتاه (`…`) می‌شوند تا دکمه‌ها همیشه دیده شوند و با نگه‌داشتن ماوس روی هر مسیر، مسیر کامل در tooltip نمایش داده می‌شود.
- **پشتیبانی از SOCKS5 و HTTP:** پشتیبانی از هر `host:port` دلخواه، به‌همراه گزینه مسدودسازی UDP/443 (QUIC) هنگام استفاده از پروکسی HTTP. هیچ آی‌پی یا پورت پیش‌فرضی ذخیره نشده و مقادیر واردشده در `config/rules.json` نگه‌داری می‌شوند.
- **مدیریت هوشمند DNS:** انتخاب بین **Proxy DNS** (**DoH** روی TCP — مناسب پروکسی‌های بدون UDP — یا **UDP**) و **Direct DNS**. هر دو بخش **Proxy DNS servers** و **Direct DNS servers** از لیست چندخطی (Enter، `,`، `;`) با آی‌پی، `:port`، آدرس کامل DoH و fallback ترتیبی (`evaluate` / `match_response`) پشتیبانی می‌کنند. دامنه‌های موجود در قوانین `Host & Port` به‌صورت خودکار در `dns.rules` آینه می‌شوند.
- **جلوگیری از حلقه (Loop Prevention):** مسیریابی مستقیم خودکار برای `sing-box.exe`، `HelmX.exe`، کلاینت‌های پروکسی/VPN بالادستی تعریف‌شده توسط کاربر و رنج‌های خصوصی (`ip_is_private: true`). فایل‌های تنظیمات قدیمی دارای `helmx.exe` / `helmx` به‌صورت خودکار هنگام اجرا به `HelmX.exe` / `HelmX` تبدیل می‌شوند.
- **توقف امن و پاک‌سازی Wintun:**
  - روی **Windows**، پردازش `sing-box` به یک **Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) متصل می‌شود، با `CREATE_NEW_PROCESS_GROUP` و `stdin(Stdio::null())` اجرا می‌گردد و هنگام Stop/Restart با `CTRL_BREAK_EVENT` به‌صورت اصولی بسته می‌شود. همچنین آداپتورهای `SWD\Wintun` قطع‌شده (`Disconnected`) که نام آن‌ها با `tun_interface_name` برابر باشد به‌صورت خودکار قبل از استارت پاک‌سازی می‌شوند.
  - روی **Linux/macOS**، ابتدا `SIGTERM` ارسال می‌شود و در صورت خروج نکردن پس از ۲ ثانیه از `SIGKILL` استفاده می‌گردد.
- **آپدیت داخلی و دانلود خودکار `sing-box`:**
  - بررسی نسخه جدید **`HelmX`** و **`sing-box`** از GitHub Releases پس از باز شدن برنامه (قابل تنظیم در **Settings & Exclusions**).
  - در صورت نبودن `core/sing-box`، سیستم‌عامل و معماری را تشخیص داده و نسخه متناسب را با نوار پیشرفت، درصد و قابلیت **Retry** دانلود و نصب می‌کند.
- **لاگ‌های ساختاریافته و مدیریت خطای خوانا:** حذف کدهای ANSI، فیلتر بر اساس سطح (`ERROR` / `WARN` / `INFO` / `DEBUG`) با شمارنده، جست‌وجو، کپی و خروجی `.log`/`.txt`. خطاهای طولانی در یک کادر چندخطی جداگانه با دکمه‌های `Copy Error` و `Dismiss` نمایش داده می‌شوند تا دکمه‌های `Start TUN` / `Stop TUN` همیشه در صفحه باقی بمانند.
- **آیکون کنار ساعت (System Tray در ویندوز):** با کلیک روی `X` از شما می‌پرسد برنامه به System Tray برود یا کامل بسته شود (با گزینه **Remember my choice**، قابل تغییر در **Settings & Exclusions**).
- **اعتبارسنجی قبل از اجرا:** اجرای `sing-box check -c config/singbox-runtime.json` قبل از شروع TUN و دکمه دستی **Check Config**.
- **آیکون و UAC Manifest توکار:** بیلد release در ویندوز به‌صورت خودکار دسترسی Administrator درخواست می‌کند.

---

## نصب و راه‌اندازی

### ویندوز (`x64`)
1. فایل `HelmX-v<version>-windows-x64.zip` را از صفحه **Releases** دانلود کنید (شامل `sing-box.exe` و `libcronet.dll`).
2. فایل را در یک پوشه دائمی (مثلاً `C:\Tools\HelmX\`) استخراج کنید.
3. فایل `HelmX.exe` را اجرا کرده و درخواست دسترسی Administrator (UAC) را تأیید نمایید.
   - تنظیمات و کانفیگ‌ها در پوشه `config/` کنار `HelmX.exe` ذخیره می‌شوند.

### مک‌اواس (Apple Silicon و Intel)
1. فایل نصب متناسب با معماری سیستم را از **Releases** دانلود کنید:
   - **Apple Silicon (M1/M2/M3/M4):** `HelmX-v<version>-macos-arm64.dmg`
   - **Intel:** `HelmX-v<version>-macos-x64.dmg`
2. فایل `.dmg` را باز کنید و برنامه **`HelmX.app`** را داخل **`Applications`** بکشید.
3. **اولین اجرا (برنامه بدون گواهی Apple Developer — Gatekeeper):**
   اگر macOS هشدار داد که `HelmX` باز نمی‌شود یا damaged است، یک‌بار دستور زیر را در Terminal اجرا کنید:

</div>

```bash
xattr -cr /Applications/HelmX.app
```

<div dir="rtl">

4. برنامه **`HelmX`** را از Applications یا Spotlight باز کنید و رمز مک خود را وارد نمایید (برای ساخت رابط شبکه `utun` لازم است).
   - تنظیمات کاربر در `~/Library/Application Support/HelmX/config/rules.json` ذخیره می‌شود.
   - هسته `sing-box` داخل `HelmX.app/Contents/Resources/core/sing-box` قرار دارد.
   - *(نسخه پرتابل: فایل `HelmX-v<version>-macos-<arch>.tar.gz` را استخراج کرده و با `sudo ./HelmX` اجرا کنید.)*

### لینوکس (Ubuntu / Debian `.deb`)
1. فایل `HelmX-v<version>-linux-x64.deb` را از **Releases** دانلود کنید.
2. با دستور `apt` نصب نمایید تا وابستگی‌ها به‌صورت خودکار نصب شوند:

</div>

```bash
sudo apt install ./HelmX-v<version>-linux-x64.deb
```

<div dir="rtl">

3. **`HelmX`** را از منوی برنامه‌ها اجرا کنید (در محیط‌های X11/Wayland با `pkexec` رمز ادمین می‌پرسد) یا در ترمینال دستور `helmx` (و برای حالت بدون گرافیک `sudo helmx`) را بزنید.
   - باینری برنامه و `sing-box` در `/opt/helmx/` نصب می‌شوند.
   - تنظیمات کاربر در `~/.local/share/helmx/config/rules.json` ذخیره می‌شود.
   - حذف برنامه: `sudo apt remove helmx`.
   - *(نسخه پرتابل برای سایر توزیع‌ها: `HelmX-v<version>-linux-x64.tar.gz` را استخراج کرده و با `sudo ./HelmX` اجرا کنید.)*

---

## ساختار پوشه اجرا (Portable)

</div>

```text
dist/
├── HelmX.exe                 # رابط گرافیکی مستقل Rust (نیازمند Administrator)
├── core/
│   ├── sing-box.exe          # هسته sing-box (Windows amd64)
│   └── libcronet.dll         # کتابخانه همراه sing-box
└── config/                   # به‌صورت خودکار ساخته می‌شود
    ├── rules.json            # قوانین و تنظیمات ذخیره‌شده
    └── singbox-runtime.json  # کانفیگ تولیدشده برای sing-box v1.14+
```

<div dir="rtl">

---

## شروع سریع

1. **در کلاینت پروکسی / VPN بالادستی:**
   - حالت **TUN mode** را **خاموش** کنید.
   - گزینه **System Proxy** را غیرفعال بگذارید.
   - اتصال کلاینت بالادستی را برقرار نگه دارید تا یک پورت محلی **SOCKS5** یا **HTTP** (مثلاً `127.0.0.1:10808` یا `127.0.0.1:10809`) در دسترس باشد.
2. **اجرای HelmX:**
   - فایل اجرایی **HelmX** را باز کنید و درخواست دسترسی ادمین/root را تأیید نمایید.
3. **تنظیم پروکسی و قوانین:**
   - آی‌پی/هاست و پورت پروکسی بالادستی را در نوار بالا وارد کنید و پروتکل (**SOCKS5** یا **HTTP**) را انتخاب نمایید. هیچ مقدار پیش‌فرضی ذخیره نشده و تنظیمات شما به‌صورت خودکار در `config/rules.json` نگه‌داری می‌شوند.
   - حالت **`Whitelist`** (فقط برنامه‌های لیست از پروکسی) یا **`Blacklist`** (همه برنامه‌ها از پروکسی به‌جز لیست) را انتخاب کنید.
   - برنامه‌ها را از تب **Running Processes**، با دکمه **Browse...** یا به‌صورت دستی اضافه کنید و در صورت نیاز قوانین **Host & Port** و **Route Exclude Addresses** را تنظیم نمایید.
4. **شروع مسیریابی:**
   - روی **Start TUN** کلیک کنید. وضعیت به `● Running (PID ...)` تغییر می‌کند.
5. **اعمال تغییرات:**
   - پس از هر تغییر در زمان فعال بودن TUN، روی **Apply & Restart** کلیک کنید.

> **مهم:** هرگز دو آداپتور TUN را هم‌زمان فعال نگذارید (مثلاً TUN کلاینت بالادستی + TUN برنامه HelmX). این کار باعث تداخل مسیریابی و حلقه می‌شود.

---

## استثناهای جلوگیری از حلقه (Loop Prevention)

به‌طور پیش‌فرض، پردازش‌های زیر پیش از قوانین Traffic و Process مستقیماً به `direct-out` ارسال می‌شوند:

- `sing-box.exe` *(قفل‌شده؛ غیرقابل حذف)*
- `HelmX.exe`

در تب **Settings & Exclusions** می‌توانید نام پردازش کلاینت پروکسی/VPN بالادستی خود (مثل `xray.exe` یا `v2ray.exe`) را هم به لیست استثناها اضافه کنید تا از ایجاد حلقه جلوگیری شود.

---

## ساختار سورس‌کد

</div>

```text
HelmX/
├── Cargo.toml                # متادیتا، وابستگی‌ها و تنظیمات release
├── build.rs                  # درج آیکون، اطلاعات نسخه و UAC manifest در ویندوز
├── build-release-windows.bat # بیلد یک‌کلیک ویندوز -> dist\HelmX.exe
├── build-release-linux.sh    # بیلد لینوکس -> dist/HelmX
├── build-release-macos.sh    # بیلد macOS -> dist/HelmX
├── setup-windows.bat         # نصب پیش‌نیازهای ویندوز (Rust, MSVC, sing-box)
├── setup-linux.sh            # نصب پیش‌نیازهای لینوکس (apt libs, Rust, sing-box)
├── setup-macos.sh            # نصب پیش‌نیازهای macOS (CLT, Rust, sing-box)
├── docs/
│   ├── index.html            # سایت معرفی و دانلود دوزبانه (GitHub Pages)
│   └── helmx.png             # آیکون سایت
├── AGENTS.md                 # راهنمای معماری و مشارکت
├── README.md                 # مستندات فارسی (پیش‌فرض)
├── README.en.md              # مستندات انگلیسی
├── assets/
│   ├── helmx.png             # آیکون برنامه (256x256)
│   └── helmx.ico             # آیکون چندسایزی ویندوز (16–256px)
└── src/
    ├── main.rs               # نقطه ورود و آیکون پنجره
    ├── models.rs             # ساختار تنظیمات/قوانین، migration و ذخیره اتمیک JSON
    ├── config_gen.rs         # تولیدکننده کانفیگ sing-box v1.12–1.14+ و تست‌های واحد
    ├── job_object.rs         # Job Object، توقف اصولی CTRL_BREAK_EVENT / SIGTERM و چک دسترسی
    ├── process_list.rs       # لیست کردن پردازش‌های در حال اجرا با sysinfo
    ├── runner.rs             # چرخه حیات sing-box، پاک‌سازی Wintun و بافر لاگ
    ├── tray.rs               # آیکون System Tray ویندوز (Shell_NotifyIconW)
    ├── updater.rs            # بررسی آپدیت و دانلود خودکار HelmX / sing-box
    └── app.rs                # رابط کاربری egui
```

<div dir="rtl">

---

## بیلد از سورس

### پیش‌نیازها
- **Rust toolchain** (`stable`)
- فایل باینری **`sing-box`** در `core/sing-box` (`core\sing-box.exe` در ویندوز) یا داخل `PATH`
- **Windows:** Visual Studio C++ Build Tools
- **Linux (Debian/Ubuntu):** `pkg-config libssl-dev libgtk-3-dev libglib2.0-dev libxkbcommon-dev libwayland-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libx11-dev libfontconfig1-dev`
- **macOS:** Xcode Command Line Tools (`xcode-select --install`) — نام پیش‌فرض TUN روی macOS برابر `utun9` است (نیازمند `sudo`).

### مقایسه پلتفرم‌ها

</div>

| Platform | Default TUN Interface | Elevation | Tray Support | Release Artifact |
|---|---|---|---|---|
| **Windows (`x64`)** | `HelmXTun` | UAC manifest (`requireAdministrator`) | Native Win32 tray + close dialog | `.zip` + `.exe` |
| **Linux (`x64`)** | `helmx0` | `pkexec` launcher / `sudo` (`geteuid() == 0`) | Planned | `.deb` + `.tar.gz` + binary |
| **macOS (`arm64` / `x64`)** | `utun9` | macOS admin prompt (`osascript`) / `sudo` (`geteuid() == 0`) | Planned | `.dmg` + `.tar.gz` + binary |

<div dir="rtl">

### اسکریپت‌های نصب پیش‌نیاز و بیلد

| سیستم‌عامل | نصب پیش‌نیازها | ساخت خروجی Release |
|---|---|---|
| **Windows** | `setup-windows.bat` | `build-release-windows.bat` |
| **Linux** | `chmod +x setup-linux.sh && ./setup-linux.sh` | `chmod +x build-release-linux.sh && ./build-release-linux.sh` |
| **macOS** | `chmod +x setup-macos.sh && ./setup-macos.sh` | `chmod +x build-release-macos.sh && ./build-release-macos.sh` |

### دستورات دستی

</div>

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo test
cargo build --release
```

<div dir="rtl">

### ساخت ریلیز دستی در GitHub Actions
مخزن دارای ورک‌فلوی دستی `.github/workflows/release.yml` (`workflow_dispatch`) است:
1. وارد تب **Actions** → **Manual Release Build** → **Run workflow** شوید.
2. نسخه (`version`)، نوع ریلیز (`stable` / `prerelease` / `draft`) و در صورت نیاز متن تغییرات (`changes`) را وارد کنید.
3. فایل‌های خروجی با پیشوند `HelmX-vX.Y.Z-<platform>` به‌همراه `SHA256SUMS.txt` در **Artifacts** و **Releases** منتشر می‌شوند.

---

## عیب‌یابی

- **خطای `Missing core\sing-box.exe`:** مطمئن شوید `core\sing-box.exe` (و فایل `libcronet.dll`) کنار `HelmX.exe` قرار دارد یا دکمه دانلود خودکار را بزنید.
- **هشدار عدم دسترسی Administrator:** بیلد release به‌صورت خودکار دسترسی ادمین می‌گیرد. در اجرای `cargo run` ترمینال را Run as Administrator باز کنید.
- **خطاهای timeout برای دامنه‌های داخلی (مثل `*.bki.ir` یا `*.agri-bank.com`):** دامنه‌ها را در تب **Host & Port** (با اکشن `Direct`) و آی‌پی‌های داخلی/سازمانی (مثل `10.*.*.*` یا `164.215.0.0/16`) را در **Route Exclude Addresses** قرار دهید و DNSهای داخلی را در **Direct DNS servers** وارد کنید.
- **دامنه در `Route Exclude Addresses`:** این بخش فقط IP، CIDR، بازه IPv4 و wildcard انتهایی IPv4 را می‌پذیرد؛ دامنه‌ها را در **Host & Port** تعریف کنید.
- **پروکسی HTTP و UDP / QUIC:** پروکسی HTTP از UDP پشتیبانی نمی‌کند؛ گزینه مسدودسازی UDP/443 را فعال نگه دارید یا از پورت SOCKS5 استفاده کنید.
- **قفل بودن `dist\HelmX.exe` هنگام بیلد:** برنامه در حال اجرا را ببندید و دوباره `build-release-windows.bat` را اجرا کنید.

---

## قدردانی

- مبتنی بر هسته [sing-box](https://github.com/SagerNet/sing-box).
- رابط کاربری ساخته‌شده با [egui / eframe](https://github.com/emilk/egui).

</div>
