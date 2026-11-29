# Asanspart

پنل مدیریت کانفیگ و نود برای Xray، sing-box و VPNهای کلاسیک؛ ترکیبی از بهترین‌های Ovira و Remnawave، به‌علاوه‌ی ساخت تانل، اوت‌باند با همه‌ی پروتکل‌ها، Psiphon و نماینده‌ی چندسطحی.

A config and node management panel for Xray, sing-box and classic VPN protocols, with resellers, tunnels, any-protocol outbounds and migration from Remnawave.

> **وضعیت:** در حال ساخت (فاز ۱). پنل با رابط کاربری کامل، نود، اینباند، شمارش ترافیک و سابسکریپشن کار می‌کنند. نصب‌کننده‌ی یک‌دستوری هم دارد. محدودیت سرعت و IP و انتقال از Remnawave هنوز آماده نیستند.

<p align="center">
  <img src="docs/screenshots/dashboard-dark.jpg" alt="داشبورد" width="100%">
</p>

| | |
|---|---|
| ![کاربرها](docs/screenshots/users.jpg) | ![جزئیات کاربر](docs/screenshots/user.jpg) |
| ![نودها](docs/screenshots/nodes.jpg) | <img src="docs/screenshots/subpage.jpg" alt="صفحه‌ی اشتراک" width="260"> |
| ![ساخت اینباند با فرم](docs/screenshots/inbound.jpg) | ![حالت روشن و انگلیسی](docs/screenshots/dashboard-light-en.jpg) |
| ![اوت‌باندها](docs/screenshots/outbounds.jpg) | ![مسیریابی با جابه‌جایی خودکار](docs/screenshots/routing.jpg) |
| ![افزودن Psiphon](docs/screenshots/psiphon.jpg) | ![گواهی‌ها](docs/screenshots/certificates.jpg) |
| ![کار گروهی](docs/screenshots/bulk.jpg) | ![نمودار مصرف کاربر](docs/screenshots/user-usage.jpg) |
| ![متغیرهای قالب با ایموجی](docs/screenshots/variables.jpg) | ![ربات و API](docs/screenshots/bot.jpg) |
| ![پر شدن خودکار TLS](docs/screenshots/tls-autofill.jpg) | <img src="docs/screenshots/subpage-chart.jpg" alt="نمودار در صفحه‌ی اشتراک" width="260"> |
| ![صفحه‌ی ورود](docs/screenshots/login.jpg) | <img src="docs/screenshots/mobile-routing.jpg" alt="موبایل" width="260"> |

- [نصب و اتصال نودها](docs/INSTALL.md)
- [نقشه‌ی راه و تصمیم‌ها](docs/ROADMAP.md)
- [معماری](docs/ARCHITECTURE.md)
- [API](docs/API.md)

## آنچه الان کار می‌کند

- **حساب‌ها و نماینده‌ها:** مالک، ادمین، نماینده و زیرنماینده با نقش‌های سفارشی و ده‌ها محدودیت. سهمیه‌ی حجم با دو حالت «کسر هنگام ساخت» و «کسر بر اساس مصرف»، و دفتر کامل تغییرات سهمیه.
- **ورود امن:** رمز Argon2id، ورود دومرحله‌ای (TOTP) با کدهای بازیابی، قفل موقت بعد از تلاش ناموفق، لیست نشست‌ها، توکن API با دسترسی محدود و IP مجاز.
- **کاربرها، گروه‌ها و پلن‌ها:** حجم، مدت، شروع از اولین اتصال، دستگاه، IP، سرعت، ریست دوره‌ای (حتی ماهانه و سالانه‌ی شمسی)، پلن بعدی، ساخت گروهی، تمدید، ریست، لینک جدید، جست‌وجو و فیلتر.
- **نودها:** مثل Remnawave اول در پنل ساخته می‌شوند و با یک دستور یک‌خطی نصب می‌شوند؛ خاموش، ری‌استارت و همگام‌سازی از پنل. نود Go با Xray داخلی. کاربرها بدون ری‌استارت اضافه و حذف می‌شوند. ترافیک هر کاربر در بسته‌های شماره‌دار شمرده می‌شود: نه گم می‌شود، نه دوبار حساب می‌شود. نود بدون پنل هم با آخرین وضعیت و محدودیت‌ها کار می‌کند.
- **حد دستگاه با HWID** مثل Remnawave، **کار گروهی** روی کاربرهای انتخاب‌شده یا همه‌ی یک فیلتر (روز، حجم، گروه، حدها، فعال/غیرفعال، حذف و…)، و **نمودار مصرف روزانه** در جزئیات کاربر و صفحه‌ی اشتراک.
- **ربات و API:** توکن آماده‌ی «ربات فروش» برای مالک و نماینده، با همه‌ی محدودیت‌های نماینده و لینک آماده‌ی اشتراک در پاسخ‌ها.
- **محدودیت لحظه‌ای روی نود:** حجم (قطع همان لحظه، حتی وسط دانلود)، تاریخ انقضا، سرعت دانلود و آپلود، و تعداد IP هم‌زمان روی همه‌ی نودها با هم. اتصال‌های باز کاربرِ حذف‌شده هم بسته می‌شود. اتصال‌های زنده‌ی هر کاربر (IP به تفکیک نود) در جزئیاتش دیده می‌شود.
- **اوت‌باند و مسیریابی:** صفحه‌ی جدا؛ WARP با یک کلیک (و WARP+)، Psiphon با انتخاب کشور، اوت‌باند از لینک، تست هر اوت‌باند با پینگ و IP و کشور خروجی، مسیر پیش‌فرض «خودکار» که سریع‌ترین اوت‌باند سالم را انتخاب می‌کند و خودش جابه‌جا می‌شود، و قانون بر اساس دامنه، IP، پورت، پروتکل و کاربر.
- **گواهی‌ها:** Let's Encrypt از داخل پنل (HTTP روی پنل یا نود، یا Cloudflare DNS با wildcard)، تمدید خودکار، و استفاده برای HTTPS پنل، آدرس اشتراک و اینباندهای TLS.
- **پروفایل و اینباند:** ویرایشگر حرفه‌ای با تب‌های پایه، پروتکل، انتقال، امنیت و Sniffing؛ VLESS Encryption (پساکوانتومی)، Fallback، sockopt، TLS کامل با چند گواهی و ECH، REALITY کامل؛ همه‌ی کلیدها با ابزار خود Xray ساخته می‌شوند. اوت‌باند با چسباندن لینک، و قانون‌های مسیریابی با ترتیب و خاموش/روشن. JSON کامل هم برای کارهای پیشرفته هست. فایل‌های geoip و geosite از پنل به همه‌ی نودها می‌رود. اینباندهای VLESS، VMess، Trojan، Shadowsocks (و 2022) و Hysteria کاربرهای پنل را می‌گیرند. با گروه‌ها تعیین می‌کنی هر کاربر به کدام اینباندها دسترسی دارد. Hostها خط‌های سابسکریپشن را می‌سازند.
- **سابسکریپشن:** لینک‌های آماده با REALITY، TLS، WS، gRPC، XHTTP و بقیه، هدر حجم و انقضا، اعلان و لینک پشتیبانی برای اپ‌ها، پیام دلیل قطع، و یک صفحه‌ی زیبا وقتی لینک در مرورگر باز شود. مسیر لینک‌ها با Remnawave سازگار می‌شود تا کاربرها بعد از انتقال لینک جدید نخواهند.
- **داشبورد:** مصرف، آنلاین‌ها، نمودار ترافیک، و CPU و رم و دیسک سرور پنل و هر نود.
- **لاگ فعالیت** برای همه‌ی تغییرات.
- **متغیرهای قالب** مثل `{{USERNAME}}` و `{{DAYS_LEFT}}` در نام اشتراک و کانفیگ‌ها، اعلان و صفحه‌ی اشتراک.
- **رابط کاربری:** فارسی و انگلیسی، تقویم شمسی، حالت تیره و روشن با چهار رنگ تم (لیمویی، شنی، اقیانوسی، بنفش)، سازگار با موبایل. داشبورد با نمودار ترافیک، مدیریت کاربر با QR و لینک‌ها، نودها با وضعیت زنده، نماینده‌ها با سهمیه و دفتر سهمیه، ویرایشگر نقش و دسترسی، ورود دومرحله‌ای و توکن API. داخل همان فایل اجرایی است و به هیچ CDN خارجی وصل نمی‌شود.
- **موتور اوت‌باند:** هر لینک یا کانفیگی را می‌گیرد و به کانفیگ Xray و sing-box تبدیل می‌کند (جزئیات پایین‌تر).
- **API کامل** با کوکی و CSRF برای مرورگر و توکن برای ربات. ([مستندات](docs/API.md))

## نصب روی سرور

روی Debian یا Ubuntu، به‌عنوان root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/install.sh)
```

می‌پرسد پنل یا نود، و برای پنل دامنه (گواهی رایگان Let's Encrypt) یا IP (گواهی خودامضا). PostgreSQL، سرویس systemd و حساب اول را خودش می‌سازد. جزئیات، نصب نود، به‌روزرسانی و **مکانیزم اتصال نودها** در [docs/INSTALL.md](docs/INSTALL.md).

> فایل‌های آماده با زدن tag (مثل `v0.2.0`) ساخته می‌شوند. تا اولین release، با `--binary` نصب کن (توضیحش در INSTALL.md).

## راه‌اندازی دستی (توسعه)

به PostgreSQL 16 یا بالاتر نیاز دارد.

```bash
make build
./bin/asanspart panel init -config ./panel.json -database-url 'postgres://USER:PASS@127.0.0.1:5432/asanspart?sslmode=disable'
./bin/asanspart admin create-owner -config ./panel.json -username admin   # رمز را چاپ می‌کند
./bin/asanspart panel run -config ./panel.json
```

`panel init` آدرس پنل، با مسیر مخفی، را چاپ می‌کند. همان آدرس را در مرورگر باز کن و با حساب مالک وارد شو. هر آدرس دیگری جواب 404 می‌دهد.

### نود

روی هر سرور سرویس‌دهنده (می‌تواند همان سرور پنل باشد):

```bash
./bin/asanspart node init                         # کلید نود را چاپ می‌کند: asnode1....
./bin/asanspart node run -panel-ip PANEL_IP       # پورت API نود: 62050
```

بعد در پنل یک پروفایل (کانفیگ Xray با اینباندها) و یک نود با همان کلید بساز (`POST /api/profiles` و `POST /api/nodes`). پنل ظرف ۱۰ ثانیه وصل می‌شود و کاربرها را می‌فرستد. لینک سابسکریپشن هر کاربر `http://PANEL:PORT/sub/<subToken>` است. ([جزئیات](docs/API.md))

## موتور اوت‌باند

هر لینک یا کانفیگی را می‌گیرد، نوعش را تشخیص می‌دهد، همه‌ی جزئیات را درمی‌آورد و خطاها و هشدارها را می‌گوید. بعد هسته‌ی مناسب (Xray یا sing-box) را انتخاب می‌کند و کانفیگ هر دو هسته و لینک را می‌سازد.

| ورودی | نمونه |
|---|---|
| VLESS، VMess، Trojan | `vless://`، `vmess://` (هر دو شکل)، `trojan://` |
| Shadowsocks | `ss://` (SIP002، 2022، شکل قدیمی، با پلاگین) |
| Hysteria2 و Hysteria | `hysteria2://`، `hy2://`، `hysteria://` (با پرش پورت) |
| TUIC، AnyTLS، Naive، SSH | `tuic://`، `anytls://`، `naive+https://`، `ssh://` |
| WireGuard و AmneziaWG | `wireguard://`، `wg://`، فایل `.conf` |
| SOCKS و HTTP | `socks5://`، `socks4://`، `socks://`، `http://`، `https://` |
| چند لینک | هر خط یک لینک، یا سابسکریپشن base64 |
| JSON خام | یک اوت‌باند یا کانفیگ کامل Xray یا sing-box |

```bash
./bin/asanspart outbound parse 'vless://...'
./bin/asanspart outbound parse -o xray 'hysteria2://...'
cat links.txt | ./bin/asanspart outbound parse
```

## توسعه

به Go 1.26 یا بالاتر نیاز دارد.

```bash
make check   # vet، بررسی قالب‌بندی و تست‌ها
make build   # فایل اجرایی در bin/asanspart (رابط کاربری داخلش است)
make web     # build دوباره‌ی رابط کاربری بعد از تغییر web/src (به Node.js 22 نیاز دارد)

# توسعه‌ی رابط کاربری با پنلی که جدا اجرا می‌شود:
cd web && ASP_PANEL=http://127.0.0.1:2053/BASEPATH npm run dev

# تست‌های دیتابیس: یک PostgreSQL که نقشش بتواند دیتابیس بسازد
ASANSPART_TEST_DATABASE_URL='postgres://USER:PASS@127.0.0.1:5432/postgres?sslmode=disable' make check

# بررسی کانفیگ‌های اوت‌باند با هسته‌های واقعی (اختیاری)
XRAY_BIN=/path/to/xray SINGBOX_BIN=/path/to/sing-box go test ./internal/outbound -run RealCores
```
