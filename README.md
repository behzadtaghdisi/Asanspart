# Asanspart

پنل مدیریت کانفیگ و نود برای Xray، sing-box و VPNهای کلاسیک؛ ترکیبی از بهترین‌های Ovira و Remnawave، به‌علاوه‌ی ساخت تانل، اوت‌باند با همه‌ی پروتکل‌ها، Psiphon و نماینده‌ی چندسطحی.

A config and node management panel for Xray, sing-box and classic VPN protocols, with resellers, tunnels, any-protocol outbounds and migration from Remnawave.

> **وضعیت:** در حال ساخت (فاز ۱). هسته‌ی پنل و API کار می‌کنند، ولی هنوز نود، اینباند و رابط کاربری ندارد و برای استفاده‌ی واقعی آماده نیست.

- [نقشه‌ی راه و تصمیم‌ها](docs/ROADMAP.md)
- [معماری](docs/ARCHITECTURE.md)
- [API](docs/API.md)

## آنچه الان کار می‌کند

- **حساب‌ها و نماینده‌ها:** مالک، ادمین، نماینده و زیرنماینده با نقش‌های سفارشی و ده‌ها محدودیت. سهمیه‌ی حجم با دو حالت «کسر هنگام ساخت» و «کسر بر اساس مصرف»، و دفتر کامل تغییرات سهمیه.
- **ورود امن:** رمز Argon2id، ورود دومرحله‌ای (TOTP) با کدهای بازیابی، قفل موقت بعد از تلاش ناموفق، لیست نشست‌ها، توکن API با دسترسی محدود و IP مجاز.
- **کاربرها، گروه‌ها و پلن‌ها:** حجم، مدت، شروع از اولین اتصال، دستگاه، IP، سرعت، ریست دوره‌ای (حتی ماهانه و سالانه‌ی شمسی)، پلن بعدی، ساخت گروهی، تمدید، ریست، لینک جدید، جست‌وجو و فیلتر.
- **لاگ فعالیت** برای همه‌ی تغییرات.
- **موتور اوت‌باند:** هر لینک یا کانفیگی را می‌گیرد و به کانفیگ Xray و sing-box تبدیل می‌کند (جزئیات پایین‌تر).
- **API کامل** با کوکی و CSRF برای مرورگر و توکن برای ربات. ([مستندات](docs/API.md))

## راه‌اندازی آزمایشی

به PostgreSQL 16 یا بالاتر نیاز دارد.

```bash
make build
./bin/asanspart panel init -config ./panel.json -database-url 'postgres://USER:PASS@127.0.0.1:5432/asanspart?sslmode=disable'
./bin/asanspart admin create-owner -config ./panel.json -username admin   # رمز را چاپ می‌کند
./bin/asanspart panel run -config ./panel.json
```

`panel init` آدرس پنل، با مسیر مخفی، را چاپ می‌کند. هر آدرس دیگری جواب 404 می‌دهد.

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
make build   # فایل اجرایی در bin/asanspart

# تست‌های دیتابیس: یک PostgreSQL که نقشش بتواند دیتابیس بسازد
ASANSPART_TEST_DATABASE_URL='postgres://USER:PASS@127.0.0.1:5432/postgres?sslmode=disable' make check

# بررسی کانفیگ‌های اوت‌باند با هسته‌های واقعی (اختیاری)
XRAY_BIN=/path/to/xray SINGBOX_BIN=/path/to/sing-box go test ./internal/outbound -run RealCores
```
