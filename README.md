# Asanspart

پنل مدیریت کانفیگ و نود برای Xray، sing-box و VPNهای کلاسیک؛ ترکیبی از بهترین‌های Ovira و Remnawave، به‌علاوه‌ی ساخت تانل، اوت‌باند با همه‌ی پروتکل‌ها، Psiphon و نماینده‌ی چندسطحی.

A config and node management panel for Xray, sing-box and classic VPN protocols, with resellers, tunnels, any-protocol outbounds and migration from Remnawave.

> **وضعیت:** در حال ساخت، فاز ۰ (پایه). هنوز برای استفاده‌ی واقعی آماده نیست.

- [نقشه‌ی راه و تصمیم‌ها](docs/ROADMAP.md)
- [معماری](docs/ARCHITECTURE.md)

## آنچه الان کار می‌کند

**موتور تشخیص اوت‌باند** (`internal/outbound`): هر لینک یا کانفیگی را می‌گیرد، نوعش را تشخیص می‌دهد، همه‌ی جزئیات را درمی‌آورد، خطاها و هشدارها را می‌گوید، هسته‌ی مناسب (Xray یا sing-box) را انتخاب می‌کند و کانفیگ هر دو هسته و لینک را می‌سازد.

ورودی‌های پشتیبانی‌شده:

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

امتحانش کنید:

```bash
go run ./cmd/asanspart outbound parse 'vless://...'
go run ./cmd/asanspart outbound parse -o xray 'hysteria2://...'
cat links.txt | go run ./cmd/asanspart outbound parse
```

## توسعه

به Go 1.24 یا بالاتر نیاز دارد.

```bash
make check   # vet، بررسی قالب‌بندی و تست‌ها
make build   # فایل اجرایی در bin/asanspart

# بررسی کانفیگ‌های تولیدشده با هسته‌های واقعی (اختیاری)
XRAY_BIN=/path/to/xray SINGBOX_BIN=/path/to/sing-box go test ./internal/outbound -run RealCores
```
