# API پنل

همه‌ی آدرس‌ها زیر مسیر مخفی پنل هستند: `https://PANEL:PORT/<basePath>/api/...`. هر آدرس دیگری جواب 404 خالی می‌دهد.

## ورود

دو راه وجود دارد:

- **مرورگر:** `POST /api/auth/login` دو کوکی می‌گذارد: `asp_session` و `asp_csrf`. هر درخواستی که چیزی را تغییر می‌دهد (POST، PUT، PATCH، DELETE) باید مقدار کوکی `asp_csrf` را در هدر `X-CSRF-Token` هم بفرستد.
- **ربات و اسکریپت:** توکن API از `POST /api/account/tokens` می‌گیری و در هدر `Authorization: Bearer asp_...` می‌فرستی. اگر ربات فقط یک هدر ساده می‌پذیرد، `X-API-Key: asp_...` هم کار می‌کند. با توکن، CSRF لازم نیست.

```bash
BASE=https://panel.example.com:2053/k3j9x/api
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/users?status=active&sort=expire"
```

## واحدها و قالب‌ها

- حجم به **بایت** است: `trafficLimitBytes`، `poolBytes`. صفر یعنی نامحدود.
- زمان‌ها به قالب RFC 3339 هستند، مثل `2026-12-31T20:30:00Z`.
- در `PATCH` فقط فیلدهایی که فرستاده شوند عوض می‌شوند. برای پاک کردن یک فیلد اختیاری، مثل `expireAt`، مقدارش را `null` بفرست.
- فیلد ناشناخته خطای `bad_json` می‌دهد.

## خطاها

```json
{"code": "pool_insufficient", "error": "the traffic pool has 2 GiB left, 4 GiB is needed",
 "params": {"needBytes": 4294967296, "leftBytes": 2147483648}}
```

| وضعیت | معنی |
|---|---|
| 400 | ورودی نامعتبر. `field` فیلد مشکل‌دار است و `fields` همه‌ی خطاها، هر کدام با `code` ثابت. |
| 401 | وارد نشده‌ای، نشست تمام شده، یا کد دومرحله‌ای لازم است (`mfa_required`). |
| 403 | این حساب یا توکن اجازه‌ی این کار را ندارد، یا هدر CSRF نیامده (`csrf`). |
| 404 | پیدا نشد، یا بیرون از دسترسی این حساب است. |
| 409 | تکراری (`exists`)، یا رد شدن توسط یک محدودیت: `pool_insufficient`، `max_users`، `max_users_per_hour`، `max_sub_accounts`، `account_exhausted`، `account_expired`، `account_disabled` و ... |
| 429 | تلاش ناموفق زیاد؛ ۱۵ دقیقه صبر کن (`locked`). |

## آدرس‌ها

### ورود و حساب خود

`GET /api/auth/me` علاوه بر حساب، دسترسی‌ها و محدودیت‌های مؤثر، `subPath` (برای ساختن لینک سابسکریپشن) و `version` را هم برمی‌گرداند.
| درخواست | کار |
|---|---|
| `POST /api/auth/login` | `{username, password}` ← `{mfaRequired}` |
| `POST /api/auth/2fa` | `{code}`: کد شش‌رقمی یا کد بازیابی |
| `POST /api/auth/logout` | خروج |
| `GET /api/auth/me` | حساب خود، محدودیت‌های مؤثر، دسترسی‌ها، سهمیه |
| `POST /api/account/password` | `{currentPassword, newPassword}`؛ بقیه‌ی مرورگرها خارج می‌شوند |
| `POST /api/account/2fa/setup` | کلید و آدرس `otpauth://` برای اپ |
| `POST /api/account/2fa/enable` | `{code}` ← ده کد بازیابی (فقط یک بار نشان داده می‌شوند) |
| `POST /api/account/2fa/disable` | `{password}` |
| `POST /api/account/2fa/recovery-codes` | `{password}` ← کدهای جدید |
| `GET /api/account/sessions` | مرورگرهای واردشده |
| `DELETE /api/account/sessions/{id}` · `POST /api/account/sessions/revoke-others` | خروج یکی یا بقیه |
| `GET /api/account/tokens` · `POST /api/account/tokens` · `DELETE /api/account/tokens/{id}` | توکن‌های API: `{name, scopes, allowedIps, expiresAt}` |

### حساب‌ها، نقش‌ها و نماینده‌ها
| درخواست | کار |
|---|---|
| `GET /api/roles` | نقش‌ها و فهرست همه‌ی دسترسی‌ها |
| `POST /api/roles` · `PUT /api/roles/{id}` · `DELETE /api/roles/{id}` | فقط مالک: `{name, permissions, limits}` |
| `GET /api/admins` | حساب‌هایی که می‌بینی |
| `POST /api/admins` | `{username, password, roleId, poolBytes, expireAt, limits, note}` |
| `GET /api/admins/{id}` · `PATCH /api/admins/{id}` | دیدن و تغییر: `{username, enabled, roleId, expireAt, limits, note}` |
| `DELETE /api/admins/{id}` | `{moveUsersTo}` یا `{deleteUsers: true}` |
| `GET /api/admins/{id}/overview` | محدودیت‌های مؤثر، کاربرهای فعال، زیرحساب‌ها |
| `GET /api/admins/{id}/ledger` | تاریخچه‌ی سهمیه |
| `POST /api/admins/{id}/topup` | `{addBytes, addDays, resetUsed}`؛ از سهمیه‌ی حساب بالاتر کم می‌شود |
| `POST /api/admins/{id}/password` · `POST /api/admins/{id}/reset-2fa` | رمز جدید و خاموش کردن 2FA |

**دسترسی‌ها** (`permissions`): نقشه‌ای از نام دسترسی به دامنه. دامنه یکی از `none`، `own` (مال خودش)، `subtree` (خودش و زیرمجموعه) و `all` است. مثال: `{"users.view": "subtree", "users.create": "own"}`.

**محدودیت‌ها** (`limits`): همه اختیاری‌اند. مقدار نقش، پیش‌فرض است و مقدار حساب جایش را می‌گیرد. هیچ‌چیز نمی‌تواند از حساب بالاتر بیشتر باشد.

| گروه | فیلدها |
|---|---|
| سهمیه | `poolMode` (`allocation` یا `usage`)، `onExhaustion` (`block_new` یا `suspend_users`)، `refunds`، `trafficMultiplier` |
| تعداد | `maxUsers`، `maxActiveUsers`، `maxOnlineUsers`، `maxUsersPerHour`، `maxUsersPerDay`، `maxAllocPerDayBytes`، `maxSubAccounts` (همه‌ی سطح‌های زیر حساب)، `maxSubLevels` (عمق زیرنمایندگی؛ هر سطح پایین‌تر یکی کمتر) |
| هر کاربر | `minTrafficBytes`، `maxTrafficBytes`، `minDays`، `maxDays`، `maxDevices`، `maxIps`، `maxSpeedMbps`، `maxResetsPerUser`، `allowUnlimitedTraffic`، `allowUnlimitedDays`، `allowOnHold` |
| دسترسی | `groups` (فهرست شناسه)، `requireGroup`، `plans`، `plansOnly`، `usernamePrefix`، `usernamePattern` |

### گروه‌ها و پلن‌ها
| درخواست | کار |
|---|---|
| `GET/POST /api/groups` · `PUT/DELETE /api/groups/{id}` | `{name, note, allInbounds, inboundIds, enabled}`؛ کاربرهای گروه به اینباندهای `inboundIds` دسترسی دارند، یا با `allInbounds` به همه |
| `GET/POST /api/plans` · `PUT/DELETE /api/plans/{id}` | `{name, trafficLimitBytes, durationDays, startOnFirstUse, deviceLimit, ipLimit, speedDownMbps, speedUpMbps, resetStrategy, resetIntervalDays, groupIds, sortOrder, available}` |

### پروفایل‌ها، اینباندها، نودها و Hostها
| درخواست | کار |
|---|---|
| `GET/POST /api/profiles` · `GET/PUT/DELETE /api/profiles/{id}` | `{name, config}`. `config` یک کانفیگ کامل Xray است. اینباندهای VLESS، VMess، Trojan، Shadowsocks و Hysteria کاربرهای پنل را می‌گیرند؛ `clients` داخلشان نادیده گرفته می‌شود. هر اینباند `tag` یکتا می‌خواهد. بخش `api` و آمار را خود نود اضافه می‌کند. |
| `GET /api/inbounds` | همه‌ی اینباندهای مدیریت‌شده با `id`، `profileId`، `tag`، `protocol`، `port`، `network`، `security` |
| `GET/POST /api/nodes` · `GET/PUT/DELETE /api/nodes/{id}` | `{name, address, key, apiPort, profileId, inboundIds, country, trafficMultiplier, enabled, note, sortOrder}`. بدون `key`، پنل هویت نود را می‌سازد و دستور نصب را از `/setup` می‌دهی. `key` همان کلیدی است که `asanspart node init` چاپ می‌کند (`asnode1.…`). در `PUT` اگر `key` خالی باشد، کلید قبلی می‌ماند. `inboundIds` خالی یعنی همه‌ی اینباندهای پروفایل. پاسخ وضعیت اتصال را دارد: `connected`، `lastSeenAt`، `lastError`، `xrayVersion`، `trafficUpBytes`، `trafficDownBytes`، `onlineUsers`. راز نود هیچ‌وقت برگردانده نمی‌شود. |
| `POST /api/hosts/order` | `{ids: [5, 2, 9]}`: ترتیب نمایش هاست‌ها در پنل و در اشتراک کاربرها |
| `GET/POST /api/hosts` · `PUT/DELETE /api/hosts/{id}` | `{inboundId, remark, address, port, sni, hostHeader, path, alpn, fingerprint, allowInsecure, security, enabled, sortOrder}`. `security`: خالی = مثل اینباند، `tls` = لینک با TLS (مثلاً اینباند ساده پشت CDN)، `none` = بدون TLS (REALITY هیچ‌وقت برداشته نمی‌شود). هر Host یک خط در سابسکریپشن است، مثلاً با دامنه یا CDN. اگر اینباندی Host نداشته باشد، برای هر نود یک خط با آدرس نود و پورت اینباند ساخته می‌شود. |

| `GET /api/assets` · `PUT /api/assets/{name}` · `DELETE /api/assets/{name}` | فایل‌هایی که به همه‌ی نودها فرستاده می‌شوند (مثل `geoip.dat`). `PUT` بدنه را خام می‌گیرد (حداکثر ۱۲۸ مگابایت). |
| `POST /api/assets/fetch` | `{name, url}`: پنل فایل را خودش از آدرس دانلود می‌کند |
| `GET /api/nodes/{id}/setup` | دستور نصب نودی که پنل ساخته: `{setupKey, command, panelIps}` |
| `POST /api/nodes/{id}/actions/{action}` | `sync`، `restart-xray`، `restart-service`، `update` (برنامه‌ی خود پنل به نود فرستاده و نصب می‌شود)، `openvpn-install`، `openvpn-uninstall`، `singbox-install`، `singbox-update`، `singbox-uninstall` (وضعیت در `cores` نود) |
| `POST /api/nodes/{id}/singbox/upload` | بدنه‌ی خام = فایل `sing-box-…-linux-*.tar.gz` یا خود برنامه؛ برای نودی که به GitHub دسترسی ندارد |
| `GET /api/cores/versions` | `{panel, xray, latest, singbox}`: نسخه‌ی پنل و Xray آن، آخرین نسخه‌ی منتشرشده و آخرین sing-box (`?check=1` دوباره از GitHub می‌پرسد) |
| `POST /api/tools/vless-encryption` | `{x25519: {decryption, encryption}, mlkem768: {…}}` از ابزار خود Xray |
| `POST /api/tools/mldsa65` · `POST /api/tools/ech` | کلید ML-DSA-65 برای REALITY و کلید ECH برای TLS |
| `GET /api/template-variables` | فهرست متغیرهای قالب |
| `POST /api/tools/reality-keys` | یک جفت کلید جدید REALITY: `{privateKey, publicKey}` |
| `POST /api/tools/reality-public-key` | `{privateKey}` ← `{publicKey}` |
| `GET/PUT /api/settings/limits` | `{exact}`: شمارش دقیق ترافیک (خاموش کردن splice برای کاربرانِ دارای حجم) |
| `POST /api/outbounds/test` | `{outbound}` یا `{psiphon: "DE"}` یا `{psiphonAny: true}`، با `nodeId` یا `fromPanel` اختیاری ← `{result: {ok, pingMs, connectMs, exitIp, country, error}, via}` |
| `POST /api/outbounds/warp` | `{tag, license, endpoint, nodeId}` ← `{outbound, plus, via}`؛ ثبت دستگاه WARP |
| `GET /api/outbounds/psiphon` · `POST /api/outbounds/psiphon` | کشورها؛ `{countries: ["US","DE"]}` ← `{outbounds}` |
| `GET /api/certificates` · `POST /api/certificates` | فهرست؛ `{method: http\|dns-cloudflare\|dns-arvan\|upload\|self-signed, domains, nodeId, email, token, certPem, keyPem, name}` |
| `PATCH /api/certificates/{id}` · `POST /api/certificates/{id}/renew` · `DELETE /api/certificates/{id}` | نام و تمدید خودکار؛ صدور دوباره؛ حذف (اگر استفاده نشده) |
| `GET/PUT /api/settings/listeners` | `{subListen: ":2096", subBaseUrl}` (فقط مالک)؛ با ری‌استارت اعمال می‌شود |
| `GET/PUT /api/settings/tls` | `{panelCertId, subCertId}`؛ پاسخ PUT در `restartNeeded` می‌گوید ری‌استارت لازم است یا نه |
| `POST /api/system/restart` | فقط مالک: پنل خارج می‌شود و systemd دوباره اجرایش می‌کند |
| `GET/PUT /api/settings/subscription` | `{title, updateHours, announce, announceAsConfig, supportUrl, webPageUrl, page, pageNote, pageLang, remarkPrefix, messages}`؛ `messages`: `{disabled, expired, limited, paused, deviceLimit, noDeviceId}` متن‌هایی که کاربر به‌جای کانفیگ‌ها می‌بیند (خالی = پیش‌فرض؛ متغیرهای قالب کار می‌کنند) |

پنل هر ۱۰ ثانیه با هر نود همگام می‌شود: ترافیک را می‌گیرد، محدودیت‌ها را می‌فرستد و کاربرهای مجاز را اعمال می‌کند. حجم، انقضا، سرعت و IP را خود نود لحظه‌ای اعمال می‌کند.

### کاربرها
| درخواست | کار |
|---|---|
| `GET /api/users` | پارامترها: `status`، `ownerId`، `groupId`، `planId`، `search`، `sort` (`newest`، `username`، `traffic`، `expire`، `online`)، `limit`، `offset` |
| `POST /api/users` | `{username, planId, trafficLimitBytes, days, onHold, deviceLimit, ipLimit, speedDownMbps, speedUpMbps, resetStrategy, resetIntervalDays, groupIds, nextPlanId, nextPlan, note, tags, telegramId, email, ownerId}`. `groupIds` شناسه‌های `GET /api/groups` است (نماینده فقط گروه‌های مجاز خودش را می‌بیند و می‌تواند بدهد)؛ خالی = گروه پیش‌فرض. با `planId` گروه‌ها و محدودیت‌ها از پلن می‌آیند. `nextPlan` پلن بعدی دلخواه است: `{trafficLimitBytes, durationDays}`؛ با `nextPlanId` با هم نمی‌آید. |
| `POST /api/users/batch` | همان، به‌علاوه‌ی `{prefix, first, count}`؛ همه یا هیچ |
| `GET /api/users/{id}` · `PATCH /api/users/{id}` · `DELETE /api/users/{id}` | دیدن، تغییر، حذف (برگشت حجم با `refunds`) |
| `POST /api/users/{id}/extend` | `{days, trafficBytes, resetUsed}` |
| `POST /api/users/{id}/reset` | صفر کردن حجم مصرفی |
| `POST /api/users/{id}/revoke` | لینک سابسکریپشن و رمزهای جدید |

هر کاربر در پاسخ‌ها لینک کامل اشتراکش را در `subscriptionUrl` دارد.

**تمدید از ربات فروش.** دو راه هست:

1. **فوری:** `POST /api/users/{id}/extend` با `{"days": 30, "resetUsed": true}` (یا `trafficBytes` برای حجم اضافه). روز به تاریخ انقضای فعلی اضافه می‌شود، یا اگر گذشته از امروز.
2. **رزروی (پیشنهادی وقتی کاربر هنوز حجم یا روز دارد):** `PATCH /api/users/{id}` با `{"nextPlanId": 2}` یا `{"nextPlan": {"trafficLimitBytes": 53687091200, "durationDays": 30}}`. لحظه‌ای که پلن فعلی تمام شود، پلن بعدی خودکار شروع می‌شود؛ مصرف صفر و پلن بعدی پاک می‌شود. برای لغو: `{"nextPlanId": null, "nextPlan": null}`.

همین راهنما با مثال‌های آماده (با آدرس پنل خودت) در پنل، صفحه‌ی «مستندات API»، هست و نماینده‌ها هم آن را می‌بینند.
| `POST /api/users/bulk-action` | `{ids}` یا `{filter: {search, status, …}}` با `action`: `add_days` (`days`، منفی برای کم کردن)، `add_traffic` (`trafficBytes`)، `add_group`/`remove_group` (`groupId`)، `ip_limit`/`device_limit` (`value`)، `speed` (`value` دانلود، `upValue` آپلود به Mbps)، `enable`، `disable`، `reset`، `revoke`، `delete` ← `{done, skipped, failed}` |
| `GET /api/users/{id}/usage?days=14` | مصرف روزانه (`daily`) و به تفکیک نود (`nodes`) |
| `GET /api/users/{id}/devices` · `DELETE /api/users/{id}/devices/{deviceId یا all}` | دستگاه‌های ثبت‌شده برای حد دستگاه؛ آزاد کردن |
| `GET /api/users/{id}/connections` | اتصال‌های الان: `[{nodeId, nodeName, ips}]`. کاربر `ipLimitHits` و `ipLimitHitAt` هم دارد |

**روش‌های ریست** (`resetStrategy`): `never`، `day`، `week`، `month`، `month_rolling`، `year`، `every_n_days` (با `resetIntervalDays`)، `jalali_month` و `jalali_year`. پاسخ کاربر زمان ریست بعدی را در `nextResetAt` دارد.

### بقیه
| درخواست | کار |
|---|---|
| `GET /api/audit` | لاگ فعالیت: `adminId`، `action`، `before`، `limit` |
| `POST /api/tools/parse-outbound` | `{input}`: لینک، چند لینک، سابسکریپشن یا JSON ← جزئیات، هشدارها، هسته و کانفیگ هر اوت‌باند |
| `GET /api/dashboard` | خلاصه برای داشبورد (با مشخصات سرور پنل در `server` برای حساب‌هایی که نودها را می‌بینند): تعداد کاربرها به تفکیک وضعیت، آنلاین‌ها (۹۰ ثانیه‌ی اخیر)، کاربرهای نزدیک انقضا و کم‌حجم، ترافیک ۱۴ روز اخیر به تفکیک روز (در منطقه‌ی زمانی پنل) و وضعیت نودها. فقط کاربرهایی که حساب می‌بیند شمرده می‌شوند. |
| `GET /api/health` | وضعیت و نسخه |

### نگه‌داری، بکاپ و انتقال (فقط مالک)

از نسخه‌ی 1.0 این کارها **با توکن API ممکن نیست** (جواب 403)، حتی با توکن مالک: بکاپ کلید رمزنگاری پنل را دارد و به‌روزرسانی برنامه‌ی سرور را عوض می‌کند، پس لو رفتن توکن یک ربات نباید به آن‌ها برسد. از داخل پنل انجامشان بده، یا روی سرور با `asanspart panel backup` و `asanspart panel restore` (برای بکاپ خودکار با cron). `POST /api/system/restart` هم همین‌طور است. توکن‌ها نمی‌توانند حساب مالک بسازند یا تغییر دهند.

| درخواست | کار |
|---|---|
| `GET /api/system/backup` | فایل بکاپ کامل (`.json.gz`): همه‌ی جدول‌ها به‌علاوه‌ی کلید رمزنگاری پنل |
| `POST /api/system/restore?confirm=replace-everything` | بدنه‌ی خام = فایل بکاپ. همه‌چیز جایگزین می‌شود، کلید بکاپ در `panel.json` نوشته می‌شود و پنل ری‌استارت می‌شود |
| `GET /api/migrate/remnawave/script` | اسکریپت `remnawave-export.sh` برای اجرا روی سرور Remnawave |
| `POST /api/migrate/remnawave?existing=skip\|update&setPath=1&dryRun=1&ownerId=&groupId=` | بدنه = فایل `remnawave-export.json` ← `{created, updated, skipped, groups, devices, subPath, problems}` |
| `GET /api/migrate/remnawave/out` | فایل SQL برای برگرداندن همه‌ی کاربرها به Remnawave |
| `POST /api/system/update/upload?target=both` | بدنه‌ی خام = فایل برنامه (`asanspart-linux-amd64`)؛ برای سرور پنلی که به GitHub دسترسی ندارد |
| `GET /api/system/update` · `POST /api/system/update` | نسخه‌ی فعلی و آخرین نسخه؛ `{target: "panel"\|"both", version}` به‌روزرسانی را درخواست می‌کند (با سرویس `asanspart-update.path` که نصب‌کننده می‌سازد) |
| `POST /api/nodes/{id}/actions/update` | به‌روزرسانی نود |

مسیر لینک اشتراک از پنل هم قابل تغییر است: در `PUT /api/settings/subscription`، `linkPath` (مسیر لینک‌های جدید، مثلاً `/` یا `/api/sub`) و `extraPaths` (مسیرهای دیگری که هم کار کنند).

## سابسکریپشن

فایل‌های WireGuard و OpenVPN کاربر با `?file=N` روی همان لینک اشتراک دانلود می‌شوند. `GET /api/users?tag=…` بر اساس برچسب فیلتر می‌کند و `search` لینک اشتراک یا کانفیگ را هم می‌پذیرد؛ `GET /api/users/tags` برچسب‌های موجود است؛ `PUT /api/account/branding` با `{name, logo}` برند حساب را عوض می‌کند.

لینک سابسکریپشن هر کاربر **بیرون از مسیر مخفی** است: `https://PANEL:PORT/sub/<subToken>`. مسیرش را `subPath` در کانفیگ پنل تعیین می‌کند. با `"subPath": "/"` لینک‌ها شکل `https://PANEL/<subToken>` می‌گیرند، مثل Remnawave، تا لینک‌های قدیمی بعد از انتقال کار کنند.

- بدنه: لینک‌های کاربر، هر خط یکی، به base64
- `Subscription-Userinfo: upload=…; download=…; total=…; expire=…`
- `Profile-Title` (از `subTitle` در کانفیگ پنل) و `Profile-Update-Interval: 12`
- اگر کاربر غیرفعال، منقضی یا تمام‌حجم باشد، یک لینک بی‌اثر با پیام دلیل برمی‌گردد. اپ کاربر دلیل را می‌بیند، مثل «⛔ حجم تمام شده».
- هدرهای `Announce`، `Support-Url` و `Profile-Web-Page-Url` از تنظیمات اشتراک می‌آیند.
- اگر لینک در مرورگر باز شود (`Accept: text/html`)، به‌جای متن base64 یک صفحه نشان داده می‌شود: مصرف، انقضا، QR، دکمه‌ی افزودن به Happ، Hiddify، v2rayNG، Streisand و Shadowrocket، و همه‌ی کانفیگ‌ها.
- `subPathAliases` در کانفیگ پنل چند مسیر را هم‌زمان فعال می‌کند (مثلاً `"/api/sub"` برای لینک‌های Remnawave).
- توکن ناشناخته جواب 404 می‌دهد. `POST /api/users/{id}/revoke` توکن و رمزها را عوض می‌کند.

## اینباندهای sing-box

```json
{"tag": "hy2", "protocol": "singbox", "port": 8443,
 "settings": {"type": "hysteria2", "tls": {"enabled": true, "_aspCertId": 3, "server_name": "hy.example.com"},
              "obfs": {"type": "salamander", "password": "..."}}}
```

`settings` همان تنظیمات اینباند در sing-box است (`type` یکی از `hysteria2`، `tuic`، `anytls`، `naive`)؛ کاربرها را پنل اضافه می‌کند. `tls._aspCertId` گواهی صفحه‌ی گواهی‌هاست. WireGuard روی sing-box: اینباند WireGuard با `"_asp": {"engine": "singbox"}`. OpenVPN: `"_asp": {"certId": N}` (گواهی سرور) و `"_asp": {"direct": true}` (بدون مسیریابی).
