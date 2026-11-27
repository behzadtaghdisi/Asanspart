# API پنل

همه‌ی آدرس‌ها زیر مسیر مخفی پنل هستند: `https://PANEL:PORT/<basePath>/api/...`. هر آدرس دیگری جواب 404 خالی می‌دهد.

## ورود

دو راه وجود دارد:

- **مرورگر:** `POST /api/auth/login` دو کوکی می‌گذارد: `asp_session` و `asp_csrf`. هر درخواستی که چیزی را تغییر می‌دهد (POST، PUT، PATCH، DELETE) باید مقدار کوکی `asp_csrf` را در هدر `X-CSRF-Token` هم بفرستد.
- **ربات و اسکریپت:** توکن API از `POST /api/account/tokens` می‌گیری و در هدر `Authorization: Bearer asp_...` می‌فرستی. با توکن، CSRF لازم نیست.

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
| تعداد | `maxUsers`، `maxActiveUsers`، `maxOnlineUsers`، `maxUsersPerHour`، `maxUsersPerDay`، `maxAllocPerDayBytes`، `maxSubAccounts` |
| هر کاربر | `minTrafficBytes`، `maxTrafficBytes`، `minDays`، `maxDays`، `maxDevices`، `maxIps`، `maxSpeedMbps`، `maxResetsPerUser`، `allowUnlimitedTraffic`، `allowUnlimitedDays`، `allowOnHold` |
| دسترسی | `groups` (فهرست شناسه)، `requireGroup`، `plans`، `plansOnly`، `usernamePrefix`، `usernamePattern` |

### گروه‌ها و پلن‌ها
| درخواست | کار |
|---|---|
| `GET/POST /api/groups` · `PUT/DELETE /api/groups/{id}` | `{name, note, allInbounds, enabled}` |
| `GET/POST /api/plans` · `PUT/DELETE /api/plans/{id}` | `{name, trafficLimitBytes, durationDays, startOnFirstUse, deviceLimit, ipLimit, speedDownMbps, speedUpMbps, resetStrategy, resetIntervalDays, groupIds, sortOrder, available}` |

### کاربرها
| درخواست | کار |
|---|---|
| `GET /api/users` | پارامترها: `status`، `ownerId`، `groupId`، `planId`، `search`، `sort` (`newest`، `username`، `traffic`، `expire`، `online`)، `limit`، `offset` |
| `POST /api/users` | `{username, planId, trafficLimitBytes, days, onHold, deviceLimit, ipLimit, speedDownMbps, speedUpMbps, resetStrategy, resetIntervalDays, groupIds, nextPlanId, note, tags, telegramId, email, ownerId}` |
| `POST /api/users/batch` | همان، به‌علاوه‌ی `{prefix, first, count}`؛ همه یا هیچ |
| `GET /api/users/{id}` · `PATCH /api/users/{id}` · `DELETE /api/users/{id}` | دیدن، تغییر، حذف (برگشت حجم با `refunds`) |
| `POST /api/users/{id}/extend` | `{days, trafficBytes, resetUsed}` |
| `POST /api/users/{id}/reset` | صفر کردن حجم مصرفی |
| `POST /api/users/{id}/revoke` | لینک سابسکریپشن و رمزهای جدید |

**روش‌های ریست** (`resetStrategy`): `never`، `day`، `week`، `month`، `month_rolling`، `year`، `every_n_days` (با `resetIntervalDays`)، `jalali_month` و `jalali_year`. پاسخ کاربر زمان ریست بعدی را در `nextResetAt` دارد.

### بقیه
| درخواست | کار |
|---|---|
| `GET /api/audit` | لاگ فعالیت: `adminId`، `action`، `before`، `limit` |
| `POST /api/tools/parse-outbound` | `{input}`: لینک، چند لینک، سابسکریپشن یا JSON ← جزئیات، هشدارها، هسته و کانفیگ هر اوت‌باند |
| `GET /api/health` | وضعیت و نسخه |
