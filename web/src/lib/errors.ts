import { notifications } from '@mantine/notifications';
import { ApiError } from './api';
import type { I18n } from './i18n';

// Persian text for the API's stable error codes. Anything else shows the
// server's English message.
const FA: Record<string, string> = {
  network: 'اتصال به پنل برقرار نشد',
  timeout: 'پنل به‌موقع جواب نداد؛ دوباره امتحان کن',
  busy: 'سرور شلوغ است؛ چند لحظه دیگر دوباره امتحان کن',
  bad_credentials: 'نام کاربری یا رمز اشتباه است',
  locked: 'تلاش ناموفق زیاد بود؛ ۱۵ دقیقه دیگر دوباره امتحان کن',
  bad_code: 'کد اشتباه است',
  mfa_required: 'کد دومرحله‌ای لازم است',
  no_pending_login: 'اول با رمز وارد شو',
  session_expired: 'نشست تمام شده؛ دوباره وارد شو',
  signed_out: 'از حساب خارج شده‌ای',
  csrf: 'صفحه را تازه کن و دوباره امتحان کن',
  forbidden: 'اجازه‌ی این کار را نداری',
  not_found: 'پیدا نشد',
  exists: 'تکراری است',
  wrong_password: 'رمز فعلی اشتباه است',
  weak: 'رمز ضعیف است؛ حداقل ۱۰ نویسه',
  pool_insufficient: 'سهمیه‌ی حجم کافی نیست',
  pool_exhausted: 'سهمیه‌ی حجم تمام شده',
  max_users: 'به سقف تعداد کاربر رسیده‌ای',
  max_active_users: 'به سقف کاربر فعال رسیده‌ای',
  max_users_per_hour: 'سقف ساخت کاربر در این ساعت پر شده',
  max_users_per_day: 'سقف ساخت کاربر امروز پر شده',
  max_alloc_per_day: 'سقف تخصیص حجم امروز پر شده',
  max_sub_accounts: 'به سقف تعداد زیرنماینده رسیده‌ای',
  max_resets: 'به سقف دفعات ریست رسیده',
  account_disabled: 'حساب غیرفعال است',
  account_expired: 'مهلت حساب تمام شده',
  account_exhausted: 'سهمیه‌ی حساب تمام شده',
  above_yours: 'بیشتر از محدودیت خودت است',
  role_above_yours: 'این نقش از نقش خودت بالاتر است',
  after_parent: 'بعد از تاریخ انقضای حساب بالادستی است',
  invalid_config: 'کانفیگ نامعتبر است',
  not_in_profile: 'این اینباند در پروفایل نود نیست',
  no_user_inbounds: 'کانفیگ هیچ اینباند قابل‌مدیریتی ندارد',
  unlimited: 'نامحدود مجاز نیست',
  not_allowed: 'مجاز نیست',
  required: 'لازم است',
  invalid: 'نامعتبر است',
  bad_json: 'ورودی نامعتبر است',
  token_limit: 'به سقف تعداد توکن رسیده‌ای',
  internal: 'خطای داخلی پنل',
};

export function errorText(err: unknown, i: I18n): string {
  if (err instanceof ApiError) {
    if (i.lang === 'fa') {
      const base = FA[err.code] ?? (err.code.startsWith('max_') ? 'به سقف مجاز رسیده‌ای' : undefined);
      if (base) return err.field && err.code !== 'exists' ? `${base} (${err.field})` : base;
    }
    return err.message;
  }
  return err instanceof Error ? err.message : String(err);
}

export function notifyError(err: unknown, i: I18n) {
  notifications.show({ color: 'red', title: i.t('انجام نشد', 'Failed'), message: errorText(err, i) });
}

export function notifyOk(message: string) {
  notifications.show({ color: 'teal', message, autoClose: 2500 });
}

/** fieldError returns the message for one form field from an API error. */
export function fieldError(err: unknown, field: string, i: I18n): string | undefined {
  if (!(err instanceof ApiError)) return undefined;
  if (err.field === field) return errorText(err, i);
  const f = err.fields?.find((x) => x.field === field);
  if (f) return i.lang === 'fa' ? FA[f.code] ?? f.message : f.message;
  return undefined;
}
