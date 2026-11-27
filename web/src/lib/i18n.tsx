import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';

export type Lang = 'fa' | 'en';

function load(): Lang {
  try {
    const v = localStorage.getItem('asp-lang');
    if (v === 'fa' || v === 'en') return v;
  } catch {
    /* storage may be blocked */
  }
  return 'fa';
}

const UNITS: Record<Lang, string[]> = {
  fa: ['بایت', 'کیلوبایت', 'مگابایت', 'گیگابایت', 'ترابایت', 'پتابایت'],
  en: ['B', 'KB', 'MB', 'GB', 'TB', 'PB'],
};
const SHORT_UNITS: Record<Lang, string[]> = {
  fa: ['بایت', 'کیلو', 'مگ', 'گیگ', 'ترا', 'پتا'],
  en: ['B', 'KB', 'MB', 'GB', 'TB', 'PB'],
};

export interface I18n {
  lang: Lang;
  dir: 'rtl' | 'ltr';
  setLang: (l: Lang) => void;
  /** t picks the Persian or English text. */
  t: (fa: string, en: string) => string;
  num: (n: number, digits?: number) => string;
  bytes: (n: number, digits?: number, short?: boolean) => string;
  date: (iso?: string | null) => string;
  dateTime: (iso?: string | null) => string;
  /** ago returns "5 minutes ago" style text. */
  ago: (iso?: string | null) => string;
  /** left returns "12 days left" style text for a future time. */
  left: (iso?: string | null) => string;
}

const Ctx = createContext<I18n | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(load);
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  }, [lang]);
  const value = useMemo<I18n>(() => {
    const locale = lang === 'fa' ? 'fa-IR' : 'en-US';
    const numFmt = new Intl.NumberFormat(locale, { maximumFractionDigits: 2 });
    const dateFmt = new Intl.DateTimeFormat(lang === 'fa' ? 'fa-IR-u-ca-persian' : 'en-GB', { year: 'numeric', month: 'short', day: 'numeric' });
    const dtFmt = new Intl.DateTimeFormat(lang === 'fa' ? 'fa-IR-u-ca-persian' : 'en-GB', {
      year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
    });
    const rel = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' });
    const t = (fa: string, en: string) => (lang === 'fa' ? fa : en);
    const num = (n: number, digits?: number) =>
      digits === undefined ? numFmt.format(n) : new Intl.NumberFormat(locale, { maximumFractionDigits: digits, minimumFractionDigits: 0 }).format(n);
    const bytes = (n: number, digits = 2, short = false) => {
      const units = short ? SHORT_UNITS[lang] : UNITS[lang];
      if (!n) return `${num(0)} ${units[0]}`;
      const neg = n < 0;
      let v = Math.abs(n);
      let i = 0;
      while (v >= 1024 && i < units.length - 1) {
        v /= 1024;
        i++;
      }
      return `${neg ? '-' : ''}${num(v, i < 2 ? 0 : digits)} ${units[i]}`;
    };
    const parse = (iso?: string | null) => (iso ? new Date(iso) : null);
    const relative = (d: Date) => {
      const diff = (d.getTime() - Date.now()) / 1000;
      const abs = Math.abs(diff);
      if (abs < 45) return t('همین الان', 'just now');
      if (abs < 3600) return rel.format(Math.round(diff / 60), 'minute');
      if (abs < 86400) return rel.format(Math.round(diff / 3600), 'hour');
      if (abs < 86400 * 30) return rel.format(Math.round(diff / 86400), 'day');
      if (abs < 86400 * 365) return rel.format(Math.round(diff / (86400 * 30)), 'month');
      return rel.format(Math.round(diff / (86400 * 365)), 'year');
    };
    return {
      lang,
      dir: lang === 'fa' ? 'rtl' : 'ltr',
      setLang: (l: Lang) => {
        try {
          localStorage.setItem('asp-lang', l);
        } catch {
          /* ignore */
        }
        setLangState(l);
      },
      t,
      num,
      bytes,
      date: (iso) => {
        const d = parse(iso);
        return d ? dateFmt.format(d) : '—';
      },
      dateTime: (iso) => {
        const d = parse(iso);
        return d ? dtFmt.format(d) : '—';
      },
      ago: (iso) => {
        const d = parse(iso);
        return d ? relative(d) : t('هرگز', 'never');
      },
      left: (iso) => {
        const d = parse(iso);
        if (!d) return t('نامحدود', 'unlimited');
        const ms = d.getTime() - Date.now();
        if (ms <= 0) return t('تمام شده', 'ended');
        const days = ms / 86400000;
        if (days >= 1) return t(`${num(Math.floor(days))} روز مانده`, `${num(Math.floor(days))} days left`);
        const hours = Math.max(1, Math.floor(ms / 3600000));
        return t(`${num(hours)} ساعت مانده`, `${num(hours)} hours left`);
      },
    };
  }, [lang]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useI18n(): I18n {
  const v = useContext(Ctx);
  if (!v) throw new Error('useI18n outside I18nProvider');
  return v;
}

export const GB = 1024 ** 3;
