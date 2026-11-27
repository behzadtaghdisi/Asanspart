import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { get } from './api';
import { useCan } from './auth';
import { notifyError, notifyOk } from './errors';
import { useI18n } from './i18n';
import type { Admin, Group, Inbound, List, Plan, Profile, Role } from './types';

export function useGroups() {
  const can = useCan();
  return useQuery({ queryKey: ['groups'], queryFn: () => get<Group[]>('/groups'), enabled: can('groups.view') });
}
export function usePlans() {
  const can = useCan();
  return useQuery({ queryKey: ['plans'], queryFn: () => get<Plan[]>('/plans'), enabled: can('plans.view') });
}
export function useInbounds() {
  const can = useCan();
  return useQuery({ queryKey: ['inbounds'], queryFn: () => get<Inbound[]>('/inbounds'), enabled: can('inbounds.view') });
}
export function useProfiles() {
  const can = useCan();
  return useQuery({ queryKey: ['profiles'], queryFn: () => get<Profile[]>('/profiles'), enabled: can('inbounds.view') });
}
export function useAdmins() {
  const can = useCan();
  return useQuery({
    queryKey: ['admins'],
    queryFn: async () => {
      const r = await get<Admin[] | List<Admin>>('/admins?limit=500');
      return Array.isArray(r) ? r : r.items;
    },
    enabled: can('admins.view', 'subtree'),
  });
}
export function useRoles() {
  const can = useCan();
  return useQuery({
    queryKey: ['roles'],
    queryFn: async () => {
      const r = await get<Role[] | List<Role>>('/roles');
      return Array.isArray(r) ? r : r.items;
    },
    enabled: can('admins.view', 'subtree'),
  });
}

/** useAction runs a change, shows the result and refreshes related data. */
export function useAction<A, R = unknown>(fn: (args: A) => Promise<R>, opts: { invalidate?: string[]; success?: string; onDone?: (r: R) => void } = {}) {
  const qc = useQueryClient();
  const i = useI18n();
  return useMutation({
    mutationFn: fn,
    onSuccess: (r) => {
      for (const k of opts.invalidate ?? []) qc.invalidateQueries({ queryKey: [k] });
      qc.invalidateQueries({ queryKey: ['me'] });
      qc.invalidateQueries({ queryKey: ['dashboard'] });
      if (opts.success) notifyOk(opts.success);
      opts.onDone?.(r);
    },
    onError: (e) => notifyError(e, i),
  });
}

export const RESET_STRATEGIES = ['never', 'day', 'week', 'month', 'month_rolling', 'year', 'every_n_days', 'jalali_month', 'jalali_year'] as const;

export function useResetLabels() {
  const { t } = useI18n();
  return (s: string) =>
    ({
      never: t('بدون ریست', 'Never'),
      day: t('روزانه', 'Daily'),
      week: t('هفتگی', 'Weekly'),
      month: t('ماهانه (اول ماه میلادی)', 'Monthly (calendar)'),
      month_rolling: t('هر ماه از روز ساخت', 'Monthly (from creation)'),
      year: t('سالانه', 'Yearly'),
      every_n_days: t('هر چند روز', 'Every N days'),
      jalali_month: t('ماهانه‌ی شمسی', 'Jalali monthly'),
      jalali_year: t('سالانه‌ی شمسی', 'Jalali yearly'),
    })[s] ?? s;
}

/** useRoleName translates the built-in role names. */
export function useRoleName() {
  const { t } = useI18n();
  return (name?: string) => (name === 'admin' ? t('ادمین', 'Admin') : name === 'reseller' ? t('نماینده', 'Reseller') : name ?? '');
}
