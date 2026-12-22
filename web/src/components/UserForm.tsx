import {
  Accordion,
  Button,
  Group,
  MultiSelect,
  NumberInput,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  TagsInput,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { get } from '../lib/api';
import { useCan, useMe } from '../lib/auth';
import { digits } from '../lib/copy';
import { fieldError } from '../lib/errors';
import { GB, useI18n } from '../lib/i18n';
import { RESET_STRATEGIES, useAdmins, useGroups, usePlans, useResetLabels } from '../lib/queries';
import type { User } from '../lib/types';
import { GBInput } from './ui';

export interface UserFormValues {
  username: string;
  planId: string | null;
  trafficLimitBytes: number;
  days: number; // create: duration; edit: days left (0 = unlimited)
  onHold: boolean;
  holdDays: number;
  deviceLimit: number;
  ipLimit: number;
  speedDownMbps: number;
  speedUpMbps: number;
  resetStrategy: string;
  resetIntervalDays: number;
  groupIds: string[];
  /** a plan id, 'custom' for a hand-made next plan, or null */
  nextPlanId: string | null;
  nextTrafficBytes: number;
  nextDays: number;
  note: string;
  tags: string[];
  telegramId: string;
  email: string;
  ownerId: string | null;
  // batch
  prefix: string;
  first: number;
  count: number;
}

export function initialValues(u?: User): UserFormValues {
  const daysLeft = u?.expireAt ? Math.max(0, Math.ceil((new Date(u.expireAt).getTime() - Date.now()) / 86400000)) : 0;
  return {
    username: u?.username ?? '',
    planId: u?.planId ? String(u.planId) : null,
    trafficLimitBytes: u ? u.trafficLimitBytes : 30 * GB,
    days: u ? daysLeft : 30,
    onHold: u ? u.status === 'on_hold' : false,
    holdDays: u?.holdDays ?? 0,
    deviceLimit: u?.deviceLimit ?? 0,
    ipLimit: u?.ipLimit ?? 0,
    speedDownMbps: u?.speedDownMbps ?? 0,
    speedUpMbps: u?.speedUpMbps ?? 0,
    resetStrategy: u?.resetStrategy ?? 'never',
    resetIntervalDays: u?.resetIntervalDays ?? 30,
    groupIds: (u?.groupIds ?? []).map(String),
    nextPlanId: u?.nextPlanId ? String(u.nextPlanId) : u?.nextPlan ? 'custom' : null,
    nextTrafficBytes: u?.nextPlan?.trafficLimitBytes ?? 30 * GB,
    nextDays: u?.nextPlan?.durationDays ?? 30,
    note: u?.note ?? '',
    tags: u?.tags ?? [],
    telegramId: u?.telegramId ? String(u.telegramId) : '',
    email: u?.email ?? '',
    ownerId: null,
    prefix: 'user',
    first: 1,
    count: 10,
  };
}

/** nextPlanFields is the next plan part of a create or update body. */
function nextPlanFields(v: UserFormValues) {
  if (v.nextPlanId === 'custom')
    return { nextPlanId: null, nextPlan: { trafficLimitBytes: v.nextTrafficBytes, durationDays: v.nextDays } };
  return { nextPlanId: v.nextPlanId ? Number(v.nextPlanId) : null, nextPlan: null };
}

/** createBody turns the form into the API's create input. */
export function createBody(v: UserFormValues, batch: boolean) {
  const body: Record<string, unknown> = {
    planId: v.planId ? Number(v.planId) : 0,
    trafficLimitBytes: v.trafficLimitBytes,
    days: v.onHold ? v.holdDays || v.days : v.days,
    onHold: v.onHold,
    deviceLimit: v.deviceLimit,
    ipLimit: v.ipLimit,
    speedDownMbps: v.speedDownMbps,
    speedUpMbps: v.speedUpMbps,
    resetStrategy: v.resetStrategy,
    resetIntervalDays: v.resetStrategy === 'every_n_days' ? v.resetIntervalDays : 0,
    groupIds: v.groupIds.map(Number),
    ...nextPlanFields(v),
    note: v.note,
    tags: v.tags,
    telegramId: v.telegramId ? Number(v.telegramId) : null,
    email: v.email,
    ownerId: v.ownerId ? Number(v.ownerId) : 0,
  };
  if (batch) Object.assign(body, { prefix: v.prefix, first: v.first, count: v.count });
  else body.username = v.username;
  return body;
}

/** patchBody turns the form into the API's update input. */
export function patchBody(v: UserFormValues, u: User) {
  const body: Record<string, unknown> = {
    username: v.username,
    trafficLimitBytes: v.trafficLimitBytes,
    deviceLimit: v.deviceLimit,
    ipLimit: v.ipLimit,
    speedDownMbps: v.speedDownMbps,
    speedUpMbps: v.speedUpMbps,
    resetStrategy: v.resetStrategy,
    resetIntervalDays: v.resetStrategy === 'every_n_days' ? v.resetIntervalDays : 0,
    groupIds: v.groupIds.map(Number),
    ...nextPlanFields(v),
    note: v.note,
    tags: v.tags,
    telegramId: v.telegramId ? Number(v.telegramId) : null,
    email: v.email,
  };
  if (u.status === 'on_hold') {
    body.holdDays = v.holdDays;
  } else {
    const before = initialValues(u).days;
    if (v.days !== before) body.expireAt = v.days > 0 ? new Date(Date.now() + v.days * 86400000).toISOString() : null;
  }
  return body;
}

const useTagList = () => useQuery({ queryKey: ['users', 'tags'], queryFn: () => get<string[]>('/users/tags'), staleTime: 30_000 });

export function UserForm({
  user,
  batch,
  busy,
  error,
  onSubmit,
  onCancel,
}: {
  user?: User;
  batch?: boolean;
  busy: boolean;
  error: unknown;
  onSubmit: (v: UserFormValues) => void;
  onCancel: () => void;
}) {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const me = useMe().data!;
  const groups = useGroups();
  const plans = usePlans();
  const admins = useAdmins();
  const resetLabel = useResetLabels();
  const tagList = useTagList();
  const [v, setV] = useState<UserFormValues>(() => initialValues(user));
  const set = <K extends keyof UserFormValues>(k: K, val: UserFormValues[K]) => setV((p) => ({ ...p, [k]: val }));
  const fe = (f: string) => fieldError(error, f, i);
  const editing = !!user;
  const plan = plans.data?.find((p) => String(p.id) === v.planId);
  const plansOnly = me.effective.plansOnly && !me.account.isOwner;

  const applyPlan = (id: string | null) => {
    const p = plans.data?.find((x) => String(x.id) === id);
    setV((prev) => ({
      ...prev,
      planId: id,
      ...(p
        ? {
            trafficLimitBytes: p.trafficLimitBytes,
            days: p.durationDays,
            onHold: p.startOnFirstUse,
            holdDays: p.durationDays,
            deviceLimit: p.deviceLimit,
            ipLimit: p.ipLimit,
            speedDownMbps: p.speedDownMbps,
            speedUpMbps: p.speedUpMbps,
            resetStrategy: p.resetStrategy,
            resetIntervalDays: p.resetIntervalDays ?? 30,
            groupIds: p.groupIds.map(String),
          }
        : {}),
    }));
  };

  const planOptions = (plans.data ?? []).filter((p) => p.available).map((p) => ({ value: String(p.id), label: p.name }));
  const fromPlan = !!plan && !editing;

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit(v);
      }}
    >
      <Stack gap="md">
        {batch ? (
          <SimpleGrid cols={3}>
            <TextInput
              label={t('پیشوند', 'Prefix')}
              value={v.prefix}
              onChange={(e) => set('prefix', e.currentTarget.value)}
              classNames={{ input: 'ltr' }}
              error={fe('prefix')}
              required
            />
            <NumberInput label={t('شروع شماره', 'First number')} value={v.first} min={0} onChange={(x) => set('first', Number(x) || 0)} />
            <NumberInput label={t('تعداد', 'Count')} value={v.count} min={1} max={500} onChange={(x) => set('count', Number(x) || 1)} error={fe('count')} />
            <Text size="xs" c="dimmed" style={{ gridColumn: '1 / -1' }} className="ltr" ta={i.dir === 'rtl' ? 'right' : 'left'}>
              {v.prefix}
              {v.first} … {v.prefix}
              {v.first + v.count - 1}
            </Text>
          </SimpleGrid>
        ) : (
          <TextInput
            label={t('نام کاربری', 'Username')}
            value={v.username}
            onChange={(e) => set('username', e.currentTarget.value)}
            classNames={{ input: 'ltr' }}
            error={fe('username')}
            required
            data-autofocus
            description={
              me.effective.usernamePrefix
                ? t(`باید با «${me.effective.usernamePrefix}» شروع شود`, `Must start with “${me.effective.usernamePrefix}”`)
                : undefined
            }
          />
        )}

        {!editing && can('plans.view') && (planOptions.length > 0 || plansOnly) && (
          <Select
            label={t('پلن', 'Plan')}
            placeholder={plansOnly ? t('یک پلن انتخاب کن', 'Choose a plan') : t('بدون پلن (دستی)', 'No plan (custom)')}
            data={planOptions}
            value={v.planId}
            onChange={applyPlan}
            clearable={!plansOnly}
            required={plansOnly}
            error={fe('planId')}
          />
        )}

        <SimpleGrid cols={{ base: 1, xs: 2 }}>
          <GBInput
            label={t('حجم', 'Traffic')}
            description={t('صفر یعنی نامحدود', '0 means unlimited')}
            value={v.trafficLimitBytes}
            onChange={(b) => set('trafficLimitBytes', b)}
            disabled={fromPlan}
            error={fe('trafficLimitBytes')}
          />
          {user?.status === 'on_hold' || (!editing && v.onHold) ? (
            <NumberInput
              label={t('مدت از اولین اتصال (روز)', 'Days from first use')}
              description={t('شمارش از اولین اتصال شروع می‌شود', 'Counted from the first connection')}
              value={editing ? v.holdDays : v.holdDays || v.days}
              min={1}
              onChange={(x) => set('holdDays', Number(x) || 0)}
              disabled={fromPlan}
              error={fe('holdDays') ?? fe('days')}
            />
          ) : (
            <NumberInput
              label={editing ? t('روزهای باقی‌مانده', 'Days left') : t('مدت (روز)', 'Duration (days)')}
              description={
                v.days > 0
                  ? t(
                      `تا ${i.date(new Date(Date.now() + v.days * 86400000).toISOString())}`,
                      `until ${i.date(new Date(Date.now() + v.days * 86400000).toISOString())}`,
                    )
                  : t('صفر یعنی بدون انقضا', '0 means no expiry')
              }
              value={v.days}
              min={0}
              onChange={(x) => set('days', Number(x) || 0)}
              disabled={fromPlan}
              error={fe('days') ?? fe('expireAt')}
            />
          )}
        </SimpleGrid>
        {!editing && (
          <Switch
            label={t('شروع مدت از اولین اتصال', 'Start the clock on first connection')}
            checked={v.onHold}
            onChange={(e) => set('onHold', e.currentTarget.checked)}
            disabled={fromPlan}
          />
        )}

        {can('groups.view') && (
          <MultiSelect
            label={t('گروه‌ها', 'Groups')}
            description={t('کاربر به اینباندهای این گروه‌ها دسترسی دارد', 'The user can use the inbounds of these groups')}
            data={(groups.data ?? []).map((g) => ({ value: String(g.id), label: g.name }))}
            value={v.groupIds}
            onChange={(x) => set('groupIds', x)}
            disabled={fromPlan}
            error={fe('groupIds')}
            searchable
          />
        )}

        <TagsInput
          label={`🏷️ ${t('برچسب (اختیاری)', 'Tags (optional)')}`}
          description={t(
            'برای دسته‌بندی؛ از برچسب‌های موجود انتخاب کن یا بنویس و Enter بزن',
            'To group users; pick an existing tag or type one and press Enter',
          )}
          placeholder={t('مثلاً VIP، همکار، تهران', 'e.g. VIP, staff, Tehran')}
          data={tagList.data ?? []}
          value={v.tags}
          onChange={(x) => set('tags', x)}
          clearable
        />
        <Accordion variant="separated" radius="md" multiple>
          <Accordion.Item value="limits">
            <Accordion.Control>{t('محدودیت‌ها و ریست', 'Limits and resets')}</Accordion.Control>
            <Accordion.Panel>
              <Stack gap="sm">
                <SimpleGrid cols={2}>
                  <NumberInput
                    label={t('حد دستگاه (برنامه)', 'Device limit (apps)')}
                    description={t('چند گوشی/برنامه لینک را بگیرند؛ با HWID، ۰ = نامحدود', 'How many phones/apps may take the link; by HWID, 0 = no limit')}
                    min={0}
                    value={v.deviceLimit}
                    onChange={(x) => set('deviceLimit', Number(x) || 0)}
                    disabled={fromPlan}
                    error={fe('deviceLimit')}
                  />
                  <NumberInput
                    label={t('اتصال هم‌زمان (IP)', 'Simultaneous IPs')}
                    description={t(
                      'چند IP هم‌زمان وصل باشند، روی همه‌ی نودها؛ ۰ = نامحدود',
                      'How many IPs may be connected at once, on all nodes; 0 = no limit',
                    )}
                    min={0}
                    value={v.ipLimit}
                    onChange={(x) => set('ipLimit', Number(x) || 0)}
                    disabled={fromPlan}
                    error={fe('ipLimit')}
                  />
                  <NumberInput
                    label={t('سرعت دانلود', 'Download speed')}
                    suffix=" Mbps"
                    min={0}
                    value={v.speedDownMbps}
                    onChange={(x) => set('speedDownMbps', Number(x) || 0)}
                    disabled={fromPlan}
                    error={fe('speedDownMbps')}
                  />
                  <NumberInput
                    label={t('سرعت آپلود', 'Upload speed')}
                    suffix=" Mbps"
                    min={0}
                    value={v.speedUpMbps}
                    onChange={(x) => set('speedUpMbps', Number(x) || 0)}
                    disabled={fromPlan}
                    error={fe('speedUpMbps')}
                  />
                </SimpleGrid>
                <Group grow align="flex-start">
                  <Select
                    label={t('ریست دوره‌ای حجم', 'Periodic traffic reset')}
                    data={RESET_STRATEGIES.map((s) => ({ value: s, label: resetLabel(s) }))}
                    value={v.resetStrategy}
                    onChange={(x) => set('resetStrategy', x ?? 'never')}
                    disabled={fromPlan}
                    allowDeselect={false}
                    error={fe('resetStrategy')}
                  />
                  {v.resetStrategy === 'every_n_days' && (
                    <NumberInput
                      label={t('هر چند روز', 'Every (days)')}
                      min={1}
                      value={v.resetIntervalDays}
                      onChange={(x) => set('resetIntervalDays', Number(x) || 1)}
                      disabled={fromPlan}
                    />
                  )}
                </Group>
                <Select
                  label={t('پلن بعدی', 'Next plan')}
                  description={t('وقتی مدت یا حجم تمام شد، خودکار فعال می‌شود', 'Starts automatically when time or traffic runs out')}
                  placeholder={t('ندارد', 'None')}
                  data={[{ value: 'custom', label: t('دلخواه (حجم و روز)', 'Custom (traffic and days)') }, ...(can('plans.view') ? planOptions : [])]}
                  value={v.nextPlanId}
                  onChange={(x) => set('nextPlanId', x)}
                  clearable
                  error={fe('nextPlan') || fe('nextPlanId')}
                />
                {v.nextPlanId === 'custom' && (
                  <Group grow align="flex-start">
                    <GBInput label={t('حجم پلن بعدی (گیگ)', 'Next plan traffic (GB)')} value={v.nextTrafficBytes} onChange={(x) => set('nextTrafficBytes', x)} />
                    <NumberInput
                      label={t('روزهای پلن بعدی', 'Next plan days')}
                      min={0}
                      value={v.nextDays}
                      onChange={(x) => set('nextDays', Number(x) || 0)}
                    />
                  </Group>
                )}
              </Stack>
            </Accordion.Panel>
          </Accordion.Item>
          <Accordion.Item value="more">
            <Accordion.Control>{t('یادداشت و اطلاعات تماس', 'Notes and contact')}</Accordion.Control>
            <Accordion.Panel>
              <Stack gap="sm">
                {!editing && can('admins.view', 'subtree') && (admins.data?.length ?? 0) > 1 && (
                  <Select
                    label={t('مالک (نماینده)', 'Owner (reseller)')}
                    placeholder={me.account.username}
                    data={(admins.data ?? []).map((a) => ({ value: String(a.id), label: a.username }))}
                    value={v.ownerId}
                    onChange={(x) => set('ownerId', x)}
                    clearable
                    searchable
                  />
                )}
                <Textarea label={t('یادداشت', 'Note')} autosize minRows={2} value={v.note} onChange={(e) => set('note', e.currentTarget.value)} />
                <SimpleGrid cols={2}>
                  <TextInput
                    label={t('آیدی تلگرام', 'Telegram ID')}
                    value={v.telegramId}
                    onChange={(e) => set('telegramId', digits(e.currentTarget.value))}
                    classNames={{ input: 'ltr' }}
                  />
                  <TextInput
                    label={t('ایمیل', 'Email')}
                    value={v.email}
                    onChange={(e) => set('email', e.currentTarget.value)}
                    classNames={{ input: 'ltr' }}
                    error={fe('email')}
                  />
                </SimpleGrid>
              </Stack>
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>

        <Group justify="flex-end" mt="xs">
          <Button variant="default" onClick={onCancel}>
            {t('انصراف', 'Cancel')}
          </Button>
          <Button type="submit" variant="gradient" loading={busy}>
            {editing ? t('ذخیره', 'Save') : batch ? t(`ساخت ${i.num(v.count)} کاربر`, `Create ${v.count} users`) : t('ساخت کاربر', 'Create user')}
          </Button>
        </Group>
      </Stack>
    </form>
  );
}

export function StatusFilter({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { t } = useI18n();
  return (
    <SegmentedControl
      value={value}
      onChange={onChange}
      size="xs"
      data={[
        { value: '', label: t('همه', 'All') },
        { value: 'active', label: t('فعال', 'Active') },
        { value: 'on_hold', label: t('در انتظار', 'On hold') },
        { value: 'limited', label: t('حجم تمام', 'Limited') },
        { value: 'expired', label: t('منقضی', 'Expired') },
        { value: 'disabled', label: t('غیرفعال', 'Disabled') },
      ]}
    />
  );
}
