import { Accordion, MultiSelect, NumberInput, Select, SimpleGrid, Stack, Text, TextInput } from '@mantine/core';
import { GB, useI18n } from '../lib/i18n';
import { useGroups, usePlans } from '../lib/queries';
import type { Limits } from '../lib/types';

type NumKey =
  | 'maxUsers' | 'maxActiveUsers' | 'maxOnlineUsers' | 'maxUsersPerHour' | 'maxUsersPerDay' | 'maxSubAccounts' | 'maxSubLevels'
  | 'minDays' | 'maxDays' | 'maxDevices' | 'maxIps' | 'maxSpeedMbps' | 'maxResetsPerUser';
type ByteKey = 'maxAllocPerDayBytes' | 'minTrafficBytes' | 'maxTrafficBytes';
type BoolKey = 'refunds' | 'allowUnlimitedTraffic' | 'allowUnlimitedDays' | 'allowOnHold' | 'requireGroup' | 'plansOnly';

/** LimitsEditor edits optional limits. An empty field means "no rule" (or the role's value, for an account). */
export function LimitsEditor({ value, onChange, inheritLabel }: { value: Limits; onChange: (l: Limits) => void; inheritLabel?: string }) {
  const i = useI18n();
  const { t } = i;
  const groups = useGroups();
  const plans = usePlans();
  const empty = inheritLabel ?? t('بدون محدودیت', 'No limit');
  const set = (patch: Partial<Limits>) => {
    const next = { ...value, ...patch } as Record<string, unknown>;
    for (const k of Object.keys(next)) if (next[k] === undefined || next[k] === null || next[k] === '') delete next[k];
    onChange(next as Limits);
  };

  const num = (k: NumKey, label: string, suffix?: string) => (
    <NumberInput
      label={label}
      placeholder={empty}
      min={0}
      suffix={suffix}
      value={value[k] ?? ''}
      onChange={(v) => set({ [k]: v === '' ? undefined : Number(v) } as Partial<Limits>)}
    />
  );
  const bytes = (k: ByteKey, label: string) => (
    <NumberInput
      label={label}
      placeholder={empty}
      min={0}
      decimalScale={2}
      suffix={t(' گیگ', ' GB')}
      value={value[k] !== undefined ? Math.round((value[k]! / GB) * 100) / 100 : ''}
      onChange={(v) => set({ [k]: v === '' ? undefined : Math.round(Number(v) * GB) } as Partial<Limits>)}
    />
  );
  const bool = (k: BoolKey, label: string) => (
    <Select
      label={label}
      placeholder={inheritLabel ?? t('پیش‌فرض', 'Default')}
      clearable
      data={[
        { value: 'true', label: t('بله', 'Yes') },
        { value: 'false', label: t('خیر', 'No') },
      ]}
      value={value[k] === undefined ? null : String(value[k])}
      onChange={(v) => set({ [k]: v === null ? undefined : v === 'true' } as Partial<Limits>)}
    />
  );

  return (
    <Accordion variant="separated" radius="md" multiple defaultValue={['pool']}>
      <Accordion.Item value="pool">
        <Accordion.Control>{t('سهمیه‌ی حجم', 'Traffic pool')}</Accordion.Control>
        <Accordion.Panel>
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            <Select
              label={t('نحوه‌ی کسر از سهمیه', 'How the pool is charged')}
              placeholder={inheritLabel ?? t('هنگام ساخت', 'On creation')}
              clearable
              data={[
                { value: 'allocation', label: t('هنگام ساخت و تمدید', 'When users are created or extended') },
                { value: 'usage', label: t('بر اساس مصرف واقعی', 'By actual usage') },
              ]}
              value={value.poolMode ?? null}
              onChange={(v) => set({ poolMode: (v ?? undefined) as Limits['poolMode'] })}
            />
            <Select
              label={t('وقتی سهمیه تمام شد', 'When the pool runs out')}
              placeholder={inheritLabel ?? t('فقط ساخت کاربر جدید ممنوع', 'Block new users only')}
              clearable
              data={[
                { value: 'block_new', label: t('فقط ساخت کاربر جدید ممنوع', 'Block new users only') },
                { value: 'suspend_users', label: t('کاربرهایش هم قطع شوند', 'Also suspend its users') },
              ]}
              description={t(
                'با «قطع کاربرها»، کاربرهای همه‌ی زیرنماینده‌ها هم قطع می‌شوند و زیرنماینده نمی‌تواند خلافش را بگذارد.',
                'With "suspend", users of every sub-reseller are suspended too; a sub-reseller cannot override it.',
              )}
              value={value.onExhaustion ?? null}
              onChange={(v) => set({ onExhaustion: (v ?? undefined) as Limits['onExhaustion'] })}
            />
            {bool('refunds', t('برگشت حجم مصرف‌نشده هنگام حذف', 'Refund unused traffic on delete'))}
            <NumberInput
              label={t('ضریب مصرف', 'Usage multiplier')}
              placeholder="1"
              min={0}
              step={0.1}
              decimalScale={2}
              value={value.trafficMultiplier ?? ''}
              onChange={(v) => set({ trafficMultiplier: v === '' ? undefined : Number(v) })}
            />
          </SimpleGrid>
        </Accordion.Panel>
      </Accordion.Item>

      <Accordion.Item value="counts">
        <Accordion.Control>{t('تعداد و سرعت ساخت', 'Counts and rates')}</Accordion.Control>
        <Accordion.Panel>
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            {num('maxUsers', t('حداکثر کل کاربرها', 'Max users'))}
            {num('maxActiveUsers', t('حداکثر کاربر فعال', 'Max active users'))}
            {num('maxOnlineUsers', t('حداکثر کاربر آنلاین', 'Max online users'))}
            {num('maxSubAccounts', t('حداکثر زیرنماینده (همه‌ی سطح‌ها)', 'Max sub-resellers (all levels)'))}
            {num('maxSubLevels', t('عمق زیرنمایندگی (سطح)', 'Sub-reseller depth (levels)'))}
            {num('maxUsersPerHour', t('ساخت کاربر در ساعت', 'New users per hour'))}
            {num('maxUsersPerDay', t('ساخت کاربر در روز', 'New users per day'))}
            {bytes('maxAllocPerDayBytes', t('تخصیص حجم در روز', 'Traffic handed out per day'))}
          </SimpleGrid>
          <Text size="xs" c="dimmed" mt="xs">
            {t(
              'حداکثر زیرنماینده همه‌ی حساب‌های زیر این حساب را می‌شمارد (زیرنماینده‌های زیرنماینده‌ها هم). عمق: ۰ = نمی‌تواند زیرنماینده بسازد، ۱ = زیرنماینده‌هایش نمی‌توانند بسازند، ۲ = یک سطح دیگر و… هر سطح پایین‌تر یکی کمتر دارد. نقش نماینده به‌طور پیش‌فرض ۱ است.',
              'Max sub-resellers counts every account below this one (sub-resellers of sub-resellers too). Depth: 0 = cannot create sub-resellers, 1 = its sub-resellers cannot create their own, 2 = one more level, and so on; each level down has one less. The reseller role defaults to 1.',
            )}
          </Text>
        </Accordion.Panel>
      </Accordion.Item>

      <Accordion.Item value="user">
        <Accordion.Control>{t('محدوده‌ی هر کاربر', 'Bounds for each user')}</Accordion.Control>
        <Accordion.Panel>
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            {bytes('minTrafficBytes', t('حداقل حجم', 'Min traffic'))}
            {bytes('maxTrafficBytes', t('حداکثر حجم', 'Max traffic'))}
            {num('minDays', t('حداقل مدت', 'Min days'), t(' روز', ' days'))}
            {num('maxDays', t('حداکثر مدت', 'Max days'), t(' روز', ' days'))}
            {num('maxDevices', t('حداکثر دستگاه', 'Max devices'))}
            {num('maxIps', t('حداکثر IP', 'Max IPs'))}
            {num('maxSpeedMbps', t('حداکثر سرعت', 'Max speed'), ' Mbps')}
            {num('maxResetsPerUser', t('حداکثر ریست هر کاربر', 'Max resets per user'))}
            {bool('allowUnlimitedTraffic', t('حجم نامحدود مجاز', 'Unlimited traffic allowed'))}
            {bool('allowUnlimitedDays', t('مدت نامحدود مجاز', 'No expiry allowed'))}
            {bool('allowOnHold', t('شروع از اولین اتصال مجاز', 'Start-on-first-use allowed'))}
          </SimpleGrid>
        </Accordion.Panel>
      </Accordion.Item>

      <Accordion.Item value="access">
        <Accordion.Control>{t('دسترسی', 'Access')}</Accordion.Control>
        <Accordion.Panel>
          <Stack gap="sm">
            <MultiSelect
              label={t('گروه‌های مجاز', 'Allowed groups')}
              placeholder={value.groups ? undefined : inheritLabel ?? t('همه', 'All')}
              data={(groups.data ?? []).map((g) => ({ value: String(g.id), label: g.name }))}
              value={(value.groups ?? []).map(String)}
              onChange={(v) => set({ groups: v.length ? v.map(Number) : undefined })}
              clearable
            />
            <MultiSelect
              label={t('پلن‌های مجاز', 'Allowed plans')}
              placeholder={value.plans ? undefined : inheritLabel ?? t('همه', 'All')}
              data={(plans.data ?? []).map((p) => ({ value: String(p.id), label: p.name }))}
              value={(value.plans ?? []).map(String)}
              onChange={(v) => set({ plans: v.length ? v.map(Number) : undefined })}
              clearable
            />
            <SimpleGrid cols={{ base: 1, xs: 2 }}>
              {bool('requireGroup', t('انتخاب گروه اجباری', 'A group is required'))}
              {bool('plansOnly', t('فقط با پلن', 'Plans only'))}
              <TextInput
                label={t('پیشوند نام کاربرها', 'Username prefix')}
                placeholder={empty}
                classNames={{ input: 'ltr' }}
                value={value.usernamePrefix ?? ''}
                onChange={(e) => set({ usernamePrefix: e.currentTarget.value || undefined })}
              />
              <TextInput
                label={t('الگوی نام (regex)', 'Username pattern (regex)')}
                placeholder="^[a-z0-9-]+$"
                classNames={{ input: 'mono' }}
                value={value.usernamePattern ?? ''}
                onChange={(e) => set({ usernamePattern: e.currentTarget.value || undefined })}
              />
            </SimpleGrid>
          </Stack>
        </Accordion.Panel>
      </Accordion.Item>
      <Text size="xs" c="dimmed" mt={4}>
        {t('محدودیت‌های نماینده هیچ‌وقت از محدودیت‌های بالادستی‌اش بیشتر نمی‌شود.', 'A reseller’s limits never go past those of the accounts above it.')}
      </Text>
    </Accordion>
  );
}
