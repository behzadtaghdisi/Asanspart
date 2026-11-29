import { Badge, Button, Card, Group, Menu, Modal, MultiSelect, NumberInput, Select, SimpleGrid, Skeleton, Stack, Switch, Text, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconClock, IconDevices, IconDots, IconEdit, IconPackage, IconPlus, IconRefresh, IconTrash } from '@tabler/icons-react';
import { useState } from 'react';
import { Empty, GBInput, PageHeader } from '../components/ui';
import { del, post, put } from '../lib/api';
import { useCan } from '../lib/auth';
import { fieldError } from '../lib/errors';
import { GB, useI18n } from '../lib/i18n';
import { RESET_STRATEGIES, useAction, useGroups, usePlans, useResetLabels } from '../lib/queries';
import type { Plan } from '../lib/types';

export default function Plans() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const manage = can('plans.manage', 'all');
  const q = usePlans();
  const groups = useGroups();
  const resetLabel = useResetLabels();
  const [edit, setEdit] = useState<Plan | 'new' | null>(null);
  const remove = useAction((id: number) => del(`/plans/${id}`), { invalidate: ['plans'], success: t('حذف شد', 'Deleted') });

  return (
    <>
      <PageHeader
        icon={<IconPackage size={24} />}
        title={t('پلن‌ها', 'Plans')}
        subtitle={t('بسته‌های آماده برای ساخت سریع کاربر', 'Ready-made packages for creating users quickly')}
        actions={
          manage && (
            <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setEdit('new')}>
              {t('پلن جدید', 'New plan')}
            </Button>
          )
        }
      />
      {!q.data ? (
        <Skeleton h={180} radius="lg" />
      ) : q.data.length === 0 ? (
        <Card>
          <Empty
            icon={<IconPackage size={28} />}
            title={t('پلنی نیست', 'No plans')}
            hint={t(
              'با پلن، ساخت کاربر یک کلیک می‌شود و نماینده‌ها را می‌توانی به پلن‌ها محدود کنی.',
              'Plans make user creation one click, and you can limit resellers to them.',
            )}
          />
        </Card>
      ) : (
        <SimpleGrid cols={{ base: 1, sm: 2, xl: 3 }}>
          {q.data.map((p) => (
            <Card key={p.id} style={{ opacity: p.available ? 1 : 0.6 }}>
              <Group justify="space-between" wrap="nowrap" align="flex-start">
                <div>
                  <Text fw={800} fz="lg">
                    {p.name}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {t(`${i.num(p.userCount)} کاربر`, `${p.userCount} users`)}
                    {!p.available && ` · ${t('غیرفعال', 'hidden')}`}
                  </Text>
                </div>
                {manage && (
                  <Menu position="bottom-end">
                    <Menu.Target>
                      <Button size="compact-sm" variant="subtle" color="gray" px={4} aria-label="menu">
                        <IconDots size={16} />
                      </Button>
                    </Menu.Target>
                    <Menu.Dropdown>
                      <Menu.Item leftSection={<IconEdit size={16} />} onClick={() => setEdit(p)}>
                        {t('ویرایش', 'Edit')}
                      </Menu.Item>
                      <Menu.Item
                        color="red"
                        leftSection={<IconTrash size={16} />}
                        onClick={() =>
                          modals.openConfirmModal({
                            title: t('حذف پلن', 'Delete plan'),
                            children: (
                              <Text size="sm">
                                {t(`«${p.name}» حذف شود؟ کاربرهای فعلی تغییری نمی‌کنند.`, `Delete “${p.name}”? Existing users keep their settings.`)}
                              </Text>
                            ),
                            confirmProps: { color: 'red' },
                            onConfirm: () => remove.mutate(p.id),
                          })
                        }
                      >
                        {t('حذف', 'Delete')}
                      </Menu.Item>
                    </Menu.Dropdown>
                  </Menu>
                )}
              </Group>
              <Group align="baseline" gap={6} mt="md">
                <Text fz={30} fw={800} className="gradient-text" lh={1}>
                  {p.trafficLimitBytes ? i.num(Math.round((p.trafficLimitBytes / GB) * 10) / 10) : '∞'}
                </Text>
                <Text c="dimmed" fw={600}>
                  {t('گیگ', 'GB')}
                </Text>
                <Text c="dimmed" mx={4}>
                  ·
                </Text>
                <Text fz={22} fw={800}>
                  {p.durationDays ? i.num(p.durationDays) : '∞'}
                </Text>
                <Text c="dimmed" fw={600}>
                  {t('روز', 'days')}
                </Text>
              </Group>
              <Stack gap={6} mt="md">
                {p.startOnFirstUse && (
                  <Group gap={6}>
                    <IconClock size={15} color="var(--mantine-color-blue-4)" />
                    <Text size="xs">{t('شروع از اولین اتصال', 'Starts on first use')}</Text>
                  </Group>
                )}
                {(p.deviceLimit > 0 || p.ipLimit > 0) && (
                  <Group gap={6}>
                    <IconDevices size={15} color="var(--mantine-color-dimmed)" />
                    <Text size="xs">
                      {p.deviceLimit > 0 && t(`${i.num(p.deviceLimit)} دستگاه`, `${p.deviceLimit} devices`)}
                      {p.deviceLimit > 0 && p.ipLimit > 0 && ' · '}
                      {p.ipLimit > 0 && t(`${i.num(p.ipLimit)} IP`, `${p.ipLimit} IPs`)}
                    </Text>
                  </Group>
                )}
                {p.resetStrategy !== 'never' && (
                  <Group gap={6}>
                    <IconRefresh size={15} color="var(--mantine-color-dimmed)" />
                    <Text size="xs">{resetLabel(p.resetStrategy)}</Text>
                  </Group>
                )}
              </Stack>
              {p.groupIds.length > 0 && (
                <Group gap={4} mt="md">
                  {p.groupIds.map((g) => (
                    <Badge key={g} size="sm" variant="outline">
                      {groups.data?.find((x) => x.id === g)?.name ?? `#${g}`}
                    </Badge>
                  ))}
                </Group>
              )}
            </Card>
          ))}
        </SimpleGrid>
      )}
      {edit && <PlanModal plan={edit === 'new' ? undefined : edit} onClose={() => setEdit(null)} />}
    </>
  );
}

function PlanModal({ plan, onClose }: { plan?: Plan; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const groups = useGroups();
  const resetLabel = useResetLabels();
  const [v, setV] = useState({
    name: plan?.name ?? '',
    trafficLimitBytes: plan?.trafficLimitBytes ?? 50 * GB,
    durationDays: plan?.durationDays ?? 30,
    startOnFirstUse: plan?.startOnFirstUse ?? false,
    deviceLimit: plan?.deviceLimit ?? 0,
    ipLimit: plan?.ipLimit ?? 0,
    speedDownMbps: plan?.speedDownMbps ?? 0,
    speedUpMbps: plan?.speedUpMbps ?? 0,
    resetStrategy: plan?.resetStrategy ?? 'never',
    resetIntervalDays: plan?.resetIntervalDays ?? 30,
    groupIds: (plan?.groupIds ?? []).map(String),
    sortOrder: plan?.sortOrder ?? 0,
    available: plan?.available ?? true,
    note: plan?.note ?? '',
  });
  const save = useAction((body: unknown) => (plan ? put(`/plans/${plan.id}`, body) : post('/plans', body)), {
    invalidate: ['plans'],
    success: t('ذخیره شد', 'Saved'),
    onDone: onClose,
  });
  const fe = (f: string) => fieldError(save.error, f, i);
  const n = (k: 'durationDays' | 'deviceLimit' | 'ipLimit' | 'speedDownMbps' | 'speedUpMbps' | 'sortOrder', label: string, suffix?: string) => (
    <NumberInput label={label} min={0} suffix={suffix} value={v[k]} onChange={(x) => setV({ ...v, [k]: Number(x) || 0 })} error={fe(k)} />
  );
  return (
    <Modal opened onClose={onClose} title={plan ? t('ویرایش پلن', 'Edit plan') : t('پلن جدید', 'New plan')} size="lg">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate({ ...v, groupIds: v.groupIds.map(Number), resetIntervalDays: v.resetStrategy === 'every_n_days' ? v.resetIntervalDays : 0 });
        }}
      >
        <Stack>
          <TextInput
            label={t('نام', 'Name')}
            required
            value={v.name}
            onChange={(e) => setV({ ...v, name: e.currentTarget.value })}
            error={fe('name')}
            data-autofocus
          />
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            <GBInput
              label={t('حجم', 'Traffic')}
              description={t('صفر = نامحدود', '0 = unlimited')}
              value={v.trafficLimitBytes}
              onChange={(b) => setV({ ...v, trafficLimitBytes: b })}
              error={fe('trafficLimitBytes')}
            />
            {n('durationDays', t('مدت', 'Duration'), t(' روز', ' days'))}
            {n('deviceLimit', t('حد دستگاه (برنامه)', 'Device limit (apps)'))}
            {n('ipLimit', t('اتصال هم‌زمان (IP)', 'Simultaneous IPs'))}
            {n('speedDownMbps', t('سرعت دانلود', 'Download speed'), ' Mbps')}
            {n('speedUpMbps', t('سرعت آپلود', 'Upload speed'), ' Mbps')}
            <Select
              label={t('ریست دوره‌ای', 'Periodic reset')}
              data={RESET_STRATEGIES.map((s) => ({ value: s, label: resetLabel(s) }))}
              value={v.resetStrategy}
              allowDeselect={false}
              onChange={(x) => setV({ ...v, resetStrategy: x ?? 'never' })}
            />
            {v.resetStrategy === 'every_n_days' ? (
              <NumberInput
                label={t('هر چند روز', 'Every (days)')}
                min={1}
                value={v.resetIntervalDays}
                onChange={(x) => setV({ ...v, resetIntervalDays: Number(x) || 1 })}
              />
            ) : (
              n('sortOrder', t('ترتیب', 'Order'))
            )}
          </SimpleGrid>
          <MultiSelect
            label={t('گروه‌ها', 'Groups')}
            data={(groups.data ?? []).map((g) => ({ value: String(g.id), label: g.name }))}
            value={v.groupIds}
            onChange={(x) => setV({ ...v, groupIds: x })}
          />
          <TextInput label={t('یادداشت', 'Note')} value={v.note} onChange={(e) => setV({ ...v, note: e.currentTarget.value })} />
          <Group>
            <Switch
              label={t('شروع از اولین اتصال', 'Start on first use')}
              checked={v.startOnFirstUse}
              onChange={(e) => setV({ ...v, startOnFirstUse: e.currentTarget.checked })}
            />
            <Switch label={t('قابل انتخاب', 'Available')} checked={v.available} onChange={(e) => setV({ ...v, available: e.currentTarget.checked })} />
          </Group>
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              {t('انصراف', 'Cancel')}
            </Button>
            <Button type="submit" variant="gradient" loading={save.isPending}>
              {t('ذخیره', 'Save')}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
