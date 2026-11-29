import { Alert, Button, Group, List, Menu, Modal, NumberInput, ScrollArea, SegmentedControl, Select, SimpleGrid, Stack, Text } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconChevronDown, IconStack2 } from '@tabler/icons-react';
import { useState } from 'react';
import { post } from '../lib/api';
import { errorText } from '../lib/errors';
import { GB, useI18n } from '../lib/i18n';
import { useAction, useGroups } from '../lib/queries';

export type BulkKind = 'days' | 'traffic' | 'group' | 'limits' | 'speed' | 'enable' | 'disable' | 'reset' | 'revoke' | 'delete';

interface Result {
  done: number;
  skipped: number;
  failed: { id: number; username: string; error: string }[];
}

/** BulkMenu lists what can be done to the selected users. */
export function BulkMenu({ onPick }: { onPick: (k: BulkKind) => void }) {
  const { t } = useI18n();
  return (
    <Menu position="bottom-end" width={240}>
      <Menu.Target>
        <Button variant="gradient" leftSection={<IconStack2 size={16} />} rightSection={<IconChevronDown size={14} />}>
          {t('کار گروهی', 'Bulk action')}
        </Button>
      </Menu.Target>
      <Menu.Dropdown>
        <Menu.Item onClick={() => onPick('days')}>📅 {t('افزودن یا کم کردن روز', 'Add or take days')}</Menu.Item>
        <Menu.Item onClick={() => onPick('traffic')}>📊 {t('افزودن یا کم کردن حجم', 'Add or take traffic')}</Menu.Item>
        <Menu.Item onClick={() => onPick('group')}>🧩 {t('گروه (اینباند و نود)', 'Group (inbounds and nodes)')}</Menu.Item>
        <Menu.Item onClick={() => onPick('limits')}>📱 {t('حد IP یا دستگاه', 'IP or device limit')}</Menu.Item>
        <Menu.Item onClick={() => onPick('speed')}>🚀 {t('محدودیت سرعت', 'Speed limit')}</Menu.Item>
        <Menu.Divider />
        <Menu.Item onClick={() => onPick('enable')}>▶️ {t('فعال کردن', 'Enable')}</Menu.Item>
        <Menu.Item onClick={() => onPick('disable')}>⏸️ {t('غیرفعال کردن', 'Disable')}</Menu.Item>
        <Menu.Item onClick={() => onPick('reset')}>🔄 {t('صفر کردن مصرف', 'Reset usage')}</Menu.Item>
        <Menu.Item onClick={() => onPick('revoke')}>🔑 {t('لینک جدید', 'New links')}</Menu.Item>
        <Menu.Divider />
        <Menu.Item color="red" onClick={() => onPick('delete')}>
          🗑️ {t('حذف', 'Delete')}
        </Menu.Item>
      </Menu.Dropdown>
    </Menu>
  );
}

/** BulkModal asks for the details of a bulk action, runs it and shows what happened. */
export function BulkModal({
  action,
  count,
  target,
  onClose,
  onDone,
}: {
  action: BulkKind;
  count: number;
  target: { ids?: number[]; filter?: Record<string, unknown> };
  onClose: () => void;
  onDone: () => void;
}) {
  const i = useI18n();
  const { t } = i;
  const groups = useGroups();
  const [sign, setSign] = useState<'add' | 'take'>('add');
  const [amount, setAmount] = useState<number | string>(action === 'days' ? 7 : 10);
  const [groupId, setGroupId] = useState<string | null>(null);
  const [groupMode, setGroupMode] = useState<'add_group' | 'remove_group'>('add_group');
  const [limitKind, setLimitKind] = useState<'ip_limit' | 'device_limit'>('ip_limit');
  const [down, setDown] = useState<number | string>(0);
  const [up, setUp] = useState<number | string>(0);
  const [result, setResult] = useState<Result | null>(null);
  const run = useAction((body: Record<string, unknown>) => post<Result>('/users/bulk-action', { ...target, ...body }), {
    invalidate: ['users'],
    onDone: (r) => setResult(r),
  });
  const n = Number(amount) || 0;
  const body = (): Record<string, unknown> => {
    switch (action) {
      case 'days':
        return { action: 'add_days', days: sign === 'add' ? n : -n };
      case 'traffic':
        return { action: 'add_traffic', trafficBytes: Math.round((sign === 'add' ? n : -n) * GB) };
      case 'group':
        return { action: groupMode, groupId: Number(groupId) };
      case 'limits':
        return { action: limitKind, value: n };
      case 'speed':
        return { action: 'speed', value: Number(down) || 0, upValue: Number(up) || 0 };
      default:
        return { action };
    }
  };
  const titles: Record<BulkKind, string> = {
    days: t('روز', 'Days'),
    traffic: t('حجم', 'Traffic'),
    group: t('گروه', 'Group'),
    limits: t('حد IP یا دستگاه', 'IP or device limit'),
    speed: t('سرعت', 'Speed'),
    enable: t('فعال کردن', 'Enable'),
    disable: t('غیرفعال کردن', 'Disable'),
    reset: t('صفر کردن مصرف', 'Reset usage'),
    revoke: t('لینک جدید', 'New links'),
    delete: t('حذف', 'Delete'),
  };
  const go = () => {
    if (action === 'delete') {
      modals.openConfirmModal({
        title: t('حذف کاربرها', 'Delete users'),
        children: <Text size="sm">{t(`${i.num(count)} کاربر برای همیشه حذف می‌شوند.`, `${count} users will be deleted for good.`)}</Text>,
        labels: { confirm: t('حذف', 'Delete'), cancel: t('انصراف', 'Cancel') },
        confirmProps: { color: 'red' },
        onConfirm: () => run.mutate(body()),
      });
      return;
    }
    run.mutate(body());
  };
  return (
    <Modal opened onClose={result ? onDone : onClose} title={`${titles[action]} · ${t(`${i.num(count)} کاربر`, `${count} users`)}`}>
      {result ? (
        <Stack>
          <SimpleGrid cols={3}>
            <Stat label={t('انجام شد', 'Done')} value={i.num(result.done)} color="teal" />
            <Stat label={t('بی‌تغییر', 'Unchanged')} value={i.num(result.skipped)} color="gray" />
            <Stat label={t('ناموفق', 'Failed')} value={i.num(result.failed.length)} color={result.failed.length ? 'red' : 'gray'} />
          </SimpleGrid>
          {result.skipped > 0 && (action === 'days' || action === 'traffic') && (
            <Text size="xs" c="dimmed">
              {t('کاربرانِ بدون تاریخ انقضا یا با حجم نامحدود دست نخوردند.', 'Users with no end date or unlimited traffic were left alone.')}
            </Text>
          )}
          {result.failed.length > 0 && (
            <ScrollArea.Autosize mah={220}>
              <List size="xs" spacing={4}>
                {result.failed.map((f) => (
                  <List.Item key={f.id}>
                    <b className="ltr">{f.username || `#${f.id}`}</b>: {f.error}
                  </List.Item>
                ))}
              </List>
            </ScrollArea.Autosize>
          )}
          <Group justify="flex-end">
            <Button variant="gradient" onClick={onDone}>
              {t('بستن', 'Close')}
            </Button>
          </Group>
        </Stack>
      ) : (
        <Stack>
          {(action === 'days' || action === 'traffic') && (
            <>
              <SegmentedControl
                fullWidth
                value={sign}
                onChange={(v) => setSign(v as 'add' | 'take')}
                data={[
                  { value: 'add', label: `➕ ${t('افزودن', 'Add')}` },
                  { value: 'take', label: `➖ ${t('کم کردن', 'Take away')}` },
                ]}
              />
              <NumberInput
                label={action === 'days' ? t('چند روز', 'How many days') : t('چند گیگابایت', 'How many GB')}
                min={1}
                value={amount}
                onChange={setAmount}
                suffix={action === 'traffic' ? ' GB' : undefined}
              />
              <Text size="xs" c="dimmed">
                {action === 'days'
                  ? t(
                      'از تاریخ انقضای فعلی هر کاربر حساب می‌شود؛ برای کاربرِ «در انتظار اولین اتصال» به روزهایش اضافه می‌شود.',
                      'Counted from each user’s current end date; users waiting for first use get it added to their days.',
                    )
                  : t(
                      'به سقف حجم هر کاربر اضافه یا از آن کم می‌شود (افزودن از سهمیه‌ی نماینده کسر می‌شود).',
                      'Added to or taken from each user’s traffic limit (adding is charged to a reseller’s pool).',
                    )}
              </Text>
            </>
          )}
          {action === 'group' && (
            <>
              <SegmentedControl
                fullWidth
                value={groupMode}
                onChange={(v) => setGroupMode(v as typeof groupMode)}
                data={[
                  { value: 'add_group', label: `➕ ${t('افزودن به گروه', 'Add to group')}` },
                  { value: 'remove_group', label: `➖ ${t('حذف از گروه', 'Remove from group')}` },
                ]}
              />
              <Select
                label={t('گروه', 'Group')}
                data={(groups.data ?? []).map((g) => ({ value: String(g.id), label: g.name }))}
                value={groupId}
                onChange={setGroupId}
              />
              <Text size="xs" c="dimmed">
                {t(
                  'دسترسی کاربر به اینباندها و نودها از راه گروه‌هاست: هر گروه می‌گوید کدام اینباندها (و در نتیجه کدام نودها) را دارد.',
                  'Users reach inbounds and nodes through groups: each group says which inbounds (and so which nodes) it gives.',
                )}
              </Text>
            </>
          )}
          {action === 'limits' && (
            <>
              <SegmentedControl
                fullWidth
                value={limitKind}
                onChange={(v) => setLimitKind(v as typeof limitKind)}
                data={[
                  { value: 'ip_limit', label: t('اتصال هم‌زمان (IP)', 'Simultaneous IPs') },
                  { value: 'device_limit', label: t('حد دستگاه', 'Device limit') },
                ]}
              />
              <NumberInput label={t('مقدار جدید (۰ = نامحدود)', 'New value (0 = no limit)')} min={0} value={amount} onChange={setAmount} />
            </>
          )}
          {action === 'speed' && (
            <SimpleGrid cols={2}>
              <NumberInput label={t('دانلود', 'Download')} suffix=" Mbps" min={0} value={down} onChange={setDown} />
              <NumberInput label={t('آپلود', 'Upload')} suffix=" Mbps" min={0} value={up} onChange={setUp} />
            </SimpleGrid>
          )}
          {['enable', 'disable', 'reset', 'revoke', 'delete'].includes(action) && (
            <Text size="sm">{t(`این کار روی ${i.num(count)} کاربر انجام می‌شود.`, `This is done to ${count} users.`)}</Text>
          )}
          {run.error != null && (
            <Alert color="red" variant="light">
              {errorText(run.error, i)}
            </Alert>
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              {t('انصراف', 'Cancel')}
            </Button>
            <Button
              variant={action === 'delete' ? 'filled' : 'gradient'}
              color={action === 'delete' ? 'red' : undefined}
              loading={run.isPending}
              disabled={(action === 'group' && !groupId) || ((action === 'days' || action === 'traffic') && n <= 0)}
              onClick={go}
            >
              {t('اجرا', 'Apply')}
            </Button>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}

function Stat({ label, value, color }: { label: string; value: string; color: string }) {
  return (
    <div className="live-box" style={{ textAlign: 'center' }}>
      <Text fw={900} fz={24} c={`${color}.5`}>
        {value}
      </Text>
      <Text size="xs" c="dimmed">
        {label}
      </Text>
    </div>
  );
}
