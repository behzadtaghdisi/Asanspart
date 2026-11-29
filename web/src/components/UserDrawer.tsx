import {
  ActionIcon,
  Badge,
  SegmentedControl,
  Box,
  Button,
  Center,
  Checkbox,
  Divider,
  Drawer,
  Group,
  Loader,
  Menu,
  Modal,
  NumberInput,
  RingProgress,
  SimpleGrid,
  Stack,
  Tabs,
  Text,
  Tooltip,
} from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconCalendarPlus, IconDots, IconKey, IconLink, IconPlayerPause, IconPlayerPlay, IconQrcode, IconRefresh, IconTrash } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { del, get, patch, post } from '../lib/api';
import { useCan, useMe } from '../lib/auth';
import { GB, useI18n } from '../lib/i18n';
import { useAction, useGroups, usePlans, useResetLabels } from '../lib/queries';
import type { Device, User, UserConnection } from '../lib/types';
import { Copy, CopyField, GBInput, KV, QR, StatusBadge, usageColor } from './ui';
import { UserForm, patchBody } from './UserForm';
import { TrafficChart } from './TrafficChart';

/** subscriptionUrl builds a user's link. subBase is set when subscriptions are served on their own address. */
export function subscriptionUrl(subPath: string, token: string, subBase?: string) {
  const prefix = subPath === '/' ? '' : subPath;
  return `${subBase || window.location.origin}${prefix}/${token}`;
}

function decodeSub(text: string): string[] {
  const clean = text.trim();
  let decoded = clean;
  try {
    const bin = atob(clean.replace(/-/g, '+').replace(/_/g, '/'));
    decoded = new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  } catch {
    /* plain text */
  }
  return decoded
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

function linkName(link: string) {
  const h = link.indexOf('#');
  if (h < 0) return link.split('://')[0];
  try {
    return decodeURIComponent(link.slice(h + 1));
  } catch {
    return link.slice(h + 1);
  }
}

export function UserDrawer({ userId, onClose }: { userId: number | null; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const me = useMe().data!;
  const [tab, setTab] = useState<string | null>('overview');
  const [extendOpen, setExtendOpen] = useState(false);
  const q = useQuery({ queryKey: ['user', userId], queryFn: () => get<User>(`/users/${userId}`), enabled: userId !== null, refetchInterval: 15_000 });
  const u = q.data;
  const groups = useGroups();
  const plans = usePlans();
  const resetLabel = useResetLabels();
  const inv = ['users', 'user'];
  const save = useAction((body: unknown) => patch<User>(`/users/${userId}`, body), {
    invalidate: inv,
    success: t('ذخیره شد', 'Saved'),
    onDone: () => setTab('overview'),
  });
  const toggle = useAction((enabled: boolean) => patch<User>(`/users/${userId}`, { enabled }), { invalidate: inv });
  const reset = useAction(() => post(`/users/${userId}/reset`), { invalidate: inv, success: t('حجم مصرفی صفر شد', 'Traffic reset') });
  const revoke = useAction(() => post(`/users/${userId}/revoke`), { invalidate: inv, success: t('لینک جدید ساخته شد', 'New link issued') });
  const remove = useAction(() => del(`/users/${userId}`), { invalidate: ['users'], success: t('کاربر حذف شد', 'User deleted'), onDone: onClose });

  const subUrl = u ? subscriptionUrl(me.subPath, u.subToken, me.subBase) : '';
  const links = useQuery({
    queryKey: ['sub-links', u?.subToken, u?.updatedAt],
    queryFn: async () => {
      const r = await fetch(subUrl, { credentials: 'omit' });
      return decodeSub(await r.text());
    },
    enabled: !!u && tab === 'links',
  });

  const ratio = u && u.trafficLimitBytes > 0 ? Math.min(1, u.trafficUsedBytes / u.trafficLimitBytes) : 0;
  const online = !!u?.lastOnlineAt && Date.now() - new Date(u.lastOnlineAt).getTime() < 90_000;

  const confirm = (title: string, body: string, onConfirm: () => void, danger = false) =>
    modals.openConfirmModal({
      title,
      children: <Text size="sm">{body}</Text>,
      confirmProps: { color: danger ? 'red' : 'brand' },
      onConfirm,
    });

  return (
    <Drawer
      opened={userId !== null}
      onClose={onClose}
      position="right"
      size={560}
      title={
        u ? (
          <Group gap="sm">
            <Text fw={800} fz="lg" className="ltr">
              {u.username}
            </Text>
            <StatusBadge status={u.status} online={online} />
          </Group>
        ) : (
          ''
        )
      }
    >
      {!u ? (
        <Center h={300}>
          <Loader type="dots" />
        </Center>
      ) : (
        <Stack gap="md">
          <Group gap="xs">
            {can('users.edit') && (
              <Button size="xs" variant="light" leftSection={<IconCalendarPlus size={15} />} onClick={() => setExtendOpen(true)}>
                {t('تمدید', 'Extend')}
              </Button>
            )}
            {can('users.edit') && (
              <Button
                size="xs"
                variant="light"
                color={u.enabled ? 'orange' : 'teal'}
                leftSection={u.enabled ? <IconPlayerPause size={15} /> : <IconPlayerPlay size={15} />}
                loading={toggle.isPending}
                onClick={() => toggle.mutate(!u.enabled)}
              >
                {u.enabled ? t('غیرفعال کن', 'Disable') : t('فعال کن', 'Enable')}
              </Button>
            )}
            <Menu position="bottom-end">
              <Menu.Target>
                <Button size="xs" variant="default" px={8} aria-label="more">
                  <IconDots size={16} />
                </Button>
              </Menu.Target>
              <Menu.Dropdown>
                {can('users.reset') && (
                  <Menu.Item
                    leftSection={<IconRefresh size={16} />}
                    onClick={() =>
                      confirm(t('صفر کردن حجم مصرفی', 'Reset traffic'), t('حجم مصرفی این کاربر صفر می‌شود.', 'The used traffic goes back to zero.'), () =>
                        reset.mutate(undefined),
                      )
                    }
                  >
                    {t('صفر کردن حجم', 'Reset traffic')}
                  </Menu.Item>
                )}
                {can('users.revoke') && (
                  <Menu.Item
                    leftSection={<IconKey size={16} />}
                    onClick={() =>
                      confirm(
                        t('لینک و رمزهای جدید', 'New link and keys'),
                        t(
                          'لینک سابسکریپشن و رمزهای کاربر عوض می‌شود و لینک قبلی دیگر کار نمی‌کند.',
                          'The subscription link and keys change; the old link stops working.',
                        ),
                        () => revoke.mutate(undefined),
                      )
                    }
                  >
                    {t('لینک جدید', 'Revoke link')}
                  </Menu.Item>
                )}
                {can('users.delete') && (
                  <>
                    <Menu.Divider />
                    <Menu.Item
                      color="red"
                      leftSection={<IconTrash size={16} />}
                      onClick={() =>
                        confirm(
                          t('حذف کاربر', 'Delete user'),
                          t(`«${u.username}» برای همیشه حذف می‌شود.`, `“${u.username}” will be deleted for good.`),
                          () => remove.mutate(undefined),
                          true,
                        )
                      }
                    >
                      {t('حذف', 'Delete')}
                    </Menu.Item>
                  </>
                )}
              </Menu.Dropdown>
            </Menu>
          </Group>

          <Tabs value={tab} onChange={setTab} variant="pills" radius="md">
            <Tabs.List grow>
              <Tabs.Tab value="overview">{t('خلاصه', 'Overview')}</Tabs.Tab>
              <Tabs.Tab value="links">{t('لینک‌ها', 'Links')}</Tabs.Tab>
              {can('users.edit') && <Tabs.Tab value="edit">{t('ویرایش', 'Edit')}</Tabs.Tab>}
            </Tabs.List>

            <Tabs.Panel value="overview" pt="md">
              <Stack gap="md">
                <Group gap="lg" wrap="nowrap" p="md" style={{ border: '1px solid var(--asp-border)', borderRadius: 16, background: 'var(--asp-muted-bg)' }}>
                  <RingProgress
                    size={116}
                    thickness={10}
                    roundCaps
                    sections={
                      u.trafficLimitBytes > 0
                        ? [{ value: ratio * 100, color: usageColor(ratio) === 'brand' ? 'brand.5' : `${usageColor(ratio)}.5` }]
                        : [{ value: 100, color: 'brand.3' }]
                    }
                    rootColor="var(--asp-track)"
                    label={
                      <Text ta="center" fw={800} fz="md">
                        {u.trafficLimitBytes > 0 ? i.num(Math.round(ratio * 100)) + (i.lang === 'fa' ? '٪' : '%') : '∞'}
                      </Text>
                    }
                  />
                  <Stack gap={6} style={{ flex: 1, minWidth: 0 }}>
                    <Text size="xs" c="dimmed">
                      {t('مصرف این دوره', 'Used this period')}
                    </Text>
                    <Text fw={800} fz={22} lh={1}>
                      {i.bytes(u.trafficUsedBytes)}
                      <Text span c="dimmed" fz="sm" fw={600}>
                        {' / '}
                        {u.trafficLimitBytes > 0 ? i.bytes(u.trafficLimitBytes) : t('نامحدود', 'unlimited')}
                      </Text>
                    </Text>
                    <Text size="xs" c="dimmed">
                      {u.status === 'on_hold'
                        ? t(`${i.num(u.holdDays ?? 0)} روز از اولین اتصال`, `${u.holdDays ?? 0} days from first use`)
                        : u.expireAt
                          ? `${i.date(u.expireAt)} · ${i.left(u.expireAt)}`
                          : t('بدون تاریخ انقضا', 'No expiry')}
                    </Text>
                  </Stack>
                </Group>

                <Box>
                  <Group justify="space-between" mb={6}>
                    <Text fw={700} size="sm">
                      {t('لینک سابسکریپشن', 'Subscription link')}
                    </Text>
                    <Tooltip label={t('باز کردن', 'Open')}>
                      <Button
                        component="a"
                        href={subUrl}
                        target="_blank"
                        rel="noreferrer"
                        size="compact-xs"
                        variant="subtle"
                        leftSection={<IconLink size={14} />}
                      >
                        {t('باز کن', 'Open')}
                      </Button>
                    </Tooltip>
                  </Group>
                  <Group align="flex-start" gap="md" wrap="nowrap">
                    <QR value={subUrl} size={132} />
                    <Stack gap="xs" style={{ flex: 1, minWidth: 0 }}>
                      <CopyField label={t('آدرس', 'URL')} value={subUrl} />
                      <Text size="xs" c="dimmed">
                        {t(
                          'این لینک را در v2rayNG، Hiddify، Streisand، Happ یا هر اپ سازگار وارد کنید. اپ حجم و انقضا را خودش نشان می‌دهد.',
                          'Add this link in v2rayNG, Hiddify, Streisand, Happ or any compatible app. The app shows usage and expiry.',
                        )}
                      </Text>
                    </Stack>
                  </Group>
                </Box>

                <UsageChart userId={u.id} />

                <Box>
                  <KV label={t('مالک', 'Owner')}>{u.ownerName}</KV>
                  {u.planId && <KV label={t('پلن', 'Plan')}>{plans.data?.find((p) => p.id === u.planId)?.name ?? `#${u.planId}`}</KV>}
                  <KV label={t('گروه‌ها', 'Groups')}>
                    <Group gap={4} justify="flex-end">
                      {u.groupIds.length === 0 ? (
                        <Text size="sm" c="dimmed">
                          —
                        </Text>
                      ) : (
                        u.groupIds.map((g) => (
                          <Badge key={g} size="sm" variant="outline">
                            {groups.data?.find((x) => x.id === g)?.name ?? `#${g}`}
                          </Badge>
                        ))
                      )}
                    </Group>
                  </KV>
                  <KV label={t('ریست دوره‌ای', 'Periodic reset')}>
                    {resetLabel(u.resetStrategy)}
                    {u.nextResetAt && (
                      <Text span c="dimmed" size="xs">
                        {' · '}
                        {i.date(u.nextResetAt)}
                      </Text>
                    )}
                  </KV>
                  <KV label={t('دستگاه / IP', 'Devices / IPs')}>
                    {u.deviceLimit ? i.num(u.deviceLimit) : '∞'} / {u.ipLimit ? i.num(u.ipLimit) : '∞'}
                  </KV>
                  {u.ipLimitHits > 0 && (
                    <KV label={t('رد شده به‌خاطر محدودیت IP', 'Refused for the IP limit')}>
                      <Text span size="sm" c="orange.4" fw={700}>
                        {i.num(u.ipLimitHits)}
                      </Text>
                      {u.ipLimitHitAt && (
                        <Text span c="dimmed" size="xs">
                          {' · '}
                          {i.ago(u.ipLimitHitAt)}
                        </Text>
                      )}
                    </KV>
                  )}
                  <KV label={t('سرعت', 'Speed')}>
                    {u.speedDownMbps || u.speedUpMbps ? `↓${i.num(u.speedDownMbps)} ↑${i.num(u.speedUpMbps)} Mbps` : t('نامحدود', 'Unlimited')}
                  </KV>
                  <KV label={t('آخرین اتصال', 'Last online')}>{i.ago(u.lastOnlineAt)}</KV>
                  <KV label={t('مصرف کل', 'Lifetime usage')}>{i.bytes(u.lifetimeUsedBytes)}</KV>
                  <KV label={t('ساخته شده', 'Created')}>{i.dateTime(u.createdAt)}</KV>
                  {u.note && <KV label={t('یادداشت', 'Note')}>{u.note}</KV>}
                  {u.tags.length > 0 && (
                    <KV label={t('برچسب‌ها', 'Tags')}>
                      <Group gap={4} justify="flex-end">
                        {u.tags.map((x) => (
                          <Badge key={x} size="sm" color="grape">
                            {x}
                          </Badge>
                        ))}
                      </Group>
                    </KV>
                  )}
                </Box>
                <LiveConnections userId={u.id} limit={u.ipLimit} />
                <Devices userId={u.id} limit={u.deviceLimit} />
                <Divider label={t('شناسه‌ها', 'Credentials')} labelPosition="center" />
                <SimpleGrid cols={1} spacing="xs">
                  <CopyField label="UUID (VLESS / VMess)" value={u.vlessUuid} />
                  <CopyField label={t('رمز Trojan / Hysteria', 'Trojan / Hysteria password')} value={u.trojanPassword} />
                </SimpleGrid>
              </Stack>
            </Tabs.Panel>

            <Tabs.Panel value="links" pt="md">
              {links.isPending ? (
                <Center h={200}>
                  <Loader type="dots" />
                </Center>
              ) : (links.data ?? []).length === 0 ? (
                <Text c="dimmed" size="sm" ta="center" py="xl">
                  {t('هنوز هیچ اینباندی برای این کاربر نیست. گروه و نود را بررسی کن.', 'No configs yet. Check the user’s groups and the nodes.')}
                </Text>
              ) : (
                <Stack gap="xs">
                  {links.data!.map((l, k) => (
                    <Group key={k} gap="sm" wrap="nowrap" p="sm" style={{ border: '1px solid var(--asp-border)', borderRadius: 12 }}>
                      <Badge variant="light" className="ltr" style={{ flex: 'none' }}>
                        {l.split('://')[0]}
                      </Badge>
                      <Text size="sm" fw={600} style={{ flex: 1, minWidth: 0 }} truncate>
                        {linkName(l)}
                      </Text>
                      <LinkQR link={l} />
                      <Copy value={l} />
                    </Group>
                  ))}
                </Stack>
              )}
            </Tabs.Panel>

            {can('users.edit') && (
              <Tabs.Panel value="edit" pt="md">
                <UserForm
                  key={u.updatedAt}
                  user={u}
                  busy={save.isPending}
                  error={save.error}
                  onSubmit={(v) => save.mutate(patchBody(v, u))}
                  onCancel={() => setTab('overview')}
                />
              </Tabs.Panel>
            )}
          </Tabs>
        </Stack>
      )}
      {u && <ExtendModal user={u} opened={extendOpen} onClose={() => setExtendOpen(false)} />}
    </Drawer>
  );
}

function LinkQR({ link }: { link: string }) {
  const [open, setOpen] = useState(false);
  const { t } = useI18n();
  return (
    <>
      <Tooltip label="QR">
        <Button size="compact-sm" variant="subtle" color="gray" px={6} onClick={() => setOpen(true)} aria-label="QR">
          <IconQrcode size={16} />
        </Button>
      </Tooltip>
      <Modal opened={open} onClose={() => setOpen(false)} title={linkName(link)} size="auto">
        <Stack align="center">
          <QR value={link} size={260} />
          <Text size="xs" c="dimmed">
            {t('با اپ اسکن کنید', 'Scan with the app')}
          </Text>
        </Stack>
      </Modal>
    </>
  );
}

function ExtendModal({ user, opened, onClose }: { user: User; opened: boolean; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const [days, setDays] = useState(30);
  const [bytes, setBytes] = useState(0);
  const [resetUsed, setResetUsed] = useState(false);
  const ext = useAction(() => post(`/users/${user.id}/extend`, { days, trafficBytes: bytes, resetUsed }), {
    invalidate: ['users', 'user'],
    success: t('تمدید شد', 'Extended'),
    onDone: onClose,
  });
  return (
    <Modal opened={opened} onClose={onClose} title={t(`تمدید ${user.username}`, `Extend ${user.username}`)}>
      <Stack>
        <NumberInput label={t('افزودن روز', 'Add days')} min={0} value={days} onChange={(x) => setDays(Number(x) || 0)} />
        <GBInput label={t('افزودن حجم', 'Add traffic')} value={bytes} onChange={setBytes} />
        <Group gap="xs">
          {[10, 30, 50, 100].map((g) => (
            <Button key={g} size="compact-xs" variant="light" onClick={() => setBytes(bytes + g * GB)}>
              +{i.num(g)} {t('گیگ', 'GB')}
            </Button>
          ))}
        </Group>
        <Checkbox
          label={t('حجم مصرفی هم صفر شود', 'Also reset the used traffic')}
          checked={resetUsed}
          onChange={(e) => setResetUsed(e.currentTarget.checked)}
        />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t('انصراف', 'Cancel')}
          </Button>
          <Button variant="gradient" loading={ext.isPending} onClick={() => ext.mutate(undefined)} disabled={!days && !bytes && !resetUsed}>
            {t('تمدید', 'Extend')}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

/** Where the user is connected from right now, per node. */
function LiveConnections({ userId, limit }: { userId: number; limit: number }) {
  const i = useI18n();
  const { t } = i;
  const q = useQuery({
    queryKey: ['users', userId, 'connections'],
    queryFn: () => get<UserConnection[]>(`/users/${userId}/connections`),
    refetchInterval: 10_000,
  });
  const all = new Set((q.data ?? []).flatMap((c) => c.ips));
  return (
    <Box className="live-box">
      <Group justify="space-between" mb={6}>
        <Group gap={6}>
          <span className={`live-dot${all.size ? ' on' : ''}`} />
          <Text size="sm" fw={700}>
            {t('اتصال‌های الان', 'Connected now')}
          </Text>
        </Group>
        <Badge variant="light" color={limit && all.size >= limit ? 'orange' : 'teal'}>
          {limit ? t(`${i.num(all.size)} از ${i.num(limit)} IP`, `${all.size} of ${limit} IPs`) : t(`${i.num(all.size)} IP`, `${all.size} IPs`)}
        </Badge>
      </Group>
      {q.data && q.data.length === 0 && (
        <Text size="xs" c="dimmed">
          {t('الان به هیچ نودی وصل نیست', 'Not connected to any node right now')}
        </Text>
      )}
      {(q.data ?? []).map((c) => (
        <Group key={c.nodeId} justify="space-between" py={4} wrap="nowrap">
          <Text size="xs" c="dimmed">
            {c.nodeName ?? `#${c.nodeId}`}
          </Text>
          <Group gap={4} justify="flex-end">
            {c.ips.map((ip) => (
              <Badge key={ip} size="sm" variant="outline" className="ltr" style={{ textTransform: 'none' }}>
                {ip}
              </Badge>
            ))}
          </Group>
        </Group>
      ))}
    </Box>
  );
}

/** The apps that took the user's link, for the device limit. */
function Devices({ userId, limit }: { userId: number; limit: number }) {
  const i = useI18n();
  const { t } = i;
  const q = useQuery({ queryKey: ['users', userId, 'devices'], queryFn: () => get<Device[]>(`/users/${userId}/devices`) });
  const remove = useAction((id: number | 'all') => del(`/users/${userId}/devices/${id}`), { invalidate: ['users'], success: t('آزاد شد', 'Freed') });
  const list = q.data ?? [];
  if (!list.length && !limit) return null;
  return (
    <Box className="live-box">
      <Group justify="space-between" mb={6}>
        <Text size="sm" fw={700}>
          📱 {t('دستگاه‌ها', 'Devices')}
        </Text>
        <Group gap={6}>
          <Badge variant="light" color={limit && list.length >= limit ? 'orange' : 'teal'}>
            {limit ? t(`${i.num(list.length)} از ${i.num(limit)}`, `${list.length} of ${limit}`) : i.num(list.length)}
          </Badge>
          {list.length > 0 && (
            <Button size="compact-xs" variant="subtle" color="red" onClick={() => remove.mutate('all')}>
              {t('آزاد کردن همه', 'Free all')}
            </Button>
          )}
        </Group>
      </Group>
      {!list.length && (
        <Text size="xs" c="dimmed">
          {t('هنوز برنامه‌ای با شناسه‌ی دستگاه لینک را نگرفته', 'No app with a device id has taken the link yet')}
        </Text>
      )}
      {list.map((d) => (
        <Group key={d.id} justify="space-between" py={4} wrap="nowrap">
          <Box style={{ minWidth: 0 }}>
            <Text size="xs" fw={700} truncate>
              {[d.model, d.platform, d.osVersion].filter(Boolean).join(' · ') || d.userAgent || d.hwid}
            </Text>
            <Text size="xs" c="dimmed" className="ltr" truncate>
              {d.ip} · {i.ago(d.lastSeen)}
            </Text>
          </Box>
          <ActionIcon variant="subtle" color="red" size="sm" onClick={() => remove.mutate(d.id)} aria-label="remove">
            <IconTrash size={14} />
          </ActionIcon>
        </Group>
      ))}
    </Box>
  );
}

interface UsageData {
  daily: { day: string; upBytes: number; downBytes: number }[];
  nodes: { nodeId: number; nodeName: string; upBytes: number; downBytes: number }[];
}

/** The user's traffic per day, and how it splits between nodes. */
function UsageChart({ userId }: { userId: number }) {
  const i = useI18n();
  const { t } = i;
  const [days, setDays] = useState('14');
  const q = useQuery({ queryKey: ['users', userId, 'usage', days], queryFn: () => get<UsageData>(`/users/${userId}/usage?days=${days}`) });
  const total = (q.data?.daily ?? []).reduce((n, d) => n + d.upBytes + d.downBytes, 0);
  return (
    <Box className="live-box">
      <Group justify="space-between" mb={6}>
        <Text size="sm" fw={700}>
          📈 {t('مصرف روزانه', 'Daily usage')}
          <Text span size="xs" c="dimmed" ms={6}>
            {i.bytes(total)}
          </Text>
        </Text>
        <SegmentedControl
          size="xs"
          value={days}
          onChange={setDays}
          data={[
            { value: '7', label: t('۷ روز', '7d') },
            { value: '14', label: t('۱۴ روز', '14d') },
            { value: '30', label: t('۳۰ روز', '30d') },
          ]}
        />
      </Group>
      {q.data ? (
        <TrafficChart data={q.data.daily} height={150} />
      ) : (
        <Center h={150}>
          <Loader size="sm" />
        </Center>
      )}
      {(q.data?.nodes ?? []).length > 1 && (
        <Group gap={6} mt={8}>
          {q.data!.nodes.map((n) => (
            <Badge key={n.nodeId} variant="light" color="gray">
              {n.nodeName || `#${n.nodeId}`}: {i.bytes(n.upBytes + n.downBytes)}
            </Badge>
          ))}
        </Group>
      )}
    </Box>
  );
}
