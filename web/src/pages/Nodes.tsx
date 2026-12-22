import {
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Group,
  Loader,
  Menu,
  Modal,
  MultiSelect,
  NumberInput,
  SegmentedControl,
  Select,
  SimpleGrid,
  Skeleton,
  Stack,
  Stepper,
  Switch,
  Text,
  Textarea,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useMediaQuery } from '@mantine/hooks';
import { modals } from '@mantine/modals';
import {
  IconAlertTriangle,
  IconCloudDownload,
  IconCpu,
  IconArrowDown,
  IconArrowUp,
  IconDots,
  IconEdit,
  IconPlus,
  IconPower,
  IconRefresh,
  IconRotateClockwise,
  IconServer2,
  IconTerminal2,
  IconTrash,
  IconUsers,
} from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { MiniStats } from '../components/ServerStats';
import { CopyField, Empty, PageHeader } from '../components/ui';
import { del, get, post, put } from '../lib/api';
import { useCan } from '../lib/auth';
import { fieldError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction, useInbounds, useProfiles } from '../lib/queries';
import type { Node, NodeSetup } from '../lib/types';
import { CoresModal } from '../components/CoresModal';

export function flag(cc: string) {
  if (!/^[A-Z]{2}$/.test(cc)) return '🌐';
  return String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0)));
}

function nodeState(n: Node): { key: 'up' | 'down' | 'off' | 'stopping' | 'waiting'; color: string } {
  if (n.managed && !n.lastSeenAt) return { key: 'waiting', color: 'blue' };
  if (!n.enabled) return n.stopped || !n.connected ? { key: 'off', color: 'gray' } : { key: 'stopping', color: 'orange' };
  return n.connected ? { key: 'up', color: 'teal' } : { key: 'down', color: 'red' };
}

export default function Nodes() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const manage = can('nodes.manage', 'all');
  const q = useQuery({ queryKey: ['nodes'], queryFn: () => get<Node[]>('/nodes'), refetchInterval: 8_000 });
  const profiles = useProfiles();
  const [edit, setEdit] = useState<Node | 'new' | null>(null);
  const [setupFor, setSetupFor] = useState<Node | null>(null);
  const [coresFor, setCoresFor] = useState<number | null>(null);
  const remove = useAction((id: number) => del(`/nodes/${id}`), {
    invalidate: ['nodes'],
    success: t('نود حذف شد و Xray آن متوقف شد', 'Node deleted and its Xray stopped'),
  });
  const action = useAction(({ id, action }: { id: number; action: string }) => post(`/nodes/${id}/actions/${action}`), {
    invalidate: ['nodes'],
    success: t('انجام شد', 'Done'),
  });
  const toggle = useAction((n: Node) => put(`/nodes/${n.id}`, { ...nodeBody(n), enabled: !n.enabled }), { invalidate: ['nodes'] });
  const stateLabel = (k: string) =>
    ({
      up: t('متصل', 'Online'),
      down: t('قطع', 'Down'),
      off: t('خاموش', 'Off'),
      stopping: t('در حال خاموش شدن', 'Stopping'),
      waiting: t('در انتظار نصب', 'Waiting for install'),
    })[k] ?? k;

  return (
    <>
      <PageHeader
        icon={<IconServer2 size={24} />}
        title={t('نودها', 'Nodes')}
        subtitle={t('سرورهایی که کاربرها به آن‌ها وصل می‌شوند؛ همه‌چیز از همین‌جا کنترل می‌شود', 'The servers your users connect to, all controlled from here')}
        actions={
          manage && (
            <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setEdit('new')}>
              {t('نود جدید', 'New node')}
            </Button>
          )
        }
      />
      {!q.data ? (
        <SimpleGrid cols={{ base: 1, sm: 2, xl: 3 }}>
          {[0, 1, 2].map((k) => (
            <Skeleton key={k} h={240} radius="lg" />
          ))}
        </SimpleGrid>
      ) : q.data.length === 0 ? (
        <Card>
          <Empty
            icon={<IconServer2 size={28} />}
            title={t('هنوز نودی اضافه نکرده‌ای', 'No nodes yet')}
            hint={t(
              'نود را اینجا بساز؛ یک دستور یک‌خطی می‌گیری که روی سرور جدید اجرا می‌کنی و تمام.',
              'Create the node here; you get a one-line command to run on the new server, and that is it.',
            )}
            action={
              manage && (
                <Button variant="gradient" onClick={() => setEdit('new')}>
                  {t('نود جدید', 'New node')}
                </Button>
              )
            }
          />
        </Card>
      ) : (
        <SimpleGrid cols={{ base: 1, sm: 2, xl: 3 }} spacing="md">
          {q.data.map((n) => {
            const st = nodeState(n);
            return (
              <Card key={n.id} className={`node-card node-${st.key}`}>
                <Group justify="space-between" align="flex-start" wrap="nowrap">
                  <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                    <div className="flag-tile">{flag(n.country)}</div>
                    <div style={{ minWidth: 0 }}>
                      <Text fw={800} truncate>
                        {n.name}
                      </Text>
                      <Text size="xs" c="dimmed" className="mono">
                        {n.address}:{n.apiPort}
                      </Text>
                    </div>
                  </Group>
                  <Group gap={6} wrap="nowrap">
                    {manage && (
                      <Tooltip label={n.enabled ? t('خاموش کردن نود', 'Switch the node off') : t('روشن کردن نود', 'Switch the node on')}>
                        <Switch
                          size="md"
                          checked={n.enabled}
                          onChange={() =>
                            n.enabled
                              ? modals.openConfirmModal({
                                  title: t('خاموش کردن نود', 'Switch the node off'),
                                  children: (
                                    <Text size="sm">
                                      {t(
                                        `Xray روی «${n.name}» متوقف می‌شود و کاربرهایش تا روشن شدن دوباره وصل نمی‌شوند.`,
                                        `Xray stops on “${n.name}”; its users cannot connect until it is switched on.`,
                                      )}
                                    </Text>
                                  ),
                                  confirmProps: { color: 'red' },
                                  onConfirm: () => toggle.mutate(n),
                                })
                              : toggle.mutate(n)
                          }
                          aria-label="on/off"
                        />
                      </Tooltip>
                    )}
                    {manage && (
                      <Menu position="bottom-end" width={230}>
                        <Menu.Target>
                          <Button size="compact-sm" variant="subtle" color="gray" px={4} aria-label="menu">
                            <IconDots size={18} />
                          </Button>
                        </Menu.Target>
                        <Menu.Dropdown>
                          <Menu.Item leftSection={<IconRefresh size={16} />} onClick={() => action.mutate({ id: n.id, action: 'sync' })}>
                            {t('همگام‌سازی همین حالا', 'Sync now')}
                          </Menu.Item>
                          <Menu.Item
                            leftSection={<IconRotateClockwise size={16} />}
                            disabled={!n.enabled}
                            onClick={() => action.mutate({ id: n.id, action: 'restart-xray' })}
                          >
                            {t('ری‌استارت Xray', 'Restart Xray')}
                          </Menu.Item>
                          <Menu.Item
                            leftSection={<IconPower size={16} />}
                            onClick={() =>
                              modals.openConfirmModal({
                                title: t('ری‌استارت سرویس نود', 'Restart the node service'),
                                children: (
                                  <Text size="sm">
                                    {t(
                                      'برنامه‌ی نود روی سرور دوباره اجرا می‌شود (چند ثانیه قطعی).',
                                      'The node program restarts on the server (a few seconds of downtime).',
                                    )}
                                  </Text>
                                ),
                                onConfirm: () => action.mutate({ id: n.id, action: 'restart-service' }),
                              })
                            }
                          >
                            {t('ری‌استارت سرویس نود', 'Restart node service')}
                          </Menu.Item>
                          <Menu.Item
                            leftSection={<IconCloudDownload size={16} />}
                            onClick={() =>
                              modals.openConfirmModal({
                                title: t('به‌روزرسانی نود', 'Update the node'),
                                children: (
                                  <Text size="sm">
                                    {t(
                                      `نسخه‌ی فعلی ${n.nodeVersion || '—'}. آخرین نسخه روی سرور نصب و نود ری‌استارت می‌شود (چند ثانیه قطعی). سرور باید به GitHub دسترسی داشته باشد.`,
                                      `Now ${n.nodeVersion || '—'}. The newest version is installed on the server and the node restarts (a few seconds of downtime). The server must reach GitHub.`,
                                    )}
                                  </Text>
                                ),
                                onConfirm: () => action.mutate({ id: n.id, action: 'update' }),
                              })
                            }
                          >
                            {t('به‌روزرسانی نود', 'Update node')}
                          </Menu.Item>
                          <Menu.Item leftSection={<IconCpu size={16} />} onClick={() => setCoresFor(n.id)}>
                            {t('هسته‌ها و به‌روزرسانی (Xray، sing-box، OpenVPN)', 'Cores and updates (Xray, sing-box, OpenVPN)')}
                          </Menu.Item>
                          <Menu.Divider />
                          {n.managed && (
                            <Menu.Item leftSection={<IconTerminal2 size={16} />} onClick={() => setSetupFor(n)}>
                              {t('دستور نصب', 'Install command')}
                            </Menu.Item>
                          )}
                          <Menu.Item leftSection={<IconEdit size={16} />} onClick={() => setEdit(n)}>
                            {t('ویرایش', 'Edit')}
                          </Menu.Item>
                          <Menu.Item
                            color="red"
                            leftSection={<IconTrash size={16} />}
                            onClick={() =>
                              modals.openConfirmModal({
                                title: t('حذف نود', 'Delete node'),
                                children: (
                                  <Text size="sm">
                                    {t(
                                      `«${n.name}» حذف می‌شود و اگر در دسترس باشد Xray آن متوقف می‌شود. برنامه‌ی نود روی سرور می‌ماند؛ با install.sh uninstall node پاکش کن.`,
                                      `“${n.name}” is deleted and its Xray stopped when reachable. The program stays on the server; remove it with install.sh uninstall node.`,
                                    )}
                                  </Text>
                                ),
                                confirmProps: { color: 'red' },
                                onConfirm: () => remove.mutate(n.id),
                              })
                            }
                          >
                            {t('حذف', 'Delete')}
                          </Menu.Item>
                        </Menu.Dropdown>
                      </Menu>
                    )}
                  </Group>
                </Group>

                <Group gap={6} mt="md">
                  <Badge
                    color={st.color}
                    variant="light"
                    leftSection={
                      <span
                        className="status-dot"
                        data-pulse={st.key === 'up' ? 'true' : 'false'}
                        style={{ background: 'currentColor', color: `var(--mantine-color-${st.color}-5)` }}
                      />
                    }
                  >
                    {stateLabel(st.key)}
                  </Badge>
                  <Badge variant="outline" color="gray">
                    {profiles.data?.find((p) => p.id === n.profileId)?.name ?? t('بدون پروفایل', 'No profile')}
                  </Badge>
                  {n.trafficMultiplier !== 1 && (
                    <Badge color="grape" variant="light">
                      ×{i.num(n.trafficMultiplier)}
                    </Badge>
                  )}
                </Group>

                <SimpleGrid cols={3} mt="md" spacing="xs">
                  <Metric icon={<IconUsers size={14} />} label={t('آنلاین', 'Online')} value={i.num(n.onlineUsers)} />
                  <Metric icon={<IconArrowDown size={14} />} label={t('دانلود', 'Down')} value={i.bytes(n.trafficDownBytes, 1, true)} />
                  <Metric icon={<IconArrowUp size={14} />} label={t('آپلود', 'Up')} value={i.bytes(n.trafficUpBytes, 1, true)} />
                </SimpleGrid>

                {n.system && n.connected && <MiniStats info={n.system} />}

                {!n.connected && !n.lastSeenAt && n.managed && (
                  <Alert mt="md" color="blue" variant="light" p="xs" radius="md" icon={<Loader size={14} />}>
                    <Text size="xs">
                      {t('منتظر نصب روی سرور… دستور نصب را از منوی نود بردار.', 'Waiting for the install… take the install command from the node menu.')}
                    </Text>
                    {manage && (
                      <Button size="compact-xs" variant="light" mt={6} onClick={() => setSetupFor(n)}>
                        {t('نمایش دستور نصب', 'Show install command')}
                      </Button>
                    )}
                  </Alert>
                )}
                {n.lastError && (n.lastSeenAt || !n.managed) && (
                  <Alert mt="md" color="red" variant="light" icon={<IconAlertTriangle size={16} />} p="xs" radius="md">
                    <Text size="xs" style={{ wordBreak: 'break-word' }}>
                      {n.lastError}
                    </Text>
                    {/geoip|geosite|\.dat/.test(n.lastError) && (
                      <Text size="xs" fw={700} mt={6}>
                        {t('فایل geo لازم است: پروفایل و اینباند ← فایل‌های نود', 'A geo file is needed: Profiles → Node files')}
                      </Text>
                    )}
                    {/not allowed|403/.test(n.lastError) && (
                      <Text size="xs" fw={700} mt={6}>
                        {t(
                          'نود به IP پنل اجازه نمی‌دهد. دستور نصب را دوباره روی نود بزن تا IP درست را بگیرد.',
                          'The node does not allow the panel’s IP. Run the install command on the node again.',
                        )}
                      </Text>
                    )}
                  </Alert>
                )}

                {n.cores && (n.cores.openvpn.installed || n.cores.openvpn.installing || (n.cores.wireguard.running ?? []).length > 0) && (
                  <Group gap={6} mt="md">
                    <Text size="xs" c="dimmed" fw={700}>
                      {t('هسته‌ها', 'Cores')}
                    </Text>
                    {(n.cores.wireguard.running ?? []).length > 0 && (
                      <Badge size="sm" variant="light" color="teal">
                        WireGuard
                      </Badge>
                    )}
                    {(n.cores.openvpn.installed || n.cores.openvpn.installing) && (
                      <Tooltip
                        label={n.cores.openvpn.error || n.cores.openvpn.version || ''}
                        disabled={!n.cores.openvpn.error && !n.cores.openvpn.version}
                        withArrow
                      >
                        <Badge
                          size="sm"
                          variant="light"
                          color={n.cores.openvpn.error ? 'red' : n.cores.openvpn.installing ? 'yellow' : 'teal'}
                          style={{ cursor: manage ? 'pointer' : undefined }}
                          onClick={() => manage && setCoresFor(n.id)}
                        >
                          OpenVPN{n.cores.openvpn.installing ? ' …' : ''}
                        </Badge>
                      </Tooltip>
                    )}
                  </Group>
                )}

                {(n.psiphon ?? []).length > 0 && (
                  <Group gap={6} mt="md">
                    <Text size="xs" c="dimmed" fw={700}>
                      Psiphon
                    </Text>
                    {(n.psiphon ?? []).map((p) => (
                      <Tooltip key={p.country || 'any'} label={p.error || p.state} withArrow>
                        <Badge
                          size="sm"
                          variant="light"
                          color={p.state === 'connected' ? 'teal' : p.state === 'failed' || p.state === 'unsupported' ? 'red' : 'yellow'}
                        >
                          {p.country ? flag(p.country) + ' ' + p.country : '🌐'}
                        </Badge>
                      </Tooltip>
                    ))}
                  </Group>
                )}

                <Group justify="space-between" mt="md" pt="sm" style={{ borderTop: '1px solid var(--asp-border)' }}>
                  <Text size="xs" c="dimmed">
                    {n.xrayVersion ? `Xray ${n.xrayVersion}` : '—'}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {i.ago(n.lastSeenAt)}
                  </Text>
                </Group>
              </Card>
            );
          })}
        </SimpleGrid>
      )}
      {edit && (
        <NodeModal
          node={edit === 'new' ? undefined : edit}
          onClose={() => setEdit(null)}
          onCreated={(n) => {
            setEdit(null);
            if (n.managed) setSetupFor(n);
          }}
        />
      )}
      {setupFor && <SetupModal node={setupFor} onClose={() => setSetupFor(null)} />}
      {coresFor !== null && q.data?.find((x) => x.id === coresFor) && (
        <CoresModal node={q.data.find((x) => x.id === coresFor)!} onClose={() => setCoresFor(null)} />
      )}
    </>
  );
}

function nodeBody(n: Node) {
  return {
    name: n.name,
    address: n.address,
    country: n.country,
    trafficMultiplier: n.trafficMultiplier,
    enabled: n.enabled,
    profileId: n.profileId ?? null,
    inboundIds: n.inboundIds.length ? n.inboundIds : null,
    note: n.note,
    sortOrder: n.sortOrder,
  };
}

function Metric({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div style={{ padding: '10px 12px', borderRadius: 12, background: 'var(--asp-muted-bg)', border: '1px solid var(--asp-border)' }}>
      <Group gap={4} c="dimmed" wrap="nowrap">
        {icon}
        <Text size="xs" truncate>
          {label}
        </Text>
      </Group>
      <Text fw={800} size="sm" mt={4} truncate>
        {value}
      </Text>
    </div>
  );
}

function NodeModal({ node, onClose, onCreated }: { node?: Node; onClose: () => void; onCreated: (n: Node) => void }) {
  const i = useI18n();
  const { t } = i;
  const mobile = useMediaQuery('(max-width: 48em)');
  const profiles = useProfiles();
  const inbounds = useInbounds();
  const [mode, setMode] = useState<'auto' | 'key'>('auto');
  const [v, setV] = useState({
    name: node?.name ?? '',
    address: node?.address ?? '',
    key: '',
    apiPort: node?.apiPort ?? 62050,
    profileId: node?.profileId ? String(node.profileId) : profiles.data?.[0] ? String(profiles.data[0].id) : null,
    inboundIds: (node?.inboundIds ?? []).map(String),
    country: node?.country ?? '',
    trafficMultiplier: node?.trafficMultiplier ?? 1,
    enabled: node?.enabled ?? true,
    note: node?.note ?? '',
    sortOrder: node?.sortOrder ?? 0,
  });
  const save = useAction((body: unknown) => (node ? put<Node>(`/nodes/${node.id}`, body) : post<Node>('/nodes', body)), {
    invalidate: ['nodes'],
    success: node ? t('ذخیره شد', 'Saved') : undefined,
    onDone: (n) => (node ? onClose() : onCreated(n)),
  });
  const fe = (f: string) => fieldError(save.error, f, i);
  const profileInbounds = (inbounds.data ?? []).filter((x) => String(x.profileId) === v.profileId);

  return (
    <Modal opened onClose={onClose} fullScreen={mobile} title={node ? t(`ویرایش ${node.name}`, `Edit ${node.name}`) : t('نود جدید', 'New node')} size="lg">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate({
            ...v,
            key: mode === 'key' || node ? v.key : '',
            apiPort: v.apiPort,
            profileId: v.profileId ? Number(v.profileId) : null,
            inboundIds: v.inboundIds.length ? v.inboundIds.map(Number) : null,
            country: v.country.toUpperCase(),
          });
        }}
      >
        <Stack>
          {!node && (
            <SegmentedControl
              value={mode}
              onChange={(x) => setMode(x as 'auto' | 'key')}
              data={[
                { value: 'auto', label: t('نصب خودکار (پیشنهادی)', 'Automatic install (recommended)') },
                { value: 'key', label: t('نود را قبلاً نصب کرده‌ام', 'I installed the node already') },
              ]}
            />
          )}
          {!node && mode === 'auto' && (
            <Text size="xs" c="dimmed">
              {t(
                'بعد از ساخت، یک دستور یک‌خطی می‌گیری؛ روی سرور نود اجرایش کن و تمام. کلید و گواهی را پنل خودش می‌سازد.',
                'After creating, you get a one-line command; run it on the node server and you are done. The panel makes the key and certificate.',
              )}
            </Text>
          )}
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            <TextInput
              label={t('نام', 'Name')}
              required
              value={v.name}
              onChange={(e) => setV({ ...v, name: e.currentTarget.value })}
              error={fe('name')}
              data-autofocus
            />
            <TextInput
              label={t('آدرس سرور نود', 'Node server address')}
              description={t('IP یا دامنه؛ در لینک کاربرها هم استفاده می‌شود', 'IP or domain; also used in user links')}
              required
              classNames={{ input: 'ltr' }}
              value={v.address}
              onChange={(e) => setV({ ...v, address: e.currentTarget.value.trim() })}
              error={
                fe('address') ||
                (v.address.includes(':')
                  ? t(
                      'این آدرس IPv6 است؛ اگر سرور پنل IPv6 ندارد هرگز وصل نمی‌شود. آدرس IPv4 نود را بنویس.',
                      'This is an IPv6 address; if the panel server has no IPv6 it never connects. Use the node’s IPv4 address.',
                    )
                  : undefined)
              }
            />
          </SimpleGrid>
          {(mode === 'key' || node) && (
            <Textarea
              label={t('کلید نود', 'Node key')}
              description={
                node
                  ? t('خالی بگذار تا کلید قبلی بماند', 'Leave empty to keep the current key')
                  : t('خروجی دستور asanspart node init روی سرور', 'The output of asanspart node init on the server')
              }
              placeholder="asnode1.…"
              required={!node}
              autosize
              minRows={2}
              classNames={{ input: 'mono' }}
              value={v.key}
              onChange={(e) => setV({ ...v, key: e.currentTarget.value.trim() })}
              error={fe('key')}
            />
          )}
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            <Select
              label={t('پروفایل', 'Profile')}
              data={(profiles.data ?? []).map((p) => ({ value: String(p.id), label: p.name }))}
              value={v.profileId}
              onChange={(x) => setV({ ...v, profileId: x, inboundIds: [] })}
              error={fe('profileId')}
            />
            <MultiSelect
              label={t('اینباندهای فعال', 'Enabled inbounds')}
              placeholder={v.inboundIds.length ? undefined : t('همه‌ی اینباندهای پروفایل', 'All inbounds of the profile')}
              data={profileInbounds.map((x) => ({ value: String(x.id), label: `${x.tag} · ${x.protocol}:${x.port}` }))}
              value={v.inboundIds}
              onChange={(x) => setV({ ...v, inboundIds: x })}
              error={fe('inboundIds')}
            />
          </SimpleGrid>
          <SimpleGrid cols={{ base: 2, xs: 4 }}>
            <TextInput
              label={t('کشور', 'Country')}
              placeholder="DE"
              maxLength={2}
              classNames={{ input: 'ltr' }}
              value={v.country}
              onChange={(e) => setV({ ...v, country: e.currentTarget.value.toUpperCase() })}
              leftSection={<span>{flag(v.country)}</span>}
            />
            <NumberInput
              label={t('ضریب ترافیک', 'Multiplier')}
              min={0}
              step={0.1}
              decimalScale={2}
              value={v.trafficMultiplier}
              onChange={(x) => setV({ ...v, trafficMultiplier: Number(x) || 0 })}
              error={fe('trafficMultiplier')}
            />
            {!node && mode === 'auto' && (
              <NumberInput
                label={t('پورت API نود', 'Node API port')}
                min={1}
                max={65535}
                value={v.apiPort}
                onChange={(x) => setV({ ...v, apiPort: Number(x) || 62050 })}
                error={fe('apiPort')}
              />
            )}
            <NumberInput label={t('ترتیب', 'Order')} value={v.sortOrder} onChange={(x) => setV({ ...v, sortOrder: Number(x) || 0 })} />
          </SimpleGrid>
          <TextInput label={t('یادداشت', 'Note')} value={v.note} onChange={(e) => setV({ ...v, note: e.currentTarget.value })} />
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              {t('انصراف', 'Cancel')}
            </Button>
            <Button type="submit" variant="gradient" loading={save.isPending}>
              {node ? t('ذخیره', 'Save') : mode === 'auto' ? t('ساخت و گرفتن دستور نصب', 'Create and get the install command') : t('افزودن نود', 'Add node')}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function SetupModal({ node, onClose }: { node: Node; onClose: () => void }) {
  const { t } = useI18n();
  const q = useQuery({ queryKey: ['node-setup', node.id], queryFn: () => get<NodeSetup>(`/nodes/${node.id}/setup`) });
  const live = useQuery({ queryKey: ['nodes'], queryFn: () => get<Node[]>('/nodes'), refetchInterval: 4_000 });
  const now = live.data?.find((x) => x.id === node.id);
  const step = now?.connected ? 2 : 1;
  return (
    <Modal opened onClose={onClose} title={t(`نصب ${node.name}`, `Install ${node.name}`)} size="lg">
      {!q.data ? (
        <Skeleton h={160} />
      ) : (
        <Stack>
          <Stepper active={step} size="sm" allowNextStepsSelect={false}>
            <Stepper.Step label={t('ساخت در پنل', 'Created in the panel')} />
            <Stepper.Step label={t('اجرای دستور روی سرور', 'Run the command on the server')} />
            <Stepper.Step label={t('متصل', 'Connected')} />
          </Stepper>
          <Text size="sm">
            {t('روی سرور نود، به‌عنوان root، این دستور را بزن (Debian یا Ubuntu):', 'On the node server, as root, run (Debian or Ubuntu):')}
          </Text>
          <CopyField label="" value={q.data.command} />
          <Box>
            <Text size="xs" c="dimmed">
              {t(
                'این دستور برنامه را نصب می‌کند، کلید و گواهی نود را می‌گذارد، سرویس را راه می‌اندازد و پورت را فقط برای IP پنل باز می‌کند. سؤالی نمی‌پرسد.',
                'It installs the program, puts the node’s key and certificate in place, starts the service and opens the port to the panel only. It asks nothing.',
              )}
            </Text>
            <Text size="xs" c="dimmed" mt={6}>
              {t('IP پنل که نود فقط به آن جواب می‌دهد: ', 'Panel IP the node answers: ')}
              <Code className="ltr">{q.data.panelIps.join(', ') || t('همه', 'any')}</Code>
            </Text>
          </Box>
          <Alert color="orange" variant="light" p="xs">
            <Text size="xs">{t('این دستور کلید خصوصی نود را دارد؛ آن را جایی منتشر نکن.', 'The command holds the node’s private key; do not share it.')}</Text>
          </Alert>
          {step === 2 ? (
            <Alert color="teal" variant="light">
              {t('نود وصل شد. کاربرها در همگام‌سازی بعدی روی آن قرار می‌گیرند.', 'The node is connected. Users are put on it at the next sync.')}
            </Alert>
          ) : (
            <Group gap="xs">
              <Loader size="xs" />
              <Text size="xs" c="dimmed">
                {t('منتظر اتصال نود…', 'Waiting for the node…')}
              </Text>
            </Group>
          )}
          <Group justify="flex-end">
            <Button variant={step === 2 ? 'gradient' : 'default'} onClick={onClose}>
              {step === 2 ? t('تمام', 'Done') : t('بستن', 'Close')}
            </Button>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}
