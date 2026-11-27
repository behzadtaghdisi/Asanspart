import {
  Alert, Badge, Button, Card, Group, Menu, Modal, MultiSelect, NumberInput, Select, SimpleGrid, Skeleton, Stack, Switch, Text, Textarea, TextInput, Tooltip,
} from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconAlertTriangle, IconArrowDown, IconArrowUp, IconDots, IconEdit, IconPlus, IconServer2, IconTerminal2, IconTrash, IconUsers } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { CopyField, Empty, PageHeader } from '../components/ui';
import { MiniStats } from '../components/ServerStats';
import { del, get, post, put } from '../lib/api';
import { useCan } from '../lib/auth';
import { fieldError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction, useInbounds, useProfiles } from '../lib/queries';
import type { Node } from '../lib/types';

function flag(cc: string) {
  if (!/^[A-Z]{2}$/.test(cc)) return '🌐';
  return String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0)));
}

export default function Nodes() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const manage = can('nodes.manage', 'all');
  const q = useQuery({ queryKey: ['nodes'], queryFn: () => get<Node[]>('/nodes'), refetchInterval: 10_000 });
  const profiles = useProfiles();
  const [edit, setEdit] = useState<Node | 'new' | null>(null);
  const [help, setHelp] = useState(false);
  const remove = useAction((id: number) => del(`/nodes/${id}`), { invalidate: ['nodes'], success: t('نود حذف شد', 'Node deleted') });

  return (
    <>
      <PageHeader
        icon={<IconServer2 size={24} />}
        title={t('نودها', 'Nodes')}
        subtitle={t('سرورهایی که کاربرها به آن‌ها وصل می‌شوند', 'The servers your users connect to')}
        actions={
          <>
            <Button variant="default" leftSection={<IconTerminal2 size={17} />} onClick={() => setHelp(true)}>
              {t('نصب نود', 'Install a node')}
            </Button>
            {manage && (
              <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setEdit('new')}>
                {t('نود جدید', 'New node')}
              </Button>
            )}
          </>
        }
      />
      {!q.data ? (
        <SimpleGrid cols={{ base: 1, sm: 2, xl: 3 }}>
          {[0, 1, 2].map((k) => (
            <Skeleton key={k} h={210} radius="lg" />
          ))}
        </SimpleGrid>
      ) : q.data.length === 0 ? (
        <Card>
          <Empty
            icon={<IconServer2 size={28} />}
            title={t('هنوز نودی اضافه نکرده‌ای', 'No nodes yet')}
            hint={t('روی سرور نود را نصب کن، کلیدش را کپی کن و اینجا اضافه‌اش کن.', 'Install the node on a server, copy its key and add it here.')}
            action={
              manage && (
                <Group>
                  <Button variant="default" onClick={() => setHelp(true)}>
                    {t('راهنمای نصب', 'How to install')}
                  </Button>
                  <Button variant="gradient" onClick={() => setEdit('new')}>
                    {t('نود جدید', 'New node')}
                  </Button>
                </Group>
              )
            }
          />
        </Card>
      ) : (
        <SimpleGrid cols={{ base: 1, sm: 2, xl: 3 }} spacing="md">
          {q.data.map((n) => {
            const state = !n.enabled ? 'off' : n.connected ? 'up' : 'down';
            const color = state === 'up' ? 'teal' : state === 'down' ? 'red' : 'gray';
            return (
              <Card key={n.id} style={{ opacity: n.enabled ? 1 : 0.65 }}>
                <Group justify="space-between" align="flex-start" wrap="nowrap">
                  <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                    <Text fz={30} lh={1}>
                      {flag(n.country)}
                    </Text>
                    <div style={{ minWidth: 0 }}>
                      <Text fw={800} truncate>
                        {n.name}
                      </Text>
                      <Text size="xs" c="dimmed" className="mono">
                        {n.address}:{n.apiPort}
                      </Text>
                    </div>
                  </Group>
                  <Group gap={4} wrap="nowrap">
                    <Badge color={color} leftSection={<span className="status-dot" data-pulse={state === 'up' ? 'true' : 'false'} style={{ background: 'currentColor', color: `var(--mantine-color-${color}-5)` }} />}>
                      {state === 'up' ? t('متصل', 'Online') : state === 'down' ? t('قطع', 'Down') : t('خاموش', 'Disabled')}
                    </Badge>
                    {manage && (
                      <Menu position="bottom-end">
                        <Menu.Target>
                          <Button size="compact-sm" variant="subtle" color="gray" px={4} aria-label="menu">
                            <IconDots size={16} />
                          </Button>
                        </Menu.Target>
                        <Menu.Dropdown>
                          <Menu.Item leftSection={<IconEdit size={16} />} onClick={() => setEdit(n)}>
                            {t('ویرایش', 'Edit')}
                          </Menu.Item>
                          <Menu.Item
                            color="red"
                            leftSection={<IconTrash size={16} />}
                            onClick={() =>
                              modals.openConfirmModal({
                                title: t('حذف نود', 'Delete node'),
                                children: <Text size="sm">{t(`نود «${n.name}» از پنل حذف می‌شود. Xray روی سرور با آخرین وضعیت می‌ماند تا خاموشش کنی.`, `“${n.name}” is removed from the panel. Xray on the server keeps its last state until you stop it.`)}</Text>,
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

                <SimpleGrid cols={3} mt="lg" spacing="xs">
                  <Metric icon={<IconUsers size={14} />} label={t('آنلاین', 'Online')} value={i.num(n.onlineUsers)} />
                  <Metric icon={<IconArrowDown size={14} />} label={t('دانلود', 'Down')} value={i.bytes(n.trafficDownBytes, 1, true)} />
                  <Metric icon={<IconArrowUp size={14} />} label={t('آپلود', 'Up')} value={i.bytes(n.trafficUpBytes, 1, true)} />
                </SimpleGrid>

                {n.system && n.connected && <MiniStats info={n.system} />}

                {n.lastError && (
                  <Alert mt="md" color="red" variant="light" icon={<IconAlertTriangle size={16} />} p="xs" radius="md">
                    <Text size="xs" style={{ wordBreak: 'break-word' }}>
                      {n.lastError}
                    </Text>
                    {/geoip|geosite|\.dat/.test(n.lastError) && (
                      <Text size="xs" fw={700} mt={6}>
                        {t('فایل geo لازم است: پروفایل و اینباند ← فایل‌های نود', 'A geo file is needed: Profiles → Node files')}
                      </Text>
                    )}
                  </Alert>
                )}

                <Group justify="space-between" mt="md" pt="sm" style={{ borderTop: '1px solid var(--asp-border)' }}>
                  <Group gap={6}>
                    <Badge variant="outline" size="sm">
                      {profiles.data?.find((p) => p.id === n.profileId)?.name ?? t('بدون پروفایل', 'No profile')}
                    </Badge>
                    {n.trafficMultiplier !== 1 && (
                      <Tooltip label={t('ضریب ترافیک', 'Traffic multiplier')}>
                        <Badge size="sm" color="grape">
                          ×{i.num(n.trafficMultiplier)}
                        </Badge>
                      </Tooltip>
                    )}
                  </Group>
                  <Text size="xs" c="dimmed">
                    {n.xrayVersion ? `Xray ${n.xrayVersion}` : ''} · {i.ago(n.lastSeenAt)}
                  </Text>
                </Group>
              </Card>
            );
          })}
        </SimpleGrid>
      )}
      {edit && <NodeModal node={edit === 'new' ? undefined : edit} onClose={() => setEdit(null)} />}
      <InstallHelp opened={help} onClose={() => setHelp(false)} />
    </>
  );
}

function Metric({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div style={{ padding: '10px 12px', borderRadius: 12, background: 'var(--asp-muted-bg)', border: '1px solid var(--asp-border)' }}>
      <Group gap={4} c="dimmed">
        {icon}
        <Text size="xs">{label}</Text>
      </Group>
      <Text fw={800} size="sm" mt={4}>
        {value}
      </Text>
    </div>
  );
}

function NodeModal({ node, onClose }: { node?: Node; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const profiles = useProfiles();
  const inbounds = useInbounds();
  const [v, setV] = useState({
    name: node?.name ?? '',
    address: node?.address ?? '',
    key: '',
    profileId: node?.profileId ? String(node.profileId) : profiles.data?.[0] ? String(profiles.data[0].id) : null,
    inboundIds: (node?.inboundIds ?? []).map(String),
    country: node?.country ?? '',
    trafficMultiplier: node?.trafficMultiplier ?? 1,
    enabled: node?.enabled ?? true,
    note: node?.note ?? '',
    sortOrder: node?.sortOrder ?? 0,
  });
  const save = useAction(
    (body: unknown) => (node ? put(`/nodes/${node.id}`, body) : post('/nodes', body)),
    { invalidate: ['nodes'], success: node ? t('ذخیره شد', 'Saved') : t('نود اضافه شد؛ تا ۱۰ ثانیه دیگر وصل می‌شود', 'Node added; it connects within 10 seconds'), onDone: onClose },
  );
  const fe = (f: string) => fieldError(save.error, f, i);
  const profileInbounds = (inbounds.data ?? []).filter((x) => String(x.profileId) === v.profileId);

  return (
    <Modal opened onClose={onClose} title={node ? t(`ویرایش ${node.name}`, `Edit ${node.name}`) : t('نود جدید', 'New node')} size="lg">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate({
            ...v,
            profileId: v.profileId ? Number(v.profileId) : null,
            inboundIds: v.inboundIds.length ? v.inboundIds.map(Number) : null,
            country: v.country.toUpperCase(),
          });
        }}
      >
        <Stack>
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            <TextInput label={t('نام', 'Name')} required value={v.name} onChange={(e) => setV({ ...v, name: e.currentTarget.value })} error={fe('name')} data-autofocus />
            <TextInput
              label={t('آدرس سرور', 'Server address')}
              description={t('IP یا دامنه؛ در لینک کاربرها هم استفاده می‌شود', 'IP or domain; also used in user links')}
              required
              classNames={{ input: 'ltr' }}
              value={v.address}
              onChange={(e) => setV({ ...v, address: e.currentTarget.value.trim() })}
              error={fe('address')}
            />
          </SimpleGrid>
          <Textarea
            label={t('کلید نود', 'Node key')}
            description={node ? t('خالی بگذار تا کلید قبلی بماند', 'Leave empty to keep the current key') : t('خروجی دستور asanspart node init روی سرور', 'The output of asanspart node init on the server')}
            placeholder="asnode1.…"
            required={!node}
            autosize
            minRows={2}
            classNames={{ input: 'mono' }}
            value={v.key}
            onChange={(e) => setV({ ...v, key: e.currentTarget.value.trim() })}
            error={fe('key')}
          />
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
          <SimpleGrid cols={3}>
            <TextInput label={t('کشور', 'Country')} placeholder="DE" maxLength={2} classNames={{ input: 'ltr' }} value={v.country} onChange={(e) => setV({ ...v, country: e.currentTarget.value.toUpperCase() })} />
            <NumberInput label={t('ضریب ترافیک', 'Traffic multiplier')} min={0} step={0.1} decimalScale={2} value={v.trafficMultiplier} onChange={(x) => setV({ ...v, trafficMultiplier: Number(x) || 0 })} error={fe('trafficMultiplier')} />
            <NumberInput label={t('ترتیب', 'Order')} value={v.sortOrder} onChange={(x) => setV({ ...v, sortOrder: Number(x) || 0 })} />
          </SimpleGrid>
          <TextInput label={t('یادداشت', 'Note')} value={v.note} onChange={(e) => setV({ ...v, note: e.currentTarget.value })} />
          <Switch label={t('فعال', 'Enabled')} checked={v.enabled} onChange={(e) => setV({ ...v, enabled: e.currentTarget.checked })} />
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              {t('انصراف', 'Cancel')}
            </Button>
            <Button type="submit" variant="gradient" loading={save.isPending}>
              {node ? t('ذخیره', 'Save') : t('افزودن نود', 'Add node')}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function InstallHelp({ opened, onClose }: { opened: boolean; onClose: () => void }) {
  const { t } = useI18n();
  const panelIp = window.location.hostname;
  const cmd = `bash <(curl -fsSL https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/install.sh) node --panel-ip ${panelIp}`;
  return (
    <Modal opened={opened} onClose={onClose} title={t('نصب نود روی سرور', 'Install a node on a server')} size="lg">
      <Stack gap="md">
        <Text size="sm">{t('۱. روی سرور جدید (به‌عنوان root) این دستور را بزن:', '1. On the new server, as root, run:')}</Text>
        <CopyField label="" value={cmd} />
        <Text size="sm">{t('۲. در پایان یک «کلید نود» (asnode1.…) چاپ می‌شود. آن را در «نود جدید» همین صفحه وارد کن، همراه با آدرس سرور.', '2. It prints a node key (asnode1.…). Enter it under “New node” on this page, with the server address.')}</Text>
        <Text size="sm">{t(
          'فقط پنل به نود وصل می‌شود، نه برعکس. پورت ۶۲۰۵۰ سرور نود باید از IP پنل باز باشد، و پورت اینباندهای پروفایل از همه جا.',
          'Only the panel connects to the node, never the other way round. The node’s port 62050 must be open to the panel’s IP, and the profile’s inbound ports to everyone.',
        )}</Text>
        <Text size="sm" c="dimmed">
          {t('اگر IP پنل با آدرسی که الان در مرورگر می‌بینی فرق دارد (مثلاً پشت دامنه)، آدرس داخل دستور را عوض کن.', 'If the panel’s IP differs from the address in your browser (for example behind a domain), change the address in the command.')}
        </Text>
      </Stack>
    </Modal>
  );
}
