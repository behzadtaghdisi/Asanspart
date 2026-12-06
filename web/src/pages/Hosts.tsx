import { Badge, Button, Card, Group, Modal, NumberInput, ScrollArea, Select, SimpleGrid, Skeleton, Stack, Switch, Table, Text, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconArrowDown, IconArrowUp, IconEdit, IconLock, IconPlus, IconTrash, IconWorldWww } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Empty, PageHeader } from '../components/ui';
import { VarInput } from '../components/TemplateVars';
import { del, get, post, put } from '../lib/api';
import { useCan } from '../lib/auth';
import { fieldError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction, useInbounds } from '../lib/queries';
import type { Host } from '../lib/types';

export default function Hosts() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const manage = can('inbounds.manage', 'all');
  const q = useQuery({ queryKey: ['hosts'], queryFn: () => get<Host[]>('/hosts') });
  const inbounds = useInbounds();
  const [filter, setFilter] = useState<string | null>(null);
  const [edit, setEdit] = useState<Host | 'new' | null>(null);
  const remove = useAction((id: number) => del(`/hosts/${id}`), { invalidate: ['hosts'], success: t('حذف شد', 'Deleted') });
  const order = useAction((ids: number[]) => post('/hosts/order', { ids }), { invalidate: ['hosts'] });
  // move swaps a host with its neighbour among the hosts shown (the same
  // inbound when filtered) and saves the whole order.
  const move = (h: Host, dir: -1 | 1) => {
    const all = (q.data ?? []).map((x) => x.id);
    const k = rows.findIndex((x) => x.id === h.id);
    const other = rows[k + dir];
    if (!other) return;
    const a = all.indexOf(h.id);
    const b = all.indexOf(other.id);
    [all[a], all[b]] = [all[b], all[a]];
    order.mutate(all);
  };
  const rows = (q.data ?? []).filter((h) => !filter || String(h.inboundId) === filter);
  const inb = (id: number) => inbounds.data?.find((x) => x.id === id);

  return (
    <>
      <PageHeader
        icon={<IconWorldWww size={24} />}
        title={t('هاست‌ها', 'Hosts')}
        subtitle={t(
          'هر هاست یک خط در سابسکریپشن است؛ مثلاً با دامنه، CDN یا پورت دیگر',
          'Each host is one line in the subscription, e.g. through a domain, a CDN or another port',
        )}
        actions={
          manage && (
            <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setEdit('new')}>
              {t('هاست جدید', 'New host')}
            </Button>
          )
        }
      />
      <Card className="glass table-card">
        <Group p="md" style={{ borderBottom: '1px solid var(--asp-border)' }}>
          <Select
            placeholder={t('همه‌ی اینباندها', 'All inbounds')}
            clearable
            data={(inbounds.data ?? []).map((x) => ({ value: String(x.id), label: `${x.profileName} / ${x.tag}` }))}
            value={filter}
            onChange={setFilter}
            w={280}
          />
        </Group>
        {!q.data ? (
          <Skeleton h={160} m="md" />
        ) : rows.length === 0 ? (
          <Empty title={t('هاستی تعریف نشده', 'No hosts')} hint={t('فعلاً لینک‌ها با آدرس نودها ساخته می‌شوند.', 'Links currently use the node addresses.')} />
        ) : (
          <ScrollArea>
            <Table miw={760}>
              <Table.Thead>
                <Table.Tr>
                  {manage && <Table.Th w={70}>{t('ترتیب', 'Order')}</Table.Th>}
                  <Table.Th>{t('نام در اپ', 'Remark')}</Table.Th>
                  <Table.Th>{t('اینباند', 'Inbound')}</Table.Th>
                  <Table.Th>{t('آدرس', 'Address')}</Table.Th>
                  <Table.Th>SNI / Host</Table.Th>
                  <Table.Th>{t('وضعیت', 'Status')}</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((h, k) => (
                  <Table.Tr key={h.id}>
                    {manage && (
                      <Table.Td>
                        <Group gap={0} wrap="nowrap">
                          <Button size="compact-xs" variant="subtle" color="gray" disabled={k === 0 || order.isPending} onClick={() => move(h, -1)} aria-label="up">
                            <IconArrowUp size={15} />
                          </Button>
                          <Button size="compact-xs" variant="subtle" color="gray" disabled={k === rows.length - 1 || order.isPending} onClick={() => move(h, 1)} aria-label="down">
                            <IconArrowDown size={15} />
                          </Button>
                        </Group>
                      </Table.Td>
                    )}
                    <Table.Td fw={700}>
                      <Group gap={6} wrap="nowrap">
                        {h.remark}
                        {h.security === 'tls' && (
                          <Badge size="xs" color="teal" leftSection={<IconLock size={10} />}>
                            TLS
                          </Badge>
                        )}
                        {h.security === 'none' && (
                          <Badge size="xs" color="gray">
                            {t('بدون TLS', 'no TLS')}
                          </Badge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Badge variant="light" className="ltr">
                        {inb(h.inboundId)?.tag ?? `#${h.inboundId}`}
                      </Badge>
                    </Table.Td>
                    <Table.Td className="mono">
                      {h.address || t('آدرس نود', 'node address')}:{h.port || inb(h.inboundId)?.port}
                    </Table.Td>
                    <Table.Td className="mono">{[h.sni, h.hostHeader].filter(Boolean).join(' / ') || '—'}</Table.Td>
                    <Table.Td>
                      <Badge color={h.enabled ? 'teal' : 'gray'}>{h.enabled ? t('فعال', 'On') : t('خاموش', 'Off')}</Badge>
                    </Table.Td>
                    <Table.Td>
                      {manage && (
                        <Group gap={4} justify="flex-end" wrap="nowrap">
                          <Button size="compact-sm" variant="subtle" color="gray" onClick={() => setEdit(h)} aria-label="edit">
                            <IconEdit size={16} />
                          </Button>
                          <Button
                            size="compact-sm"
                            variant="subtle"
                            color="red"
                            aria-label="delete"
                            onClick={() =>
                              modals.openConfirmModal({
                                title: t('حذف هاست', 'Delete host'),
                                children: <Text size="sm">{h.remark}</Text>,
                                confirmProps: { color: 'red' },
                                onConfirm: () => remove.mutate(h.id),
                              })
                            }
                          >
                            <IconTrash size={16} />
                          </Button>
                        </Group>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}
      </Card>
      {edit && <HostModal host={edit === 'new' ? undefined : edit} onClose={() => setEdit(null)} />}
    </>
  );
}

function HostModal({ host, onClose }: { host?: Host; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const inbounds = useInbounds();
  const [v, setV] = useState({
    inboundId: host ? String(host.inboundId) : (null as string | null),
    remark: host?.remark ?? '',
    address: host?.address ?? '',
    port: host?.port ?? 0,
    sni: host?.sni ?? '',
    hostHeader: host?.hostHeader ?? '',
    path: host?.path ?? '',
    alpn: host?.alpn ?? '',
    fingerprint: host?.fingerprint ?? '',
    allowInsecure: host?.allowInsecure ?? false,
    security: host?.security ?? '',
    enabled: host?.enabled ?? true,
    sortOrder: host?.sortOrder ?? 0,
  });
  const save = useAction((body: unknown) => (host ? put(`/hosts/${host.id}`, body) : post('/hosts', body)), {
    invalidate: ['hosts'],
    success: t('ذخیره شد', 'Saved'),
    onDone: onClose,
  });
  const fe = (f: string) => fieldError(save.error, f, i);
  const text = (k: 'address' | 'sni' | 'hostHeader' | 'path' | 'alpn', label: string, placeholder?: string) => (
    <TextInput
      label={label}
      placeholder={placeholder}
      classNames={{ input: 'ltr' }}
      value={v[k]}
      onChange={(e) => setV({ ...v, [k]: e.currentTarget.value })}
      error={fe(k)}
    />
  );
  return (
    <Modal opened onClose={onClose} title={host ? t('ویرایش هاست', 'Edit host') : t('هاست جدید', 'New host')} size="lg">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate({ ...v, inboundId: Number(v.inboundId) });
        }}
      >
        <Stack>
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            <Select
              label={t('اینباند', 'Inbound')}
              required
              data={(inbounds.data ?? []).map((x) => ({ value: String(x.id), label: `${x.profileName} / ${x.tag}` }))}
              value={v.inboundId}
              onChange={(x) => setV({ ...v, inboundId: x })}
              error={fe('inboundId')}
            />
            <VarInput
              perLink
              label={t('نام در اپ کاربر', 'Remark in the app')}
              required
              value={v.remark}
              onChange={(x) => setV({ ...v, remark: x })}
              error={fe('remark')}
              placeholder="🇩🇪 CDN · {{DAYS_LEFT}}d"
            />
            {text('address', t('آدرس (برای تونل: IP سرور ایران)', 'Address (for a tunnel: the Iran server IP)'), t('خالی = آدرس نود', 'empty = node address'))}
            <NumberInput
              label={t('پورت', 'Port')}
              placeholder={t('پورت اینباند', 'inbound port')}
              min={0}
              max={65535}
              value={v.port || ''}
              onChange={(x) => setV({ ...v, port: Number(x) || 0 })}
              error={fe('port')}
            />
            {text('sni', 'SNI')}
            {text('hostHeader', 'Host header')}
            {text('path', t('مسیر', 'Path'), '/ws')}
            {text('alpn', 'ALPN', 'h2,http/1.1')}
            <Select
              label="Fingerprint"
              clearable
              data={['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', 'randomized']}
              value={v.fingerprint || null}
              onChange={(x) => setV({ ...v, fingerprint: x ?? '' })}
            />
            <Select
              label={t('امنیت (TLS)', 'Security (TLS)')}
              allowDeselect={false}
              data={[
                { value: 'inherit', label: t('مثل اینباند', 'Same as the inbound') },
                { value: 'tls', label: t('TLS روشن (مثلاً پشت CDN)', 'TLS on (e.g. behind a CDN)') },
                { value: 'none', label: t('بدون TLS', 'No TLS') },
              ]}
              value={v.security || 'inherit'}
              onChange={(x) => setV({ ...v, security: (x === 'inherit' || !x ? '' : x) as Host['security'] })}
              error={fe('security')}
            />
          </SimpleGrid>
          <Group>
            <Switch label={t('فعال', 'Enabled')} checked={v.enabled} onChange={(e) => setV({ ...v, enabled: e.currentTarget.checked })} />
            <Switch
              label={t('گواهی نامعتبر مجاز (allowInsecure)', 'Allow insecure TLS')}
              checked={v.allowInsecure}
              onChange={(e) => setV({ ...v, allowInsecure: e.currentTarget.checked })}
            />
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
