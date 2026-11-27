import { Badge, Button, Card, Group, Modal, MultiSelect, ScrollArea, Skeleton, Stack, Switch, Table, Text, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconCategory, IconEdit, IconPlus, IconTrash } from '@tabler/icons-react';
import { useState } from 'react';
import { Empty, PageHeader } from '../components/ui';
import { del, post, put } from '../lib/api';
import { useCan } from '../lib/auth';
import { fieldError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction, useGroups, useInbounds } from '../lib/queries';
import type { Group as G } from '../lib/types';

export default function Groups() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const manage = can('groups.manage', 'all');
  const q = useGroups();
  const inbounds = useInbounds();
  const [edit, setEdit] = useState<G | 'new' | null>(null);
  const remove = useAction((id: number) => del(`/groups/${id}`), { invalidate: ['groups'], success: t('حذف شد', 'Deleted') });

  return (
    <>
      <PageHeader
        icon={<IconCategory size={24} />}
        title={t('گروه‌ها', 'Groups')}
        subtitle={t('گروه تعیین می‌کند کاربر به کدام اینباندها دسترسی دارد', 'A group decides which inbounds its users can use')}
        actions={
          manage && (
            <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setEdit('new')}>
              {t('گروه جدید', 'New group')}
            </Button>
          )
        }
      />
      <Card className="glass table-card">
        {!q.data ? (
          <Skeleton h={160} m="md" />
        ) : q.data.length === 0 ? (
          <Empty title={t('گروهی نیست', 'No groups')} />
        ) : (
          <ScrollArea>
            <Table miw={640}>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('نام', 'Name')}</Table.Th>
                  <Table.Th>{t('اینباندها', 'Inbounds')}</Table.Th>
                  <Table.Th>{t('کاربرها', 'Users')}</Table.Th>
                  <Table.Th>{t('وضعیت', 'Status')}</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {q.data.map((g) => (
                  <Table.Tr key={g.id}>
                    <Table.Td>
                      <Text fw={700} size="sm">
                        {g.name}
                      </Text>
                      {g.note && (
                        <Text size="xs" c="dimmed">
                          {g.note}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      {g.allInbounds ? (
                        <Badge color="grape">{t('همه‌ی اینباندها', 'All inbounds')}</Badge>
                      ) : g.inboundIds.length === 0 ? (
                        <Text size="sm" c="dimmed">
                          —
                        </Text>
                      ) : (
                        <Group gap={4}>
                          {g.inboundIds.map((id) => (
                            <Badge key={id} variant="light" className="ltr">
                              {inbounds.data?.find((x) => x.id === id)?.tag ?? `#${id}`}
                            </Badge>
                          ))}
                        </Group>
                      )}
                    </Table.Td>
                    <Table.Td fw={700}>{i.num(g.userCount)}</Table.Td>
                    <Table.Td>
                      <Badge color={g.enabled ? 'teal' : 'gray'}>{g.enabled ? t('فعال', 'On') : t('خاموش', 'Off')}</Badge>
                    </Table.Td>
                    <Table.Td>
                      {manage && (
                        <Group gap={4} justify="flex-end" wrap="nowrap">
                          <Button size="compact-sm" variant="subtle" color="gray" onClick={() => setEdit(g)} aria-label="edit">
                            <IconEdit size={16} />
                          </Button>
                          <Button
                            size="compact-sm"
                            variant="subtle"
                            color="red"
                            aria-label="delete"
                            onClick={() =>
                              modals.openConfirmModal({
                                title: t('حذف گروه', 'Delete group'),
                                children: <Text size="sm">{t(`«${g.name}» حذف شود؟ کاربرهایش دسترسی این گروه را از دست می‌دهند.`, `Delete “${g.name}”? Its users lose this access.`)}</Text>,
                                confirmProps: { color: 'red' },
                                onConfirm: () => remove.mutate(g.id),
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
      {edit && <GroupModal group={edit === 'new' ? undefined : edit} onClose={() => setEdit(null)} />}
    </>
  );
}

function GroupModal({ group, onClose }: { group?: G; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const inbounds = useInbounds();
  const [v, setV] = useState({
    name: group?.name ?? '',
    note: group?.note ?? '',
    allInbounds: group?.allInbounds ?? false,
    inboundIds: (group?.inboundIds ?? []).map(String),
    enabled: group?.enabled ?? true,
  });
  const save = useAction((body: unknown) => (group ? put(`/groups/${group.id}`, body) : post('/groups', body)), {
    invalidate: ['groups'],
    success: t('ذخیره شد', 'Saved'),
    onDone: onClose,
  });
  const byProfile = new Map<string, { value: string; label: string }[]>();
  for (const x of inbounds.data ?? []) {
    const list = byProfile.get(x.profileName) ?? [];
    list.push({ value: String(x.id), label: `${x.tag} · ${x.protocol}:${x.port}` });
    byProfile.set(x.profileName, list);
  }
  return (
    <Modal opened onClose={onClose} title={group ? t('ویرایش گروه', 'Edit group') : t('گروه جدید', 'New group')}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate({ ...v, inboundIds: v.allInbounds ? [] : v.inboundIds.map(Number) });
        }}
      >
        <Stack>
          <TextInput label={t('نام', 'Name')} required value={v.name} onChange={(e) => setV({ ...v, name: e.currentTarget.value })} error={fieldError(save.error, 'name', i)} data-autofocus />
          <TextInput label={t('یادداشت', 'Note')} value={v.note} onChange={(e) => setV({ ...v, note: e.currentTarget.value })} />
          <Switch label={t('دسترسی به همه‌ی اینباندها، حتی آن‌هایی که بعداً اضافه می‌شوند', 'Access to every inbound, including future ones')} checked={v.allInbounds} onChange={(e) => setV({ ...v, allInbounds: e.currentTarget.checked })} />
          {!v.allInbounds && (
            <MultiSelect
              label={t('اینباندها', 'Inbounds')}
              data={[...byProfile.entries()].map(([group, items]) => ({ group, items }))}
              value={v.inboundIds}
              onChange={(x) => setV({ ...v, inboundIds: x })}
              searchable
              error={fieldError(save.error, 'inboundIds', i)}
            />
          )}
          <Switch label={t('فعال', 'Enabled')} checked={v.enabled} onChange={(e) => setV({ ...v, enabled: e.currentTarget.checked })} />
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
