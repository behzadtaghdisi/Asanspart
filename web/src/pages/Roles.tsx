import { Badge, Button, Card, Group, Menu, Modal, SegmentedControl, SimpleGrid, Skeleton, Stack, Table, Text, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconCopy, IconDots, IconEdit, IconLock, IconPlus, IconShieldLock, IconTrash } from '@tabler/icons-react';
import { useState } from 'react';
import { LimitsEditor } from '../components/LimitsEditor';
import { PageHeader } from '../components/ui';
import { del, post, put } from '../lib/api';
import { fieldError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction, useRoles } from '../lib/queries';
import type { Limits, Permissions, Role, Scope } from '../lib/types';

// Mirrors the panel's permission list and the scopes each one can take.
const PERMS: [string, Scope[]][] = [
  ['users.view', ['none', 'own', 'subtree', 'all']],
  ['users.create', ['none', 'own', 'subtree', 'all']],
  ['users.edit', ['none', 'own', 'subtree', 'all']],
  ['users.delete', ['none', 'own', 'subtree', 'all']],
  ['users.reset', ['none', 'own', 'subtree', 'all']],
  ['users.revoke', ['none', 'own', 'subtree', 'all']],
  ['users.disconnect', ['none', 'own', 'subtree', 'all']],
  ['users.bulk', ['none', 'own', 'subtree', 'all']],
  ['users.ips', ['none', 'own', 'subtree', 'all']],
  ['groups.view', ['none', 'all']],
  ['groups.manage', ['none', 'all']],
  ['plans.view', ['none', 'all']],
  ['plans.manage', ['none', 'all']],
  ['admins.view', ['none', 'subtree', 'all']],
  ['admins.manage', ['none', 'subtree', 'all']],
  ['nodes.view', ['none', 'all']],
  ['nodes.manage', ['none', 'all']],
  ['inbounds.view', ['none', 'all']],
  ['inbounds.manage', ['none', 'all']],
  ['outbounds.manage', ['none', 'all']],
  ['tunnels.manage', ['none', 'all']],
  ['audit.view', ['none', 'own', 'subtree', 'all']],
  ['webhooks.manage', ['none', 'own', 'all']],
  ['api.tokens', ['none', 'own']],
];

export function usePermLabels() {
  const { t } = useI18n();
  const perm: Record<string, string> = {
    'users.view': t('دیدن کاربرها', 'View users'),
    'users.create': t('ساخت کاربر', 'Create users'),
    'users.edit': t('ویرایش و تمدید کاربر', 'Edit and extend users'),
    'users.delete': t('حذف کاربر', 'Delete users'),
    'users.reset': t('صفر کردن حجم', 'Reset traffic'),
    'users.revoke': t('لینک جدید', 'Revoke links'),
    'users.disconnect': t('قطع اتصال', 'Disconnect'),
    'users.bulk': t('کار گروهی', 'Bulk actions'),
    'users.ips': t('دیدن IP کاربرها', 'See user IPs'),
    'groups.view': t('دیدن گروه‌ها', 'View groups'),
    'groups.manage': t('مدیریت گروه‌ها', 'Manage groups'),
    'plans.view': t('دیدن پلن‌ها', 'View plans'),
    'plans.manage': t('مدیریت پلن‌ها', 'Manage plans'),
    'admins.view': t('دیدن نماینده‌ها', 'View resellers'),
    'admins.manage': t('مدیریت نماینده‌ها', 'Manage resellers'),
    'nodes.view': t('دیدن نودها', 'View nodes'),
    'nodes.manage': t('مدیریت نودها', 'Manage nodes'),
    'inbounds.view': t('دیدن اینباندها', 'View inbounds'),
    'inbounds.manage': t('مدیریت اینباند و هاست', 'Manage inbounds and hosts'),
    'outbounds.manage': t('اوت‌باند و مسیریابی', 'Outbounds and routing'),
    'tunnels.manage': t('تانل‌ها', 'Tunnels'),
    'audit.view': t('لاگ فعالیت', 'Activity log'),
    'webhooks.manage': t('وب‌هوک', 'Webhooks'),
    'api.tokens': t('توکن API', 'API tokens'),
  };
  const scope: Record<Scope, string> = {
    none: t('ندارد', 'None'),
    own: t('خودش', 'Own'),
    subtree: t('زیرمجموعه', 'Subtree'),
    all: t('همه', 'All'),
  };
  return { perm: (p: string) => perm[p] ?? p, scope: (s: Scope) => scope[s] };
}

export default function Roles() {
  const { t, num } = useI18n();
  const q = useRoles();
  const [edit, setEdit] = useState<{ role?: Role; copy?: boolean } | null>(null);
  const remove = useAction((id: number) => del(`/roles/${id}`), { invalidate: ['roles'], success: t('حذف شد', 'Deleted') });
  const label = (r: Role) => (r.builtin ? (r.name === 'admin' ? t('ادمین', 'Admin') : t('نماینده', 'Reseller')) : r.name);
  const granted = (p: Permissions) => Object.values(p).filter((s) => s !== 'none').length;

  return (
    <>
      <PageHeader
        icon={<IconShieldLock size={24} />}
        title={t('نقش‌ها', 'Roles')}
        subtitle={t('نقش دسترسی‌ها و محدودیت‌های پیش‌فرض حساب‌ها را تعیین می‌کند', 'A role sets the permissions and default limits of accounts')}
        actions={
          <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setEdit({})}>
            {t('نقش جدید', 'New role')}
          </Button>
        }
      />
      {!q.data ? (
        <Skeleton h={160} radius="lg" />
      ) : (
        <SimpleGrid cols={{ base: 1, sm: 2, xl: 3 }}>
          {q.data.map((r) => (
            <Card key={r.id}>
              <Group justify="space-between" wrap="nowrap" align="flex-start">
                <div>
                  <Group gap={6}>
                    <Text fw={800} fz="lg">
                      {label(r)}
                    </Text>
                    {r.builtin && (
                      <Badge size="xs" variant="outline" leftSection={<IconLock size={10} />}>
                        {t('پیش‌فرض', 'Built-in')}
                      </Badge>
                    )}
                  </Group>
                  <Text size="xs" c="dimmed">
                    {t(`${num(granted(r.permissions))} دسترسی · ${num(r.accounts)} حساب`, `${granted(r.permissions)} permissions · ${r.accounts} accounts`)}
                  </Text>
                </div>
                <Menu position="bottom-end">
                  <Menu.Target>
                    <Button size="compact-sm" variant="subtle" color="gray" px={4} aria-label="menu">
                      <IconDots size={16} />
                    </Button>
                  </Menu.Target>
                  <Menu.Dropdown>
                    {!r.builtin && (
                      <Menu.Item leftSection={<IconEdit size={16} />} onClick={() => setEdit({ role: r })}>
                        {t('ویرایش', 'Edit')}
                      </Menu.Item>
                    )}
                    <Menu.Item leftSection={<IconCopy size={16} />} onClick={() => setEdit({ role: r, copy: true })}>
                      {t('کپی به نقش جدید', 'Duplicate')}
                    </Menu.Item>
                    {!r.builtin && (
                      <Menu.Item
                        color="red"
                        leftSection={<IconTrash size={16} />}
                        onClick={() =>
                          modals.openConfirmModal({
                            title: t('حذف نقش', 'Delete role'),
                            children: <Text size="sm">{r.name}</Text>,
                            confirmProps: { color: 'red' },
                            onConfirm: () => remove.mutate(r.id),
                          })
                        }
                      >
                        {t('حذف', 'Delete')}
                      </Menu.Item>
                    )}
                  </Menu.Dropdown>
                </Menu>
              </Group>
            </Card>
          ))}
        </SimpleGrid>
      )}
      {edit && <RoleModal role={edit.role} copy={edit.copy} onClose={() => setEdit(null)} />}
    </>
  );
}

function RoleModal({ role, copy, onClose }: { role?: Role; copy?: boolean; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const labels = usePermLabels();
  const editing = role && !copy;
  const [name, setName] = useState(editing ? role!.name : copy ? `${role!.name}-copy` : '');
  const [perms, setPerms] = useState<Permissions>(() => ({ ...(role?.permissions ?? {}) }));
  const [limits, setLimits] = useState<Limits>(() => ({ ...(role?.limits ?? {}) }));
  const save = useAction((body: unknown) => (editing ? put(`/roles/${role!.id}`, body) : post('/roles', body)), {
    invalidate: ['roles'],
    success: t('ذخیره شد', 'Saved'),
    onDone: onClose,
  });
  return (
    <Modal opened onClose={onClose} title={editing ? t('ویرایش نقش', 'Edit role') : t('نقش جدید', 'New role')} size="xl">
      <Stack>
        <TextInput label={t('نام', 'Name')} required value={name} onChange={(e) => setName(e.currentTarget.value)} error={fieldError(save.error, 'name', i)} />
        <Text fw={700} size="sm">
          {t('دسترسی‌ها', 'Permissions')}
        </Text>
        <Text size="xs" c="dimmed" mt={-10}>
          {t('«خودش» یعنی فقط کاربرهای خودش؛ «زیرمجموعه» یعنی کاربرهای خودش و زیرنماینده‌هایش.', '“Own” means its own users; “Subtree” adds those of its sub-resellers.')}
        </Text>
        <Card p={0} className="glass table-card">
          <Table>
            <Table.Tbody>
              {PERMS.map(([p, scopes]) => (
                <Table.Tr key={p}>
                  <Table.Td>
                    <Text size="sm" fw={600}>
                      {labels.perm(p)}
                    </Text>
                    <Text size="xs" c="dimmed" className="mono">
                      {p}
                    </Text>
                  </Table.Td>
                  <Table.Td ta="end">
                    <SegmentedControl
                      size="xs"
                      value={perms[p] ?? 'none'}
                      onChange={(v) => setPerms({ ...perms, [p]: v as Scope })}
                      data={scopes.map((s) => ({ value: s, label: labels.scope(s) }))}
                    />
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
        <Text fw={700} size="sm">
          {t('محدودیت‌های پیش‌فرض', 'Default limits')}
        </Text>
        <LimitsEditor value={limits} onChange={setLimits} />
        {save.error != null && fieldError(save.error, 'permissions', i) && (
          <Text c="red" size="sm">
            {fieldError(save.error, 'permissions', i)}
          </Text>
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t('انصراف', 'Cancel')}
          </Button>
          <Button
            variant="gradient"
            loading={save.isPending}
            onClick={() => save.mutate({ name, permissions: Object.fromEntries(Object.entries(perms).filter(([, s]) => s !== 'none')), limits })}
          >
            {t('ذخیره', 'Save')}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
