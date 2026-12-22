import {
  Badge, Box, Button, Card, Checkbox, Drawer, Group, Menu, Modal, NumberInput, PasswordInput, ScrollArea, Select, SimpleGrid, Skeleton, Stack, Switch,
  Table, Tabs, Text, TextInput, Textarea,
} from '@mantine/core';
import { modals } from '@mantine/modals';
import {
  IconCoins, IconDots, IconEdit, IconKey, IconPlus, IconShieldOff, IconTrash, IconUserShield,
} from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { LimitsEditor } from '../components/LimitsEditor';
import { CopyField, Empty, GBInput, KV, PageHeader } from '../components/ui';
import { del, get, patch, post } from '../lib/api';
import { useCan, useMe } from '../lib/auth';
import { fieldError } from '../lib/errors';
import { GB, useI18n } from '../lib/i18n';
import { useAction, useAdmins, useRoleName, useRoles } from '../lib/queries';
import type { Admin, LedgerEntry, Limits, Me } from '../lib/types';

function randomPassword() {
  const a = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => a[x % a.length]).join('');
}

export function useStateLabel() {
  const { t } = useI18n();
  return (s: Admin['state']) =>
    ({ active: t('فعال', 'Active'), disabled: t('غیرفعال', 'Disabled'), expired: t('منقضی', 'Expired'), exhausted: t('سهمیه تمام', 'Pool used up') })[s];
}
const STATE_COLOR: Record<Admin['state'], string> = { active: 'teal', disabled: 'gray', expired: 'red', exhausted: 'orange' };

export default function Admins() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const manage = can('admins.manage', 'subtree');
  const q = useAdmins();
  const me = useMe().data!;
  const stateLabel = useStateLabel();
  const roleName = useRoleName();
  const [create, setCreate] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const list = (q.data ?? []).filter((a) => a.id !== me.account.id);
  const parentName = (id?: number) => q.data?.find((a) => a.id === id)?.username;

  return (
    <>
      <PageHeader
        icon={<IconUserShield size={24} />}
        title={t('ادمین‌ها و نماینده‌ها', 'Admins and resellers')}
        subtitle={t('هر نماینده سهمیه، محدودیت‌ها و زیرنماینده‌های خودش را دارد', 'Each reseller has its own pool, limits and sub-resellers')}
        actions={
          manage && (
            <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setCreate(true)}>
              {t('حساب جدید', 'New account')}
            </Button>
          )
        }
      />
      <Card className="glass table-card">
        {!q.data ? (
          <Skeleton h={180} m="md" />
        ) : list.length === 0 ? (
          <Empty icon={<IconUserShield size={28} />} title={t('هنوز نماینده‌ای نساخته‌ای', 'No resellers yet')} hint={t('نماینده بساز، سهمیه بده و محدودیت‌هایش را تعیین کن.', 'Create a reseller, give it a pool and set its limits.')} />
        ) : (
          <ScrollArea>
            <Table miw={900}>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('حساب', 'Account')}</Table.Th>
                  <Table.Th>{t('نقش', 'Role')}</Table.Th>
                  <Table.Th>{t('وضعیت', 'Status')}</Table.Th>
                  <Table.Th>{t('سهمیه', 'Pool')}</Table.Th>
                  <Table.Th>{t('کاربرها', 'Users')}</Table.Th>
                  <Table.Th>{t('انقضا', 'Expiry')}</Table.Th>
                  <Table.Th>{t('آخرین ورود', 'Last sign-in')}</Table.Th>
                  {manage && <Table.Th>{t('فعال', 'On')}</Table.Th>}
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((a) => (
                  <Table.Tr key={a.id} className="row-click" onClick={() => setOpen(a.id)}>
                    <Table.Td>
                      <Group gap={6} wrap="nowrap">
                        <Text fw={700} size="sm" className="ltr">
                          {a.username}
                        </Text>
                        {a.totpEnabled && (
                          <Badge size="xs" color="teal" variant="outline">
                            2FA
                          </Badge>
                        )}
                      </Group>
                      {a.parentId && a.parentId !== me.account.id && (
                        <Text size="xs" c="dimmed">
                          {t('زیرمجموعه‌ی ', 'under ')}
                          {parentName(a.parentId)}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>{a.isOwner ? <Badge color="grape">{t('مالک', 'Owner')}</Badge> : <Badge variant="outline">{roleName(a.roleName)}</Badge>}</Table.Td>
                    <Table.Td>
                      <Badge color={STATE_COLOR[a.state]}>{stateLabel(a.state)}</Badge>
                    </Table.Td>
                    <Table.Td>
                      {a.pool ? (
                        <Box miw={150}>
                          <Group justify="space-between" mb={4} gap={4}>
                            <Text size="xs" fw={600}>
                              {i.bytes(a.pool.usedBytes)}
                            </Text>
                            <Text size="xs" c="dimmed">
                              {i.bytes(a.pool.totalBytes)}
                            </Text>
                          </Group>
                          <div className="usage-track">
                            <div
                              className="usage-fill"
                              style={{
                                width: `${a.pool.totalBytes ? Math.min(100, (a.pool.usedBytes / a.pool.totalBytes) * 100) : 100}%`,
                                background: 'linear-gradient(90deg, var(--mantine-color-brand-4), var(--mantine-color-teal-4))',
                              }}
                            />
                          </div>
                        </Box>
                      ) : (
                        <Text size="sm" c="dimmed">
                          {t('بدون سهمیه', 'No pool')}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td fw={700}>{i.num(a.userCount)}</Table.Td>
                    <Table.Td>
                      <Text size="sm">{a.expireAt ? i.date(a.expireAt) : '∞'}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" c="dimmed">
                        {i.ago(a.lastLoginAt)}
                      </Text>
                    </Table.Td>
                    {manage && (
                      <Table.Td onClick={(e) => e.stopPropagation()}>
                        {!a.isOwner && <EnableSwitch a={a} />}
                      </Table.Td>
                    )}
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}
      </Card>
      {create && <CreateAdmin me={me} onClose={() => setCreate(false)} />}
      <AdminDrawer id={open} onClose={() => setOpen(null)} />
    </>
  );
}

/** EnableSwitch turns an account on or off from the list. Turning a
 * reseller off stops its users and those of its whole subtree. */
function EnableSwitch({ a }: { a: Admin }) {
  const { t } = useI18n();
  const toggle = useAction((enabled: boolean) => patch(`/admins/${a.id}`, { enabled }), {
    invalidate: ['admins', 'admin', 'users'],
  });
  return (
    <Switch
      size="sm"
      checked={a.enabled}
      disabled={toggle.isPending}
      aria-label={t('فعال', 'Enabled')}
      onChange={(e) => {
        const on = e.currentTarget.checked;
        if (on) return toggle.mutate(true);
        modals.openConfirmModal({
          title: t(`غیرفعال کردن ${a.username}`, `Disable ${a.username}`),
          children: (
            <Text size="sm">
              {t(
                'وارد پنل نمی‌شود و کاربرهای خودش و همه‌ی زیرنماینده‌هایش قطع می‌شوند تا دوباره فعالش کنی.',
                'It cannot sign in, and its users and those of all its sub-resellers are cut off until you turn it back on.',
              )}
            </Text>
          ),
          labels: { confirm: t('غیرفعال کن', 'Disable'), cancel: t('انصراف', 'Cancel') },
          confirmProps: { color: 'red' },
          onConfirm: () => toggle.mutate(false),
        });
      }}
    />
  );
}

function CreateAdmin({ me, onClose }: { me: Me; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const roles = useRoles();
  const [v, setV] = useState({
    username: '',
    password: randomPassword(),
    roleId: null as string | null,
    hasPool: true,
    poolBytes: 500 * GB,
    days: 0,
    note: '',
    limits: {} as Limits,
  });
  const [done, setDone] = useState<{ username: string; password: string } | null>(null);
  const save = useAction((body: unknown) => post<Admin>('/admins', body), {
    invalidate: ['admins'],
    success: t('حساب ساخته شد', 'Account created'),
    onDone: () => setDone({ username: v.username, password: v.password }),
  });
  const fe = (f: string) => fieldError(save.error, f, i);
  const roleOptions = (roles.data ?? []).map((r) => ({ value: String(r.id), label: r.builtin ? (r.name === 'admin' ? t('ادمین', 'Admin') : t('نماینده', 'Reseller')) : r.name }));
  const roleId = v.roleId ?? roles.data?.find((r) => r.name === 'reseller')?.id?.toString() ?? null;

  if (done)
    return (
      <Modal opened onClose={onClose} title={t('حساب آماده است', 'Account ready')}>
        <Stack>
          <Text size="sm">{t('این اطلاعات را به صاحب حساب بده. رمز دیگر نمایش داده نمی‌شود.', 'Give these to the account holder. The password is not shown again.')}</Text>
          <CopyField label={t('آدرس پنل', 'Panel address')} value={window.location.origin + (document.querySelector('meta[name="asp-base"]')?.getAttribute('content') ?? '') + '/'} />
          <CopyField label={t('نام کاربری', 'Username')} value={done.username} />
          <CopyField label={t('رمز', 'Password')} value={done.password} />
          <Button variant="gradient" onClick={onClose}>
            {t('تمام', 'Done')}
          </Button>
        </Stack>
      </Modal>
    );

  return (
    <Modal opened onClose={onClose} title={t('حساب جدید', 'New account')} size="lg">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate({
            username: v.username,
            password: v.password,
            roleId: roleId ? Number(roleId) : 0,
            poolBytes: v.hasPool ? v.poolBytes : null,
            expireAt: v.days > 0 ? new Date(Date.now() + v.days * 86400000).toISOString() : null,
            note: v.note,
            limits: v.limits,
          });
        }}
      >
        <Stack>
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            <TextInput label={t('نام کاربری', 'Username')} required classNames={{ input: 'ltr' }} value={v.username} onChange={(e) => setV({ ...v, username: e.currentTarget.value })} error={fe('username')} data-autofocus />
            <PasswordInput label={t('رمز', 'Password')} required value={v.password} onChange={(e) => setV({ ...v, password: e.currentTarget.value })} error={fe('password')} />
            <Select label={t('نقش', 'Role')} data={roleOptions} value={roleId} onChange={(x) => setV({ ...v, roleId: x })} allowDeselect={false} error={fe('roleId')} />
            <NumberInput
              label={t('مدت اعتبار حساب', 'Account valid for')}
              description={v.days > 0 ? i.date(new Date(Date.now() + v.days * 86400000).toISOString()) : t('صفر = بدون انقضا', '0 = no expiry')}
              suffix={t(' روز', ' days')}
              min={0}
              value={v.days}
              onChange={(x) => setV({ ...v, days: Number(x) || 0 })}
              error={fe('expireAt')}
            />
          </SimpleGrid>
          <Switch
            label={t('سهمیه‌ی حجم داشته باشد', 'Give it a traffic pool')}
            description={t('بدون سهمیه، فقط محدودیت‌ها اعمال می‌شود', 'Without a pool only the limits apply')}
            checked={v.hasPool}
            disabled={!me.account.isOwner}
            onChange={(e) => setV({ ...v, hasPool: e.currentTarget.checked })}
          />
          {v.hasPool && <GBInput label={t('سهمیه', 'Pool')} value={v.poolBytes} onChange={(b) => setV({ ...v, poolBytes: b })} step={100} error={fe('poolBytes')} />}
          <Textarea label={t('یادداشت', 'Note')} autosize value={v.note} onChange={(e) => setV({ ...v, note: e.currentTarget.value })} />
          <Text fw={700} size="sm">
            {t('محدودیت‌های اختصاصی', 'Account limits')}
          </Text>
          <LimitsEditor value={v.limits} onChange={(l) => setV({ ...v, limits: l })} inheritLabel={t('مثل نقش', 'From the role')} />
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              {t('انصراف', 'Cancel')}
            </Button>
            <Button type="submit" variant="gradient" loading={save.isPending}>
              {t('ساخت حساب', 'Create account')}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function AdminDrawer({ id, onClose }: { id: number | null; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const manage = can('admins.manage', 'subtree');
  const stateLabel = useStateLabel();
  const roleName = useRoleName();
  const roles = useRoles();
  const view = useQuery({ queryKey: ['admin', id], queryFn: () => get<Me>(`/admins/${id}/overview`), enabled: id !== null });
  const ledger = useQuery({ queryKey: ['ledger', id], queryFn: () => get<LedgerEntry[]>(`/admins/${id}/ledger?limit=100`), enabled: id !== null });
  const a = view.data?.account;
  const [topup, setTopup] = useState(false);
  const [edit, setEdit] = useState<{ enabled: boolean; roleId: string | null; days: number | null; note: string; limits: Limits } | null>(null);
  const inv = ['admins', 'admin', 'ledger'];
  const save = useAction((body: unknown) => patch(`/admins/${id}`, body), { invalidate: inv, success: t('ذخیره شد', 'Saved'), onDone: () => setEdit(null) });
  const setPw = useAction((password: string) => post(`/admins/${id}/password`, { password }), { invalidate: inv });
  const reset2fa = useAction(() => post(`/admins/${id}/reset-2fa`), { invalidate: inv, success: t('ورود دومرحله‌ای خاموش شد', '2FA turned off') });
  const remove = useAction((body: unknown) => del(`/admins/${id}`, body), { invalidate: inv, success: t('حساب حذف شد', 'Account deleted'), onDone: onClose });
  const kindLabel = (k: string) =>
    ({
      pool_add: t('افزایش سهمیه', 'Pool added'),
      pool_reset: t('صفر شدن مصرف', 'Usage reset'),
      user_create: t('ساخت کاربر', 'User created'),
      user_extend: t('تمدید کاربر', 'User extended'),
      user_delete: t('حذف کاربر (برگشت)', 'User deleted (refund)'),
      user_reset: t('ریست حجم کاربر', 'User traffic reset'),
      user_limit: t('تغییر حجم کاربر', 'User limit changed'),
      user_auto_reset: t('ریست خودکار', 'Automatic reset'),
      user_next_plan: t('پلن بعدی', 'Next plan'),
      sub_allocate: t('سهمیه به زیرنماینده', 'Given to sub-reseller'),
      sub_refund: t('برگشت از زیرنماینده', 'Back from sub-reseller'),
      usage: t('مصرف', 'Usage'),
    })[k] ?? k;

  const startEdit = () =>
    a &&
    setEdit({
      enabled: a.enabled,
      roleId: a.roleId ? String(a.roleId) : null,
      days: a.expireAt ? Math.max(0, Math.ceil((new Date(a.expireAt).getTime() - Date.now()) / 86400000)) : 0,
      note: a.note,
      limits: a.limits ?? {},
    });

  return (
    <Drawer opened={id !== null} onClose={onClose} position="right" size={600} title={a ? <Text fw={800} fz="lg" className="ltr">{a.username}</Text> : ''}>
      {!view.data || !a ? (
        <Skeleton h={300} />
      ) : (
        <Stack>
          {manage && !a.isOwner && (
            <Group gap="xs">
              <Button size="xs" variant="light" leftSection={<IconCoins size={15} />} onClick={() => setTopup(true)}>
                {t('شارژ و تمدید', 'Top up')}
              </Button>
              <Button size="xs" variant="light" color="gray" leftSection={<IconEdit size={15} />} onClick={startEdit}>
                {t('ویرایش', 'Edit')}
              </Button>
              <Menu position="bottom-end">
                <Menu.Target>
                  <Button size="xs" variant="default" px={8} aria-label="more">
                    <IconDots size={16} />
                  </Button>
                </Menu.Target>
                <Menu.Dropdown>
                  <Menu.Item
                    leftSection={<IconKey size={16} />}
                    onClick={() => {
                      const pw = randomPassword();
                      modals.openConfirmModal({
                        title: t('رمز جدید', 'New password'),
                        children: (
                          <Stack gap="xs">
                            <Text size="sm">{t('رمز حساب به این عوض می‌شود و نشست‌های فعلی بسته می‌شوند:', 'The password becomes this and current sessions end:')}</Text>
                            <CopyField label={t('رمز جدید', 'New password')} value={pw} />
                          </Stack>
                        ),
                        onConfirm: () => setPw.mutate(pw),
                      });
                    }}
                  >
                    {t('رمز جدید', 'New password')}
                  </Menu.Item>
                  {a.totpEnabled && (
                    <Menu.Item leftSection={<IconShieldOff size={16} />} onClick={() => reset2fa.mutate(undefined)}>
                      {t('خاموش کردن 2FA', 'Turn off 2FA')}
                    </Menu.Item>
                  )}
                  <Menu.Divider />
                  <Menu.Item color="red" leftSection={<IconTrash size={16} />} onClick={() => confirmDelete(a, (body) => remove.mutate(body), i)}>
                    {t('حذف حساب', 'Delete account')}
                  </Menu.Item>
                </Menu.Dropdown>
              </Menu>
            </Group>
          )}

          <SimpleGrid cols={3} spacing="xs">
            <Mini label={t('وضعیت', 'Status')} value={<Badge color={STATE_COLOR[a.state]}>{stateLabel(a.state)}</Badge>} />
            <Mini label={t('کاربر فعال', 'Active users')} value={i.num(view.data.activeUsers)} />
            <Mini label={t('زیرنماینده', 'Sub-resellers')} value={i.num(view.data.subAccounts)} />
          </SimpleGrid>
          {view.data.blockedBy && (
            <Text size="sm" c="red.4">
              {t('محدود شده به خاطر: ', 'Restricted by: ')}
              {view.data.blockedBy}
            </Text>
          )}

          <Tabs defaultValue="info" variant="pills" radius="md">
            <Tabs.List grow>
              <Tabs.Tab value="info">{t('مشخصات', 'Details')}</Tabs.Tab>
              <Tabs.Tab value="ledger">{t('دفتر سهمیه', 'Pool ledger')}</Tabs.Tab>
            </Tabs.List>
            <Tabs.Panel value="info" pt="md">
              <KV label={t('نقش', 'Role')}>{a.isOwner ? t('مالک', 'Owner') : roleName(a.roleName)}</KV>
              <KV label={t('سهمیه', 'Pool')}>{a.pool ? `${i.bytes(a.pool.usedBytes)} / ${i.bytes(a.pool.totalBytes)}` : t('بدون سهمیه', 'No pool')}</KV>
              <KV label={t('انقضا', 'Expiry')}>{a.expireAt ? `${i.date(a.expireAt)} · ${i.left(a.expireAt)}` : '∞'}</KV>
              <KV label={t('ورود دومرحله‌ای', 'Two-step sign-in')}>{a.totpEnabled ? t('روشن', 'On') : t('خاموش', 'Off')}</KV>
              <KV label={t('آخرین ورود', 'Last sign-in')}>{i.ago(a.lastLoginAt)}</KV>
              <KV label={t('ساخته شده', 'Created')}>{i.date(a.createdAt)}</KV>
              {a.note && <KV label={t('یادداشت', 'Note')}>{a.note}</KV>}
              <Text fw={700} size="sm" mt="lg" mb="xs">
                {t('محدودیت‌های مؤثر', 'Effective limits')}
              </Text>
              <EffectiveLimits limits={view.data.effective} />
            </Tabs.Panel>
            <Tabs.Panel value="ledger" pt="md">
              {(ledger.data ?? []).length === 0 ? (
                <Text c="dimmed" size="sm" ta="center" py="xl">
                  {t('هنوز تراکنشی نیست', 'No entries yet')}
                </Text>
              ) : (
                <Stack gap={0}>
                  {ledger.data!.map((e) => (
                    <Group key={e.id} justify="space-between" py={9} wrap="nowrap" style={{ borderBottom: '1px solid var(--asp-border)' }}>
                      <div style={{ minWidth: 0 }}>
                        <Text size="sm" fw={600}>
                          {kindLabel(e.kind)}
                          {e.username && (
                            <Text span c="dimmed" size="xs" className="ltr">
                              {' · '}
                              {e.username}
                            </Text>
                          )}
                        </Text>
                        <Text size="xs" c="dimmed">
                          {i.dateTime(e.at)}
                          {e.note ? ` · ${e.note}` : ''}
                        </Text>
                      </div>
                      <Text size="sm" fw={800} c={e.kind.startsWith('pool_add') || e.bytes < 0 ? 'teal.4' : undefined} style={{ whiteSpace: 'nowrap' }} className="ltr">
                        {e.kind === 'pool_add' ? '+' : e.bytes < 0 ? '+' : '−'}
                        {i.bytes(Math.abs(e.bytes))}
                      </Text>
                    </Group>
                  ))}
                </Stack>
              )}
            </Tabs.Panel>
          </Tabs>
        </Stack>
      )}

      {a && topup && <TopUp admin={a} onClose={() => setTopup(false)} />}
      {a && edit && (
        <Modal opened onClose={() => setEdit(null)} title={t(`ویرایش ${a.username}`, `Edit ${a.username}`)} size="lg">
          <Stack>
            <SimpleGrid cols={{ base: 1, xs: 2 }}>
              <Select
                label={t('نقش', 'Role')}
                data={(roles.data ?? []).map((r) => ({ value: String(r.id), label: r.builtin ? (r.name === 'admin' ? t('ادمین', 'Admin') : t('نماینده', 'Reseller')) : r.name }))}
                value={edit.roleId}
                onChange={(x) => setEdit({ ...edit, roleId: x })}
                allowDeselect={false}
              />
              <NumberInput
                label={t('روزهای باقی‌مانده', 'Days left')}
                description={t('صفر = بدون انقضا', '0 = no expiry')}
                min={0}
                value={edit.days ?? 0}
                onChange={(x) => setEdit({ ...edit, days: Number(x) || 0 })}
              />
            </SimpleGrid>
            <Textarea label={t('یادداشت', 'Note')} autosize value={edit.note} onChange={(e) => setEdit({ ...edit, note: e.currentTarget.value })} />
            <Switch label={t('حساب فعال', 'Account enabled')} checked={edit.enabled} onChange={(e) => setEdit({ ...edit, enabled: e.currentTarget.checked })} />
            <LimitsEditor value={edit.limits} onChange={(l) => setEdit({ ...edit, limits: l })} inheritLabel={t('مثل نقش', 'From the role')} />
            <Group justify="flex-end">
              <Button variant="default" onClick={() => setEdit(null)}>
                {t('انصراف', 'Cancel')}
              </Button>
              <Button
                variant="gradient"
                loading={save.isPending}
                onClick={() => {
                  const before = a.expireAt ? Math.max(0, Math.ceil((new Date(a.expireAt).getTime() - Date.now()) / 86400000)) : 0;
                  const body: Record<string, unknown> = { enabled: edit.enabled, note: edit.note, limits: edit.limits };
                  if (edit.roleId) body.roleId = Number(edit.roleId);
                  if (edit.days !== before) body.expireAt = edit.days ? new Date(Date.now() + edit.days * 86400000).toISOString() : null;
                  save.mutate(body);
                }}
              >
                {t('ذخیره', 'Save')}
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}
    </Drawer>
  );
}

function confirmDelete(a: Admin, onDelete: (body: unknown) => void, i: ReturnType<typeof useI18n>) {
  const { t } = i;
  let deleteUsers = false;
  modals.openConfirmModal({
    title: t('حذف حساب', 'Delete account'),
    children: (
      <Stack gap="sm">
        <Text size="sm">
          {t(`«${a.username}» و زیرنماینده‌هایش حذف می‌شوند. کاربرهایش به تو منتقل می‌شوند، مگر این گزینه را بزنی:`, `“${a.username}” and its sub-resellers are deleted. Its users move to you unless you tick this:`)}
        </Text>
        <Checkbox label={t('کاربرهایش هم حذف شوند', 'Delete its users too')} onChange={(e) => (deleteUsers = e.currentTarget.checked)} color="red" />
      </Stack>
    ),
    confirmProps: { color: 'red' },
    onConfirm: () => onDelete({ deleteUsers }),
  });
}

function TopUp({ admin, onClose }: { admin: Admin; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const [bytes, setBytes] = useState(100 * GB);
  const [days, setDays] = useState(0);
  const [resetUsed, setResetUsed] = useState(false);
  const go = useAction(() => post(`/admins/${admin.id}/topup`, { addBytes: bytes, addDays: days, resetUsed }), {
    invalidate: ['admins', 'admin', 'ledger'],
    success: t('انجام شد', 'Done'),
    onDone: onClose,
  });
  return (
    <Modal opened onClose={onClose} title={t(`شارژ ${admin.username}`, `Top up ${admin.username}`)}>
      <Stack>
        <GBInput label={t('افزودن به سهمیه', 'Add to pool')} value={bytes} onChange={setBytes} step={100} />
        <Group gap="xs">
          {[100, 500, 1024, 5120].map((g) => (
            <Button key={g} size="compact-xs" variant="light" onClick={() => setBytes(bytes + g * GB)}>
              +{g >= 1024 ? `${i.num(g / 1024)} ${t('ترا', 'TB')}` : `${i.num(g)} ${t('گیگ', 'GB')}`}
            </Button>
          ))}
        </Group>
        <NumberInput label={t('افزودن روز به اعتبار حساب', 'Add days to the account')} min={0} value={days} onChange={(x) => setDays(Number(x) || 0)} />
        <Checkbox label={t('مصرف فعلی سهمیه صفر شود', 'Reset the pool usage')} checked={resetUsed} onChange={(e) => setResetUsed(e.currentTarget.checked)} />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t('انصراف', 'Cancel')}
          </Button>
          <Button variant="gradient" loading={go.isPending} onClick={() => go.mutate(undefined)}>
            {t('اعمال', 'Apply')}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function Mini({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <Box p="sm" style={{ borderRadius: 12, border: '1px solid var(--asp-border)', background: 'var(--asp-muted-bg)' }}>
      <Text size="xs" c="dimmed">
        {label}
      </Text>
      <Box mt={4} fw={800}>
        {value}
      </Box>
    </Box>
  );
}

export function EffectiveLimits({ limits }: { limits: Limits }) {
  const i = useI18n();
  const { t } = i;
  const rows: [string, string][] = [];
  const n = (k: keyof Limits, label: string, fmt: (v: any) => string = (v) => i.num(v)) => {
    if (limits[k] !== undefined) rows.push([label, fmt(limits[k])]);
  };
  const yn = (v: boolean) => (v ? t('بله', 'Yes') : t('خیر', 'No'));
  n('poolMode', t('کسر سهمیه', 'Pool charging'), (v) => (v === 'usage' ? t('بر اساس مصرف', 'By usage') : t('هنگام ساخت', 'On creation')));
  n('onExhaustion', t('پایان سهمیه', 'Pool runs out'), (v) => (v === 'suspend_users' ? t('قطع کاربرها', 'Suspend users') : t('فقط منع ساخت', 'Block new')));
  n('maxUsers', t('حداکثر کاربر', 'Max users'));
  n('maxActiveUsers', t('حداکثر کاربر فعال', 'Max active users'));
  n('maxUsersPerDay', t('ساخت در روز', 'New per day'));
  n('maxUsersPerHour', t('ساخت در ساعت', 'New per hour'));
  n('maxSubAccounts', t('زیرنماینده', 'Sub-resellers'));
  n('maxSubLevels', t('عمق زیرنمایندگی', 'Sub-reseller levels'));
  n('maxTrafficBytes', t('حداکثر حجم کاربر', 'Max user traffic'), (v) => i.bytes(v));
  n('minTrafficBytes', t('حداقل حجم کاربر', 'Min user traffic'), (v) => i.bytes(v));
  n('maxDays', t('حداکثر مدت', 'Max days'));
  n('minDays', t('حداقل مدت', 'Min days'));
  n('maxDevices', t('حداکثر دستگاه', 'Max devices'));
  n('maxIps', t('حداکثر IP', 'Max IPs'));
  n('maxSpeedMbps', t('حداکثر سرعت', 'Max speed'), (v) => `${i.num(v)} Mbps`);
  n('allowUnlimitedTraffic', t('حجم نامحدود', 'Unlimited traffic'), yn);
  n('allowUnlimitedDays', t('بدون انقضا', 'No expiry'), yn);
  n('plansOnly', t('فقط با پلن', 'Plans only'), yn);
  n('usernamePrefix', t('پیشوند نام', 'Username prefix'), (v) => v);
  if (!rows.length)
    return (
      <Text size="sm" c="dimmed">
        {t('بدون محدودیت', 'No limits')}
      </Text>
    );
  return (
    <SimpleGrid cols={2} spacing={0} verticalSpacing={0}>
      {rows.map(([k, v]) => (
        <KV key={k} label={k}>
          {v}
        </KV>
      ))}
    </SimpleGrid>
  );
}
