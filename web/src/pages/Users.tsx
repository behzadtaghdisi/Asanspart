import { Badge, Box, Button, Card, Checkbox, Group, Modal, Pagination, ScrollArea, Select, Skeleton, Stack, Table, Text, TextInput } from '@mantine/core';
import { useDebouncedValue, useMediaQuery } from '@mantine/hooks';
import { IconPlus, IconSearch, IconUsers, IconUsersPlus } from '@tabler/icons-react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router';
import { Empty, PageHeader, StatusBadge, UsageBar } from '../components/ui';
import { UserDrawer } from '../components/UserDrawer';
import { BulkMenu, BulkModal, type BulkKind } from '../components/Bulk';
import { StatusFilter, UserForm, createBody } from '../components/UserForm';
import { get, post, qs } from '../lib/api';
import { useCan } from '../lib/auth';
import { useI18n } from '../lib/i18n';
import { useAction } from '../lib/queries';
import type { List, User } from '../lib/types';

const PAGE = 25;

export default function Users() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get('q') ?? '');
  const [debounced] = useDebouncedValue(search, 300);
  const [status, setStatus] = useState(params.get('status') ?? '');
  const [tag, setTag] = useState(params.get('tag') ?? '');
  const tagList = useQuery({ queryKey: ['users', 'tags'], queryFn: () => get<string[]>('/users/tags'), staleTime: 30_000 });
  const [sort, setSort] = useState<string>(params.get('sort') ?? 'newest');
  const [page, setPage] = useState(1);
  const [create, setCreate] = useState<'one' | 'batch' | null>(() => (params.get('new') ? 'one' : null));
  const open = params.get('user') ? Number(params.get('user')) : null;
  const setOpen = (id: number | null) => {
    const p = new URLSearchParams(params);
    if (id === null) p.delete('user');
    else p.set('user', String(id));
    setParams(p, { replace: true });
  };

  const q = useQuery({
    queryKey: ['users', debounced, status, tag, sort, page],
    queryFn: () => get<List<User>>(`/users${qs({ search: debounced, status, tag, sort, limit: PAGE, offset: (page - 1) * PAGE })}`),
    placeholderData: keepPreviousData,
    refetchInterval: 20_000,
  });

  const createOne = useAction((body: unknown) => post<User>('/users', body), {
    invalidate: ['users'],
    success: t('کاربر ساخته شد', 'User created'),
    onDone: (u) => {
      setCreate(null);
      setOpen(u.id);
    },
  });
  const createMany = useAction((body: unknown) => post<List<User>>('/users/batch', body), {
    invalidate: ['users'],
    onDone: (r) => {
      setCreate(null);
      setStatus('');
      setSort('newest');
      setPage(1);
      return r;
    },
    success: t('کاربرها ساخته شدند', 'Users created'),
  });

  const pages = q.data ? Math.max(1, Math.ceil(q.data.total / PAGE)) : 1;
  // Selection: chosen ids, or every user matching the filters.
  const [picked, setPicked] = useState<number[]>([]);
  const [allMatching, setAllMatching] = useState(false);
  const pageIds = q.data?.items.map((u) => u.id) ?? [];
  const pageAll = pageIds.length > 0 && pageIds.every((id) => picked.includes(id));
  const toggle = (id: number) => {
    setAllMatching(false);
    setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));
  };
  const togglePage = () => {
    setAllMatching(false);
    setPicked((p) => (pageAll ? p.filter((x) => !pageIds.includes(x)) : [...new Set([...p, ...pageIds])]));
  };
  const selCount = allMatching ? (q.data?.total ?? 0) : picked.length;
  const clearSel = () => {
    setPicked([]);
    setAllMatching(false);
  };
  useEffect(() => clearSel(), [debounced, status, tag]);
  const narrow = useMediaQuery('(max-width: 48em)');
  const canBulk = can('users.bulk');
  const [bulk, setBulk] = useState<BulkKind | null>(null);
  const isOnline = (u: User) => !!u.lastOnlineAt && Date.now() - new Date(u.lastOnlineAt).getTime() < 90_000;

  return (
    <>
      <PageHeader
        icon={<IconUsers size={24} />}
        title={t('کاربرها', 'Users')}
        subtitle={q.data ? t(`${i.num(q.data.total)} کاربر`, `${i.num(q.data.total)} users`) : ' '}
        actions={
          can('users.create') && (
            <>
              {can('users.bulk') && (
                <Button variant="default" leftSection={<IconUsersPlus size={17} />} onClick={() => setCreate('batch')}>
                  {t('ساخت گروهی', 'Bulk create')}
                </Button>
              )}
              <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setCreate('one')}>
                {t('کاربر جدید', 'New user')}
              </Button>
            </>
          )
        }
      />

      {canBulk && selCount > 0 && (
        <div className="bulk-bar">
          <Group gap="sm" wrap="wrap">
            <Badge size="lg" variant="filled">
              {t(`${i.num(selCount)} انتخاب شده`, `${selCount} selected`)}
            </Badge>
            {!allMatching && q.data && pageAll && q.data.total > picked.length && (
              <Button size="compact-sm" variant="subtle" onClick={() => setAllMatching(true)}>
                {t(`انتخاب همه‌ی ${i.num(q.data.total)} کاربرِ این فیلتر`, `Select all ${q.data.total} matching users`)}
              </Button>
            )}
            <Button size="compact-sm" variant="subtle" color="gray" onClick={clearSel}>
              {t('لغو انتخاب', 'Clear')}
            </Button>
          </Group>
          <BulkMenu onPick={setBulk} />
        </div>
      )}

      <Card className="glass table-card">
        <Group p="md" gap="sm" justify="space-between" wrap="wrap" style={{ borderBottom: '1px solid var(--asp-border)' }}>
          <TextInput
            placeholder={t('نام، لینک اشتراک یا کانفیگ، برچسب، یادداشت، تلگرام…', 'Name, subscription or config link, tag, note, Telegram…')}
            leftSection={<IconSearch size={16} />}
            value={search}
            onChange={(e) => {
              setSearch(e.currentTarget.value);
              setPage(1);
            }}
            w={{ base: '100%', sm: 320 }}
          />
          <Group gap="sm" wrap="wrap">
            <ScrollArea type="never" maw="100%">
              <StatusFilter
                value={status}
                onChange={(v) => {
                  setStatus(v);
                  setPage(1);
                }}
              />
            </ScrollArea>
            {(tagList.data ?? []).length > 0 && (
              <Select
                size="xs"
                w={140}
                placeholder={`🏷️ ${t('برچسب', 'Tag')}`}
                clearable
                searchable
                data={tagList.data ?? []}
                value={tag || null}
                onChange={(x) => {
                  setTag(x ?? '');
                  setPage(1);
                }}
              />
            )}
            <Select
              size="xs"
              w={150}
              allowDeselect={false}
              value={sort}
              onChange={(v) => setSort(v ?? 'newest')}
              data={[
                { value: 'newest', label: t('جدیدترین', 'Newest') },
                { value: 'username', label: t('نام', 'Name') },
                { value: 'traffic', label: t('بیشترین مصرف', 'Most traffic') },
                { value: 'expire', label: t('نزدیک‌ترین انقضا', 'Expiring first') },
                { value: 'online', label: t('آخرین اتصال', 'Last online') },
              ]}
            />
          </Group>
        </Group>

        {!q.data ? (
          <Stack p="md" gap="sm">
            {[0, 1, 2, 3, 4].map((k) => (
              <Skeleton key={k} h={44} />
            ))}
          </Stack>
        ) : q.data.items.length === 0 ? (
          <Empty
            title={debounced || status ? t('کاربری پیدا نشد', 'No users found') : t('هنوز کاربری نساخته‌ای', 'No users yet')}
            hint={
              debounced || status
                ? t('فیلترها را عوض کن.', 'Try other filters.')
                : t('اولین کاربر را بساز و لینکش را بفرست.', 'Create your first user and send them the link.')
            }
            action={
              !debounced && !status && can('users.create') ? (
                <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setCreate('one')}>
                  {t('کاربر جدید', 'New user')}
                </Button>
              ) : undefined
            }
          />
        ) : narrow ? (
          <Stack gap={0}>
            {q.data.items.map((u) => (
              <Box key={u.id} px="md" py="sm" className="row-click" onClick={() => setOpen(u.id)} style={{ borderBottom: '1px solid var(--asp-border)' }}>
                <Group justify="space-between" mb={8} wrap="nowrap">
                  <Group gap={10} wrap="nowrap" style={{ minWidth: 0 }}>
                    {canBulk && (
                      <Checkbox
                        size="sm"
                        checked={allMatching || picked.includes(u.id)}
                        onClick={(e) => e.stopPropagation()}
                        onChange={() => toggle(u.id)}
                        aria-label="select"
                      />
                    )}
                    <Text fw={700} size="sm" className="ltr" truncate>
                      {u.username}
                    </Text>
                  </Group>
                  <StatusBadge status={u.status} online={isOnline(u)} />
                </Group>
                <UsageBar used={u.trafficUsedBytes} limit={u.trafficLimitBytes} />
                <Group justify="space-between" mt={6}>
                  <Text size="xs" c="dimmed">
                    {u.status === 'on_hold'
                      ? t('در انتظار اولین اتصال', 'Waiting for first use')
                      : u.expireAt
                        ? i.left(u.expireAt)
                        : t('بدون انقضا', 'No expiry')}
                  </Text>
                  <Text size="xs" c={isOnline(u) ? 'teal.4' : 'dimmed'}>
                    {isOnline(u) ? t('آنلاین', 'Online') : i.ago(u.lastOnlineAt)}
                  </Text>
                </Group>
              </Box>
            ))}
          </Stack>
        ) : (
          <ScrollArea>
            <Table miw={860}>
              <Table.Thead>
                <Table.Tr>
                  {canBulk && (
                    <Table.Th w={40}>
                      <Checkbox
                        size="sm"
                        checked={allMatching || pageAll}
                        indeterminate={!allMatching && !pageAll && pageIds.some((id) => picked.includes(id))}
                        onChange={togglePage}
                        aria-label="select page"
                      />
                    </Table.Th>
                  )}
                  <Table.Th>{t('کاربر', 'User')}</Table.Th>
                  <Table.Th>{t('وضعیت', 'Status')}</Table.Th>
                  <Table.Th>{t('مصرف', 'Usage')}</Table.Th>
                  <Table.Th>{t('انقضا', 'Expiry')}</Table.Th>
                  <Table.Th>{t('آخرین اتصال', 'Last online')}</Table.Th>
                  <Table.Th>{t('مالک', 'Owner')}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {q.data.items.map((u) => (
                  <Table.Tr
                    key={u.id}
                    className="row-click"
                    onClick={() => setOpen(u.id)}
                    bg={allMatching || picked.includes(u.id) ? 'var(--mantine-color-brand-light)' : undefined}
                  >
                    {canBulk && (
                      <Table.Td onClick={(e) => e.stopPropagation()}>
                        <Checkbox size="sm" checked={allMatching || picked.includes(u.id)} onChange={() => toggle(u.id)} aria-label="select" />
                      </Table.Td>
                    )}
                    <Table.Td>
                      <Text fw={700} size="sm" className="ltr">
                        {u.username}
                      </Text>
                      {(u.note || u.tags.length > 0) && (
                        <Group gap={4} mt={2} wrap="nowrap">
                          {u.tags.slice(0, 2).map((x) => (
                            <Badge key={x} size="xs" color="grape">
                              {x}
                            </Badge>
                          ))}
                          {u.note && (
                            <Text size="xs" c="dimmed" truncate maw={180}>
                              {u.note}
                            </Text>
                          )}
                        </Group>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <StatusBadge status={u.status} online={isOnline(u)} />
                    </Table.Td>
                    <Table.Td>
                      <UsageBar used={u.trafficUsedBytes} limit={u.trafficLimitBytes} />
                    </Table.Td>
                    <Table.Td>
                      {u.status === 'on_hold' ? (
                        <Text size="xs" c="blue.4" fw={600}>
                          {t(`${i.num(u.holdDays ?? 0)} روز از اولین اتصال`, `${u.holdDays ?? 0} days from first use`)}
                        </Text>
                      ) : (
                        <>
                          <Text size="sm" fw={600}>
                            {u.expireAt ? i.date(u.expireAt) : '∞'}
                          </Text>
                          {u.expireAt && (
                            <Text size="xs" c={new Date(u.expireAt).getTime() - Date.now() < 3 * 86400000 ? 'orange.4' : 'dimmed'}>
                              {i.left(u.expireAt)}
                            </Text>
                          )}
                        </>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" c={isOnline(u) ? 'teal.4' : 'dimmed'} fw={isOnline(u) ? 700 : 400}>
                        {isOnline(u) ? t('آنلاین', 'Online') : i.ago(u.lastOnlineAt)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" c="dimmed">
                        {u.ownerName}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}
        {q.data && q.data.total > PAGE && (
          <Box p="md" style={{ borderTop: '1px solid var(--asp-border)' }}>
            <Group justify="space-between">
              <Text size="xs" c="dimmed">
                {t(
                  `${i.num((page - 1) * PAGE + 1)} تا ${i.num(Math.min(page * PAGE, q.data.total))} از ${i.num(q.data.total)}`,
                  `${(page - 1) * PAGE + 1}–${Math.min(page * PAGE, q.data.total)} of ${q.data.total}`,
                )}
              </Text>
              <Pagination total={pages} value={page} onChange={setPage} size="sm" radius="md" />
            </Group>
          </Box>
        )}
      </Card>

      <Modal
        opened={create !== null}
        onClose={() => setCreate(null)}
        title={create === 'batch' ? t('ساخت گروهی کاربر', 'Bulk create users') : t('کاربر جدید', 'New user')}
        size="lg"
      >
        {create && (
          <UserForm
            batch={create === 'batch'}
            busy={createOne.isPending || createMany.isPending}
            error={create === 'batch' ? createMany.error : createOne.error}
            onSubmit={(v) => (create === 'batch' ? createMany.mutate(createBody(v, true)) : createOne.mutate(createBody(v, false)))}
            onCancel={() => setCreate(null)}
          />
        )}
      </Modal>

      <UserDrawer userId={open} onClose={() => setOpen(null)} />
      {bulk && (
        <BulkModal
          action={bulk}
          count={selCount}
          target={allMatching ? { filter: { search: debounced, status, tag } } : { ids: picked }}
          onClose={() => setBulk(null)}
          onDone={() => {
            setBulk(null);
            clearSel();
          }}
        />
      )}
    </>
  );
}
