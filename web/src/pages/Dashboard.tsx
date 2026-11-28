import { Anchor, Badge, Box, Button, Card, Grid, Group, SimpleGrid, Skeleton, Stack, Text, Tooltip } from '@mantine/core';
import { IconActivity, IconAlertTriangle, IconChartBar, IconClockHour4, IconLayoutDashboard, IconServer2, IconUserPlus, IconUsers, IconWifi } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { STATUS_COLOR, StatCard, StatusBadge, UsageBar, useStatusLabel } from '../components/ui';
import { TrafficChart } from '../components/TrafficChart';
import { ServerStats } from '../components/ServerStats';
import { get } from '../lib/api';
import { useCan, useMe } from '../lib/auth';
import { useI18n } from '../lib/i18n';
import type { Dashboard as D, List, User, UserStatus } from '../lib/types';

export default function Dashboard() {
  const i = useI18n();
  const { t } = i;
  const me = useMe().data!;
  const can = useCan();
  const q = useQuery({ queryKey: ['dashboard'], queryFn: () => get<D>('/dashboard'), refetchInterval: 15_000 });
  const top = useQuery({ queryKey: ['users', 'top'], queryFn: () => get<List<User>>('/users?sort=traffic&limit=6'), refetchInterval: 30_000 });
  const recent = useQuery({ queryKey: ['users', 'online'], queryFn: () => get<List<User>>('/users?sort=online&limit=6'), refetchInterval: 15_000 });
  const d = q.data;
  const statusLabel = useStatusLabel();

  const statuses: [UserStatus, number][] = d
    ? [
        ['active', d.users.active],
        ['on_hold', d.users.onHold],
        ['limited', d.users.limited],
        ['expired', d.users.expired],
        ['disabled', d.users.disabled],
      ]
    : [];
  const week = d ? d.daily.slice(-7).reduce((s, x) => s + x.upBytes + x.downBytes, 0) : 0;
  const today = d ? (d.daily.at(-1)?.upBytes ?? 0) + (d.daily.at(-1)?.downBytes ?? 0) : 0;

  return (
    <>
      <div className="hero">
        <Group justify="space-between" align="flex-end" wrap="wrap" gap="md">
          <div>
            <Group gap={8} mb={6}>
              <IconLayoutDashboard size={18} color="var(--asp-accent-text)" />
              <Text size="sm" fw={700} c="dimmed">
                {t(`سلام ${me.account.username}`, `Hello, ${me.account.username}`)}
              </Text>
            </Group>
            <Group align="baseline" gap="sm">
              <span className="hero-big">{d ? i.num(d.users.online) : '…'}</span>
              <Text fw={700} size="lg">
                {t('کاربر آنلاین', 'users online')}
              </Text>
            </Group>
            <Text size="sm" c="dimmed" mt={6}>
              {d ? t(`${i.num(d.users.active)} فعال از ${i.num(d.users.total)} · امروز ${i.bytes(today)}`, `${d.users.active} active of ${d.users.total} · ${i.bytes(today)} today`) : ' '}
            </Text>
          </div>
          <Group gap="xs">
            {can('users.create') && (
              <Button component={Link} to="/users?new=1" variant="gradient" leftSection={<IconUserPlus size={17} />}>
                {t('کاربر جدید', 'New user')}
              </Button>
            )}
            {can('nodes.manage', 'all') && (
              <Button component={Link} to="/nodes" variant="default" leftSection={<IconServer2 size={17} />}>
                {t('نودها', 'Nodes')}
              </Button>
            )}
          </Group>
        </Group>
      </div>
      <Box h="md" />
      <SimpleGrid cols={{ base: 1, xs: 2, lg: 4 }} spacing="md">
        {!d ? (
          [0, 1, 2, 3].map((k) => <Skeleton key={k} h={112} radius="lg" />)
        ) : (
          <>
            <StatCard
              label={t('کاربرها', 'Users')}
              value={i.num(d.users.total)}
              hint={t(`${i.num(d.users.active)} فعال`, `${i.num(d.users.active)} active`)}
              icon={<IconUsers size={22} />}
            />
            <StatCard
              label={t('آنلاین', 'Online now')}
              value={i.num(d.users.online)}
              hint={t('در ۹۰ ثانیه‌ی اخیر', 'in the last 90 seconds')}
              icon={<IconWifi size={22} />}
              color="teal"
            />
            <StatCard
              label={t('مصرف امروز', 'Traffic today')}
              value={i.bytes(today)}
              hint={t(`۷ روز: ${i.bytes(week)}`, `7 days: ${i.bytes(week)}`)}
              icon={<IconActivity size={22} />}
              color="cyan"
            />
            {d.nodes ? (
              <StatCard
                label={t('نودها', 'Nodes')}
                value={
                  <>
                    {i.num(d.nodes.connected)}
                    <Text span c="dimmed" fz={18} fw={600}>
                      {' / '}
                      {i.num(d.nodes.total - d.nodes.disabled)}
                    </Text>
                  </>
                }
                hint={d.nodes.total - d.nodes.disabled > d.nodes.connected ? t('بعضی نودها قطع هستند', 'Some nodes are down') : t('همه متصل', 'All connected')}
                icon={<IconServer2 size={22} />}
                color={d.nodes.total - d.nodes.disabled > d.nodes.connected ? 'orange' : 'grape'}
              />
            ) : (
              <StatCard
                label={t('مصرف کل', 'Total used')}
                value={i.bytes(d.lifetimeUsedBytes)}
                icon={<IconChartBar size={22} />}
                color="grape"
              />
            )}
          </>
        )}
      </SimpleGrid>

      <Grid mt="md" gutter="md">
        <Grid.Col span={{ base: 12, lg: 8 }}>
          <Card h="100%">
            <Group justify="space-between" mb="md">
              <div>
                <Text fw={700}>{t('ترافیک ۱۴ روز اخیر', 'Traffic, last 14 days')}</Text>
                <Text size="xs" c="dimmed">
                  {t('مجموع دانلود و آپلود هر روز', 'Download plus upload per day')}
                </Text>
              </div>
              {d && <Badge variant="light">{i.bytes(d.daily.reduce((s, x) => s + x.upBytes + x.downBytes, 0))}</Badge>}
            </Group>
            {d ? <TrafficChart data={d.daily} /> : <Skeleton h={240} />}
          </Card>
        </Grid.Col>
        <Grid.Col span={{ base: 12, lg: 4 }}>
          <Card h="100%">
            <Text fw={700} mb="md">
              {t('وضعیت کاربرها', 'User status')}
            </Text>
            {d ? (
              <>
                <Group gap={2} wrap="nowrap" h={12} mb="lg" style={{ borderRadius: 6, overflow: 'hidden', background: 'var(--asp-track)' }}>
                  {statuses
                    .filter(([, n]) => n > 0)
                    .map(([s, n]) => (
                      <Tooltip key={s} label={`${statusLabel(s)}: ${i.num(n)}`}>
                        <div style={{ height: '100%', width: `${(n / Math.max(d.users.total, 1)) * 100}%`, background: `var(--mantine-color-${STATUS_COLOR[s]}-5)` }} />
                      </Tooltip>
                    ))}
                </Group>
                <Stack gap={10}>
                  {statuses.map(([s, n]) => (
                    <Group key={s} justify="space-between">
                      <Group gap={8}>
                        <span className="status-dot" style={{ background: `var(--mantine-color-${STATUS_COLOR[s]}-5)` }} />
                        <Text size="sm">{statusLabel(s)}</Text>
                      </Group>
                      <Text size="sm" fw={700}>
                        {i.num(n)}
                      </Text>
                    </Group>
                  ))}
                </Stack>
                {(d.users.expiringSoon > 0 || d.users.lowTraffic > 0) && (
                  <Stack gap={6} mt="lg" p="sm" style={{ borderRadius: 12, background: 'var(--mantine-color-orange-light)' }}>
                    {d.users.expiringSoon > 0 && (
                      <Group gap={8} wrap="nowrap">
                        <IconClockHour4 size={16} color="var(--mantine-color-orange-light-color)" />
                        <Text size="xs" c="orange.4" fw={600}>
                          {t(`${i.num(d.users.expiringSoon)} کاربر تا ${i.num(d.expiringSoonDays)} روز دیگر منقضی می‌شوند`, `${i.num(d.users.expiringSoon)} users expire within ${d.expiringSoonDays} days`)}
                        </Text>
                      </Group>
                    )}
                    {d.users.lowTraffic > 0 && (
                      <Group gap={8} wrap="nowrap">
                        <IconAlertTriangle size={16} color="var(--mantine-color-orange-light-color)" />
                        <Text size="xs" c="orange.4" fw={600}>
                          {t(`${i.num(d.users.lowTraffic)} کاربر کمتر از ۱۰٪ حجمشان مانده`, `${i.num(d.users.lowTraffic)} users have under 10% traffic left`)}
                        </Text>
                      </Group>
                    )}
                  </Stack>
                )}
              </>
            ) : (
              <Skeleton h={200} />
            )}
          </Card>
        </Grid.Col>
      </Grid>

      {d?.server && (
        <Box mt="md">
          <ServerStats info={d.server} title={t('سرور پنل', 'Panel server')} />
        </Box>
      )}

      <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md" mt="md">
        <UserList title={t('پرمصرف‌ترین‌ها', 'Top users by traffic')} users={top.data?.items} mode="traffic" />
        <UserList title={t('آخرین اتصال‌ها', 'Recently online')} users={recent.data?.items.filter((u) => u.lastOnlineAt)} mode="online" />
      </SimpleGrid>
    </>
  );
}

function UserList({ title, users, mode }: { title: string; users?: User[]; mode: 'traffic' | 'online' }) {
  const i = useI18n();
  return (
    <Card>
      <Group justify="space-between" mb="sm">
        <Text fw={700}>{title}</Text>
        <Anchor component={Link} to="/users" size="xs">
          {i.t('همه', 'View all')}
        </Anchor>
      </Group>
      {!users ? (
        <Skeleton h={200} />
      ) : users.length === 0 ? (
        <Text c="dimmed" size="sm" py="xl" ta="center">
          {i.t('هنوز چیزی نیست', 'Nothing yet')}
        </Text>
      ) : (
        <Stack gap={4}>
          {users.map((u) => (
            <Group key={u.id} justify="space-between" wrap="nowrap" py={8} style={{ borderBottom: '1px solid var(--asp-border)' }}>
              <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                <StatusBadge status={u.status} online={!!u.lastOnlineAt && Date.now() - new Date(u.lastOnlineAt).getTime() < 90_000} />
                <Text size="sm" fw={600} truncate className="ltr">
                  {u.username}
                </Text>
              </Group>
              {mode === 'traffic' ? (
                <UsageBar used={u.trafficUsedBytes} limit={u.trafficLimitBytes} compact />
              ) : (
                <Text size="xs" c="dimmed" style={{ whiteSpace: 'nowrap' }}>
                  {i.ago(u.lastOnlineAt)}
                </Text>
              )}
            </Group>
          ))}
        </Stack>
      )}
    </Card>
  );
}
