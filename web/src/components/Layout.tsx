import {
  ActionIcon, AppShell, Avatar, Badge, Box, Burger, Group, Menu, ScrollArea, Stack, Text, Tooltip, UnstyledButton,
  useComputedColorScheme, useMantineColorScheme,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import {
  IconAffiliate, IconBolt, IconLink, IconCategory, IconChevronDown, IconHistory, IconLanguage, IconLayoutDashboard, IconLogout,
  IconMoon, IconPackage, IconRoute, IconServer2, IconSettings, IconShieldLock, IconSun, IconUserShield, IconUsers, IconWorldWww,
} from '@tabler/icons-react';
import { useQueryClient } from '@tanstack/react-query';
import { useEffect, type ReactNode } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router';
import { post } from '../lib/api';
import { useCan, useMe } from '../lib/auth';
import { useI18n } from '../lib/i18n';
import { useRoleName } from '../lib/queries';

interface Item {
  to: string;
  icon: ReactNode;
  label: string;
  show: boolean;
}

export function Brand() {
  return (
    <Group gap={10} wrap="nowrap">
      <div className="brand-mark">
        <IconBolt size={20} stroke={2.2} />
      </div>
      <div>
        <Text fw={800} fz={17} lh={1} style={{ letterSpacing: '-0.01em' }}>
          Asanspart
        </Text>
        <Text fz={10.5} c="dimmed" lh={1.4} fw={600} style={{ letterSpacing: '.08em' }}>
          CONTROL PANEL
        </Text>
      </div>
    </Group>
  );
}

export function ThemeLangSwitch() {
  const i = useI18n();
  const { setColorScheme } = useMantineColorScheme();
  const scheme = useComputedColorScheme('dark');
  return (
    <Group gap={4}>
      <Tooltip label={i.t('English', 'فارسی')}>
        <ActionIcon size="lg" onClick={() => i.setLang(i.lang === 'fa' ? 'en' : 'fa')} aria-label="language">
          <IconLanguage size={19} />
        </ActionIcon>
      </Tooltip>
      <Tooltip label={scheme === 'dark' ? i.t('حالت روشن', 'Light mode') : i.t('حالت تیره', 'Dark mode')}>
        <ActionIcon size="lg" onClick={() => setColorScheme(scheme === 'dark' ? 'light' : 'dark')} aria-label="color scheme">
          {scheme === 'dark' ? <IconSun size={19} /> : <IconMoon size={19} />}
        </ActionIcon>
      </Tooltip>
    </Group>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const [opened, { toggle, close }] = useDisclosure();
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const me = useMe().data!;
  const loc = useLocation();
  const nav = useNavigate();
  const qc = useQueryClient();
  const roleName = useRoleName();
  useEffect(close, [loc.pathname, close]);

  const sections: { title: string; items: Item[] }[] = [
    {
      title: t('نمای کلی', 'Overview'),
      items: [{ to: '/', icon: <IconLayoutDashboard size={19} />, label: t('داشبورد', 'Dashboard'), show: can('users.view') }],
    },
    {
      title: t('کاربرها', 'Users'),
      items: [
        { to: '/users', icon: <IconUsers size={19} />, label: t('کاربرها', 'Users'), show: can('users.view') },
        { to: '/groups', icon: <IconCategory size={19} />, label: t('گروه‌ها', 'Groups'), show: can('groups.view') },
        { to: '/plans', icon: <IconPackage size={19} />, label: t('پلن‌ها', 'Plans'), show: can('plans.view') },
      ],
    },
    {
      title: t('زیرساخت', 'Infrastructure'),
      items: [
        { to: '/nodes', icon: <IconServer2 size={19} />, label: t('نودها', 'Nodes'), show: can('nodes.view') },
        { to: '/profiles', icon: <IconAffiliate size={19} />, label: t('پروفایل و اینباند', 'Profiles'), show: can('inbounds.view') },
        { to: '/hosts', icon: <IconWorldWww size={19} />, label: t('هاست‌ها', 'Hosts'), show: can('inbounds.view') },
        { to: '/outbounds', icon: <IconRoute size={19} />, label: t('اوت‌باند', 'Outbounds'), show: can('outbounds.manage') },
      ],
    },
    {
      title: t('مدیریت', 'Management'),
      items: [
        { to: '/admins', icon: <IconUserShield size={19} />, label: t('ادمین و نماینده', 'Admins & resellers'), show: can('admins.view') },
        { to: '/roles', icon: <IconShieldLock size={19} />, label: t('نقش‌ها', 'Roles'), show: can('admins.manage') },
        { to: '/audit', icon: <IconHistory size={19} />, label: t('لاگ فعالیت', 'Activity log'), show: can('audit.view') },
        { to: '/settings/subscription', icon: <IconLink size={19} />, label: t('تنظیمات اشتراک', 'Subscription settings'), show: can('inbounds.manage', 'all') },
      ],
    },
  ];

  const pool = me.account.pool;
  const logout = async () => {
    try {
      await post('/auth/logout');
    } finally {
      qc.clear();
      qc.setQueryData(['me'], null);
    }
  };

  return (
    <AppShell
      header={{ height: 64 }}
      navbar={{ width: 268, breakpoint: 'md', collapsed: { mobile: !opened } }}
      padding={{ base: 'md', sm: 'xl' }}
    >
      <AppShell.Header>
        <Group h="100%" px={{ base: 'md', sm: 'lg' }} justify="space-between" wrap="nowrap">
          <Group gap="sm" wrap="nowrap">
            <Burger opened={opened} onClick={toggle} hiddenFrom="md" size="sm" />
            <Box hiddenFrom="md">
              <Brand />
            </Box>
          </Group>
          <Group gap="xs" wrap="nowrap">
            <ThemeLangSwitch />
            <Menu position="bottom-end" width={220}>
              <Menu.Target>
                <UnstyledButton px={6} py={4} style={{ borderRadius: 12 }}>
                  <Group gap={8} wrap="nowrap">
                    <Avatar size={34} radius="xl" variant="gradient" gradient={{ from: 'brand.4', to: 'teal.4', deg: 135 }}>
                      {me.account.username.slice(0, 2).toUpperCase()}
                    </Avatar>
                    <Box visibleFrom="sm">
                      <Text size="sm" fw={700} lh={1.2}>
                        {me.account.username}
                      </Text>
                      <Text size="xs" c="dimmed" lh={1.2}>
                        {me.account.isOwner ? t('مالک', 'Owner') : roleName(me.account.roleName)}
                      </Text>
                    </Box>
                    <IconChevronDown size={14} />
                  </Group>
                </UnstyledButton>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Item leftSection={<IconSettings size={16} />} onClick={() => nav('/account')}>
                  {t('حساب و امنیت', 'Account & security')}
                </Menu.Item>
                <Menu.Divider />
                <Menu.Item color="red" leftSection={<IconLogout size={16} />} onClick={logout}>
                  {t('خروج', 'Sign out')}
                </Menu.Item>
              </Menu.Dropdown>
            </Menu>
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Navbar p="md">
        <Box visibleFrom="md" px={6} pt={4} pb="md">
          <Brand />
        </Box>
        <ScrollArea style={{ flex: 1 }} mx={-6} px={6} type="never">
          {sections.map((s) => {
            const items = s.items.filter((x) => x.show);
            if (!items.length) return null;
            return (
              <div key={s.title}>
                <div className="nav-section">{s.title}</div>
                <Stack gap={2}>
                  {items.map((it) => (
                    <NavLink key={it.to} to={it.to} end={it.to === '/'} className="nav-link">
                      <span className="nav-icon" style={{ display: 'flex' }}>
                        {it.icon}
                      </span>
                      <span>{it.label}</span>
                    </NavLink>
                  ))}
                </Stack>
              </div>
            );
          })}
        </ScrollArea>
        {pool && pool.totalBytes > 0 && (
          <Box mt="md" p="sm" style={{ border: '1px solid var(--asp-border)', borderRadius: 14, background: 'var(--asp-muted-bg)' }}>
            <Group justify="space-between" mb={6}>
              <Text size="xs" fw={700}>
                {t('سهمیه‌ی حجم', 'Traffic pool')}
              </Text>
              <Badge size="xs" color={me.account.state === 'active' ? 'teal' : 'red'}>
                {i.bytes(pool.totalBytes - pool.usedBytes)} {t('مانده', 'left')}
              </Badge>
            </Group>
            <div className="usage-track">
              <div
                className="usage-fill"
                style={{
                  width: `${Math.min(100, (pool.usedBytes / pool.totalBytes) * 100)}%`,
                  background: 'linear-gradient(90deg, var(--mantine-color-brand-4), var(--mantine-color-teal-4))',
                }}
              />
            </div>
          </Box>
        )}
        <Text size="xs" c="dimmed" ta="center" mt="sm" className="ltr">
          v{me.version}
        </Text>
      </AppShell.Navbar>

      <AppShell.Main>
        <Box maw={1440} mx="auto">
          {me.blockedBy && (
            <Box mb="md" p="sm" style={{ borderRadius: 12, background: 'var(--mantine-color-red-light)', color: 'var(--mantine-color-red-light-color)' }}>
              <Text size="sm" fw={600}>
                {t('حساب شما محدود شده است: ', 'Your account is restricted: ')}
                {me.blockedBy}
              </Text>
            </Box>
          )}
          {children}
        </Box>
      </AppShell.Main>
    </AppShell>
  );
}
