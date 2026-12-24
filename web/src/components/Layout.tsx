import {
  ActionIcon,
  AppShell,
  Avatar,
  Badge,
  Box,
  Burger,
  Group,
  Kbd,
  Menu,
  ScrollArea,
  Stack,
  Text,
  Tooltip,
  UnstyledButton,
  useComputedColorScheme,
  useMantineColorScheme,
} from '@mantine/core';
import { useDisclosure, useMediaQuery } from '@mantine/hooks';
import { Spotlight, spotlight, type SpotlightActionData } from '@mantine/spotlight';
import '@mantine/spotlight/styles.css';
import {
  IconAffiliate,
  IconBook2,
  IconDatabaseExport,
  IconBrandTelegram,
  IconCategory,
  IconChevronDown,
  IconDots,
  IconHistory,
  IconLanguage,
  IconLayoutDashboard,
  IconLink,
  IconLogout,
  IconMoon,
  IconPackage,
  IconRoute,
  IconCertificate,
  IconCheck,
  IconPalette,
  IconSearch,
  IconServer2,
  IconSettings,
  IconShieldLock,
  IconSun,
  IconUser,
  IconUserShield,
  IconUsers,
  IconWorldWww,
} from '@tabler/icons-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState, type ReactNode } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router';
import { get, post, qs } from '../lib/api';
import { useCan, useMe } from '../lib/auth';
import { useI18n } from '../lib/i18n';
import { useAccent } from '../lib/accent';
import type { Accent } from '../theme';
import { LoadTrouble } from './Trouble';
import { useRoleName } from '../lib/queries';
import type { List, User } from '../lib/types';

interface Item {
  to: string;
  icon: (size: number) => ReactNode;
  label: string;
  show: boolean;
  tint: string;
}

export function Brand() {
  // The logo alone; a name shows only when the account (or its reseller) set one.
  const brand = useMe().data?.branding;
  return (
    <Group gap={10} wrap="nowrap">
      {brand?.logo ? (
        <img src={brand.logo} alt="" className="brand-logo" />
      ) : (
        <img src="logo.png" alt="" className="brand-logo" />
      )}
      {brand?.name && (
        <Text fw={800} fz={17} lh={1.2} lineClamp={1} style={{ letterSpacing: '-0.01em' }}>
          {brand.name}
        </Text>
      )}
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
      <AccentMenu />
      <Tooltip label={scheme === 'dark' ? i.t('حالت روشن', 'Light mode') : i.t('حالت تیره', 'Dark mode')}>
        <ActionIcon size="lg" onClick={() => setColorScheme(scheme === 'dark' ? 'light' : 'dark')} aria-label="color scheme">
          {scheme === 'dark' ? <IconSun size={19} /> : <IconMoon size={19} />}
        </ActionIcon>
      </Tooltip>
    </Group>
  );
}

const SWATCHES: { key: Accent; fa: string; en: string; color: string }[] = [
  { key: 'lime', fa: 'لیمویی', en: 'Lime', color: '#d2e000' },
  { key: 'sand', fa: 'شنی', en: 'Sand', color: '#fcc02a' },
  { key: 'ocean', fa: 'اقیانوسی', en: 'Ocean', color: '#3bc9db' },
  { key: 'violet', fa: 'بنفش', en: 'Violet', color: '#9775fa' },
];

/** Picks the accent color of the whole panel. */
export function AccentMenu() {
  const i = useI18n();
  const { accent, setAccent } = useAccent();
  return (
    <Menu position="bottom-end" width={190}>
      <Menu.Target>
        <Tooltip label={i.t('رنگ تم', 'Theme color')}>
          <ActionIcon size="lg" aria-label="theme color">
            <IconPalette size={19} />
          </ActionIcon>
        </Tooltip>
      </Menu.Target>
      <Menu.Dropdown>
        <Menu.Label>{i.t('رنگ تم', 'Theme color')}</Menu.Label>
        {SWATCHES.map((s) => (
          <Menu.Item
            key={s.key}
            onClick={() => setAccent(s.key)}
            leftSection={<span className="swatch" style={{ background: s.color }} />}
            rightSection={accent === s.key ? <IconCheck size={15} /> : null}
          >
            {i.lang === 'fa' ? s.fa : s.en}
          </Menu.Item>
        ))}
      </Menu.Dropdown>
    </Menu>
  );
}

export function useNavItems() {
  const { t } = useI18n();
  const can = useCan();
  const isOwner = !!useMe().data?.account.isOwner;
  const sections: { title: string; items: Item[] }[] = [
    {
      title: t('نمای کلی', 'Overview'),
      items: [
        {
          to: '/',
          icon: (s) => <IconLayoutDashboard size={s} />,
          label: t('داشبورد', 'Dashboard'),
          show: can('users.view'),
          tint: 'brand',
        },
      ],
    },
    {
      title: t('کاربرها', 'Users'),
      items: [
        {
          to: '/users',
          icon: (s) => <IconUsers size={s} />,
          label: t('کاربرها', 'Users'),
          show: can('users.view'),
          tint: 'teal',
        },
        {
          to: '/groups',
          icon: (s) => <IconCategory size={s} />,
          label: t('گروه‌ها', 'Groups'),
          show: can('groups.view'),
          tint: 'cyan',
        },
        {
          to: '/plans',
          icon: (s) => <IconPackage size={s} />,
          label: t('پلن‌ها', 'Plans'),
          show: can('plans.view'),
          tint: 'grape',
        },
      ],
    },
    {
      title: t('زیرساخت', 'Infrastructure'),
      items: [
        {
          to: '/nodes',
          icon: (s) => <IconServer2 size={s} />,
          label: t('نودها', 'Nodes'),
          show: can('nodes.view'),
          tint: 'blue',
        },
        {
          to: '/profiles',
          icon: (s) => <IconAffiliate size={s} />,
          label: t('پروفایل و اینباند', 'Profiles'),
          show: can('inbounds.view'),
          tint: 'violet',
        },
        {
          to: '/hosts',
          icon: (s) => <IconWorldWww size={s} />,
          label: t('هاست‌ها', 'Hosts'),
          show: can('inbounds.view'),
          tint: 'indigo',
        },
        {
          to: '/routing',
          icon: (s) => <IconRoute size={s} />,
          label: t('اوت‌باند و مسیریابی', 'Outbounds & routing'),
          show: can('inbounds.manage', 'all'),
          tint: 'orange',
        },
        {
          to: '/certificates',
          icon: (s) => <IconCertificate size={s} />,
          label: t('گواهی‌ها', 'Certificates'),
          show: can('inbounds.manage', 'all'),
          tint: 'green',
        },
      ],
    },
    {
      title: t('مدیریت', 'Management'),
      items: [
        {
          to: '/admins',
          icon: (s) => <IconUserShield size={s} />,
          label: t('ادمین و نماینده', 'Admins & resellers'),
          show: can('admins.view'),
          tint: 'pink',
        },
        {
          to: '/roles',
          icon: (s) => <IconShieldLock size={s} />,
          label: t('نقش‌ها', 'Roles'),
          show: can('admins.manage'),
          tint: 'red',
        },
        {
          to: '/bot',
          icon: (s) => <IconBrandTelegram size={s} />,
          label: t('ربات و API', 'Bot & API'),
          show: can('api.tokens'),
          tint: 'cyan',
        },
        {
          to: '/backup',
          icon: (s) => <IconDatabaseExport size={s} />,
          label: t('نگه‌داری و بکاپ', 'Maintenance & backup'),
          show: isOwner,
          tint: 'orange',
        },
        {
          to: '/api-docs',
          icon: (s) => <IconBook2 size={s} />,
          label: t('مستندات API', 'API reference'),
          show: can('api.tokens'),
          tint: 'cyan',
        },
        {
          to: '/settings/subscription',
          icon: (s) => <IconLink size={s} />,
          label: t('تنظیمات اشتراک', 'Subscription settings'),
          show: can('inbounds.manage', 'all'),
          tint: 'lime',
        },
        {
          to: '/audit',
          icon: (s) => <IconHistory size={s} />,
          label: t('لاگ فعالیت', 'Activity log'),
          show: can('audit.view'),
          tint: 'gray',
        },
      ],
    },
  ];
  return sections.map((s) => ({ ...s, items: s.items.filter((x) => x.show) })).filter((s) => s.items.length);
}

function CommandPalette() {
  const i = useI18n();
  const { t } = i;
  const nav = useNavigate();
  const can = useCan();
  const sections = useNavItems();
  const [query, setQuery] = useState('');
  const users = useQuery({
    queryKey: ['spotlight-users', query],
    queryFn: () => get<List<User>>(`/users${qs({ search: query, limit: 6 })}`),
    enabled: query.trim().length >= 2 && can('users.view'),
    staleTime: 10_000,
  });
  const actions: SpotlightActionData[] = [
    ...sections.flatMap((s) =>
      s.items.map((it) => ({
        id: it.to,
        label: it.label,
        description: s.title,
        onClick: () => nav(it.to),
        leftSection: <span className={`tile tile-${it.tint}`}>{it.icon(16)}</span>,
      })),
    ),
    ...(can('users.create')
      ? [
          {
            id: 'new-user',
            label: t('کاربر جدید', 'New user'),
            description: t('کار سریع', 'Quick action'),
            onClick: () => nav('/users?new=1'),
            leftSection: (
              <span className="tile tile-teal">
                <IconUser size={16} />
              </span>
            ),
          },
        ]
      : []),
    {
      id: 'account',
      label: t('حساب و امنیت', 'Account & security'),
      description: t('حساب', 'Account'),
      onClick: () => nav('/account'),
      leftSection: (
        <span className="tile tile-gray">
          <IconSettings size={16} />
        </span>
      ),
    },
    ...(users.data?.items ?? []).map((u) => ({
      id: `user-${u.id}`,
      label: u.username,
      description: `${t('کاربر', 'User')} · ${i.bytes(u.trafficUsedBytes)}${u.trafficLimitBytes ? ' / ' + i.bytes(u.trafficLimitBytes) : ''}`,
      onClick: () => nav(`/users?user=${u.id}`),
      leftSection: (
        <span className="tile tile-brand">
          <IconUser size={16} />
        </span>
      ),
    })),
  ];
  return (
    <Spotlight
      actions={actions}
      query={query}
      onQueryChange={setQuery}
      shortcut={['mod + K', '/']}
      nothingFound={t('چیزی پیدا نشد', 'Nothing found')}
      highlightQuery
      scrollable
      maxHeight={420}
      searchProps={{
        leftSection: <IconSearch size={18} />,
        placeholder: t('جست‌وجوی صفحه یا کاربر…', 'Search a page or a user…'),
      }}
      filter={(q, list) => {
        const s = q.trim().toLowerCase();
        if (!s) return list;
        return list.filter((a) => 'id' in a && (String(a.id).startsWith('user-') || `${a.label} ${a.description}`.toLowerCase().includes(s)));
      }}
    />
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const [opened, { toggle, close }] = useDisclosure();
  const i = useI18n();
  const { t } = i;
  const me = useMe().data!;
  const loc = useLocation();
  const nav = useNavigate();
  const qc = useQueryClient();
  const roleName = useRoleName();
  const mobile = useMediaQuery('(max-width: 62em)');
  const sections = useNavItems();
  const { setColorScheme } = useMantineColorScheme();
  const scheme = useComputedColorScheme('dark');
  const { accent, setAccent } = useAccent();
  useEffect(close, [loc.pathname, close]);

  const pool = me.account.pool;
  const logout = async () => {
    try {
      await post('/auth/logout');
    } finally {
      qc.clear();
      qc.setQueryData(['me'], null);
    }
  };
  const all = sections.flatMap((s) => s.items);
  const bottom = ['/', '/users', '/nodes', '/profiles'].map((to) => all.find((x) => x.to === to)).filter(Boolean) as Item[];

  return (
    <AppShell header={{ height: 64 }} navbar={{ width: 272, breakpoint: 'md', collapsed: { mobile: !opened } }} padding={{ base: 'md', sm: 'xl' }}>
      <CommandPalette />
      <AppShell.Header>
        <Group h="100%" px={{ base: 'md', sm: 'lg' }} justify="space-between" wrap="nowrap">
          <Group gap="sm" wrap="nowrap">
            <Burger opened={opened} onClick={toggle} hiddenFrom="md" size="sm" />
            <Box hiddenFrom="md">
              <Brand />
            </Box>
            <UnstyledButton visibleFrom="md" className="search-pill" onClick={() => spotlight.open()}>
              <Group gap={8} wrap="nowrap">
                <IconSearch size={16} />
                <Text size="sm" c="dimmed">
                  {t('جست‌وجو…', 'Search…')}
                </Text>
                <Kbd size="xs">Ctrl K</Kbd>
              </Group>
            </UnstyledButton>
          </Group>
          <Group gap="xs" wrap="nowrap">
            <ActionIcon size="lg" hiddenFrom="md" onClick={() => spotlight.open()} aria-label="search">
              <IconSearch size={19} />
            </ActionIcon>
            <Box visibleFrom="sm">
              <ThemeLangSwitch />
            </Box>
            <Menu position="bottom-end" width={220}>
              <Menu.Target>
                <UnstyledButton px={6} py={4} style={{ borderRadius: 12 }}>
                  <Group gap={8} wrap="nowrap">
                    <Avatar size={34} radius="xl" variant="gradient" gradient={{ from: 'brand.4', to: 'brand.6', deg: 135 }}>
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
                <Menu.Item hiddenFrom="sm" leftSection={<IconLanguage size={16} />} onClick={() => i.setLang(i.lang === 'fa' ? 'en' : 'fa')}>
                  {t('English', 'فارسی')}
                </Menu.Item>
                <Menu.Item
                  hiddenFrom="sm"
                  leftSection={scheme === 'dark' ? <IconSun size={16} /> : <IconMoon size={16} />}
                  onClick={() => setColorScheme(scheme === 'dark' ? 'light' : 'dark')}
                >
                  {scheme === 'dark' ? t('حالت روشن', 'Light mode') : t('حالت تیره', 'Dark mode')}
                </Menu.Item>
                <Box hiddenFrom="sm">
                  <Menu.Label>{t('رنگ تم', 'Theme color')}</Menu.Label>
                  <Group gap={6} px="sm" pb="xs" wrap="nowrap" role="radiogroup" aria-label={t('رنگ تم', 'Theme color')}>
                    {SWATCHES.map((s) => (
                      <UnstyledButton
                        key={s.key}
                        className="swatch-pick"
                        role="radio"
                        aria-checked={accent === s.key}
                        aria-label={i.lang === 'fa' ? s.fa : s.en}
                        style={{ background: s.color }}
                        onClick={() => setAccent(s.key)}
                      >
                        {accent === s.key && <IconCheck size={20} stroke={3} />}
                      </UnstyledButton>
                    ))}
                  </Group>
                </Box>
                <Menu.Divider />
                <Menu.Item color="red" leftSection={<IconLogout size={16} />} onClick={logout}>
                  {t('خروج', 'Sign out')}
                </Menu.Item>
              </Menu.Dropdown>
            </Menu>
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Navbar p="md" pb={mobile ? 'calc(96px + env(safe-area-inset-bottom))' : 'md'}>
        <Box visibleFrom="md" px={6} pt={4} pb="md">
          <Brand />
        </Box>
        <ScrollArea style={{ flex: 1 }} mx={-6} px={6} type="never">
          {sections.map((s) => (
            <div key={s.title}>
              <div className="nav-section">{s.title}</div>
              <Stack gap={2}>
                {s.items.map((it) => (
                  <NavLink key={it.to} to={it.to} end={it.to === '/'} className="nav-link">
                    <span className={`tile tile-${it.tint}`}>{it.icon(17)}</span>
                    <span>{it.label}</span>
                  </NavLink>
                ))}
              </Stack>
            </div>
          ))}
        </ScrollArea>
        {pool && pool.totalBytes > 0 && (
          <Box
            mt="md"
            p="sm"
            style={{
              border: '1px solid var(--asp-border)',
              borderRadius: 14,
              background: 'var(--asp-muted-bg)',
            }}
          >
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
                  background: 'linear-gradient(90deg, var(--mantine-color-brand-4), var(--asp-second))',
                }}
              />
            </div>
          </Box>
        )}
        <Text size="xs" c="dimmed" ta="center" mt="sm" className="ltr">
          v{me.version}
        </Text>
      </AppShell.Navbar>

      <AppShell.Main pb={mobile ? 96 : undefined}>
        <Box maw={1440} mx="auto" key={loc.pathname} className="page-enter">
          {me.blockedBy && (
            <Box
              mb="md"
              p="sm"
              style={{
                borderRadius: 12,
                background: 'var(--mantine-color-red-light)',
                color: 'var(--mantine-color-red-light-color)',
              }}
            >
              <Text size="sm" fw={600}>
                {t('حساب شما محدود شده است: ', 'Your account is restricted: ')}
                {me.blockedBy}
              </Text>
            </Box>
          )}
          <LoadTrouble />
          {children}
        </Box>
      </AppShell.Main>

      {mobile && (
        <nav className="bottom-nav">
          {bottom.map((it) => (
            <NavLink key={it.to} to={it.to} end={it.to === '/'} className="bottom-item">
              {it.icon(22)}
              <span>{it.label.split(' ')[0]}</span>
            </NavLink>
          ))}
          <button type="button" className={`bottom-item${opened ? ' active' : ''}`} onClick={toggle}>
            <IconDots size={22} />
            <span>{t('بیشتر', 'More')}</span>
          </button>
        </nav>
      )}
    </AppShell>
  );
}
