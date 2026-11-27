import { Alert, Badge, Button, Card, Group, Menu, Modal, SimpleGrid, Skeleton, Stack, Text, Textarea, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconAffiliate, IconAlertCircle, IconBraces, IconDots, IconEdit, IconPlus, IconTemplate, IconTrash } from '@tabler/icons-react';
import { useMemo, useState } from 'react';
import { Empty, PageHeader } from '../components/ui';
import { del, post, put } from '../lib/api';
import { useCan } from '../lib/auth';
import { errorText } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction, useProfiles } from '../lib/queries';
import type { Inbound, Profile } from '../lib/types';

const TEMPLATE = {
  log: { loglevel: 'warning' },
  inbounds: [
    {
      tag: 'VLESS-REALITY',
      port: 443,
      protocol: 'vless',
      settings: { decryption: 'none' },
      streamSettings: {
        network: 'tcp',
        security: 'reality',
        realitySettings: {
          dest: 'www.speedtest.net:443',
          serverNames: ['www.speedtest.net'],
          privateKey: 'REPLACE-WITH: xray x25519',
          shortIds: ['', '6ba85179e30d4fc2'],
        },
      },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] },
    },
    {
      tag: 'VLESS-WS',
      port: 8080,
      protocol: 'vless',
      settings: { decryption: 'none' },
      streamSettings: { network: 'ws', wsSettings: { path: '/ws' } },
    },
    {
      tag: 'SS-2022',
      port: 8388,
      protocol: 'shadowsocks',
      settings: { method: '2022-blake3-aes-128-gcm', password: 'REPLACE-WITH: openssl rand -base64 16', network: 'tcp,udp' },
    },
  ],
  outbounds: [
    { protocol: 'freedom', tag: 'direct' },
    { protocol: 'blackhole', tag: 'block' },
  ],
  routing: { rules: [{ type: 'field', ip: ['geoip:private'], outboundTag: 'block' }] },
};

export function InboundBadges({ inbounds }: { inbounds: Inbound[] }) {
  return (
    <Group gap={6}>
      {inbounds.map((x) => (
        <Badge key={x.id} variant="light" size="md" style={{ textTransform: 'none' }} className="ltr">
          {x.tag}
          <Text span c="dimmed" fz={11} fw={500}>
            {' · '}
            {x.protocol}/{x.network}
            {x.security && x.security !== 'none' ? `+${x.security}` : ''}:{x.port}
          </Text>
        </Badge>
      ))}
    </Group>
  );
}

export default function Profiles() {
  const { t, num } = useI18n();
  const can = useCan();
  const manage = can('inbounds.manage', 'all');
  const q = useProfiles();
  const [edit, setEdit] = useState<Profile | 'new' | null>(null);
  const remove = useAction((id: number) => del(`/profiles/${id}`), { invalidate: ['profiles', 'inbounds'], success: t('حذف شد', 'Deleted') });

  return (
    <>
      <PageHeader
        icon={<IconAffiliate size={24} />}
        title={t('پروفایل‌ها و اینباندها', 'Profiles and inbounds')}
        subtitle={t('هر پروفایل یک کانفیگ Xray است؛ کاربرها خودکار به اینباندهایش اضافه می‌شوند', 'Each profile is an Xray config; users are added to its inbounds automatically')}
        actions={
          manage && (
            <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setEdit('new')}>
              {t('پروفایل جدید', 'New profile')}
            </Button>
          )
        }
      />
      {!q.data ? (
        <Skeleton h={160} radius="lg" />
      ) : q.data.length === 0 ? (
        <Card>
          <Empty
            icon={<IconAffiliate size={28} />}
            title={t('هنوز پروفایلی نیست', 'No profiles yet')}
            hint={t('با یک قالب آماده شروع کن و فقط کلیدها را عوض کن.', 'Start from a template and change the keys.')}
            action={manage && <Button variant="gradient" onClick={() => setEdit('new')}>{t('پروفایل جدید', 'New profile')}</Button>}
          />
        </Card>
      ) : (
        <SimpleGrid cols={{ base: 1, lg: 2 }}>
          {q.data.map((p) => (
            <Card key={p.id}>
              <Group justify="space-between" mb="sm" wrap="nowrap">
                <div>
                  <Text fw={800} fz="lg">
                    {p.name}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {t(`${num(p.inbounds.length)} اینباند · ${num(p.nodeCount)} نود`, `${p.inbounds.length} inbounds · ${p.nodeCount} nodes`)}
                  </Text>
                </div>
                {manage && (
                  <Menu position="bottom-end">
                    <Menu.Target>
                      <Button size="compact-sm" variant="subtle" color="gray" px={4} aria-label="menu">
                        <IconDots size={16} />
                      </Button>
                    </Menu.Target>
                    <Menu.Dropdown>
                      <Menu.Item leftSection={<IconEdit size={16} />} onClick={() => setEdit(p)}>
                        {t('ویرایش کانفیگ', 'Edit config')}
                      </Menu.Item>
                      <Menu.Item
                        color="red"
                        leftSection={<IconTrash size={16} />}
                        onClick={() =>
                          modals.openConfirmModal({
                            title: t('حذف پروفایل', 'Delete profile'),
                            children: <Text size="sm">{t(`«${p.name}» حذف شود؟`, `Delete “${p.name}”?`)}</Text>,
                            confirmProps: { color: 'red' },
                            onConfirm: () => remove.mutate(p.id),
                          })
                        }
                      >
                        {t('حذف', 'Delete')}
                      </Menu.Item>
                    </Menu.Dropdown>
                  </Menu>
                )}
              </Group>
              {p.inbounds.length ? <InboundBadges inbounds={p.inbounds} /> : <Text size="sm" c="dimmed">{t('اینباند قابل‌مدیریتی ندارد', 'No managed inbounds')}</Text>}
            </Card>
          ))}
        </SimpleGrid>
      )}
      {edit && <ProfileModal profile={edit === 'new' ? undefined : edit} onClose={() => setEdit(null)} />}
    </>
  );
}

function ProfileModal({ profile, onClose }: { profile?: Profile; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const [name, setName] = useState(profile?.name ?? '');
  const [text, setText] = useState(() => JSON.stringify(profile?.config ?? TEMPLATE, null, 2));
  const parsed = useMemo(() => {
    try {
      return { ok: true as const, value: JSON.parse(text) };
    } catch (e) {
      return { ok: false as const, error: (e as Error).message };
    }
  }, [text]);
  const save = useAction((body: unknown) => (profile ? put(`/profiles/${profile.id}`, body) : post('/profiles', body)), {
    invalidate: ['profiles', 'inbounds', 'nodes'],
    success: t('ذخیره شد؛ نودها در همگام‌سازی بعدی به‌روز می‌شوند', 'Saved; nodes update at the next sync'),
    onDone: onClose,
  });

  return (
    <Modal opened onClose={onClose} title={profile ? t(`ویرایش ${profile.name}`, `Edit ${profile.name}`) : t('پروفایل جدید', 'New profile')} size="xl">
      <Stack>
        <TextInput label={t('نام', 'Name')} required value={name} onChange={(e) => setName(e.currentTarget.value)} data-autofocus />
        <Group justify="space-between">
          <Text size="sm" fw={600}>
            {t('کانفیگ Xray', 'Xray config')}
          </Text>
          <Group gap="xs">
            <Button size="compact-xs" variant="light" leftSection={<IconBraces size={14} />} disabled={!parsed.ok} onClick={() => parsed.ok && setText(JSON.stringify(parsed.value, null, 2))}>
              {t('مرتب‌سازی', 'Format')}
            </Button>
            <Button size="compact-xs" variant="light" leftSection={<IconTemplate size={14} />} onClick={() => setText(JSON.stringify(TEMPLATE, null, 2))}>
              {t('قالب آماده', 'Template')}
            </Button>
          </Group>
        </Group>
        <Textarea
          className="code-area"
          autosize
          minRows={16}
          maxRows={26}
          spellCheck={false}
          value={text}
          onChange={(e) => setText(e.currentTarget.value)}
          error={!parsed.ok ? parsed.error : undefined}
        />
        <Text size="xs" c="dimmed">
          {t(
            'اینباندهای VLESS، VMess، Trojan، Shadowsocks و Hysteria کاربرها را خودکار می‌گیرند و clients داخلشان نادیده گرفته می‌شود. هر اینباند tag یکتا لازم دارد. بخش api و آمار را نود خودش اضافه می‌کند.',
            'VLESS, VMess, Trojan, Shadowsocks and Hysteria inbounds get the users automatically; their clients are ignored. Every inbound needs a unique tag. The node adds the api and stats sections itself.',
          )}
        </Text>
        {save.error && (
          <Alert color="red" variant="light" icon={<IconAlertCircle size={18} />}>
            {errorText(save.error, i)}
          </Alert>
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t('انصراف', 'Cancel')}
          </Button>
          <Button variant="gradient" loading={save.isPending} disabled={!parsed.ok || !name.trim()} onClick={() => parsed.ok && save.mutate({ name, config: parsed.value })}>
            {t('ذخیره', 'Save')}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
