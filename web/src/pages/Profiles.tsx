import {
  Badge, Button, Card, FileButton, Group, Menu, SimpleGrid, Skeleton, Table, Text, TextInput,
} from '@mantine/core';
import { modals } from '@mantine/modals';
import {
  IconAffiliate, IconCloudDownload, IconDots, IconEdit, IconFile, IconPlus, IconTrash, IconUpload,
} from '@tabler/icons-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { ProfileEditor } from '../components/ProfileEditor';
import { Empty, PageHeader } from '../components/ui';
import { BASE, del, get, post } from '../lib/api';
import { useCan } from '../lib/auth';
import { notifyError, notifyOk } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction, useProfiles } from '../lib/queries';
import type { Asset, Inbound, Profile } from '../lib/types';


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

export function useAssets() {
  const can = useCan();
  return useQuery({ queryKey: ['assets'], queryFn: () => get<Asset[]>('/assets'), enabled: can('inbounds.view', 'all') });
}

export default function Profiles() {
  const { t, num } = useI18n();
  const can = useCan();
  const manage = can('inbounds.manage', 'all');
  const q = useProfiles();
  const [edit, setEdit] = useState<Profile | 'new' | null>(null);
  const assetsQ = useAssets();
  const remove = useAction((id: number) => del(`/profiles/${id}`), { invalidate: ['profiles', 'inbounds'], success: t('حذف شد', 'Deleted') });

  return (
    <>
      <PageHeader
        icon={<IconAffiliate size={24} />}
        title={t('پروفایل‌ها و اینباندها', 'Profiles and inbounds')}
        subtitle={t('هر پروفایل تنظیمات Xray یک یا چند نود است؛ کاربرها خودکار به اینباندهایش اضافه می‌شوند', 'A profile is the Xray setup of one or more nodes; users are added to its inbounds automatically')}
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
            hint={t('یک پروفایل بساز و از قالب‌ها اینباند اضافه کن؛ کلیدها خودکار ساخته می‌شوند.', 'Create a profile and add inbounds from templates; keys are generated for you.')}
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
                  <Group gap={4}>
                    <Button size="xs" variant="light" leftSection={<IconEdit size={14} />} onClick={() => setEdit(p)}>
                      {t('ویرایش', 'Edit')}
                    </Button>
                    <Menu position="bottom-end">
                      <Menu.Target>
                        <Button size="compact-sm" variant="subtle" color="gray" px={4} aria-label="menu">
                          <IconDots size={16} />
                        </Button>
                      </Menu.Target>
                      <Menu.Dropdown>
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
                  </Group>
                )}
              </Group>
              {p.inbounds.length ? <InboundBadges inbounds={p.inbounds} /> : <Text size="sm" c="dimmed">{t('اینباند قابل‌مدیریتی ندارد', 'No managed inbounds')}</Text>}
            </Card>
          ))}
        </SimpleGrid>
      )}
      <GeoFiles />
      {edit && <ProfileEditor profile={edit === 'new' ? undefined : edit} assets={assetsQ.data ?? []} onClose={() => setEdit(null)} />}
    </>
  );
}

// --- geo files -----------------------------------------------------------------

const PRESETS = [
  { fa: 'قوانین ایران (chocolate4u)', en: 'Iran rules (chocolate4u)', base: 'https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/' },
  { fa: 'استاندارد (Loyalsoldier)', en: 'Standard (Loyalsoldier)', base: 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/' },
];

function GeoFiles() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const manage = can('inbounds.manage', 'all');
  const qc = useQueryClient();
  const assets = useAssets();
  const [busy, setBusy] = useState('');
  const [url, setUrl] = useState('');
  const [fname, setFname] = useState('');
  const remove = useAction((name: string) => del(`/assets/${encodeURIComponent(name)}`), { invalidate: ['assets'] });

  const upload = async (file: File | null) => {
    if (!file) return;
    setBusy('upload');
    try {
      const csrf = document.cookie.match(/(?:^|;\s*)asp_csrf=([^;]+)/)?.[1] ?? '';
      const res = await fetch(`${BASE}/api/assets/${encodeURIComponent(file.name)}`, {
        method: 'PUT',
        body: file,
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': decodeURIComponent(csrf) },
      });
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error ?? res.statusText);
      notifyOk(t(`${file.name} آپلود شد؛ به همه‌ی نودها فرستاده می‌شود`, `${file.name} uploaded; it goes to every node`));
      qc.invalidateQueries({ queryKey: ['assets'] });
    } catch (e) {
      notifyError(e, i);
    } finally {
      setBusy('');
    }
  };
  const fetchOne = async (name: string, from: string) => {
    setBusy(name + from);
    try {
      await post('/assets/fetch', { name, url: from });
      notifyOk(t(`${name} دریافت شد`, `${name} downloaded`));
      qc.invalidateQueries({ queryKey: ['assets'] });
    } catch (e) {
      notifyError(e, i);
    } finally {
      setBusy('');
    }
  };
  const list = useMemo(() => assets.data ?? [], [assets.data]);

  return (
    <Card mt="xl">
      <Group justify="space-between" mb="xs" wrap="wrap">
        <div>
          <Group gap="xs">
            <IconFile size={18} />
            <Text fw={800}>{t('فایل‌های نود (geoip و geosite)', 'Node files (geoip and geosite)')}</Text>
          </Group>
          <Text size="xs" c="dimmed" mt={4} maw={680}>
            {t(
              'قانون‌هایی مثل geoip:ir یا geosite:category-ads به فایل geoip.dat و geosite.dat نیاز دارند. فایل را اینجا آپلود کن یا پنل خودش دانلود کند؛ به همه‌ی نودها فرستاده می‌شود و Xray با آن ری‌استارت می‌شود. روی نود در /var/lib/asanspart-node/assets ذخیره می‌شود.',
              'Rules such as geoip:ir or geosite:category-ads need geoip.dat and geosite.dat. Upload them here or let the panel download them; every node receives them and Xray restarts. Nodes keep them in /var/lib/asanspart-node/assets.',
            )}
          </Text>
        </div>
        {manage && (
          <FileButton onChange={upload} accept=".dat,.db,application/octet-stream">
            {(props) => (
              <Button {...props} variant="light" leftSection={<IconUpload size={16} />} loading={busy === 'upload'}>
                {t('آپلود فایل', 'Upload a file')}
              </Button>
            )}
          </FileButton>
        )}
      </Group>
      {manage && (
        <Group gap="xs" my="md" wrap="wrap">
          {PRESETS.map((p) => (
            <Group key={p.base} gap={6} className="chip" style={{ padding: '4px 6px 4px 12px' }}>
              <Text size="xs" fw={700}>
                {i.lang === 'fa' ? p.fa : p.en}
              </Text>
              {['geoip.dat', 'geosite.dat'].map((f) => (
                <Button key={f} size="compact-xs" variant="light" leftSection={<IconCloudDownload size={13} />} loading={busy === f + p.base + f} onClick={() => fetchOne(f, p.base + f)}>
                  {f}
                </Button>
              ))}
            </Group>
          ))}
        </Group>
      )}
      {list.length > 0 ? (
        <Table>
          <Table.Tbody>
            {list.map((a) => (
              <Table.Tr key={a.name}>
                <Table.Td className="mono">{a.name}</Table.Td>
                <Table.Td>{i.bytes(a.sizeBytes)}</Table.Td>
                <Table.Td c="dimmed">{i.ago(a.updatedAt)}</Table.Td>
                <Table.Td className="mono" c="dimmed">
                  {a.sha256.slice(0, 12)}
                </Table.Td>
                <Table.Td ta="end">
                  {manage && (
                    <Button size="compact-sm" variant="subtle" color="red" onClick={() => remove.mutate(a.name)} aria-label="delete">
                      <IconTrash size={15} />
                    </Button>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      ) : (
        <Text size="sm" c="dimmed">
          {t('هنوز فایلی نیست.', 'No files yet.')}
        </Text>
      )}
      {manage && (
        <Group mt="md" align="flex-end" wrap="wrap">
          <TextInput label={t('دانلود از آدرس دلخواه', 'Download from an address')} placeholder="https://…/geosite.dat" value={url} onChange={(e) => setUrl(e.currentTarget.value.trim())} classNames={{ input: 'ltr' }} style={{ flex: 1, minWidth: 240 }} />
          <TextInput label={t('نام فایل', 'File name')} placeholder="geosite.dat" value={fname} onChange={(e) => setFname(e.currentTarget.value.trim())} classNames={{ input: 'ltr' }} w={170} />
          <Button variant="default" disabled={!url || !fname} loading={busy === fname + url} onClick={() => fetchOne(fname, url)}>
            {t('دریافت', 'Download')}
          </Button>
        </Group>
      )}
    </Card>
  );
}
