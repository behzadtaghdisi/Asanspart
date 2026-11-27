import {
  Accordion, Alert, Badge, Button, Card, FileButton, Group, Menu, Modal, SimpleGrid, Skeleton, Stack, Switch, Table, Tabs, Text, Textarea, TextInput,
} from '@mantine/core';
import { modals } from '@mantine/modals';
import {
  IconAffiliate, IconAlertCircle, IconBraces, IconCloudDownload, IconDots, IconEdit, IconFile, IconPlus, IconRoute, IconServer2, IconTrash, IconUpload,
} from '@tabler/icons-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { AddInboundMenu, InboundCard, RULES, fromJSON, hasRule, isFormInbound, problems, setRule, toJSON, type InboundModel } from '../components/InboundBuilder';
import { Empty, PageHeader } from '../components/ui';
import { BASE, del, get, post, put } from '../lib/api';
import { useCan } from '../lib/auth';
import { errorText, notifyError, notifyOk } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction, useProfiles } from '../lib/queries';
import type { Asset, Inbound, Profile } from '../lib/types';

type Json = Record<string, any>;

const PRIVATE_RULE = RULES[0];
const NEW_CONFIG: Json = setRule({ log: { loglevel: 'warning' }, inbounds: [], outbounds: [{ protocol: 'freedom', tag: 'direct' }, { protocol: 'blackhole', tag: 'block' }] }, PRIVATE_RULE, true);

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
      {edit && <ProfileEditor profile={edit === 'new' ? undefined : edit} onClose={() => setEdit(null)} />}
    </>
  );
}

interface Item {
  id: string;
  raw: Json;
  model?: InboundModel;
}

let nextId = 1;
const toItems = (cfg: Json): Item[] =>
  (cfg.inbounds ?? []).map((raw: Json) => ({ id: String(nextId++), raw, model: isFormInbound(raw) ? fromJSON(raw) : undefined }));

function ProfileEditor({ profile, onClose }: { profile?: Profile; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const assets = useAssets();
  const [name, setName] = useState(profile?.name ?? '');
  const [cfg, setCfg] = useState<Json>(() => (profile?.config as Json) ?? NEW_CONFIG);
  const [items, setItems] = useState<Item[]>(() => toItems((profile?.config as Json) ?? NEW_CONFIG));
  const [open, setOpen] = useState<string[]>(() => (items.length === 1 ? [items[0].id] : []));
  const [tab, setTab] = useState<string | null>('inbounds');
  const [text, setText] = useState('');
  const [textError, setTextError] = useState('');

  const assemble = (): Json => ({ ...cfg, inbounds: items.map((it) => (it.model ? toJSON(it.model, it.raw) : it.raw)) });
  const tags = items.map((it) => (it.model ? it.model.tag : it.raw.tag));
  const issueCount = items.reduce((n, it) => n + (it.model ? problems(it.model, t).length : 0), 0) + tags.filter((x, k) => tags.indexOf(x) !== k).length;
  const haveFiles = new Set((assets.data ?? []).map((a) => a.name));

  const save = useAction((body: unknown) => (profile ? put(`/profiles/${profile.id}`, body) : post('/profiles', body)), {
    invalidate: ['profiles', 'inbounds', 'nodes'],
    success: t('ذخیره شد؛ نودها در همگام‌سازی بعدی به‌روز می‌شوند', 'Saved; nodes update at the next sync'),
    onDone: onClose,
  });

  const switchTab = (next: string | null) => {
    if (tab === 'json' && next !== 'json') {
      try {
        const parsed = JSON.parse(text);
        setCfg(parsed);
        setItems(toItems(parsed));
        setTextError('');
      } catch (e) {
        setTextError((e as Error).message);
        return;
      }
    }
    if (next === 'json') setText(JSON.stringify(assemble(), null, 2));
    setTab(next);
  };

  const submit = () => {
    let config: Json;
    if (tab === 'json') {
      try {
        config = JSON.parse(text);
      } catch (e) {
        setTextError((e as Error).message);
        return;
      }
    } else config = assemble();
    save.mutate({ name, config });
  };

  const update = (id: string, m: InboundModel) => setItems((xs) => xs.map((x) => (x.id === id ? { ...x, model: m } : x)));

  return (
    <Modal opened onClose={onClose} title={profile ? t(`ویرایش ${profile.name}`, `Edit ${profile.name}`) : t('پروفایل جدید', 'New profile')} size={1000}>
      <Stack>
        <TextInput label={t('نام پروفایل', 'Profile name')} required value={name} onChange={(e) => setName(e.currentTarget.value)} maw={420} />
        <Tabs value={tab} onChange={switchTab} variant="pills" radius="md">
          <Tabs.List>
            <Tabs.Tab value="inbounds" leftSection={<IconServer2 size={15} />}>
              {t('اینباندها', 'Inbounds')}
            </Tabs.Tab>
            <Tabs.Tab value="routing" leftSection={<IconRoute size={15} />}>
              {t('مسیریابی', 'Routing')}
            </Tabs.Tab>
            <Tabs.Tab value="json" leftSection={<IconBraces size={15} />}>
              JSON
            </Tabs.Tab>
          </Tabs.List>

          <Tabs.Panel value="inbounds" pt="md">
            <Stack>
              {items.length === 0 && (
                <Text size="sm" c="dimmed">
                  {t('هنوز اینباندی نیست. از «افزودن اینباند» یک قالب انتخاب کن.', 'No inbounds yet. Pick a template from “Add an inbound”.')}
                </Text>
              )}
              <Accordion multiple value={open} onChange={setOpen} variant="separated" radius="lg">
                {items.map((it) =>
                  it.model ? (
                    <InboundCard
                      key={it.id}
                      id={it.id}
                      model={it.model}
                      tagTaken={tags.filter((x) => x === it.model!.tag).length > 1}
                      onChange={(m) => update(it.id, m)}
                      onRemove={() => setItems((xs) => xs.filter((x) => x.id !== it.id))}
                      onDuplicate={() => {
                        const id = String(nextId++);
                        let tag = `${it.model!.tag}-copy`;
                        for (let n = 2; tags.includes(tag); n++) tag = `${it.model!.tag}-copy${n}`;
                        setItems((xs) => [...xs, { id, raw: it.raw, model: { ...it.model!, tag, port: it.model!.port + 1 } }]);
                        setOpen((o) => [...o, id]);
                      }}
                    />
                  ) : (
                    <Accordion.Item key={it.id} value={it.id}>
                      <Accordion.Control>
                        <Group gap="sm">
                          <Badge variant="outline" className="ltr">
                            {it.raw.protocol}
                          </Badge>
                          <Text fw={700} className="ltr">
                            {it.raw.tag}
                          </Text>
                          <Text size="xs" c="dimmed">
                            {t('فقط در JSON قابل ویرایش', 'Editable in JSON only')}
                          </Text>
                        </Group>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Group justify="space-between">
                          <Text size="sm" c="dimmed">
                            {t('این نوع اینباند در فرم نیست؛ همان‌طور که هست می‌ماند.', 'The form does not cover this inbound; it stays as it is.')}
                          </Text>
                          <Button size="xs" variant="light" color="red" onClick={() => setItems((xs) => xs.filter((x) => x.id !== it.id))}>
                            {t('حذف', 'Remove')}
                          </Button>
                        </Group>
                      </Accordion.Panel>
                    </Accordion.Item>
                  ),
                )}
              </Accordion>
              <Group>
                <AddInboundMenu
                  takenTags={tags}
                  onAdd={(m) => {
                    const id = String(nextId++);
                    setItems((xs) => [...xs, { id, raw: {}, model: m }]);
                    setOpen((o) => [...o, id]);
                  }}
                />
                <Text size="xs" c="dimmed">
                  {t('VLESS، VMess، Trojan و Shadowsocks. WireGuard، AmneziaWG و OpenVPN مرحله‌ی بعدند.', 'VLESS, VMess, Trojan and Shadowsocks. WireGuard, AmneziaWG and OpenVPN come next.')}
                </Text>
              </Group>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="routing" pt="md">
            <Stack gap="sm">
              {RULES.map((sw) => {
                const missing = (sw.needs ?? []).filter((f) => !haveFiles.has(f));
                return (
                  <Card key={sw.tag} p="md">
                    <Group justify="space-between" wrap="nowrap" align="flex-start">
                      <div>
                        <Text fw={700} size="sm">
                          {i.lang === 'fa' ? sw.fa : sw.en}
                        </Text>
                        <Text size="xs" c="dimmed">
                          {i.lang === 'fa' ? sw.hint[0] : sw.hint[1]}
                        </Text>
                        {missing.length > 0 && hasRule(cfg, sw.tag) && (
                          <Text size="xs" c="orange.4" mt={4}>
                            {t(`فایل ${missing.join(' و ')} هنوز در بخش فایل‌ها نیست؛ بدون آن Xray روی نود بالا نمی‌آید.`, `${missing.join(' and ')} is not in Files yet; without it Xray will not start on the node.`)}
                          </Text>
                        )}
                      </div>
                      <Switch checked={hasRule(cfg, sw.tag)} onChange={(e) => setCfg(setRule(cfg, sw, e.currentTarget.checked))} />
                    </Group>
                  </Card>
                );
              })}
              <Text size="xs" c="dimmed">
                {t('خروجی‌ها و قانون‌های پیشرفته‌تر را فعلاً در JSON بنویس؛ بخش اوت‌باند و مسیریابی کامل مرحله‌ی بعد است.', 'Write other outbounds and rules in JSON for now; the full outbound and routing pages come next.')}
              </Text>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="json" pt="md">
            <Textarea className="code-area" autosize minRows={18} maxRows={30} spellCheck={false} value={text} onChange={(e) => setText(e.currentTarget.value)} error={textError || undefined} />
            <Text size="xs" c="dimmed" mt="xs">
              {t('بخش api و آمار را نود خودش اضافه می‌کند. clients داخل اینباندها نادیده گرفته می‌شود.', 'The node adds the api and stats sections itself. Clients inside inbounds are ignored.')}
            </Text>
          </Tabs.Panel>
        </Tabs>

        {save.error != null && (
          <Alert color="red" variant="light" icon={<IconAlertCircle size={18} />}>
            {errorText(save.error, i)}
          </Alert>
        )}
        <Group justify="space-between">
          <Text size="sm" c={issueCount ? 'red.4' : 'dimmed'}>
            {issueCount ? t(`${i.num(issueCount)} مشکل باید برطرف شود`, `${issueCount} issues to fix`) : ''}
          </Text>
          <Group>
            <Button variant="default" onClick={onClose}>
              {t('انصراف', 'Cancel')}
            </Button>
            <Button variant="gradient" loading={save.isPending} disabled={!name.trim() || (tab !== 'json' && issueCount > 0)} onClick={submit}>
              {t('ذخیره', 'Save')}
            </Button>
          </Group>
        </Group>
      </Stack>
    </Modal>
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
