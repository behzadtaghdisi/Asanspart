import {
  ActionIcon, Alert, Badge, Box, Button, Card, Group, Menu, Modal, ScrollArea, Select, SimpleGrid, Stack, Switch, Tabs, Text, Textarea, TextInput, Tooltip,
} from '@mantine/core';
import { useMediaQuery } from '@mantine/hooks';
import {
  IconAlertCircle, IconArrowDown, IconArrowNarrowLeft, IconArrowNarrowRight, IconArrowUp, IconBraces, IconCopy, IconDots, IconEdit, IconLink,
  IconPlus, IconRoute, IconServer2, IconShieldOff, IconTrash, IconWand, IconWorld,
} from '@tabler/icons-react';
import { useState } from 'react';
import { post, put } from '../lib/api';
import { errorText, notifyError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction } from '../lib/queries';
import type { Asset, Profile } from '../lib/types';
import { MultiF, SelectF, TagsF, TextF, getPath, setPath, type Json } from './form/bind';
import { InboundEditor, MANAGED, TEMPLATES, problems, summary } from './InboundEditor';

const PRIVATE_RANGES = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7', 'fe80::/10', '::1/128'];

export const NEW_CONFIG: Json = {
  log: { loglevel: 'warning' },
  inbounds: [],
  outbounds: [
    { protocol: 'freedom', tag: 'direct' },
    { protocol: 'blackhole', tag: 'block' },
  ],
  routing: { domainStrategy: 'AsIs', rules: [{ type: 'field', ruleTag: 'block-private', ip: PRIVATE_RANGES, outboundTag: 'block' }] },
};

interface Preset {
  key: string;
  fa: string;
  en: string;
  needs?: string[];
  rule: Json;
}
const PRESETS: Preset[] = [
  { key: 'block-private', fa: 'مسدود کردن IPهای داخلی', en: 'Block private addresses', rule: { ip: PRIVATE_RANGES, outboundTag: 'block' } },
  { key: 'block-bittorrent', fa: 'مسدود کردن تورنت', en: 'Block BitTorrent', rule: { protocol: ['bittorrent'], outboundTag: 'block' } },
  { key: 'block-iran', fa: 'مسدود کردن سایت‌ها و IPهای ایران', en: 'Block Iranian sites and IPs', needs: ['geoip.dat', 'geosite.dat'], rule: { domain: ['geosite:category-ir'], ip: ['geoip:ir'], outboundTag: 'block' } },
  { key: 'block-ads', fa: 'مسدود کردن تبلیغات', en: 'Block ads', needs: ['geosite.dat'], rule: { domain: ['geosite:category-ads-all'], outboundTag: 'block' } },
  { key: 'direct-iran', fa: 'سایت‌های ایران مستقیم', en: 'Iranian sites direct', needs: ['geoip.dat', 'geosite.dat'], rule: { domain: ['geosite:category-ir'], ip: ['geoip:ir'], outboundTag: 'direct' } },
];

export function ProfileEditor({ profile, assets, onClose }: { profile?: Profile; assets: Asset[]; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const mobile = useMediaQuery('(max-width: 48em)');
  const [name, setName] = useState(profile?.name ?? '');
  const [cfg, setCfg] = useState<Json>(() => (profile?.config as Json) ?? NEW_CONFIG);
  const [tab, setTab] = useState<string | null>('inbounds');
  const [text, setText] = useState('');
  const [textError, setTextError] = useState('');
  const [editing, setEditing] = useState<{ index: number; raw: Json } | null>(null);
  const [busy, setBusy] = useState(false);
  const inbounds: Json[] = cfg.inbounds ?? [];
  const tags = inbounds.map((x) => x.tag);
  const issueCount = inbounds.reduce((n, x) => n + (MANAGED.includes(x.protocol) ? problems(x, t).length : 0), 0) + tags.filter((x, k) => tags.indexOf(x) !== k).length;

  const save = useAction((body: unknown) => (profile ? put(`/profiles/${profile.id}`, body) : post('/profiles', body)), {
    invalidate: ['profiles', 'inbounds', 'nodes'],
    success: t('ذخیره شد؛ نودها در همگام‌سازی بعدی به‌روز می‌شوند', 'Saved; nodes update at the next sync'),
    onDone: onClose,
  });

  const switchTab = (next: string | null) => {
    if (tab === 'json' && next !== 'json') {
      try {
        setCfg(JSON.parse(text));
        setTextError('');
      } catch (e) {
        setTextError((e as Error).message);
        return;
      }
    }
    if (next === 'json') setText(JSON.stringify(cfg, null, 2));
    setTab(next);
  };
  const submit = () => {
    if (tab === 'json') {
      try {
        save.mutate({ name, config: JSON.parse(text) });
      } catch (e) {
        setTextError((e as Error).message);
      }
      return;
    }
    save.mutate({ name, config: cfg });
  };
  const setInbounds = (list: Json[]) => setCfg({ ...cfg, inbounds: list });
  const unique = (base: string) => {
    let tag = base;
    for (let n = 2; tags.includes(tag); n++) tag = `${base}-${n}`;
    return tag;
  };

  return (
    <Modal opened onClose={onClose} fullScreen={mobile} size={1040} title={profile ? t(`ویرایش ${profile.name}`, `Edit ${profile.name}`) : t('پروفایل جدید', 'New profile')}>
      <Stack>
        <TextInput label={t('نام پروفایل', 'Profile name')} required value={name} onChange={(e) => setName(e.currentTarget.value)} maw={420} />
        <Tabs value={tab} onChange={switchTab} variant="pills" radius="md">
          <ScrollArea type="never">
            <Tabs.List style={{ flexWrap: 'nowrap' }}>
              <Tabs.Tab value="inbounds" leftSection={<IconServer2 size={15} />} rightSection={<Badge size="xs" variant="light">{inbounds.length}</Badge>}>
                {t('اینباندها', 'Inbounds')}
              </Tabs.Tab>
              <Tabs.Tab value="outbounds" leftSection={<IconWorld size={15} />} rightSection={<Badge size="xs" variant="light">{(cfg.outbounds ?? []).length}</Badge>}>
                {t('اوت‌باندها', 'Outbounds')}
              </Tabs.Tab>
              <Tabs.Tab value="routing" leftSection={<IconRoute size={15} />} rightSection={<Badge size="xs" variant="light">{(cfg.routing?.rules ?? []).length}</Badge>}>
                {t('مسیریابی', 'Routing')}
              </Tabs.Tab>
              <Tabs.Tab value="json" leftSection={<IconBraces size={15} />}>
                JSON
              </Tabs.Tab>
            </Tabs.List>
          </ScrollArea>

          <Tabs.Panel value="inbounds" pt="md">
            <Stack gap="sm">
              {inbounds.length === 0 && (
                <Text size="sm" c="dimmed">
                  {t('هنوز اینباندی نیست. از «افزودن اینباند» یک قالب انتخاب کن.', 'No inbounds yet. Pick a template from “Add an inbound”.')}
                </Text>
              )}
              <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
                {inbounds.map((x, k) => {
                  const managed = MANAGED.includes(x.protocol);
                  const n = managed ? problems(x, t).length + (tags.indexOf(x.tag) !== k ? 1 : 0) : 0;
                  return (
                    <Card key={k} p="md" className="row-click" onClick={() => managed && setEditing({ index: k, raw: x })}>
                      <Group justify="space-between" wrap="nowrap">
                        <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                          <div className="proto-tile">{String(x.protocol).slice(0, 2).toUpperCase()}</div>
                          <div style={{ minWidth: 0 }}>
                            <Text fw={800} className="ltr" truncate>
                              {x.tag || '—'}
                            </Text>
                            <Text size="xs" c="dimmed" className="ltr">
                              {x.protocol} · {summary(x)}
                            </Text>
                          </div>
                        </Group>
                        <Group gap={4} wrap="nowrap" onClick={(e) => e.stopPropagation()}>
                          {n > 0 && (
                            <Badge color="red" variant="light" size="sm">
                              {t(`${i.num(n)} مشکل`, `${n} issues`)}
                            </Badge>
                          )}
                          {!managed && <Badge variant="outline" size="sm">JSON</Badge>}
                          <Menu position="bottom-end">
                            <Menu.Target>
                              <ActionIcon aria-label="menu">
                                <IconDots size={16} />
                              </ActionIcon>
                            </Menu.Target>
                            <Menu.Dropdown>
                              {managed && (
                                <Menu.Item leftSection={<IconEdit size={15} />} onClick={() => setEditing({ index: k, raw: x })}>
                                  {t('ویرایش', 'Edit')}
                                </Menu.Item>
                              )}
                              <Menu.Item leftSection={<IconCopy size={15} />} onClick={() => setInbounds([...inbounds, { ...structuredClone(x), tag: unique(`${x.tag}-copy`), port: Number(x.port) + 1 }])}>
                                {t('کپی', 'Duplicate')}
                              </Menu.Item>
                              <Menu.Item color="red" leftSection={<IconTrash size={15} />} onClick={() => setInbounds(inbounds.filter((_, n) => n !== k))}>
                                {t('حذف', 'Remove')}
                              </Menu.Item>
                            </Menu.Dropdown>
                          </Menu>
                        </Group>
                      </Group>
                    </Card>
                  );
                })}
              </SimpleGrid>
              <Group>
                <Menu position="bottom-start" width={320}>
                  <Menu.Target>
                    <Button variant="gradient" leftSection={<IconPlus size={16} />} loading={busy}>
                      {t('افزودن اینباند', 'Add an inbound')}
                    </Button>
                  </Menu.Target>
                  <Menu.Dropdown>
                    <Menu.Label>{t('یک قالب انتخاب کن؛ کلیدها خودکار ساخته می‌شوند', 'Pick a template; keys are generated')}</Menu.Label>
                    {TEMPLATES.map((tpl) => (
                      <Menu.Item
                        key={tpl.key}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            setEditing({ index: -1, raw: await tpl.make(unique(tpl.key)) });
                          } catch (e) {
                            notifyError(e, i);
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        <Text size="sm" fw={600}>
                          {i.lang === 'fa' ? tpl.fa : tpl.en}
                        </Text>
                        {tpl.hint && (
                          <Text size="xs" c="dimmed">
                            {i.lang === 'fa' ? tpl.hint[0] : tpl.hint[1]}
                          </Text>
                        )}
                      </Menu.Item>
                    ))}
                  </Menu.Dropdown>
                </Menu>
              </Group>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="outbounds" pt="md">
            <OutboundsTab cfg={cfg} setCfg={setCfg} />
          </Tabs.Panel>

          <Tabs.Panel value="routing" pt="md">
            <RoutingTab cfg={cfg} setCfg={setCfg} assets={assets} />
          </Tabs.Panel>

          <Tabs.Panel value="json" pt="md">
            <Textarea className="code-area" autosize minRows={18} maxRows={30} spellCheck={false} value={text} onChange={(e) => setText(e.currentTarget.value)} error={textError || undefined} />
            <Text size="xs" c="dimmed" mt="xs">
              {t('بخش api و آمار را نود خودش اضافه می‌کند. کلیدهای _asp مال پنل‌اند و به Xray نمی‌روند.', 'The node adds the api and stats sections itself. _asp keys belong to the panel and do not reach Xray.')}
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

      {editing && (
        <InboundEditor
          initial={editing.raw}
          takenTags={tags.filter((_, k) => k !== editing.index)}
          onClose={() => setEditing(null)}
          onSave={(raw) => {
            if (editing.index < 0) setInbounds([...inbounds, raw]);
            else setInbounds(inbounds.map((x, k) => (k === editing.index ? raw : x)));
            setEditing(null);
          }}
        />
      )}
    </Modal>
  );
}

// --- outbounds -----------------------------------------------------------------------

interface Analysis {
  kind: string;
  error?: string;
  spec?: Json;
  xray?: Json;
  link?: string;
  issues?: { severity: string; message: string }[];
}

function OutboundsTab({ cfg, setCfg }: { cfg: Json; setCfg: (c: Json) => void }) {
  const i = useI18n();
  const { t } = i;
  const outbounds: Json[] = cfg.outbounds ?? [];
  const [paste, setPaste] = useState(false);
  const [json, setJson] = useState<{ index: number; text: string } | null>(null);
  const set = (list: Json[]) => setCfg({ ...cfg, outbounds: list });
  const tags = outbounds.map((o) => o.tag);
  const unique = (base: string) => {
    let tag = base;
    for (let n = 2; tags.includes(tag); n++) tag = `${base}-${n}`;
    return tag;
  };
  const add = (o: Json) => set([...outbounds, o]);
  const used = (tag: string) => (cfg.routing?.rules ?? []).filter((r: Json) => r.outboundTag === tag).length;

  return (
    <Stack gap="sm">
      <Text size="xs" c="dimmed">
        {t('اوت‌باند اول، خروجی پیش‌فرض است. با «مسیریابی» تعیین می‌کنی چه ترافیکی از کدام خروجی برود.', 'The first outbound is the default. Routing decides which traffic uses which outbound.')}
      </Text>
      {outbounds.map((o, k) => {
        const off = !!o._aspDisabled;
        const server = getPath(o, 'settings.vnext.0.address') ?? getPath(o, 'settings.servers.0.address') ?? getPath(o, 'settings.address');
        return (
          <Card key={k} p="sm" style={{ opacity: off ? 0.5 : 1 }}>
            <Group justify="space-between" wrap="nowrap">
              <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                <Badge variant="light" className="ltr" style={{ flex: 'none' }}>
                  {o.protocol}
                </Badge>
                <div style={{ minWidth: 0 }}>
                  <Text fw={700} className="ltr" truncate>
                    {o.tag || t('بدون نام', 'untitled')}
                    {k === 0 && (
                      <Badge ml={6} size="xs" color="teal">
                        {t('پیش‌فرض', 'default')}
                      </Badge>
                    )}
                  </Text>
                  <Text size="xs" c="dimmed" className="ltr" truncate>
                    {server ? `${server}${getPath(o, 'settings.vnext.0.port') ?? getPath(o, 'settings.servers.0.port') ?? getPath(o, 'settings.port') ? ':' + (getPath(o, 'settings.vnext.0.port') ?? getPath(o, 'settings.servers.0.port') ?? getPath(o, 'settings.port')) : ''}` : ''}
                    {used(o.tag) ? ` · ${t(`${i.num(used(o.tag))} قانون`, `${used(o.tag)} rules`)}` : ''}
                  </Text>
                </div>
              </Group>
              <Group gap={4} wrap="nowrap">
                <Tooltip label={off ? t('خاموش', 'Off') : t('روشن', 'On')}>
                  <Switch size="sm" checked={!off} onChange={(e) => set(outbounds.map((x, n) => (n === k ? setPath(x, '_aspDisabled', e.currentTarget.checked ? undefined : true) : x)))} />
                </Tooltip>
                <ActionIcon disabled={k === 0} onClick={() => set(move(outbounds, k, k - 1))} aria-label="up">
                  <IconArrowUp size={15} />
                </ActionIcon>
                <ActionIcon onClick={() => setJson({ index: k, text: JSON.stringify(o, null, 2) })} aria-label="edit">
                  <IconEdit size={15} />
                </ActionIcon>
                <ActionIcon color="red" onClick={() => set(outbounds.filter((_, n) => n !== k))} aria-label="delete">
                  <IconTrash size={15} />
                </ActionIcon>
              </Group>
            </Group>
          </Card>
        );
      })}
      <Group gap="xs">
        <Button variant="gradient" leftSection={<IconLink size={16} />} onClick={() => setPaste(true)}>
          {t('افزودن از لینک یا کانفیگ', 'Add from a link or config')}
        </Button>
        <Menu position="bottom-start">
          <Menu.Target>
            <Button variant="default" leftSection={<IconPlus size={16} />}>
              {t('خروجی ساده', 'Simple outbound')}
            </Button>
          </Menu.Target>
          <Menu.Dropdown>
            <Menu.Item onClick={() => add({ protocol: 'freedom', tag: unique('direct') })}>{t('مستقیم (freedom)', 'Direct (freedom)')}</Menu.Item>
            <Menu.Item onClick={() => add({ protocol: 'freedom', tag: unique('direct-ipv4'), settings: { domainStrategy: 'UseIPv4' } })}>{t('مستقیم فقط IPv4', 'Direct, IPv4 only')}</Menu.Item>
            <Menu.Item onClick={() => add({ protocol: 'blackhole', tag: unique('block') })}>{t('مسدود (blackhole)', 'Block (blackhole)')}</Menu.Item>
            <Menu.Item onClick={() => add({ protocol: 'dns', tag: unique('dns-out') })}>DNS</Menu.Item>
            <Menu.Item onClick={() => setJson({ index: -1, text: '{\n  "protocol": "socks",\n  "tag": "my-proxy",\n  "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}\n}' })}>{t('JSON دلخواه', 'Custom JSON')}</Menu.Item>
          </Menu.Dropdown>
        </Menu>
      </Group>
      <Text size="xs" c="dimmed">
        {t('WARP و Psiphon به‌زودی به همین فهرست اضافه می‌شوند.', 'WARP and Psiphon will join this list soon.')}
      </Text>

      {paste && <PasteOutbound unique={unique} onClose={() => setPaste(false)} onAdd={(o) => { add(o); setPaste(false); }} />}
      <Modal opened={!!json} onClose={() => setJson(null)} title={t('اوت‌باند (JSON)', 'Outbound (JSON)')} size="lg">
        {json && (
          <JsonEdit
            text={json.text}
            onSave={(o) => {
              if (json.index < 0) add(o);
              else set(outbounds.map((x, n) => (n === json.index ? o : x)));
              setJson(null);
            }}
          />
        )}
      </Modal>
    </Stack>
  );
}

function move<T>(list: T[], from: number, to: number): T[] {
  if (to < 0 || to >= list.length) return list;
  const out = [...list];
  const [x] = out.splice(from, 1);
  out.splice(to, 0, x);
  return out;
}

function JsonEdit({ text, onSave }: { text: string; onSave: (o: Json) => void }) {
  const { t } = useI18n();
  const [v, setV] = useState(text);
  const [err, setErr] = useState('');
  return (
    <Stack>
      <Textarea className="code-area" autosize minRows={10} maxRows={24} value={v} onChange={(e) => setV(e.currentTarget.value)} error={err || undefined} spellCheck={false} />
      <Group justify="flex-end">
        <Button
          variant="gradient"
          onClick={() => {
            try {
              const o = JSON.parse(v);
              if (typeof o !== 'object' || Array.isArray(o)) throw new Error(t('باید یک شیء JSON باشد', 'Must be one JSON object'));
              onSave(o);
            } catch (e) {
              setErr((e as Error).message);
            }
          }}
        >
          {t('تأیید', 'Done')}
        </Button>
      </Group>
    </Stack>
  );
}

function PasteOutbound({ unique, onAdd, onClose }: { unique: (b: string) => string; onAdd: (o: Json) => void; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const [input, setInput] = useState('');
  const [items, setItems] = useState<Analysis[] | null>(null);
  const [pick, setPick] = useState(0);
  const [tag, setTag] = useState('');
  const parse = useAction((text: string) => post<{ items: Analysis[] }>('/tools/parse-outbound', { input: text }), {
    onDone: (r) => {
      setItems(r.items);
      setPick(0);
      const first = r.items.find((x) => x.xray);
      setTag(unique(slug(first?.spec?.remark || first?.spec?.protocol || 'proxy')));
    },
  });
  const usable = (items ?? []).filter((x) => x.xray);
  const chosen = usable[pick];
  return (
    <Modal opened onClose={onClose} title={t('افزودن اوت‌باند از لینک', 'Add an outbound from a link')} size="lg">
      <Stack>
        <Textarea
          className="code-area"
          autosize
          minRows={3}
          maxRows={8}
          placeholder={'vless://…  vmess://…  trojan://…  ss://…  hysteria2://…  socks5://…\n{"protocol": "…"}'}
          value={input}
          onChange={(e) => setInput(e.currentTarget.value)}
        />
        <Button variant="light" leftSection={<IconWand size={16} />} disabled={!input.trim()} loading={parse.isPending} onClick={() => parse.mutate(input)}>
          {t('تشخیص', 'Detect')}
        </Button>
        {items && usable.length === 0 && (
          <Alert color="red" variant="light">
            {items[0]?.error ?? t('چیز قابل‌استفاده‌ای پیدا نشد. اوت‌باندهای غیر Xray (مثل TUIC) فعلاً در پروفایل پشتیبانی نمی‌شوند.', 'Nothing usable. Non-Xray outbounds (such as TUIC) are not supported in profiles yet.')}
          </Alert>
        )}
        {chosen && (
          <>
            {usable.length > 1 && (
              <Select
                label={t('کدام؟', 'Which one?')}
                data={usable.map((x, k) => ({ value: String(k), label: `${x.spec?.protocol} · ${x.spec?.remark || x.spec?.server}` }))}
                value={String(pick)}
                onChange={(v) => setPick(Number(v ?? 0))}
                allowDeselect={false}
              />
            )}
            <Card p="sm" style={{ background: 'var(--asp-muted-bg)' }}>
              <Group gap="xs" mb={6}>
                <Badge>{chosen.spec?.protocol}</Badge>
                <Text size="sm" fw={700} className="ltr">
                  {chosen.spec?.server}:{chosen.spec?.port}
                </Text>
                {chosen.spec?.transport?.type && <Badge variant="outline">{chosen.spec.transport.type}</Badge>}
                {chosen.spec?.tls && <Badge variant="outline">{chosen.spec.tls.reality ? 'REALITY' : 'TLS'}</Badge>}
              </Group>
              {(chosen.issues ?? []).map((x, k) => (
                <Text key={k} size="xs" c={x.severity === 'error' ? 'red.4' : 'orange.4'}>
                  • {x.message}
                </Text>
              ))}
            </Card>
            <TextInput label={t('نام (tag)', 'Tag')} description={t('در مسیریابی با این نام انتخابش می‌کنی', 'Routing picks it by this name')} value={tag} onChange={(e) => setTag(e.currentTarget.value.replace(/\s/g, '-'))} classNames={{ input: 'ltr' }} />
            <Group justify="flex-end">
              <Button variant="gradient" disabled={!tag} onClick={() => onAdd({ ...chosen.xray, tag, _asp: { source: chosen.link } })}>
                {t('افزودن', 'Add')}
              </Button>
            </Group>
          </>
        )}
      </Stack>
    </Modal>
  );
}

function slug(s: string) {
  return (
    String(s)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 24) || 'proxy'
  );
}

// --- routing -----------------------------------------------------------------------

function RoutingTab({ cfg, setCfg, assets }: { cfg: Json; setCfg: (c: Json) => void; assets: Asset[] }) {
  const i = useI18n();
  const { t } = i;
  const rules: Json[] = cfg.routing?.rules ?? [];
  const [edit, setEdit] = useState<{ index: number; rule: Json } | null>(null);
  const set = (list: Json[]) => setCfg(setPath(cfg, 'routing.rules', list.length ? list : undefined));
  const outTags: string[] = (cfg.outbounds ?? []).map((o: Json) => o.tag).filter(Boolean);
  const inTags: string[] = (cfg.inbounds ?? []).map((o: Json) => o.tag).filter(Boolean);
  const have = new Set(assets.map((a) => a.name));
  const usesGeo = (r: Json) => JSON.stringify([r.domain, r.ip, r.source]).match(/geo(ip|site):|ext:/);
  const missingGeo = rules.some((r) => !r._aspDisabled && usesGeo(r)) && !(have.has('geoip.dat') && have.has('geosite.dat'));
  const dir = i.dir === 'rtl' ? <IconArrowNarrowLeft size={16} /> : <IconArrowNarrowRight size={16} />;

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Select
          label={t('استراتژی دامنه', 'Domain strategy')}
          w={220}
          data={['AsIs', 'IPIfNonMatch', 'IPOnDemand']}
          value={cfg.routing?.domainStrategy ?? 'AsIs'}
          allowDeselect={false}
          onChange={(v) => setCfg(setPath(cfg, 'routing.domainStrategy', v ?? 'AsIs'))}
        />
        <Group gap="xs">
          <Menu position="bottom-end" width={280}>
            <Menu.Target>
              <Button variant="default" leftSection={<IconShieldOff size={16} />}>
                {t('قانون آماده', 'Ready-made rule')}
              </Button>
            </Menu.Target>
            <Menu.Dropdown>
              {PRESETS.map((p) => (
                <Menu.Item
                  key={p.key}
                  disabled={rules.some((r) => r.ruleTag === p.key)}
                  onClick={() => {
                    let c = cfg;
                    const outs: Json[] = c.outbounds ?? [];
                    if (p.rule.outboundTag === 'block' && !outs.some((o) => o.tag === 'block')) c = { ...c, outbounds: [...outs, { protocol: 'blackhole', tag: 'block' }] };
                    if (p.rule.outboundTag === 'direct' && !outs.some((o) => o.tag === 'direct')) c = { ...c, outbounds: [...(c.outbounds ?? []), { protocol: 'freedom', tag: 'direct' }] };
                    setCfg(setPath(c, 'routing.rules', [{ type: 'field', ruleTag: p.key, ...p.rule }, ...rules]));
                  }}
                >
                  <Text size="sm">{i.lang === 'fa' ? p.fa : p.en}</Text>
                  {p.needs && (
                    <Text size="xs" c="dimmed">
                      {t('نیاز به فایل geo', 'Needs geo files')}
                    </Text>
                  )}
                </Menu.Item>
              ))}
            </Menu.Dropdown>
          </Menu>
          <Button variant="gradient" leftSection={<IconPlus size={16} />} onClick={() => setEdit({ index: -1, rule: { type: 'field', outboundTag: outTags[0] } })}>
            {t('قانون جدید', 'New rule')}
          </Button>
        </Group>
      </Group>
      {missingGeo && (
        <Alert color="orange" variant="light" p="xs">
          <Text size="xs">{t('قانونی از geoip یا geosite استفاده می‌کند ولی فایلش در «فایل‌های نود» نیست؛ بدون آن Xray روی نود بالا نمی‌آید.', 'A rule uses geoip or geosite but the file is not in “Node files”; without it Xray will not start on the node.')}</Text>
        </Alert>
      )}
      <Text size="xs" c="dimmed">
        {t('قانون‌ها به ترتیب بررسی می‌شوند؛ اولین قانونی که بخورد، خروجی را تعیین می‌کند.', 'Rules are checked in order; the first that matches picks the outbound.')}
      </Text>
      {rules.map((r, k) => {
        const off = !!r._aspDisabled;
        const missingOut = r.outboundTag && !outTags.includes(r.outboundTag);
        const chips: [string, string][] = [];
        if (r.domain?.length) chips.push([t('دامنه', 'domain'), r.domain.slice(0, 2).join(', ') + (r.domain.length > 2 ? ` +${r.domain.length - 2}` : '')]);
        if (r.ip?.length) chips.push(['IP', r.ip.slice(0, 2).join(', ') + (r.ip.length > 2 ? ` +${r.ip.length - 2}` : '')]);
        if (r.port) chips.push([t('پورت', 'port'), String(r.port)]);
        if (r.sourcePort) chips.push([t('پورت مبدأ', 'src port'), String(r.sourcePort)]);
        if (r.source?.length) chips.push([t('IP مبدأ', 'source'), r.source.slice(0, 2).join(', ')]);
        if (r.network) chips.push(['L4', r.network]);
        if (r.protocol?.length) chips.push([t('پروتکل', 'protocol'), r.protocol.join(', ')]);
        if (r.user?.length) chips.push([t('کاربر', 'user'), r.user.slice(0, 2).join(', ')]);
        return (
          <Card key={k} p="sm" style={{ opacity: off ? 0.5 : 1 }}>
            <Group justify="space-between" wrap="nowrap" align="flex-start">
              <Box style={{ minWidth: 0, flex: 1 }} className="row-click" onClick={() => setEdit({ index: k, rule: r })}>
                <Group gap="xs" wrap="nowrap">
                  <Text size="xs" c="dimmed" fw={700}>
                    #{i.num(k + 1)}
                  </Text>
                  {r.ruleTag && (
                    <Text size="sm" fw={700} className="ltr" truncate>
                      {r.ruleTag}
                    </Text>
                  )}
                </Group>
                <Group gap={6} mt={6} wrap="nowrap">
                  <Badge variant="light" color="blue" className="ltr" style={{ textTransform: 'none' }}>
                    {r.inboundTag?.length ? r.inboundTag.join(', ') : t('همه', 'any')}
                  </Badge>
                  {dir}
                  <Badge variant="light" color={missingOut ? 'red' : r.outboundTag === 'block' ? 'red' : 'teal'} className="ltr" style={{ textTransform: 'none' }}>
                    {r.outboundTag ?? r.balancerTag ?? '—'}
                  </Badge>
                </Group>
                {chips.length > 0 && (
                  <Group gap={6} mt={8}>
                    {chips.map(([k2, v]) => (
                      <span key={k2} className="chip" style={{ padding: '2px 8px', fontSize: 11 }}>
                        <Text span size="xs" c="dimmed" fw={700}>
                          {k2}
                        </Text>
                        <span className="ltr">{v}</span>
                      </span>
                    ))}
                  </Group>
                )}
              </Box>
              <Group gap={2} wrap="nowrap">
                <Switch size="sm" checked={!off} onChange={(e) => set(rules.map((x, n) => (n === k ? setPath(x, '_aspDisabled', e.currentTarget.checked ? undefined : true) : x)))} />
                <ActionIcon disabled={k === 0} onClick={() => set(move(rules, k, k - 1))} aria-label="up">
                  <IconArrowUp size={15} />
                </ActionIcon>
                <ActionIcon disabled={k === rules.length - 1} onClick={() => set(move(rules, k, k + 1))} aria-label="down">
                  <IconArrowDown size={15} />
                </ActionIcon>
                <ActionIcon color="red" onClick={() => set(rules.filter((_, n) => n !== k))} aria-label="delete">
                  <IconTrash size={15} />
                </ActionIcon>
              </Group>
            </Group>
          </Card>
        );
      })}
      {edit && (
        <RuleEditor
          rule={edit.rule}
          outTags={outTags}
          inTags={inTags}
          onClose={() => setEdit(null)}
          onSave={(r) => {
            if (edit.index < 0) set([...rules, r]);
            else set(rules.map((x, n) => (n === edit.index ? r : x)));
            setEdit(null);
          }}
        />
      )}
    </Stack>
  );
}

function RuleEditor({ rule, outTags, inTags, onSave, onClose }: { rule: Json; outTags: string[]; inTags: string[]; onSave: (r: Json) => void; onClose: () => void }) {
  const { t } = useI18n();
  const mobile = useMediaQuery('(max-width: 48em)');
  const [r, setR] = useState<Json>({ type: 'field', ...rule });
  const b = { value: r, onChange: setR };
  const geoHint = t('مثل geosite:category-ir، domain:example.com، full:a.com، regexp:… یا keyword:…', 'Such as geosite:category-ir, domain:example.com, full:a.com, regexp:… or keyword:…');
  return (
    <Modal opened onClose={onClose} fullScreen={mobile} size="lg" title={t('قانون مسیریابی', 'Routing rule')}>
      <Stack>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextF {...b} path="ruleTag" label={t('نام قانون', 'Rule name')} placeholder="block-ads" />
          <SelectF {...b} path="outboundTag" label={t('خروجی', 'Outbound')} data={outTags} />
        </SimpleGrid>
        <MultiF {...b} path="inboundTag" label={t('اینباندها', 'Inbounds')} placeholder={t('همه', 'Any')} data={inTags} />
        <TagsF {...b} path="domain" label={t('دامنه‌ها', 'Domains')} help={geoHint} data={['geosite:category-ir', 'geosite:category-ads-all', 'geosite:google', 'geosite:openai', 'geosite:private']} />
        <TagsF {...b} path="ip" label={t('IP مقصد', 'Destination IPs')} help={t('CIDR یا geoip:ir، geoip:private', 'CIDR or geoip:ir, geoip:private')} data={['geoip:ir', 'geoip:private', 'geoip:cn']} />
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextF {...b} path="port" label={t('پورت مقصد', 'Destination port')} placeholder="53,443,1000-2000" />
          <TextF {...b} path="sourcePort" label={t('پورت مبدأ', 'Source port')} placeholder="1000-2000" />
          <SelectF {...b} path="network" label={t('شبکه', 'Network')} data={['tcp', 'udp', 'tcp,udp']} clearable placeholder={t('هر دو', 'Any')} />
          <MultiF {...b} path="protocol" label={t('پروتکل ترافیک', 'Traffic protocol')} data={['http', 'tls', 'quic', 'bittorrent']} help={t('نیاز به sniffing دارد', 'Needs sniffing')} />
        </SimpleGrid>
        <TagsF {...b} path="source" label={t('IP مبدأ (کاربر)', 'Source IPs (client)')} placeholder="1.2.3.4/32, geoip:ir" />
        <TagsF {...b} path="user" label={t('کاربرها (ایمیل در Xray)', 'Users (Xray email)')} help={t('شناسه‌ی کاربر در Xray همان شماره‌ی کاربر است', 'A user’s Xray email is the user id')} />
        <TextF {...b} path="vlessRoute" label="VLESS route" placeholder="53,443,1000-2000" help={t('بر اساس بخش route شناسه‌ی VLESS', 'By the route part of the VLESS id')} />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t('انصراف', 'Cancel')}
          </Button>
          <Button variant="gradient" disabled={!r.outboundTag && !r.balancerTag} onClick={() => onSave(r)}>
            {t('تأیید', 'Done')}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
