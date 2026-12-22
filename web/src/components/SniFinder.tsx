// SNI finder: a ready list of server names for REALITY (the usual ones and
// less used ones), a scan for names hosted next to the node, and a test of
// each name from the node (TLS 1.3, HTTP/2, X25519/post-quantum, certificate,
// redirects, CDN, latency) with a score.
import { Alert, Badge, Button, Checkbox, Group, Loader, Modal, ScrollArea, SegmentedControl, Select, Stack, Table, Tabs, Text, TextInput, Textarea, Tooltip } from '@mantine/core';
import { useMediaQuery } from '@mantine/hooks';
import { IconRadar, IconSearch, IconSparkles } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { get, post } from '../lib/api';
import { errorText } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import type { Node } from '../lib/types';

interface Entry {
  domain: string;
  category: string;
  popular?: boolean;
}
export interface SniResult {
  domain: string;
  ip?: string;
  dnsMs?: number;
  connectMs?: number;
  handshakeMs?: number;
  tls13: boolean;
  h2: boolean;
  curve?: string;
  pq: boolean;
  certValid: boolean;
  certError?: string;
  issuer?: string;
  certDays?: number;
  ocsp: boolean;
  status?: number;
  redirect?: string;
  server?: string;
  cdn?: string;
  sameNet: boolean;
  popular: boolean;
  found?: boolean;
  score: number;
  notes?: string[];
  error?: string;
}
interface Answer {
  report: { range?: string; scanned?: number; responded?: number; results: SniResult[] };
  via: { kind: 'node' | 'panel'; name?: string };
}

const CAT: Record<string, [string, string]> = {
  popular: ['معروف (پرمصرف)', 'Well known (overused)'],
  hardware: ['سخت‌افزار', 'Hardware'],
  software: ['نرم‌افزار و متن‌باز', 'Software & open source'],
  hosting: ['هاستینگ و دیتاسنتر', 'Hosting & data centres'],
  internet: ['نهادهای اینترنت', 'Internet bodies'],
  university: ['دانشگاه‌ها', 'Universities'],
  games: ['بازی', 'Games'],
  business: ['شرکت‌ها و خودرو', 'Companies & cars'],
  asia: ['ژاپن و آسیا', 'Japan & Asia'],
  cdn: ['فایل‌های عمومی (CDN)', 'Public files (CDN)'],
};

function scoreColor(s: number) {
  return s >= 80 ? 'teal' : s >= 60 ? 'lime' : s >= 40 ? 'yellow' : s > 0 ? 'orange' : 'red';
}

/** SniFinder opens the finder; onPick gets the chosen name. */
export function SniFinder({ onPick, onClose }: { onPick: (domain: string) => void; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const mobile = useMediaQuery('(max-width: 48em)');
  const catalog = useQuery({ queryKey: ['sni-catalog'], queryFn: () => get<{ categories: string[]; entries: Entry[] }>('/sni/catalog') });
  const nodes = useQuery({ queryKey: ['nodes'], queryFn: () => get<Node[]>('/nodes') });
  const connected = (nodes.data ?? []).filter((n) => n.connected);
  const [where, setWhere] = useState<string>('auto');
  const [tab, setTab] = useState<string | null>('list');
  const [cat, setCat] = useState<string>('hidden');
  const [picked, setPicked] = useState<string[]>([]);
  const [custom, setCustom] = useState('');
  const [range, setRange] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [goodOnly, setGoodOnly] = useState(false);

  const entries = catalog.data?.entries ?? [];
  const shown = useMemo(
    () => entries.filter((e) => (cat === 'hidden' ? !e.popular : cat === 'all' ? true : e.category === cat)),
    [entries, cat],
  );

  const target = () => {
    if (where === 'panel') return { fromPanel: true };
    if (where === 'auto') return {};
    return { nodeId: Number(where) };
  };
  const run = async (body: Record<string, unknown>) => {
    setBusy(true);
    setErr('');
    try {
      const a = await post<Answer>('/sni/test', { ...target(), ...body });
      setAnswer(a);
      setTab('results');
    } catch (e) {
      setErr(errorText(e, i));
    } finally {
      setBusy(false);
    }
  };
  const testNames = (names: string[]) => run({ domains: names.slice(0, 60) });

  const results = (answer?.report.results ?? []).filter((r) => !goodOnly || r.score >= 60);

  return (
    <Modal opened onClose={onClose} fullScreen={mobile} size="xl" title={t('موتور جستجو و تست SNI', 'SNI search and test')}>
      <Stack>
        <Text size="sm" c="dimmed">
          {t(
            'هر نام از خود نود تست می‌شود (جایی که کاربرها وصل می‌شوند): TLS 1.3، HTTP/2، X25519 و پساکوانتومی، اعتبار گواهی، ریدایرکت، CDN و سرعت دست‌دهی. بهترین‌ها معمولاً سایت‌هایی‌اند که «جستجوی همسایه‌ها» در دیتاسنتر خود نود پیدا می‌کند: کم‌استفاده و کم‌تأخیر.',
            'Every name is tested from the node itself (where users connect): TLS 1.3, HTTP/2, X25519 and post-quantum, certificate, redirects, CDN and handshake speed. The best ones are usually the sites the neighbour search finds in the node’s own data centre: little used and close.',
          )}
        </Text>
        <Select
          label={t('تست از', 'Test from')}
          value={where}
          onChange={(v) => setWhere(v ?? 'auto')}
          allowDeselect={false}
          data={[
            { value: 'auto', label: t('اولین نود وصل', 'The first connected node') },
            ...connected.map((n) => ({ value: String(n.id), label: `${t('نود', 'Node')} ${n.name} (${n.address})` })),
            { value: 'panel', label: t('سرور پنل (اگر پنل در ایران است، فیلتر بودن را هم نشان می‌دهد)', 'The panel server (inside Iran it also shows what is filtered)') },
          ]}
        />
        {err && (
          <Alert color="red" variant="light" p="xs">
            <Text size="xs">{err}</Text>
          </Alert>
        )}
        <Tabs value={tab} onChange={setTab}>
          <Tabs.List>
            <Tabs.Tab value="list" leftSection={<IconSparkles size={15} />}>
              {t('فهرست آماده', 'Ready list')}
            </Tabs.Tab>
            <Tabs.Tab value="scan" leftSection={<IconRadar size={15} />}>
              {t('جستجوی همسایه‌ها (زیرخاکی)', 'Neighbour search (hidden gems)')}
            </Tabs.Tab>
            <Tabs.Tab value="results" leftSection={<IconSearch size={15} />} disabled={!answer}>
              {t('نتیجه', 'Results')}
              {answer ? ` (${i.num(answer.report.results.length)})` : ''}
            </Tabs.Tab>
          </Tabs.List>

          <Tabs.Panel value="list" pt="sm">
            <Stack gap="xs">
              <ScrollArea type="auto">
                <SegmentedControl
                  size="xs"
                  value={cat}
                  onChange={setCat}
                  data={[
                    { value: 'hidden', label: t('کم‌استفاده', 'Less used') },
                    ...(catalog.data?.categories ?? []).map((c) => ({ value: c, label: CAT[c] ? (i.lang === 'fa' ? CAT[c][0] : CAT[c][1]) : c })),
                    { value: 'all', label: t('همه', 'All') },
                  ]}
                />
              </ScrollArea>
              {catalog.isLoading && <Loader size="sm" />}
              <ScrollArea h={260} type="auto">
                <Group gap={6}>
                  {shown.map((e) => (
                    <Checkbox
                      key={e.domain}
                      size="xs"
                      w={230}
                      checked={picked.includes(e.domain)}
                      onChange={(ev) => setPicked((p) => (ev.currentTarget.checked ? [...p, e.domain] : p.filter((x) => x !== e.domain)))}
                      label={
                        <span className="ltr">
                          {e.domain}
                          {e.popular ? ' ★' : ''}
                        </span>
                      }
                    />
                  ))}
                </Group>
              </ScrollArea>
              <Group gap="xs">
                <Button size="xs" variant="default" onClick={() => setPicked(shown.map((e) => e.domain).slice(0, 60))}>
                  {t('انتخاب همه‌ی این دسته (تا ۶۰)', 'Pick this whole group (up to 60)')}
                </Button>
                <Button size="xs" variant="default" onClick={() => setPicked([])}>
                  {t('پاک کردن', 'Clear')}
                </Button>
              </Group>
              <Textarea
                label={t('نام‌های دیگر (هر خط یکی)', 'Other names (one a line)')}
                autosize
                minRows={2}
                classNames={{ input: 'ltr' }}
                value={custom}
                onChange={(e) => setCustom(e.currentTarget.value)}
              />
              <Group justify="flex-end">
                <Button
                  variant="gradient"
                  loading={busy}
                  disabled={!picked.length && !custom.trim()}
                  onClick={() => testNames([...picked, ...custom.split(/[\s,]+/).filter(Boolean)])}
                >
                  {t(`تست ${i.num(Math.min(60, picked.length + custom.split(/[\s,]+/).filter(Boolean).length))} نام`, `Test ${Math.min(60, picked.length + custom.split(/[\s,]+/).filter(Boolean).length)} names`)}
                </Button>
              </Group>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="scan" pt="sm">
            <Stack gap="xs">
              <Text size="sm">
                {t(
                  'نود به همه‌ی IPهای /24 خودش (یا بازه‌ای که می‌دهی) روی پورت ۴۴۳ سر می‌زند، سایت‌هایی را که TLS 1.3 و HTTP/2 دارند پیدا می‌کند و نام گواهی‌شان را تست می‌کند. این‌ها هم‌دیتاسنتر نودند: تأخیر کم و ترافیک طبیعی، و تقریباً هیچ‌کس دیگری از آن‌ها استفاده نکرده است.',
                  'The node visits every address of its own /24 (or a range you give) on port 443, finds the sites with TLS 1.3 and HTTP/2 and tests the names on their certificates. They share the node’s data centre: low latency, natural traffic, and almost nobody else uses them.',
                )}
              </Text>
              <TextInput
                label={t('بازه (اختیاری)', 'Range (optional)')}
                description={t('خالی = /24 خود نود؛ حداکثر /22', 'Empty = the node’s own /24; at most /22')}
                placeholder="203.0.113.0/24"
                classNames={{ input: 'ltr' }}
                value={range}
                onChange={(e) => setRange(e.currentTarget.value.trim())}
              />
              <Group justify="flex-end">
                <Button variant="gradient" loading={busy} leftSection={<IconRadar size={16} />} onClick={() => run({ scan: range || 'auto' })}>
                  {t('جستجو و تست (تا یک دقیقه)', 'Search and test (up to a minute)')}
                </Button>
              </Group>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="results" pt="sm">
            {answer && (
              <Stack gap="xs">
                <Group justify="space-between">
                  <Text size="xs" c="dimmed">
                    {answer.via.kind === 'node' ? t(`از نود ${answer.via.name}`, `From node ${answer.via.name}`) : t('از سرور پنل', 'From the panel server')}
                    {answer.report.range &&
                      ' · ' +
                        t(
                          `${answer.report.range}: ${i.num(answer.report.scanned ?? 0)} آدرس، ${i.num(answer.report.responded ?? 0)} نام`,
                          `${answer.report.range}: ${answer.report.scanned} addresses, ${answer.report.responded} names`,
                        )}
                  </Text>
                  <Checkbox size="xs" label={t('فقط خوب‌ها (۶۰+)', 'Good ones only (60+)')} checked={goodOnly} onChange={(e) => setGoodOnly(e.currentTarget.checked)} />
                </Group>
                <ScrollArea h={mobile ? undefined : 380} type="auto">
                  <Table striped highlightOnHover verticalSpacing={4} fz="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>{t('امتیاز', 'Score')}</Table.Th>
                        <Table.Th>SNI</Table.Th>
                        <Table.Th>TLS</Table.Th>
                        <Table.Th>{t('دست‌دهی', 'Handshake')}</Table.Th>
                        <Table.Th>{t('جزئیات', 'Details')}</Table.Th>
                        <Table.Th />
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {results.map((r) => (
                        <Table.Tr key={r.domain}>
                          <Table.Td>
                            <Badge color={scoreColor(r.score)} variant="filled">
                              {i.num(r.score)}
                            </Badge>
                          </Table.Td>
                          <Table.Td className="ltr">
                            <Text size="xs" fw={700}>
                              {r.domain}
                            </Text>
                            <Text size="xs" c="dimmed">
                              {r.ip}
                              {r.found ? ' · ' + t('پیدا شده', 'found') : ''}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            {r.error ? (
                              <Text size="xs" c="red">
                                {r.error}
                              </Text>
                            ) : (
                              <Group gap={4}>
                                <Badge size="xs" color={r.tls13 ? 'teal' : 'red'} variant="light">
                                  1.3
                                </Badge>
                                <Badge size="xs" color={r.h2 ? 'teal' : 'red'} variant="light">
                                  h2
                                </Badge>
                                <Badge size="xs" color={r.pq ? 'teal' : r.curve === 'X25519' ? 'lime' : 'orange'} variant="light">
                                  {r.pq ? 'PQ' : r.curve || '?'}
                                </Badge>
                                <Tooltip label={r.certError || r.issuer || ''} disabled={!r.certError && !r.issuer}>
                                  <Badge size="xs" color={r.certValid ? 'teal' : 'red'} variant="light">
                                    {t('گواهی', 'cert')}
                                  </Badge>
                                </Tooltip>
                              </Group>
                            )}
                          </Table.Td>
                          <Table.Td className="ltr">{r.handshakeMs ? `${r.handshakeMs} ms` : '—'}</Table.Td>
                          <Table.Td>
                            <Group gap={4}>
                              {r.sameNet && (
                                <Badge size="xs" color="grape" variant="light">
                                  {t('هم‌شبکه', 'same net')}
                                </Badge>
                              )}
                              {r.popular && (
                                <Badge size="xs" color="gray" variant="light">
                                  {t('پرمصرف', 'overused')}
                                </Badge>
                              )}
                              {r.cdn && (
                                <Badge size="xs" color="blue" variant="light">
                                  {r.cdn}
                                </Badge>
                              )}
                              {r.redirect && (
                                <Badge size="xs" color="orange" variant="light" className="ltr">
                                  → {r.redirect}
                                </Badge>
                              )}
                              {r.status ? (
                                <Badge size="xs" color={r.status < 400 ? 'gray' : 'orange'} variant="outline">
                                  {r.status}
                                </Badge>
                              ) : null}
                            </Group>
                          </Table.Td>
                          <Table.Td>
                            <Button size="compact-xs" variant="light" disabled={!r.tls13 || !!r.error} onClick={() => onPick(r.domain)}>
                              {t('استفاده', 'Use')}
                            </Button>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
                <Text size="xs" c="dimmed">
                  {t(
                    'امتیاز: TLS 1.3 لازم است؛ HTTP/2، گواهی معتبر، X25519/پساکوانتومی، بدون ریدایرکت به سایت دیگر و دست‌دهی سریع امتیاز می‌گیرند؛ هم‌شبکه بودن با نود بیشترین امتیاز اضافه را دارد و نام‌های پرمصرف امتیاز کم می‌کنند.',
                    'Score: TLS 1.3 is required; HTTP/2, a valid certificate, X25519/post-quantum, no redirect to another site and a fast handshake add points; sharing the node’s network adds the most, overused names lose points.',
                  )}
                </Text>
              </Stack>
            )}
          </Tabs.Panel>
        </Tabs>
      </Stack>
    </Modal>
  );
}
