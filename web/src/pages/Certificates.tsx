import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Group,
  Menu,
  Modal,
  SegmentedControl,
  Select,
  SimpleGrid,
  Skeleton,
  Stack,
  Switch,
  Text,
  TextInput,
  Textarea,
  TagsInput,
} from '@mantine/core';
import { useMediaQuery } from '@mantine/hooks';
import {
  IconAlertCircle,
  IconCertificate,
  IconCloud,
  IconDots,
  IconFileCertificate,
  IconLock,
  IconPlus,
  IconRefresh,
  IconServer2,
  IconTrash,
  IconWorldWww,
} from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Empty, PageHeader } from '../components/ui';
import { del, get, patch, post, put } from '../lib/api';
import { errorText } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction } from '../lib/queries';
import type { Certificate, Node, TLSInfo } from '../lib/types';

export function daysLeft(d?: string) {
  if (!d) return null;
  return Math.floor((new Date(d).getTime() - Date.now()) / 86_400_000);
}

export function useCertificates() {
  return useQuery({
    queryKey: ['certificates'],
    queryFn: () => get<Certificate[]>('/certificates'),
    refetchInterval: (q) => ((q.state.data ?? []).some((c) => c.status === 'pending' || c.status === 'issuing') ? 2500 : 30_000),
  });
}

export default function Certificates() {
  const i = useI18n();
  const { t } = i;
  const certs = useCertificates();
  const nodes = useQuery({
    queryKey: ['nodes'],
    queryFn: () => get<Node[]>('/nodes'),
  });
  const [create, setCreate] = useState(false);
  const [log, setLog] = useState<Certificate | null>(null);
  const renew = useAction((id: number) => post(`/certificates/${id}/renew`, {}), {
    invalidate: ['certificates'],
    success: t('در صف صدور', 'Queued for issuing'),
  });
  const remove = useAction((id: number) => del(`/certificates/${id}`), {
    invalidate: ['certificates'],
    success: t('حذف شد', 'Deleted'),
  });
  const toggle = useAction((c: Certificate) => patch(`/certificates/${c.id}`, { autoRenew: !c.autoRenew }), { invalidate: ['certificates'] });
  const nodeName = (id?: number) => (nodes.data ?? []).find((n) => n.id === id)?.name;

  return (
    <>
      <PageHeader
        icon={<IconCertificate size={24} />}
        title={t('گواهی‌ها', 'Certificates')}
        subtitle={t(
          'گواهی TLS را همین‌جا از Let’s Encrypt بگیر و برای پنل، لینک اشتراک و اینباندهای TLS استفاده کن؛ تمدید خودکار است',
          'Get TLS certificates from Let’s Encrypt right here and use them for the panel, subscription links and TLS inbounds; renewal is automatic',
        )}
        actions={
          <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setCreate(true)}>
            {t('گواهی جدید', 'New certificate')}
          </Button>
        }
      />
      <Stack gap="md">
        <TLSCard certs={certs.data ?? []} />
        {certs.isLoading ? (
          <Skeleton h={140} radius="lg" />
        ) : !certs.data?.length ? (
          <Empty
            icon={<IconCertificate size={30} />}
            title={t('هنوز گواهی‌ای نیست', 'No certificates yet')}
            hint={t('دامنه‌ات را به IP سرور وصل کن و یک گواهی رایگان بگیر.', 'Point your domain at the server and get a free certificate.')}
            action={
              <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setCreate(true)}>
                {t('گواهی جدید', 'New certificate')}
              </Button>
            }
          />
        ) : (
          <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
            {certs.data.map((c) => {
              const d = daysLeft(c.notAfter);
              const color = c.status === 'failed' ? 'red' : c.status !== 'valid' ? 'yellow' : d !== null && d < 14 ? 'orange' : 'teal';
              const busy = c.status === 'pending' || c.status === 'issuing';
              return (
                <Card key={c.id} className="cert-card">
                  <Group justify="space-between" wrap="nowrap" align="flex-start">
                    <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                      <span className={`tile tile-${c.status === 'valid' ? 'green' : c.status === 'failed' ? 'red' : 'yellow'}`}>
                        <IconLock size={18} />
                      </span>
                      <Box style={{ minWidth: 0 }}>
                        <Text fw={800} truncate className="ltr-auto">
                          {c.name}
                        </Text>
                        <Text size="xs" c="dimmed" className="ltr" truncate>
                          {c.domains.join(', ')}
                        </Text>
                      </Box>
                    </Group>
                    <Menu position="bottom-end">
                      <Menu.Target>
                        <ActionIcon variant="subtle" aria-label="menu">
                          <IconDots size={16} />
                        </ActionIcon>
                      </Menu.Target>
                      <Menu.Dropdown>
                        {(c.method === 'http' || c.method === 'dns-cloudflare' || c.method === 'dns-arvan') && (
                          <Menu.Item leftSection={<IconRefresh size={15} />} disabled={busy} onClick={() => renew.mutate(c.id)}>
                            {t('تمدید / صدور دوباره', 'Renew / issue again')}
                          </Menu.Item>
                        )}
                        {c.log && <Menu.Item onClick={() => setLog(c)}>{t('گزارش صدور', 'Issuing log')}</Menu.Item>}
                        <Menu.Divider />
                        <Menu.Item color="red" leftSection={<IconTrash size={15} />} disabled={c.usedBy.length > 0} onClick={() => remove.mutate(c.id)}>
                          {t('حذف', 'Delete')}
                        </Menu.Item>
                      </Menu.Dropdown>
                    </Menu>
                  </Group>
                  <Group gap={6} mt="md">
                    <Badge color={color} variant="light">
                      {c.status === 'valid'
                        ? d !== null && d < 0
                          ? t('منقضی', 'expired')
                          : t(`${i.num(d ?? 0)} روز مانده`, `${d} days left`)
                        : c.status === 'failed'
                          ? t('ناموفق', 'failed')
                          : t('در حال صدور…', 'issuing…')}
                    </Badge>
                    <Badge
                      variant="outline"
                      color="gray"
                      leftSection={
                        c.method === 'dns-cloudflare' || c.method === 'dns-arvan' ? (
                          <IconCloud size={11} />
                        ) : c.method === 'http' ? (
                          <IconWorldWww size={11} />
                        ) : (
                          <IconFileCertificate size={11} />
                        )
                      }
                    >
                      {c.method === 'http'
                        ? c.nodeId
                          ? t(`HTTP روی ${nodeName(c.nodeId) ?? 'نود'}`, `HTTP on ${nodeName(c.nodeId) ?? 'a node'}`)
                          : t('HTTP روی پنل', 'HTTP on the panel')
                        : c.method === 'dns-cloudflare'
                          ? 'Cloudflare DNS'
                          : c.method === 'dns-arvan'
                            ? 'ArvanCloud DNS'
                            : c.method === 'upload'
                            ? t('آپلود شده', 'uploaded')
                            : t('خودامضا', 'self-signed')}
                    </Badge>
                    {c.issuer && c.method !== 'self-signed' && (
                      <Text size="xs" c="dimmed">
                        {c.issuer}
                      </Text>
                    )}
                  </Group>
                  {c.lastError && (
                    <Alert color="red" variant="light" mt="sm" p="xs">
                      <Text size="xs" className="ltr-auto">
                        {c.lastError}
                      </Text>
                    </Alert>
                  )}
                  <Group justify="space-between" mt="md" pt="xs" style={{ borderTop: '1px solid var(--asp-border)' }}>
                    <Text size="xs" c="dimmed" truncate maw="70%">
                      {c.usedBy.length ? t('استفاده در: ', 'Used by: ') + c.usedBy.join('، ') : t('هنوز استفاده نشده', 'Not used yet')}
                    </Text>
                    {(c.method === 'http' || c.method === 'dns-cloudflare' || c.method === 'dns-arvan') && (
                      <Switch size="xs" label={t('تمدید خودکار', 'Auto-renew')} checked={c.autoRenew} onChange={() => toggle.mutate(c)} />
                    )}
                  </Group>
                </Card>
              );
            })}
          </SimpleGrid>
        )}
      </Stack>
      {create && <NewCertificate nodes={nodes.data ?? []} onClose={() => setCreate(false)} />}
      <Modal opened={!!log} onClose={() => setLog(null)} title={t('گزارش صدور', 'Issuing log')} size="lg">
        <Code block className="ltr" style={{ whiteSpace: 'pre-wrap' }}>
          {log?.log}
        </Code>
      </Modal>
    </>
  );
}

function TLSCard({ certs }: { certs: Certificate[] }) {
  const i = useI18n();
  const { t } = i;
  const info = useQuery({
    queryKey: ['settings', 'tls'],
    queryFn: () => get<TLSInfo>('/settings/tls'),
  });
  const [restart, setRestart] = useState(false);
  const save = useAction((s: TLSInfo['settings']) => put<{ restartNeeded: boolean }>('/settings/tls', s), {
    invalidate: ['settings', 'certificates'],
    success: t('ذخیره شد', 'Saved'),
    onDone: (r) => setRestart(r.restartNeeded),
  });
  const restartPanel = useAction(() => post('/system/restart', {}), {
    success: t('پنل در حال راه‌اندازی دوباره است…', 'The panel is restarting…'),
  });
  const valid = certs.filter((c) => c.status === 'valid');
  const data = valid.map((c) => ({
    value: String(c.id),
    label: `${c.name} (${c.domains[0]})`,
  }));
  const s = info.data?.settings ?? {};
  return (
    <Card>
      <Group gap="sm" mb="md">
        <span className="tile tile-green">
          <IconLock size={18} />
        </span>
        <div>
          <Text fw={800}>{t('HTTPS پنل و لینک اشتراک', 'HTTPS for the panel and subscription links')}</Text>
          <Text size="xs" c="dimmed">
            {info.data?.panelTls
              ? t('پنل الان با HTTPS باز می‌شود', 'The panel is served over HTTPS now')
              : t('پنل الان بدون HTTPS است', 'The panel is served without HTTPS now')}
          </Text>
        </div>
      </Group>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>
        <Select
          label={t('گواهی پنل', 'Panel certificate')}
          placeholder={t('همان تنظیم فایل کانفیگ', 'As in the config file')}
          data={data}
          clearable
          value={s.panelCertId ? String(s.panelCertId) : null}
          onChange={(v) => save.mutate({ ...s, panelCertId: v ? Number(v) : undefined })}
        />
        <Select
          label={t('گواهی آدرس اشتراک', 'Subscription address certificate')}
          description={
            info.data && !info.data.subListen
              ? t('فقط وقتی پورت جدای اشتراک (subListen) داری', 'Only with a separate subscription port (subListen)')
              : undefined
          }
          placeholder={t('هیچ', 'None')}
          data={data}
          clearable
          disabled={info.data && !info.data.subListen}
          value={s.subCertId ? String(s.subCertId) : null}
          onChange={(v) => save.mutate({ ...s, subCertId: v ? Number(v) : undefined })}
        />
      </SimpleGrid>
      <Text size="xs" c="dimmed" mt="sm">
        {t(
          'برای اینباندهای TLS، در ویرایشگر اینباند ← تب امنیت ← «گواهی از پنل» را انتخاب کن؛ نود گواهی را مستقیم می‌گیرد و بعد از تمدید هم خودش به‌روز می‌شود.',
          'For TLS inbounds choose “From the panel” in the inbound editor → Security; nodes get the certificate directly and again after each renewal.',
        )}
      </Text>
      {save.error != null && (
        <Alert color="red" variant="light" mt="sm">
          {errorText(save.error, i)}
        </Alert>
      )}
      {restart && (
        <Alert color="yellow" variant="light" mt="sm" icon={<IconAlertCircle size={18} />}>
          <Group justify="space-between">
            <Text size="sm">
              {t(
                'برای روشن شدن HTTPS پنل باید یک‌بار راه‌اندازی دوباره شود. بعدش آدرس را با https:// باز کن.',
                'The panel must restart once to turn HTTPS on. Then open it with https://.',
              )}
            </Text>
            <Button size="xs" color="yellow" loading={restartPanel.isPending} onClick={() => restartPanel.mutate(undefined)}>
              {t('راه‌اندازی دوباره', 'Restart now')}
            </Button>
          </Group>
        </Alert>
      )}
    </Card>
  );
}

function NewCertificate({ nodes, onClose }: { nodes: Node[]; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const mobile = useMediaQuery('(max-width: 48em)');
  const [method, setMethod] = useState<'http' | 'dns-cloudflare' | 'dns-arvan' | 'upload' | 'self-signed'>('http');
  const [domains, setDomains] = useState<string[]>([]);
  const [where, setWhere] = useState('panel');
  const [email, setEmail] = useState('');
  const [token, setToken] = useState('');
  const [cert, setCert] = useState('');
  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const create = useAction(
    () =>
      post('/certificates', {
        name,
        method,
        domains,
        email,
        token: method === 'dns-cloudflare' || method === 'dns-arvan' ? token : undefined,
        nodeId: method === 'http' && where !== 'panel' ? Number(where) : undefined,
        certPem: method === 'upload' ? cert : undefined,
        keyPem: method === 'upload' ? key : undefined,
      }),
    {
      invalidate: ['certificates'],
      success: method === 'upload' || method === 'self-signed' ? t('ذخیره شد', 'Saved') : t('صدور شروع شد', 'Issuing started'),
      onDone: onClose,
    },
  );
  const dns = method === 'dns-cloudflare' || method === 'dns-arvan';
  const ok = method === 'upload' ? !!cert && !!key : domains.length > 0 && (!dns || !!token);
  const irDomain = domains.some((d) => d.toLowerCase().endsWith('.ir'));
  const node = nodes.find((n) => String(n.id) === where);
  return (
    <Modal opened onClose={onClose} title={t('گواهی جدید', 'New certificate')} size="lg" fullScreen={mobile}>
      <Stack>
        <SegmentedControl
          fullWidth
          value={method}
          onChange={(v) => setMethod(v as typeof method)}
          data={[
            { value: 'http', label: 'Let’s Encrypt' },
            { value: 'dns-cloudflare', label: 'Cloudflare DNS' },
            { value: 'dns-arvan', label: 'ArvanCloud DNS' },
            { value: 'upload', label: t('آپلود', 'Upload') },
            { value: 'self-signed', label: t('خودامضا', 'Self-signed') },
          ]}
        />
        <Text size="sm" c="dimmed">
          {method === 'http' &&
            t(
              'Let’s Encrypt از خارج به پورت ۸۰ همان IPای که دامنه به آن اشاره می‌کند وصل می‌شود؛ پس دامنه باید مستقیم (بدون CDN) به سروری اشاره کند که پایین انتخاب می‌کنی. گواهی در پنل نگه داشته می‌شود و روی هر نودی که اینباندش از آن استفاده کند فرستاده می‌شود.',
              'Let’s Encrypt connects from abroad to port 80 of the IP the domain points to, so the domain must point straight (no CDN) at the server you pick below. The certificate is kept on the panel and sent to every node whose inbound uses it.',
            )}
          {method === 'dns-arvan' &&
            t(
              'برای دامنه‌های .ir (کلادفلر آن‌ها را قبول نمی‌کند): یک رکورد TXT در DNS آروان ساخته و بعد پاک می‌شود. پورت باز لازم نیست، پس برای سرور داخل ایران و دامنه‌ی پشت CDN آروان هم کار می‌کند؛ wildcard هم می‌شود. کلید API را از پنل آروان ← پروفایل ← کلیدهای API بساز.',
              'For .ir domains (Cloudflare does not take them): a TXT record is created in ArvanCloud’s DNS and removed afterwards. No open port is needed, so it also works for a server in Iran and a domain behind ArvanCloud’s CDN; wildcards work too. Make an API key in the ArvanCloud panel → Profile → API keys.',
            )}
          {method === 'dns-cloudflare' &&
            t(
              'یک رکورد TXT در Cloudflare ساخته و بعد پاک می‌شود؛ پورت لازم نیست و دامنه‌ی wildcard (*.example.com) هم می‌شود. توکن API با دسترسی Zone → DNS → Edit بساز.',
              'A TXT record is created in Cloudflare and removed afterwards; no port is needed and wildcards (*.example.com) work. Make an API token with Zone → DNS → Edit.',
            )}
          {method === 'upload' &&
            t(
              'گواهی و کلید را (PEM) بچسبان؛ مثلاً گواهی Cloudflare Origin.',
              'Paste the certificate and key (PEM), for example a Cloudflare Origin certificate.',
            )}
          {method === 'self-signed' &&
            t(
              'برای تست یا IP؛ کلاینت‌ها باید allowInsecure یا pin داشته باشند. انتخاب نود لازم ندارد: گواهی همین‌جا در پنل ساخته می‌شود (بدون چالش) و فقط به نودهایی می‌رود که اینباندشان آن را انتخاب کرده؛ روی بقیه‌ی نودها اثری ندارد.',
              'For testing or an IP; clients need allowInsecure or a pin. It needs no node: it is made right here on the panel (no check) and goes only to the nodes whose inbound picked it; other nodes are untouched.',
            )}
        </Text>
        {method !== 'upload' && (
          <TagsInput
            label={t('دامنه‌ها', 'Domains')}
            placeholder="panel.example.com"
            value={domains}
            onChange={setDomains}
            classNames={{ input: 'ltr' }}
            description={t('با Enter جدا کن', 'Separate with Enter')}
          />
        )}
        {method === 'http' && (
          <Select
            label={t('چالش روی کدام سرور جواب داده شود', 'Which server answers the check')}
            data={[
              { value: 'panel', label: t('سرور پنل', 'The panel server') },
              ...nodes.map((n) => ({
                value: String(n.id),
                label: `${t('نود', 'Node')} ${n.name} (${n.address})`,
              })),
            ]}
            value={where}
            onChange={(v) => setWhere(v ?? 'panel')}
            allowDeselect={false}
            leftSection={<IconServer2 size={16} />}
            description={
              node
                ? t(
                    `رکورد A دامنه باید ${node.address} باشد؛ نود فقط چند ثانیه پورت ۸۰ را برای جواب باز می‌کند.`,
                    `The domain’s A record must be ${node.address}; the node opens port 80 only for the few seconds of the check.`,
                  )
                : t('رکورد A دامنه باید IP سرور پنل باشد.', 'The domain’s A record must be the panel server’s IP.')
            }
          />
        )}
        {method === 'http' && irDomain && (
          <Alert color="orange" variant="light" p="xs">
            <Text size="xs">
              {t(
                'دامنه‌ی .ir: اگر سرورش داخل ایران است، سرورهای Let’s Encrypt از خارج معمولاً به پورت ۸۰ آن نمی‌رسند و صدور شکست می‌خورد. روش «ArvanCloud DNS» به پورت نیاز ندارد.',
                '.ir domain: if its server is in Iran, Let’s Encrypt’s servers abroad usually cannot reach its port 80 and issuing fails. The “ArvanCloud DNS” method needs no port.',
              )}
            </Text>
            <Button size="compact-xs" variant="light" mt={6} onClick={() => setMethod('dns-arvan')}>
              {t('رفتن به ArvanCloud DNS', 'Switch to ArvanCloud DNS')}
            </Button>
          </Alert>
        )}
        {method === 'dns-cloudflare' && (
          <TextInput
            label={t('توکن API کلادفلر', 'Cloudflare API token')}
            type="password"
            value={token}
            onChange={(e) => setToken(e.currentTarget.value)}
            classNames={{ input: 'ltr' }}
          />
        )}
        {method === 'dns-arvan' && (
          <TextInput
            label={t('کلید API آروان', 'ArvanCloud API key')}
            description="Apikey xxxxxxxx-xxxx-…"
            type="password"
            value={token}
            onChange={(e) => setToken(e.currentTarget.value)}
            classNames={{ input: 'ltr' }}
          />
        )}
        {(method === 'http' || dns) && (
          <TextInput
            label={t('ایمیل (اختیاری)', 'Email (optional)')}
            description={t('برای هشدار انقضا از Let’s Encrypt', 'For expiry notices from Let’s Encrypt')}
            value={email}
            onChange={(e) => setEmail(e.currentTarget.value)}
            classNames={{ input: 'ltr' }}
          />
        )}
        {method === 'upload' && (
          <>
            <Textarea
              className="code-area"
              label={t('گواهی (fullchain)', 'Certificate (full chain)')}
              autosize
              minRows={4}
              maxRows={10}
              value={cert}
              onChange={(e) => setCert(e.currentTarget.value)}
              placeholder="-----BEGIN CERTIFICATE-----"
            />
            <Textarea
              className="code-area"
              label={t('کلید خصوصی', 'Private key')}
              autosize
              minRows={4}
              maxRows={10}
              value={key}
              onChange={(e) => setKey(e.currentTarget.value)}
              placeholder="-----BEGIN PRIVATE KEY-----"
            />
          </>
        )}
        <TextInput label={t('نام (اختیاری)', 'Name (optional)')} value={name} onChange={(e) => setName(e.currentTarget.value)} />
        {create.error != null && (
          <Alert color="red" variant="light">
            {errorText(create.error, i)}
          </Alert>
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t('انصراف', 'Cancel')}
          </Button>
          <Button variant="gradient" disabled={!ok} loading={create.isPending} onClick={() => create.mutate(undefined)}>
            {method === 'upload' || method === 'self-signed' ? t('ذخیره', 'Save') : t('گرفتن گواهی', 'Get the certificate')}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
