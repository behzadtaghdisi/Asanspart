import {
  Accordion, ActionIcon, Alert, Badge, Button, Group, Menu, NumberInput, SegmentedControl, Select, SimpleGrid, Stack, Switch,
  TagsInput, Text, Textarea, TextInput, Tooltip,
} from '@mantine/core';
import { IconCopy, IconKey, IconPlus, IconRefresh, IconTrash, IconWand } from '@tabler/icons-react';
import { useState } from 'react';
import { post } from '../lib/api';
import { useI18n } from '../lib/i18n';

// --- model -------------------------------------------------------------------

type Json = Record<string, any>;
export type Protocol = 'vless' | 'vmess' | 'trojan' | 'shadowsocks';
type Network = 'raw' | 'ws' | 'grpc' | 'xhttp' | 'httpupgrade' | 'kcp';
type Security = 'none' | 'tls' | 'reality';

export interface InboundModel {
  tag: string;
  protocol: Protocol;
  listen: string;
  port: number;
  network: Network;
  path: string;
  host: string;
  serviceName: string;
  xhttpMode: string;
  rawHeader: 'none' | 'http';
  security: Security;
  serverName: string;
  alpn: string[];
  certSource: 'paste' | 'path';
  certPem: string;
  keyPem: string;
  certFile: string;
  keyFile: string;
  realityTarget: string;
  realityNames: string[];
  realityPrivate: string;
  realityPublic: string;
  realityShortIds: string[];
  ssMethod: string;
  ssPassword: string;
  sniffing: boolean;
}

const MANAGED: Protocol[] = ['vless', 'vmess', 'trojan', 'shadowsocks'];
const SS2022 = ['2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305'];
const SS_METHODS = [...SS2022, 'aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305'];
const TRANSPORT_KEYS = ['rawSettings', 'tcpSettings', 'wsSettings', 'grpcSettings', 'xhttpSettings', 'splithttpSettings', 'httpupgradeSettings', 'kcpSettings'];

const lines = (v: unknown) => (Array.isArray(v) ? v.join('\n') : typeof v === 'string' ? v : '');

/** isFormInbound tells whether the form understands an inbound. */
export function isFormInbound(raw: Json) {
  return MANAGED.includes(raw?.protocol);
}

export function fromJSON(raw: Json): InboundModel {
  const st: Json = raw.streamSettings ?? {};
  let network = (st.network ?? 'raw') as string;
  if (network === 'tcp') network = 'raw';
  if (network === 'splithttp') network = 'xhttp';
  const t: Json = { raw: st.rawSettings ?? st.tcpSettings, ws: st.wsSettings, grpc: st.grpcSettings, xhttp: st.xhttpSettings ?? st.splithttpSettings, httpupgrade: st.httpupgradeSettings }[network] ?? {};
  const req: Json = t?.header?.request ?? {};
  const tls: Json = st.tlsSettings ?? {};
  const cert: Json = (tls.certificates ?? [])[0] ?? {};
  const rs: Json = st.realitySettings ?? {};
  return {
    tag: raw.tag ?? '',
    protocol: raw.protocol,
    listen: raw.listen ?? '',
    port: Number(raw.port) || 443,
    network: network as Network,
    path: network === 'raw' ? lines(req.path).split('\n')[0] ?? '' : t?.path ?? '',
    host: network === 'raw' ? lines(req.headers?.Host).split('\n')[0] ?? '' : t?.host ?? t?.headers?.Host ?? '',
    serviceName: t?.serviceName ?? '',
    xhttpMode: t?.mode ?? 'auto',
    rawHeader: t?.header?.type === 'http' ? 'http' : 'none',
    security: (st.security ?? 'none') as Security,
    serverName: tls.serverName ?? '',
    alpn: tls.alpn ?? [],
    certSource: cert.certificateFile ? 'path' : 'paste',
    certPem: lines(cert.certificate),
    keyPem: lines(cert.key),
    certFile: cert.certificateFile ?? '',
    keyFile: cert.keyFile ?? '',
    realityTarget: rs.target ?? rs.dest ?? '',
    realityNames: rs.serverNames ?? [],
    realityPrivate: rs.privateKey ?? '',
    realityPublic: '',
    realityShortIds: rs.shortIds ?? [],
    ssMethod: raw.settings?.method ?? SS2022[0],
    ssPassword: raw.settings?.password ?? '',
    sniffing: raw.sniffing?.enabled ?? false,
  };
}

/** toJSON writes the form back, keeping settings the form does not show. */
export function toJSON(m: InboundModel, raw: Json = {}): Json {
  const out: Json = { ...raw, tag: m.tag, port: m.port, protocol: m.protocol };
  if (m.listen) out.listen = m.listen;
  else delete out.listen;

  const settings: Json = { ...(raw.protocol === m.protocol ? raw.settings ?? {} : {}) };
  delete settings.clients;
  if (m.protocol === 'vless') settings.decryption = settings.decryption ?? 'none';
  if (m.protocol === 'shadowsocks') {
    settings.method = m.ssMethod;
    if (m.ssPassword) settings.password = m.ssPassword;
    else delete settings.password;
    settings.network = settings.network ?? 'tcp,udp';
  } else {
    delete settings.method;
    delete settings.password;
  }
  out.settings = settings;

  const st: Json = { ...(raw.streamSettings ?? {}) };
  for (const k of TRANSPORT_KEYS) delete st[k];
  const network = m.protocol === 'shadowsocks' ? 'raw' : m.network;
  st.network = network;
  if (network === 'raw' && m.rawHeader === 'http') {
    st.rawSettings = { header: { type: 'http', request: { path: [m.path || '/'], headers: m.host ? { Host: [m.host] } : {} } } };
  }
  if (network === 'ws') st.wsSettings = { path: m.path || '/', ...(m.host ? { host: m.host } : {}) };
  if (network === 'httpupgrade') st.httpupgradeSettings = { path: m.path || '/', ...(m.host ? { host: m.host } : {}) };
  if (network === 'grpc') st.grpcSettings = { serviceName: m.serviceName };
  if (network === 'xhttp') st.xhttpSettings = { path: m.path || '/', ...(m.host ? { host: m.host } : {}), mode: m.xhttpMode || 'auto' };
  if (network === 'kcp') st.kcpSettings = {};

  const security = m.protocol === 'shadowsocks' ? 'none' : m.security;
  st.security = security;
  delete st.tlsSettings;
  delete st.realitySettings;
  if (security === 'tls') {
    const cert: Json =
      m.certSource === 'path'
        ? { certificateFile: m.certFile, keyFile: m.keyFile }
        : { certificate: m.certPem.trim().split(/\r?\n/), key: m.keyPem.trim().split(/\r?\n/) };
    st.tlsSettings = { ...(m.serverName ? { serverName: m.serverName } : {}), ...(m.alpn.length ? { alpn: m.alpn } : {}), certificates: [cert] };
  }
  if (security === 'reality') {
    st.realitySettings = { target: m.realityTarget, serverNames: m.realityNames, privateKey: m.realityPrivate, shortIds: m.realityShortIds };
  }
  out.streamSettings = st;

  if (m.sniffing) out.sniffing = { enabled: true, destOverride: ['http', 'tls', 'quic'] };
  else delete out.sniffing;
  return out;
}

/** problems lists what keeps an inbound from working. */
export function problems(m: InboundModel, t: (fa: string, en: string) => string): string[] {
  const p: string[] = [];
  if (!m.tag.trim()) p.push(t('نام (tag) لازم است', 'A tag is needed'));
  if (!(m.port >= 1 && m.port <= 65535)) p.push(t('پورت ۱ تا ۶۵۵۳۵', 'Port must be 1–65535'));
  if (m.protocol === 'shadowsocks' && SS2022.includes(m.ssMethod) && !m.ssPassword) p.push(t('کلید Shadowsocks 2022 لازم است', 'The Shadowsocks 2022 key is needed'));
  if (m.protocol !== 'shadowsocks' && m.security === 'reality') {
    if (!m.realityPrivate) p.push(t('کلید خصوصی REALITY لازم است', 'The REALITY private key is needed'));
    if (!m.realityTarget) p.push(t('مقصد REALITY لازم است', 'The REALITY target is needed'));
    if (!m.realityNames.length) p.push(t('حداقل یک SNI برای REALITY', 'At least one REALITY server name'));
    if (!m.realityShortIds.length) p.push(t('حداقل یک Short ID (یا اجازه‌ی خالی)', 'At least one short ID (or allow an empty one)'));
    if (!['raw', 'grpc', 'xhttp'].includes(m.network)) p.push(t('REALITY فقط با RAW، gRPC یا XHTTP', 'REALITY works with RAW, gRPC or XHTTP only'));
  }
  if (m.protocol !== 'shadowsocks' && m.security === 'tls') {
    if (m.certSource === 'paste' && (!m.certPem.includes('BEGIN') || !m.keyPem.includes('BEGIN'))) p.push(t('متن گواهی و کلید را وارد کن', 'Paste the certificate and key'));
    if (m.certSource === 'path' && (!m.certFile || !m.keyFile)) p.push(t('مسیر فایل گواهی و کلید را وارد کن', 'Enter the certificate and key paths'));
  }
  if (m.network === 'grpc' && !m.serviceName && m.protocol !== 'shadowsocks') p.push(t('نام سرویس gRPC لازم است', 'The gRPC service name is needed'));
  return p;
}

// --- generators --------------------------------------------------------------

const hex = (n: number) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, '0')).join('');
const b64 = (n: number) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
const ssKey = (method: string) => b64(method === '2022-blake3-aes-128-gcm' ? 16 : 32);
const randPath = () => '/' + hex(6);

async function realityKeys() {
  return post<{ privateKey: string; publicKey: string }>('/tools/reality-keys');
}

interface Template {
  key: string;
  fa: string;
  en: string;
  hint?: [string, string];
  make: (tag: string) => Promise<InboundModel>;
}

const base = (tag: string, protocol: Protocol, port: number): InboundModel => ({
  tag, protocol, listen: '', port, network: 'raw', path: '', host: '', serviceName: '', xhttpMode: 'auto', rawHeader: 'none',
  security: 'none', serverName: '', alpn: [], certSource: 'paste', certPem: '', keyPem: '', certFile: '', keyFile: '',
  realityTarget: '', realityNames: [], realityPrivate: '', realityPublic: '', realityShortIds: [], ssMethod: SS2022[0], ssPassword: '',
  sniffing: true,
});

const withReality = async (m: InboundModel): Promise<InboundModel> => {
  const k = await realityKeys();
  return { ...m, security: 'reality', realityTarget: 'www.speedtest.net:443', realityNames: ['www.speedtest.net'], realityPrivate: k.privateKey, realityPublic: k.publicKey, realityShortIds: ['', hex(8)] };
};

export const TEMPLATES: Template[] = [
  { key: 'vless-reality', fa: 'VLESS + REALITY', en: 'VLESS + REALITY', hint: ['پیشنهادی؛ بدون دامنه', 'Recommended; no domain needed'], make: async (tag) => withReality(base(tag, 'vless', 443)) },
  { key: 'vless-xhttp-reality', fa: 'VLESS + XHTTP + REALITY', en: 'VLESS + XHTTP + REALITY', make: async (tag) => withReality({ ...base(tag, 'vless', 443), network: 'xhttp', path: randPath() }) },
  { key: 'vless-ws', fa: 'VLESS + WS (برای CDN)', en: 'VLESS + WS (for a CDN)', hint: ['پشت کلودفلر با هاست', 'Behind Cloudflare, with a host'], make: async (tag) => ({ ...base(tag, 'vless', 8080), network: 'ws', path: randPath() }) },
  { key: 'vless-grpc-tls', fa: 'VLESS + gRPC + TLS', en: 'VLESS + gRPC + TLS', hint: ['دامنه و گواهی لازم است', 'Needs a domain and a certificate'], make: async (tag) => ({ ...base(tag, 'vless', 2083), network: 'grpc', serviceName: hex(4), security: 'tls', alpn: ['h2'] }) },
  { key: 'trojan-tls', fa: 'Trojan + TLS', en: 'Trojan + TLS', hint: ['دامنه و گواهی لازم است', 'Needs a domain and a certificate'], make: async (tag) => ({ ...base(tag, 'trojan', 8443), security: 'tls', alpn: ['h2', 'http/1.1'] }) },
  { key: 'vmess-ws', fa: 'VMess + WS', en: 'VMess + WS', make: async (tag) => ({ ...base(tag, 'vmess', 2052), network: 'ws', path: randPath() }) },
  { key: 'ss2022', fa: 'Shadowsocks 2022', en: 'Shadowsocks 2022', make: async (tag) => ({ ...base(tag, 'shadowsocks', 8388), ssPassword: ssKey(SS2022[0]) }) },
];

// --- card ----------------------------------------------------------------------

export function InboundCard({
  id, model, onChange, onRemove, onDuplicate, tagTaken,
}: {
  id: string;
  model: InboundModel;
  onChange: (m: InboundModel) => void;
  onRemove: () => void;
  onDuplicate: () => void;
  tagTaken: boolean;
}) {
  const i = useI18n();
  const { t } = i;
  const m = model;
  const set = <K extends keyof InboundModel>(k: K, v: InboundModel[K]) => onChange({ ...m, [k]: v });
  const [busy, setBusy] = useState(false);
  const issues = problems(m, t);
  if (tagTaken) issues.unshift(t('این نام تکراری است', 'This tag is used twice'));
  const isSS = m.protocol === 'shadowsocks';

  const genReality = async () => {
    setBusy(true);
    try {
      const k = await realityKeys();
      onChange({ ...m, realityPrivate: k.privateKey, realityPublic: k.publicKey, realityShortIds: m.realityShortIds.length ? m.realityShortIds : ['', hex(8)] });
    } finally {
      setBusy(false);
    }
  };
  const showPublic = async () => {
    if (!m.realityPrivate) return;
    try {
      const r = await post<{ publicKey: string }>('/tools/reality-public-key', { privateKey: m.realityPrivate });
      set('realityPublic', r.publicKey);
    } catch {
      set('realityPublic', '');
    }
  };

  return (
    <Accordion.Item value={id}>
      <Accordion.Control>
        <Group gap="sm" wrap="nowrap">
          <Badge variant="filled" color="brand" className="ltr">
            {m.protocol}
          </Badge>
          <Text fw={700} className="ltr" truncate>
            {m.tag || t('بدون نام', 'untitled')}
          </Text>
          <Text size="xs" c="dimmed" className="ltr" style={{ whiteSpace: 'nowrap' }}>
            {isSS ? 'tcp,udp' : m.network}
            {!isSS && m.security !== 'none' ? ` + ${m.security}` : ''} : {m.port}
          </Text>
          {issues.length > 0 && (
            <Badge color="red" variant="light" size="sm">
              {t(`${i.num(issues.length)} مشکل`, `${issues.length} issues`)}
            </Badge>
          )}
        </Group>
      </Accordion.Control>
      <Accordion.Panel>
        <Stack gap="md">
          {issues.length > 0 && (
            <Alert color="red" variant="light" p="xs">
              {issues.map((x) => (
                <Text key={x} size="xs">
                  • {x}
                </Text>
              ))}
            </Alert>
          )}
          <SimpleGrid cols={{ base: 1, xs: 2, md: 4 }}>
            <TextInput label={t('نام (tag)', 'Tag')} value={m.tag} onChange={(e) => set('tag', e.currentTarget.value.replace(/\s/g, '-'))} classNames={{ input: 'ltr' }} />
            <Select
              label={t('پروتکل', 'Protocol')}
              value={m.protocol}
              allowDeselect={false}
              onChange={(v) => v && MANAGED.includes(v as Protocol) && onChange({ ...m, protocol: v as Protocol, ...(v === 'shadowsocks' && !m.ssPassword ? { ssPassword: ssKey(m.ssMethod) } : {}) })}
              data={[
                { group: 'Xray', items: [
                  { value: 'vless', label: 'VLESS' },
                  { value: 'vmess', label: 'VMess' },
                  { value: 'trojan', label: 'Trojan' },
                  { value: 'shadowsocks', label: 'Shadowsocks' },
                ] },
                { group: t('مرحله‌ی بعد', 'Coming next'), items: [
                  { value: 'wireguard', label: 'WireGuard', disabled: true },
                  { value: 'amneziawg', label: 'AmneziaWG', disabled: true },
                  { value: 'openvpn', label: 'OpenVPN', disabled: true },
                ] },
              ]}
            />
            <NumberInput label={t('پورت', 'Port')} min={1} max={65535} value={m.port} onChange={(v) => set('port', Number(v) || 0)} />
            <TextInput label={t('آدرس گوش دادن', 'Listen address')} placeholder="0.0.0.0" value={m.listen} onChange={(e) => set('listen', e.currentTarget.value.trim())} classNames={{ input: 'ltr' }} />
          </SimpleGrid>

          {isSS ? (
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <Select label={t('رمزنگاری', 'Cipher')} data={SS_METHODS} value={m.ssMethod} allowDeselect={false} onChange={(v) => v && onChange({ ...m, ssMethod: v, ssPassword: SS2022.includes(v) ? ssKey(v) : '' })} />
              {SS2022.includes(m.ssMethod) && (
                <TextInput
                  label={t('کلید سرور', 'Server key')}
                  classNames={{ input: 'mono' }}
                  value={m.ssPassword}
                  onChange={(e) => set('ssPassword', e.currentTarget.value.trim())}
                  rightSection={
                    <Tooltip label={t('ساخت کلید جدید', 'New key')}>
                      <ActionIcon onClick={() => set('ssPassword', ssKey(m.ssMethod))} aria-label="generate">
                        <IconRefresh size={16} />
                      </ActionIcon>
                    </Tooltip>
                  }
                />
              )}
            </SimpleGrid>
          ) : (
            <>
              <div>
                <Text size="sm" fw={600} mb={6}>
                  {t('انتقال', 'Transport')}
                </Text>
                <SegmentedControl
                  fullWidth
                  value={m.network}
                  onChange={(v) => onChange({ ...m, network: v as Network, ...(v !== 'raw' && !m.path ? { path: randPath() } : {}), ...(v === 'grpc' && !m.serviceName ? { serviceName: hex(4) } : {}) })}
                  data={[
                    { value: 'raw', label: 'RAW (TCP)' },
                    { value: 'xhttp', label: 'XHTTP' },
                    { value: 'ws', label: 'WebSocket' },
                    { value: 'grpc', label: 'gRPC' },
                    { value: 'httpupgrade', label: 'HTTPUpgrade' },
                    { value: 'kcp', label: 'mKCP' },
                  ]}
                />
              </div>
              {m.network === 'raw' && (
                <SimpleGrid cols={{ base: 1, sm: 3 }}>
                  <Select label={t('هدر', 'Header')} data={[{ value: 'none', label: t('ندارد', 'None') }, { value: 'http', label: 'HTTP' }]} value={m.rawHeader} allowDeselect={false} onChange={(v) => set('rawHeader', (v ?? 'none') as 'none' | 'http')} />
                  {m.rawHeader === 'http' && (
                    <>
                      <TextInput label={t('مسیر', 'Path')} value={m.path} onChange={(e) => set('path', e.currentTarget.value)} classNames={{ input: 'ltr' }} />
                      <TextInput label="Host" value={m.host} onChange={(e) => set('host', e.currentTarget.value)} classNames={{ input: 'ltr' }} />
                    </>
                  )}
                </SimpleGrid>
              )}
              {['ws', 'httpupgrade', 'xhttp'].includes(m.network) && (
                <SimpleGrid cols={{ base: 1, sm: m.network === 'xhttp' ? 3 : 2 }}>
                  <TextInput label={t('مسیر', 'Path')} value={m.path} onChange={(e) => set('path', e.currentTarget.value)} classNames={{ input: 'ltr' }} />
                  <TextInput label="Host" description={t('اختیاری؛ برای CDN', 'Optional; for a CDN')} value={m.host} onChange={(e) => set('host', e.currentTarget.value.trim())} classNames={{ input: 'ltr' }} />
                  {m.network === 'xhttp' && (
                    <Select label={t('حالت', 'Mode')} data={['auto', 'packet-up', 'stream-up', 'stream-one']} value={m.xhttpMode} allowDeselect={false} onChange={(v) => set('xhttpMode', v ?? 'auto')} />
                  )}
                </SimpleGrid>
              )}
              {m.network === 'grpc' && (
                <TextInput label={t('نام سرویس', 'Service name')} value={m.serviceName} onChange={(e) => set('serviceName', e.currentTarget.value.trim())} classNames={{ input: 'ltr' }} maw={360} />
              )}

              <div>
                <Text size="sm" fw={600} mb={6}>
                  {t('امنیت', 'Security')}
                </Text>
                <SegmentedControl
                  value={m.security}
                  onChange={async (v) => {
                    if (v === 'reality' && !m.realityPrivate) onChange(await withReality({ ...m }).then((x) => ({ ...x, network: ['raw', 'grpc', 'xhttp'].includes(m.network) ? m.network : 'raw', port: m.port })));
                    else set('security', v as Security);
                  }}
                  data={[
                    { value: 'none', label: t('هیچ', 'None') },
                    { value: 'tls', label: 'TLS' },
                    { value: 'reality', label: 'REALITY' },
                  ]}
                />
              </div>

              {m.security === 'reality' && (
                <Stack gap="sm" p="md" style={{ border: '1px solid var(--asp-border)', borderRadius: 14, background: 'var(--asp-muted-bg)' }}>
                  <SimpleGrid cols={{ base: 1, sm: 2 }}>
                    <TextInput
                      label={t('مقصد (target)', 'Target')}
                      description={t('سایتی که REALITY خودش را شبیه آن نشان می‌دهد، با پورت', 'The site REALITY borrows, with its port')}
                      placeholder="www.speedtest.net:443"
                      value={m.realityTarget}
                      onChange={(e) => set('realityTarget', e.currentTarget.value.trim())}
                      classNames={{ input: 'ltr' }}
                    />
                    <TagsInput
                      label="SNI (serverNames)"
                      description={t('نام‌هایی که کاربر می‌تواند بفرستد', 'Names a client may send')}
                      value={m.realityNames}
                      onChange={(v) => set('realityNames', v)}
                      classNames={{ input: 'ltr' }}
                    />
                  </SimpleGrid>
                  <TextInput
                    label={t('کلید خصوصی', 'Private key')}
                    classNames={{ input: 'mono' }}
                    value={m.realityPrivate}
                    onChange={(e) => onChange({ ...m, realityPrivate: e.currentTarget.value.trim(), realityPublic: '' })}
                    onBlur={showPublic}
                    rightSectionWidth={110}
                    rightSection={
                      <Button size="compact-xs" variant="light" leftSection={<IconKey size={13} />} loading={busy} onClick={genReality}>
                        {t('ساخت', 'Generate')}
                      </Button>
                    }
                  />
                  {m.realityPublic && (
                    <Text size="xs" c="dimmed">
                      {t('کلید عمومی (در لینک کاربرها می‌آید): ', 'Public key (goes in user links): ')}
                      <span className="mono">{m.realityPublic}</span>
                    </Text>
                  )}
                  <Group align="flex-end" gap="xs" wrap="nowrap">
                    <TagsInput
                      label="Short IDs"
                      style={{ flex: 1 }}
                      value={m.realityShortIds.filter((x) => x !== '')}
                      onChange={(v) => set('realityShortIds', [...(m.realityShortIds.includes('') ? [''] : []), ...v.filter((x) => /^[0-9a-f]{0,16}$/i.test(x))])}
                      classNames={{ input: 'mono' }}
                    />
                    <Button variant="light" leftSection={<IconWand size={14} />} onClick={() => set('realityShortIds', [...m.realityShortIds, hex(8)])}>
                      {t('ساخت', 'Generate')}
                    </Button>
                  </Group>
                  <Switch
                    size="sm"
                    label={t('اتصال بدون Short ID هم مجاز باشد', 'Also allow an empty short ID')}
                    checked={m.realityShortIds.includes('')}
                    onChange={(e) => set('realityShortIds', e.currentTarget.checked ? ['', ...m.realityShortIds.filter((x) => x !== '')] : m.realityShortIds.filter((x) => x !== ''))}
                  />
                </Stack>
              )}

              {m.security === 'tls' && (
                <Stack gap="sm" p="md" style={{ border: '1px solid var(--asp-border)', borderRadius: 14, background: 'var(--asp-muted-bg)' }}>
                  <SimpleGrid cols={{ base: 1, sm: 2 }}>
                    <TextInput label={t('دامنه (SNI)', 'Domain (SNI)')} placeholder="vpn.example.com" value={m.serverName} onChange={(e) => set('serverName', e.currentTarget.value.trim())} classNames={{ input: 'ltr' }} />
                    <TagsInput label="ALPN" data={['h2', 'http/1.1', 'h3']} value={m.alpn} onChange={(v) => set('alpn', v)} />
                  </SimpleGrid>
                  <SegmentedControl
                    value={m.certSource}
                    onChange={(v) => set('certSource', v as 'paste' | 'path')}
                    data={[
                      { value: 'paste', label: t('متن گواهی را می‌چسبانم', 'Paste the certificate') },
                      { value: 'path', label: t('فایل روی سرور نود است', 'File on the node server') },
                    ]}
                  />
                  {m.certSource === 'paste' ? (
                    <SimpleGrid cols={{ base: 1, sm: 2 }}>
                      <Textarea className="code-area" label={t('گواهی (fullchain.pem)', 'Certificate (fullchain.pem)')} autosize minRows={4} maxRows={8} placeholder="-----BEGIN CERTIFICATE-----" value={m.certPem} onChange={(e) => set('certPem', e.currentTarget.value)} />
                      <Textarea className="code-area" label={t('کلید خصوصی (privkey.pem)', 'Private key (privkey.pem)')} autosize minRows={4} maxRows={8} placeholder="-----BEGIN PRIVATE KEY-----" value={m.keyPem} onChange={(e) => set('keyPem', e.currentTarget.value)} />
                    </SimpleGrid>
                  ) : (
                    <>
                      <SimpleGrid cols={{ base: 1, sm: 2 }}>
                        <TextInput label={t('مسیر گواهی', 'Certificate path')} placeholder="/etc/letsencrypt/live/vpn.example.com/fullchain.pem" value={m.certFile} onChange={(e) => set('certFile', e.currentTarget.value.trim())} classNames={{ input: 'mono' }} />
                        <TextInput label={t('مسیر کلید', 'Key path')} placeholder="/etc/letsencrypt/live/vpn.example.com/privkey.pem" value={m.keyFile} onChange={(e) => set('keyFile', e.currentTarget.value.trim())} classNames={{ input: 'mono' }} />
                      </SimpleGrid>
                      <Text size="xs" c="dimmed">
                        {t(
                          'مسیر روی هر سرور نود است، نه سرور پنل. فایل باید روی همه‌ی نودهایی که این پروفایل را دارند همین‌جا باشد. اگر مطمئن نیستی، «چسباندن متن» ساده‌تر است: گواهی همراه کانفیگ به همه‌ی نودها می‌رود.',
                          'The path is on each node server, not the panel. The file must be there on every node with this profile. Pasting is simpler: the certificate travels with the config.',
                        )}
                      </Text>
                    </>
                  )}
                </Stack>
              )}
            </>
          )}

          <Group justify="space-between">
            <Switch label={t('تشخیص مقصد (sniffing)', 'Sniffing')} checked={m.sniffing} onChange={(e) => set('sniffing', e.currentTarget.checked)} />
            <Group gap="xs">
              <Button size="xs" variant="default" leftSection={<IconCopy size={14} />} onClick={onDuplicate}>
                {t('کپی', 'Duplicate')}
              </Button>
              <Button size="xs" variant="light" color="red" leftSection={<IconTrash size={14} />} onClick={onRemove}>
                {t('حذف', 'Remove')}
              </Button>
            </Group>
          </Group>
        </Stack>
      </Accordion.Panel>
    </Accordion.Item>
  );
}

export function AddInboundMenu({ onAdd, takenTags }: { onAdd: (m: InboundModel) => void; takenTags: string[] }) {
  const { t, lang } = useI18n();
  const [busy, setBusy] = useState(false);
  const uniqueTag = (base: string) => {
    let tag = base;
    for (let n = 2; takenTags.includes(tag); n++) tag = `${base}-${n}`;
    return tag;
  };
  return (
    <Menu position="bottom-start" width={300}>
      <Menu.Target>
        <Button variant="gradient" leftSection={<IconPlus size={16} />} loading={busy}>
          {t('افزودن اینباند', 'Add an inbound')}
        </Button>
      </Menu.Target>
      <Menu.Dropdown>
        <Menu.Label>{t('یک قالب انتخاب کن', 'Pick a template')}</Menu.Label>
        {TEMPLATES.map((tpl) => (
          <Menu.Item
            key={tpl.key}
            onClick={async () => {
              setBusy(true);
              try {
                onAdd(await tpl.make(uniqueTag(tpl.key)));
              } finally {
                setBusy(false);
              }
            }}
          >
            <Text size="sm" fw={600}>
              {lang === 'fa' ? tpl.fa : tpl.en}
            </Text>
            {tpl.hint && (
              <Text size="xs" c="dimmed">
                {lang === 'fa' ? tpl.hint[0] : tpl.hint[1]}
              </Text>
            )}
          </Menu.Item>
        ))}
      </Menu.Dropdown>
    </Menu>
  );
}

// --- routing switches ----------------------------------------------------------

const PRIVATE_RANGES = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7', 'fe80::/10', '::1/128'];

export interface RuleSwitch {
  tag: string;
  fa: string;
  en: string;
  hint: [string, string];
  needs?: string[];
  rule: Json;
}

/** RULES are routing rules the form can switch on; they carry a ruleTag so they can be found again. */
export const RULES: RuleSwitch[] = [
  { tag: 'asp-private', fa: 'مسدود کردن IPهای داخلی', en: 'Block private addresses', hint: ['جلوی دسترسی کاربرها به شبکه‌ی داخلی سرور را می‌گیرد. فایل لازم ندارد.', 'Keeps users out of the server’s local network. Needs no file.'], rule: { type: 'field', ip: PRIVATE_RANGES, outboundTag: 'block' } },
  { tag: 'asp-bt', fa: 'مسدود کردن تورنت', en: 'Block BitTorrent', hint: ['sniffing اینباندها باید روشن باشد.', 'Needs sniffing on the inbounds.'], rule: { type: 'field', protocol: ['bittorrent'], outboundTag: 'block' } },
  { tag: 'asp-ir', fa: 'مسدود کردن سایت‌ها و IPهای ایران', en: 'Iranian sites and IPs blocked', hint: ['فایل geoip.dat و geosite.dat لازم است (بخش فایل‌ها).', 'Needs geoip.dat and geosite.dat (see Files).'], needs: ['geoip.dat', 'geosite.dat'], rule: { type: 'field', domain: ['geosite:category-ir'], ip: ['geoip:ir'], outboundTag: 'block' } },
  { tag: 'asp-ads', fa: 'مسدود کردن تبلیغات', en: 'Block ads', hint: ['فایل geosite.dat لازم است.', 'Needs geosite.dat.'], needs: ['geosite.dat'], rule: { type: 'field', domain: ['geosite:category-ads-all'], outboundTag: 'block' } },
];

export function hasRule(cfg: Json, tag: string) {
  return (cfg.routing?.rules ?? []).some((r: Json) => r.ruleTag === tag);
}

export function setRule(cfg: Json, sw: RuleSwitch, on: boolean): Json {
  const rules: Json[] = (cfg.routing?.rules ?? []).filter((r: Json) => r.ruleTag !== sw.tag);
  if (on) rules.unshift({ ...sw.rule, ruleTag: sw.tag });
  const outbounds: Json[] = [...(cfg.outbounds ?? [])];
  if (!outbounds.some((o) => o.tag === 'direct')) outbounds.unshift({ protocol: 'freedom', tag: 'direct' });
  if (!outbounds.some((o) => o.tag === 'block')) outbounds.push({ protocol: 'blackhole', tag: 'block' });
  return { ...cfg, outbounds, routing: { ...(cfg.routing ?? {}), rules } };
}
