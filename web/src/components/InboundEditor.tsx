import {
  Alert,
  Tooltip,
  Badge,
  Menu,
  Box,
  Button,
  Card,
  Code,
  Group,
  Modal,
  ScrollArea,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Tabs,
  Text,
  TextInput,
  Textarea,
} from '@mantine/core';
import { useMediaQuery } from '@mantine/hooks';
import { IconArrowsShuffle, IconBraces, IconKey, IconLock, IconPlus, IconRadar, IconRefresh, IconSettings, IconTrash, IconWand } from '@tabler/icons-react';
import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { get, post } from '../lib/api';
import type { Certificate } from '../lib/types';
import { notifyError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { AreaF, MultiF, NumF, SelectF, SwitchF, TagsF, TextF, getPath, removePath, setPath, type Json } from './form/bind';
import { SniFinder } from './SniFinder';

// --- helpers ---------------------------------------------------------------------

export const MANAGED = ['vless', 'vmess', 'trojan', 'shadowsocks', 'wireguard', 'openvpn', 'singbox'];
/** Protocols without Xray transport and TLS settings. */
const NO_STREAM = ['shadowsocks', 'wireguard', 'openvpn', 'singbox'];
/** sing-box inbound types the panel runs on nodes that have sing-box. */
export const SINGBOX_TYPES: { value: string; label: string }[] = [
  { value: 'hysteria2', label: 'Hysteria2' },
  { value: 'tuic', label: 'TUIC v5' },
  { value: 'anytls', label: 'AnyTLS' },
  { value: 'naive', label: 'NaiveProxy' },
];
const SS2022 = ['2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305'];
const SS_METHODS = [...SS2022, 'aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305'];
const TRANSPORTS = ['raw', 'xhttp', 'ws', 'grpc', 'httpupgrade', 'kcp'];
const TRANSPORT_KEYS: Record<string, string> = {
  raw: 'rawSettings',
  tcp: 'tcpSettings',
  ws: 'wsSettings',
  grpc: 'grpcSettings',
  xhttp: 'xhttpSettings',
  httpupgrade: 'httpupgradeSettings',
  kcp: 'kcpSettings',
};
const FINGERPRINTS = ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized'];

export const hex = (n: number) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, '0')).join('');
const b64 = (n: number) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
export const ssKey = (method: string) => b64(method === '2022-blake3-aes-128-gcm' ? 16 : 32);
export const randPath = () => '/' + hex(6);

export function network(raw: Json): string {
  const n = getPath(raw, 'streamSettings.network') ?? 'raw';
  return n === 'tcp' ? 'raw' : n === 'splithttp' ? 'xhttp' : n;
}
export function security(raw: Json): string {
  return getPath(raw, 'streamSettings.security') ?? 'none';
}

/** problems lists what keeps an inbound from working. */
export function problems(raw: Json, t: (fa: string, en: string) => string): string[] {
  const p: string[] = [];
  const proto = raw.protocol;
  if (!raw.tag) p.push(t('نام (tag) لازم است', 'A tag is needed'));
  if (!(raw.port >= 1 && raw.port <= 65535) && typeof raw.port !== 'string') p.push(t('پورت ۱ تا ۶۵۵۳۵', 'Port must be 1–65535'));
  if (!MANAGED.includes(proto)) return p;
  if (proto === 'shadowsocks' && SS2022.includes(getPath(raw, 'settings.method')) && !getPath(raw, 'settings.password'))
    p.push(t('کلید Shadowsocks 2022 لازم است', 'The Shadowsocks 2022 key is needed'));
  const dec = getPath(raw, 'settings.decryption');
  if (proto === 'vless' && dec && dec !== 'none' && !getPath(raw, '_asp.encryption'))
    p.push(t('کلید سمت کاربر VLESS Encryption خالی است', 'The client half of VLESS Encryption is missing'));
  const sec = security(raw);
  if (sec === 'reality') {
    if (!getPath(raw, 'streamSettings.realitySettings.privateKey')) p.push(t('کلید خصوصی REALITY لازم است', 'The REALITY private key is needed'));
    if (!getPath(raw, 'streamSettings.realitySettings.target') && !getPath(raw, 'streamSettings.realitySettings.dest'))
      p.push(t('مقصد REALITY لازم است', 'The REALITY target is needed'));
    if (!(getPath(raw, 'streamSettings.realitySettings.serverNames') ?? []).length) p.push(t('حداقل یک SNI برای REALITY', 'At least one REALITY server name'));
    if (!(getPath(raw, 'streamSettings.realitySettings.shortIds') ?? []).length) p.push(t('حداقل یک Short ID', 'At least one short ID'));
    if (!['raw', 'grpc', 'xhttp'].includes(network(raw))) p.push(t('REALITY فقط با RAW، gRPC یا XHTTP', 'REALITY works with RAW, gRPC or XHTTP only'));
  }
  if (sec === 'tls') {
    const certs: Json[] = getPath(raw, 'streamSettings.tlsSettings.certificates') ?? [];
    if (!certs.length) p.push(t('حداقل یک گواهی لازم است', 'At least one certificate is needed'));
    certs.forEach((c, k) => {
      const ok = c._aspCertId > 0 || (c.certificateFile && c.keyFile) || (c.certificate?.length && c.key?.length);
      if (!ok) p.push(t(`گواهی ${k + 1} ناقص است`, `Certificate ${k + 1} is incomplete`));
    });
  }
  const mult = getPath(raw, '_asp.trafficMultiplier');
  if (mult !== undefined && !(mult >= 0 && mult <= 100)) p.push(t('ضریب مصرف بین ۰ و ۱۰۰', 'The traffic multiplier must be 0–100'));
  if (proto === 'wireguard') {
    const err = rangeProblem(getPath(raw, '_asp.subnet') || '10.112.0.0/12', 8, 16, t);
    if (err) p.push(err);
    if (getPath(raw, '_asp.engine') === 'singbox' && getPath(raw, '_asp.obfs.enabled'))
      p.push(t('استتار AmneziaWG فقط با WireGuard داخلی نود کار می‌کند، نه sing-box', 'AmneziaWG obfuscation works only on the built-in WireGuard, not on sing-box'));
  }
  if (proto === 'singbox') {
    const typ = getPath(raw, 'settings.type');
    if (!SINGBOX_TYPES.some((x) => x.value === typ)) p.push(t('نوع sing-box را انتخاب کن', 'Choose the sing-box type'));
    const tls = getPath(raw, 'settings.tls') ?? {};
    if (typ !== 'naive' && !tls.enabled) p.push(t(`${typ} بدون TLS کار نمی‌کند؛ گواهی انتخاب کن`, `${typ} needs TLS; choose a certificate`));
    if (tls.enabled && !(tls._aspCertId > 0) && !(tls.certificate?.length && tls.key?.length) && !(tls.certificate_path && tls.key_path))
      p.push(t('گواهی TLS انتخاب نشده', 'No TLS certificate chosen'));
  }
  if (proto === 'openvpn' && getPath(raw, 'settings.subnet')) {
    const err = rangeProblem(getPath(raw, 'settings.subnet'), 8, 29, t);
    if (err) p.push(err);
  }
  if (network(raw) === 'grpc' && !getPath(raw, 'streamSettings.grpcSettings.serviceName'))
    p.push(t('نام سرویس gRPC لازم است', 'The gRPC service name is needed'));
  return p;
}

/** rangeProblem checks a private IPv4 range such as 10.112.0.0/12, the same
 * way the panel does on save. */
export function rangeProblem(v: string, minBits: number, maxBits: number, t: (fa: string, en: string) => string): string {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(String(v).trim());
  if (!m) return t(`«${v}» رنج درستی نیست؛ مثل 10.112.0.0/12`, `"${v}" is not a range such as 10.112.0.0/12`);
  const o = m.slice(1, 5).map(Number);
  const bits = Number(m[5]);
  if (o.some((x) => x > 255)) return t(`«${v}» آدرس نامعتبر دارد`, `"${v}" has an invalid address`);
  if (bits < minBits || bits > maxBits) return t(`طول رنج باید بین /${minBits} و /${maxBits} باشد`, `The range must be between /${minBits} and /${maxBits}`);
  const ip = ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  if (((ip & mask) >>> 0) !== ip) {
    const n = (ip & mask) >>> 0;
    const fix = [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.') + '/' + bits;
    return t(`«${v}» بیت میزبان دارد؛ درستش ${fix} است`, `"${v}" has host bits set; use ${fix}`);
  }
  const priv = o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168) || (o[0] === 100 && o[1] >= 64 && o[1] <= 127);
  if (!priv) return t(`«${v}» رنج عمومی است؛ یک رنج خصوصی مثل 10.x بده`, `"${v}" is public; use a private range such as 10.x`);
  return '';
}

/** summary is the one-line description of an inbound. */
export function summary(raw: Json) {
  if (raw.protocol === 'wireguard') return `udp : ${raw.port}`;
  if (raw.protocol === 'openvpn') return `${raw.settings?.proto === 'tcp' ? 'tcp' : 'udp'} : ${raw.port}`;
  if (raw.protocol === 'singbox') return `sing-box ${raw.settings?.type ?? ''} : ${raw.port}`;
  const sec = security(raw);
  return `${raw.protocol === 'shadowsocks' ? 'tcp,udp' : network(raw)}${sec !== 'none' ? ' + ' + sec : ''} : ${raw.port}`;
}

// --- templates --------------------------------------------------------------------

async function realityKeys() {
  return post<{ privateKey: string; publicKey: string }>('/tools/reality-keys');
}

const reality = async (r: Json): Promise<Json> => {
  const k = await realityKeys();
  return setPath(setPath(r, 'streamSettings.security', 'reality'), 'streamSettings.realitySettings', {
    target: 'www.speedtest.net:443',
    serverNames: ['www.speedtest.net'],
    privateKey: k.privateKey,
    shortIds: ['', hex(8)],
  });
};
const sniff = {
  enabled: true,
  destOverride: ['http', 'tls', 'quic'],
  routeOnly: true,
};

export interface Template {
  key: string;
  fa: string;
  en: string;
  hint?: [string, string];
  make: (tag: string) => Promise<Json>;
}

export const TEMPLATES: Template[] = [
  {
    key: 'vless-reality',
    fa: 'VLESS + REALITY + Vision',
    en: 'VLESS + REALITY + Vision',
    hint: ['پیشنهادی؛ بدون دامنه', 'Recommended; no domain'],
    make: async (tag) =>
      reality({
        tag,
        port: 443,
        protocol: 'vless',
        settings: { decryption: 'none' },
        streamSettings: { network: 'raw' },
        sniffing: sniff,
      }),
  },
  {
    key: 'vless-xhttp-reality',
    fa: 'VLESS + XHTTP + REALITY',
    en: 'VLESS + XHTTP + REALITY',
    make: async (tag) =>
      reality({
        tag,
        port: 443,
        protocol: 'vless',
        settings: { decryption: 'none' },
        streamSettings: {
          network: 'xhttp',
          xhttpSettings: { path: randPath(), mode: 'auto' },
        },
        sniffing: sniff,
      }),
  },
  {
    key: 'vless-enc',
    fa: 'VLESS Encryption (پساکوانتومی)',
    en: 'VLESS Encryption (post-quantum)',
    hint: ['بدون TLS؛ کلید با دکمه ساخته می‌شود', 'No TLS; keys generated'],
    make: async (tag) => {
      const k = await post<{
        x25519: { decryption: string; encryption: string };
      }>('/tools/vless-encryption');
      return {
        tag,
        port: 8443,
        protocol: 'vless',
        settings: { decryption: k.x25519.decryption },
        streamSettings: { network: 'raw' },
        sniffing: sniff,
        _asp: { encryption: k.x25519.encryption },
      };
    },
  },
  {
    key: 'vless-ws',
    fa: 'VLESS + WS (برای CDN)',
    en: 'VLESS + WS (for a CDN)',
    hint: ['پشت کلودفلر با هاست', 'Behind Cloudflare, with a host'],
    make: async (tag) => ({
      tag,
      port: 8080,
      protocol: 'vless',
      settings: { decryption: 'none' },
      streamSettings: { network: 'ws', wsSettings: { path: randPath() } },
      sniffing: sniff,
    }),
  },
  {
    key: 'vless-xhttp-cdn',
    fa: 'VLESS + XHTTP (برای CDN)',
    en: 'VLESS + XHTTP (for a CDN)',
    make: async (tag) => ({
      tag,
      port: 2052,
      protocol: 'vless',
      settings: { decryption: 'none' },
      streamSettings: {
        network: 'xhttp',
        xhttpSettings: { path: randPath(), mode: 'packet-up' },
      },
      sniffing: sniff,
    }),
  },
  {
    key: 'vless-grpc-tls',
    fa: 'VLESS + gRPC + TLS',
    en: 'VLESS + gRPC + TLS',
    hint: ['دامنه و گواهی لازم است', 'Needs a domain and a certificate'],
    make: async (tag) => ({
      tag,
      port: 2083,
      protocol: 'vless',
      settings: { decryption: 'none' },
      streamSettings: {
        network: 'grpc',
        grpcSettings: { serviceName: hex(4) },
        security: 'tls',
        tlsSettings: { alpn: ['h2'], certificates: [{}] },
      },
      sniffing: sniff,
    }),
  },
  {
    key: 'trojan-tls',
    fa: 'Trojan + TLS',
    en: 'Trojan + TLS',
    hint: ['دامنه و گواهی لازم است', 'Needs a domain and a certificate'],
    make: async (tag) => ({
      tag,
      port: 8443,
      protocol: 'trojan',
      settings: {},
      streamSettings: {
        network: 'raw',
        security: 'tls',
        tlsSettings: { alpn: ['h2', 'http/1.1'], certificates: [{}] },
      },
      sniffing: sniff,
    }),
  },
  {
    key: 'vmess-ws',
    fa: 'VMess + WS',
    en: 'VMess + WS',
    make: async (tag) => ({
      tag,
      port: 2095,
      protocol: 'vmess',
      settings: {},
      streamSettings: { network: 'ws', wsSettings: { path: randPath() } },
      sniffing: sniff,
    }),
  },
  {
    key: 'wireguard',
    fa: 'WireGuard (تونل)',
    en: 'WireGuard (tunnel)',
    hint: ['هر کاربر کلید و IP خودش را دارد؛ با .conf و QR', 'Each user gets their own key and address; .conf and QR'],
    make: async (tag) => ({ tag, port: 51820, ...(await wireguardInbound()) }),
  },
  {
    key: 'openvpn',
    fa: 'OpenVPN (تونل)',
    en: 'OpenVPN (tunnel)',
    hint: ['اول OpenVPN را روی نود نصب کن', 'Install OpenVPN on the node first'],
    make: async (tag) => ({ tag, port: 1194, ...openvpnInbound() }),
  },
  {
    key: 'wireguard-singbox',
    fa: 'WireGuard روی sing-box',
    en: 'WireGuard on sing-box',
    hint: ['اول sing-box را روی نود نصب کن', 'Install sing-box on the node first'],
    make: async (tag) => {
      const w = await wireguardInbound();
      return { tag, port: 51821, ...w, _asp: { ...w._asp, engine: 'singbox' } };
    },
  },
  {
    key: 'hysteria2-singbox',
    fa: 'Hysteria2 (sing-box)',
    en: 'Hysteria2 (sing-box)',
    hint: ['sing-box روی نود و یک گواهی لازم است', 'Needs sing-box on the node and a certificate'],
    make: async (tag) => ({ tag, port: 8443, ...singboxInbound('hysteria2') }),
  },
  {
    key: 'tuic-singbox',
    fa: 'TUIC v5 (sing-box)',
    en: 'TUIC v5 (sing-box)',
    hint: ['sing-box روی نود و یک گواهی لازم است', 'Needs sing-box on the node and a certificate'],
    make: async (tag) => ({ tag, port: 8444, ...singboxInbound('tuic') }),
  },
  {
    key: 'anytls-singbox',
    fa: 'AnyTLS (sing-box)',
    en: 'AnyTLS (sing-box)',
    hint: ['sing-box روی نود و یک گواهی لازم است', 'Needs sing-box on the node and a certificate'],
    make: async (tag) => ({ tag, port: 8445, ...singboxInbound('anytls') }),
  },
  {
    key: 'naive-singbox',
    fa: 'NaiveProxy (sing-box)',
    en: 'NaiveProxy (sing-box)',
    hint: ['sing-box روی نود و یک گواهی لازم است', 'Needs sing-box on the node and a certificate'],
    make: async (tag) => ({ tag, port: 8446, ...singboxInbound('naive') }),
  },
  {
    key: 'ss2022',
    fa: 'Shadowsocks 2022',
    en: 'Shadowsocks 2022',
    make: async (tag) => ({
      tag,
      port: 8388,
      protocol: 'shadowsocks',
      settings: {
        method: SS2022[0],
        password: ssKey(SS2022[0]),
        network: 'tcp,udp',
      },
      sniffing: sniff,
    }),
  },
];

async function wireguardInbound(): Promise<Json> {
  const k = await post<{ privateKey: string; publicKey: string }>('/tools/wireguard-keys');
  return { protocol: 'wireguard', settings: { secretKey: k.privateKey, mtu: 1420 }, _asp: { subnet: '10.112.0.0/12' } };
}

const HY2_MASQ_SITES = ['https://www.bing.com', 'https://www.microsoft.com', 'https://www.apple.com', 'https://news.ycombinator.com', 'https://www.wikipedia.org'];

/** Hysteria2Section edits everything a Hysteria2 inbound on sing-box has:
 * the disguise (Salamander obfuscation and the masquerade site browsers
 * see), port hopping, bandwidth and Brutal. */
function Hysteria2Section(b: TabProps) {
  const { t } = useI18n();
  const raw = b.value;
  const masq = getPath(raw, 'settings.masquerade');
  const mType: string = !masq ? 'none' : typeof masq === 'string' ? (masq.startsWith('file://') ? 'file' : 'proxy') : (masq.type ?? 'proxy');
  const setMasq = (v: any) => b.onChange(setPath(raw, 'settings.masquerade', v));
  const hop: string = getPath(raw, '_asp.portHop') ?? '';
  const hopBad = hop !== '' && !/^\d{1,5}-\d{1,5}$/.test(hop);
  return (
    <Section title="Hysteria2">
      <Text fw={700} size="sm">
        {t('استتار', 'Disguise')}
      </Text>
      <Switch
        checked={getPath(raw, 'settings.obfs.type') === 'salamander'}
        onChange={(e) => b.onChange(setPath(raw, 'settings.obfs', e.currentTarget.checked ? { type: 'salamander', password: hex(12) } : undefined))}
        label={t('استتار Salamander', 'Salamander obfuscation')}
        description={t(
          'بسته‌ها دیگر شبیه QUIC نیستند؛ در شبکه‌هایی که QUIC را محدود می‌کنند بهتر رد می‌شود. با Masquerade جمع نمی‌شود (سایت جعلی دیده نمی‌شود).',
          'Packets no longer look like QUIC; gets through networks that throttle QUIC. It does not combine with Masquerade (the fake site is no longer visible).',
        )}
      />
      {getPath(raw, 'settings.obfs.type') === 'salamander' && (
        <Group align="flex-end" gap="xs">
          <TextF {...b} path="settings.obfs.password" label={t('رمز استتار', 'Obfuscation password')} mono />
          <Button variant="default" size="xs" mb={4} onClick={() => b.onChange(setPath(raw, 'settings.obfs.password', hex(12)))}>
            {t('رمز تازه', 'New password')}
          </Button>
        </Group>
      )}
      <SegmentedControl
        fullWidth
        value={mType}
        onChange={(v) => {
          if (v === 'none') setMasq(undefined);
          if (v === 'proxy') setMasq({ type: 'proxy', url: HY2_MASQ_SITES[0], rewrite_host: true });
          if (v === 'file') setMasq({ type: 'file', directory: '/var/www/html' });
          if (v === 'string') setMasq({ type: 'string', status_code: 200, headers: { 'content-type': 'text/html' }, content: '<!doctype html><title>Welcome</title><h1>It works</h1>' });
        }}
        data={[
          { value: 'none', label: t('بدون Masquerade', 'No masquerade') },
          { value: 'proxy', label: t('نمایش یک سایت', 'Show a site') },
          { value: 'file', label: t('پوشه‌ی فایل', 'A folder') },
          { value: 'string', label: t('متن ثابت', 'Fixed text') },
        ]}
      />
      <Text size="xs" c="dimmed">
        {t(
          'وقتی کسی (مثلاً سامانه‌ی فیلترینگ) با مرورگر یا HTTP/3 به این پورت سر بزند، به‌جای خطا این را می‌بیند؛ سرور شبیه یک سایت معمولی می‌شود.',
          'When someone (a censor’s prober, say) opens this port with a browser or HTTP/3, they see this instead of an error: the server looks like an ordinary website.',
        )}
      </Text>
      {mType === 'proxy' && typeof masq === 'object' && (
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <Select
            label={t('سایت', 'Site')}
            data={[...new Set([masq.url, ...HY2_MASQ_SITES].filter(Boolean))]}
            value={masq.url ?? null}
            searchable
            onChange={(v) => v && setMasq({ ...masq, url: v })}
            classNames={{ input: 'ltr' }}
          />
          <TextInput label={t('یا آدرس دلخواه', 'Or any address')} classNames={{ input: 'ltr' }} value={masq.url ?? ''} onChange={(e) => setMasq({ ...masq, url: e.currentTarget.value })} />
          <Switch checked={!!masq.rewrite_host} onChange={(e) => setMasq({ ...masq, rewrite_host: e.currentTarget.checked })} label={t('بازنویسی Host', 'Rewrite Host')} />
        </SimpleGrid>
      )}
      {mType === 'proxy' && typeof masq === 'string' && (
        <TextF {...b} path="settings.masquerade" label="Masquerade URL" mono />
      )}
      {mType === 'file' && (
        <TextInput
          label={t('پوشه روی نود', 'Folder on the node')}
          classNames={{ input: 'ltr' }}
          value={typeof masq === 'object' ? masq.directory ?? '' : String(masq).replace('file://', '')}
          onChange={(e) => setMasq({ type: 'file', directory: e.currentTarget.value })}
        />
      )}
      {mType === 'string' && typeof masq === 'object' && (
        <>
          <SimpleGrid cols={{ base: 1, sm: 2 }}>
            <TextInput
              label={t('کد وضعیت', 'Status code')}
              classNames={{ input: 'ltr' }}
              value={String(masq.status_code ?? 200)}
              onChange={(e) => setMasq({ ...masq, status_code: Number(e.currentTarget.value) || 200 })}
            />
            <TextInput
              label="Content-Type"
              classNames={{ input: 'ltr' }}
              value={masq.headers?.['content-type'] ?? ''}
              onChange={(e) => setMasq({ ...masq, headers: { ...(masq.headers ?? {}), 'content-type': e.currentTarget.value } })}
            />
          </SimpleGrid>
          <Textarea label={t('محتوا', 'Content')} autosize minRows={3} classNames={{ input: 'ltr mono' }} value={masq.content ?? ''} onChange={(e) => setMasq({ ...masq, content: e.currentTarget.value })} />
        </>
      )}

      <Text fw={700} size="sm" mt="sm">
        {t('پرش پورت (Port hopping)', 'Port hopping')}
      </Text>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>
        <TextInput
          label={t('بازه‌ی پورت‌ها', 'Port range')}
          placeholder="20000-40000"
          classNames={{ input: 'ltr' }}
          value={hop}
          error={hopBad ? t('مثل 20000-40000', 'Like 20000-40000') : undefined}
          onChange={(e) => b.onChange(setPath(raw, '_asp.portHop', e.currentTarget.value.trim() || undefined))}
          description={t(
            'برنامه‌ی کاربر مدام بین این پورت‌های UDP جابه‌جا می‌شود؛ محدود کردن یک پورت اثر ندارد. نود خودش این بازه را به پورت اینباند می‌فرستد (iptables). در فایروال ارائه‌دهنده هم باز باشد.',
            'The user’s app keeps moving between these UDP ports, so throttling one port does nothing. The node sends the range to the inbound’s port itself (iptables). Open it in the provider’s firewall too.',
          )}
        />
        <NumF {...b} path="_asp.hopInterval" label={t('فاصله‌ی پرش (ثانیه)', 'Hop interval (seconds)')} min={5} placeholder="30" />
      </SimpleGrid>

      <Text fw={700} size="sm" mt="sm">
        {t('سرعت و کنترل ازدحام', 'Speed and congestion control')}
      </Text>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>
        <NumF {...b} path="settings.up_mbps" label={t('سرعت ارسال سرور (Mbps)', 'Server upload (Mbps)')} min={0} help={t('با مقدار، Brutal (سرعت ثابت، مقاوم به اختلال)؛ خالی یعنی BBR', 'Set: Brutal (fixed rate, resists packet loss); empty: BBR')} />
        <NumF {...b} path="settings.down_mbps" label={t('سرعت دریافت سرور (Mbps)', 'Server download (Mbps)')} min={0} />
        <SwitchF {...b} path="settings.ignore_client_bandwidth" label={t('نادیده گرفتن سرعت اعلامی کاربر (همیشه BBR)', 'Ignore client bandwidth (always BBR)')} />
        <SwitchF {...b} path="settings.brutal_debug" label="Brutal debug log" />
      </SimpleGrid>
    </Section>
  );
}

const ANYTLS_PADDING: Record<string, string[]> = {
  default: ['stop=8', '0=30-30', '1=100-400', '2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000', '3=9-9,500-1000', '4=500-1000', '5=500-1000', '6=500-1000', '7=500-1000'],
  light: ['stop=4', '0=30-30', '1=100-300', '2=200-400', '3=200-400'],
  heavy: ['stop=12', '0=30-30', '1=200-600', '2=600-900,c,900-1300,c,900-1300,c,900-1300', '3=9-9,900-1300', '4=900-1300', '5=900-1300', '6=900-1300', '7=900-1300', '8=500-1000', '9=500-1000', '10=500-1000', '11=500-1000'],
};

/** AnyTLSSection edits AnyTLS's padding: how the first packets of each
 * connection are sized to hide the inner TLS handshake. */
function AnyTLSSection(b: TabProps) {
  const { t } = useI18n();
  const raw = b.value;
  const scheme: string[] = getPath(raw, 'settings.padding_scheme') ?? [];
  const preset = Object.entries(ANYTLS_PADDING).find(([, v]) => v.join('\n') === scheme.join('\n'))?.[0] ?? (scheme.length ? 'custom' : 'default');
  return (
    <Section title="AnyTLS">
      <SegmentedControl
        fullWidth
        value={preset}
        onChange={(v) => b.onChange(setPath(raw, 'settings.padding_scheme', v === 'default' ? undefined : v === 'custom' ? scheme : ANYTLS_PADDING[v]))}
        data={[
          { value: 'default', label: t('پیش‌فرض', 'Default') },
          { value: 'light', label: t('سبک (سریع‌تر)', 'Light (faster)') },
          { value: 'heavy', label: t('سنگین (پنهان‌تر)', 'Heavy (stealthier)') },
          { value: 'custom', label: t('دلخواه', 'Custom') },
        ]}
      />
      <Textarea
        label="padding_scheme"
        description={t('هر خط یک قانون؛ خالی = پیش‌فرض sing-box', 'One rule a line; empty = sing-box’s default')}
        autosize
        minRows={3}
        classNames={{ input: 'ltr mono' }}
        value={(preset === 'default' ? ANYTLS_PADDING.default : scheme).join('\n')}
        onChange={(e) => {
          const lines = e.currentTarget.value.split('\n').map((l) => l.trim()).filter(Boolean);
          b.onChange(setPath(raw, 'settings.padding_scheme', lines.length ? lines : undefined));
        }}
      />
    </Section>
  );
}

/** singboxInbound is a new sing-box inbound of a type, with sensible settings. */
export function singboxInbound(type: string): Json {
  const tls = { enabled: true, alpn: type === 'hysteria2' || type === 'tuic' ? ['h3'] : undefined };
  const settings: Json = { type, tls };
  if (type === 'hysteria2') settings.obfs = { type: 'salamander', password: hex(12) };
  if (type === 'tuic') settings.congestion_control = 'bbr';
  if (!tls.alpn) delete tls.alpn;
  return { protocol: 'singbox', settings };
}

function openvpnInbound(): Json {
  return { protocol: 'openvpn', settings: { proto: 'udp', subnet: '10.8.0.0/16', dns: ['1.1.1.1', '8.8.8.8'] } };
}

// --- the editor ---------------------------------------------------------------------

export function InboundEditor({
  initial,
  takenTags,
  onSave,
  onClose,
}: {
  initial: Json;
  takenTags: string[];
  onSave: (raw: Json) => void;
  onClose: () => void;
}) {
  const i = useI18n();
  const { t } = i;
  const mobile = useMediaQuery('(max-width: 48em)');
  const [raw, setRaw] = useState<Json>(initial);
  const [tab, setTab] = useState<string | null>('basics');
  const [text, setText] = useState('');
  const [textErr, setTextErr] = useState('');
  const issues = problems(raw, t);
  if (raw.tag && takenTags.includes(raw.tag)) issues.unshift(t('این نام تکراری است', 'This tag is used twice'));
  const b = { value: raw, onChange: setRaw };
  const proto = raw.protocol;
  const isSS = NO_STREAM.includes(proto);
  const net = network(raw);
  const sec = security(raw);

  const switchTab = (next: string | null) => {
    if (tab === 'json' && next !== 'json') {
      try {
        setRaw(JSON.parse(text));
        setTextErr('');
      } catch (e) {
        setTextErr((e as Error).message);
        return;
      }
    }
    if (next === 'json') setText(JSON.stringify(raw, null, 2));
    setTab(next);
  };

  return (
    <Modal
      opened
      onClose={onClose}
      fullScreen={mobile}
      size={880}
      title={
        <Group gap="sm">
          <Badge variant="filled" color="brand" className="ltr">
            {proto}
          </Badge>
          <Text fw={800} className="ltr">
            {raw.tag || t('اینباند جدید', 'New inbound')}
          </Text>
          <Text size="xs" c="dimmed" className="ltr">
            {summary(raw)}
          </Text>
        </Group>
      }
    >
      <Stack>
        {issues.length > 0 && (
          <Alert color="red" variant="light" p="xs">
            {issues.map((x) => (
              <Text key={x} size="xs">
                • {x}
              </Text>
            ))}
          </Alert>
        )}
        <Tabs value={tab} onChange={switchTab} variant="pills" radius="md">
          <ScrollArea type="never">
            <Tabs.List style={{ flexWrap: 'nowrap' }}>
              <Tabs.Tab value="basics" leftSection={<IconSettings size={15} />}>
                {t('پایه', 'Basics')}
              </Tabs.Tab>
              <Tabs.Tab value="protocol" leftSection={<IconKey size={15} />}>
                {t('پروتکل', 'Protocol')}
              </Tabs.Tab>
              {!isSS && (
                <Tabs.Tab value="stream" leftSection={<IconArrowsShuffle size={15} />}>
                  {t('انتقال', 'Transport')}
                </Tabs.Tab>
              )}
              {!isSS && (
                <Tabs.Tab value="security" leftSection={<IconLock size={15} />}>
                  {t('امنیت', 'Security')}
                </Tabs.Tab>
              )}
              {proto !== 'wireguard' && proto !== 'openvpn' && proto !== 'singbox' && (
                <Tabs.Tab value="sniffing" leftSection={<IconRadar size={15} />}>
                  {t('Sniffing', 'Sniffing')}
                </Tabs.Tab>
              )}
              <Tabs.Tab value="json" leftSection={<IconBraces size={15} />}>
                JSON
              </Tabs.Tab>
            </Tabs.List>
          </ScrollArea>

          <Tabs.Panel value="basics" pt="md">
            <BasicsTab {...b} />
          </Tabs.Panel>
          <Tabs.Panel value="protocol" pt="md">
            <ProtocolTab {...b} />
          </Tabs.Panel>
          {!isSS && (
            <Tabs.Panel value="stream" pt="md">
              <StreamTab {...b} net={net} />
            </Tabs.Panel>
          )}
          {!isSS && (
            <Tabs.Panel value="security" pt="md">
              <SecurityTab {...b} sec={sec} net={net} />
            </Tabs.Panel>
          )}
          <Tabs.Panel value="sniffing" pt="md">
            <Stack>
              <SwitchF
                {...b}
                path="sniffing.enabled"
                label={t('تشخیص مقصد (sniffing)', 'Sniffing')}
                help={t(
                  'دامنه‌ی مقصد را از ترافیک می‌خواند تا قانون‌های دامنه و مسدود کردن تورنت کار کنند',
                  'Reads the destination domain so domain rules and BitTorrent blocking work',
                )}
              />
              <MultiF {...b} path="sniffing.destOverride" label="destOverride" data={['http', 'tls', 'quic', 'fakedns']} />
              <SimpleGrid cols={{ base: 1, sm: 2 }}>
                <SwitchF
                  {...b}
                  path="sniffing.routeOnly"
                  label={t('فقط برای مسیریابی (routeOnly)', 'Route only')}
                  help={t('مقصد واقعی عوض نمی‌شود؛ پیشنهادی', 'The real destination is kept; recommended')}
                />
                <SwitchF {...b} path="sniffing.metadataOnly" label="metadataOnly" />
              </SimpleGrid>
              <TagsF {...b} path="sniffing.domainsExcluded" label={t('دامنه‌های مستثنا', 'Excluded domains')} placeholder="courier.push.apple.com" />
            </Stack>
          </Tabs.Panel>
          <Tabs.Panel value="json" pt="md">
            <Textarea
              className="code-area"
              autosize
              minRows={16}
              maxRows={28}
              spellCheck={false}
              value={text}
              onChange={(e) => setText(e.currentTarget.value)}
              error={textErr || undefined}
            />
            <Text size="xs" c="dimmed" mt="xs">
              {t('کلید _asp تنظیمات لینک کاربر است و به Xray نمی‌رود.', 'The _asp key holds client settings for links; it does not reach Xray.')}
            </Text>
          </Tabs.Panel>
        </Tabs>

        <Group
          justify="flex-end"
          pt="xs"
          style={{
            position: mobile ? 'sticky' : undefined,
            bottom: 0,
            background: 'var(--asp-surface-strong)',
          }}
        >
          <Button variant="default" onClick={onClose}>
            {t('انصراف', 'Cancel')}
          </Button>
          <Button
            variant="gradient"
            onClick={() => {
              if (tab === 'json') {
                try {
                  onSave(JSON.parse(text));
                } catch (e) {
                  setTextErr((e as Error).message);
                }
              } else onSave(raw);
            }}
          >
            {t('تأیید', 'Done')}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

type TabProps = { value: Json; onChange: (v: Json) => void };

function Section({ title, children, extra }: { title: string; children: React.ReactNode; extra?: React.ReactNode }) {
  return (
    <Card p="md" style={{ background: 'var(--asp-muted-bg)' }}>
      <Group justify="space-between" mb="sm">
        <Text fw={700} size="sm">
          {title}
        </Text>
        {extra}
      </Group>
      <Stack gap="sm">{children}</Stack>
    </Card>
  );
}

function BasicsTab(b: TabProps) {
  const { t } = useI18n();
  const raw = b.value;
  const changeProtocol = async (p: string) => {
    if (p.startsWith('singbox:')) {
      b.onChange({ tag: raw.tag, listen: raw.listen, port: raw.port, _asp: raw._asp?.trafficMultiplier !== undefined ? { trafficMultiplier: raw._asp.trafficMultiplier } : undefined, ...singboxInbound(p.slice(8)) });
      return;
    }
    if (p === 'wireguard' || p === 'openvpn') {
      const base = { tag: raw.tag, listen: raw.listen, port: raw.port };
      b.onChange(p === 'wireguard' ? { ...base, ...(await wireguardInbound()) } : { ...base, ...openvpnInbound() });
      return;
    }
    let next: Json = {
      ...raw,
      protocol: p,
      settings:
        p === 'vless'
          ? { decryption: 'none' }
          : p === 'shadowsocks'
            ? {
                method: SS2022[0],
                password: ssKey(SS2022[0]),
                network: 'tcp,udp',
              }
            : {},
    };
    if (p === 'shadowsocks') next = removePath(next, 'streamSettings');
    b.onChange(next);
  };
  return (
    <Stack>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>
        <TextF
          {...b}
          path="tag"
          label={t('نام (tag)', 'Tag')}
          help={t('شناسه‌ی یکتا؛ در لینک کاربرها و مسیریابی استفاده می‌شود', 'A unique id, used in user links and routing')}
        />
        <Select
          label={t('پروتکل', 'Protocol')}
          value={raw.protocol === 'singbox' ? `singbox:${raw.settings?.type ?? 'hysteria2'}` : raw.protocol}
          allowDeselect={false}
          onChange={(v) => v && (MANAGED.includes(v) || v.startsWith('singbox:')) && changeProtocol(v)}
          data={[
            {
              group: 'Xray',
              items: [
                { value: 'vless', label: 'VLESS' },
                { value: 'vmess', label: 'VMess' },
                { value: 'trojan', label: 'Trojan' },
                { value: 'shadowsocks', label: 'Shadowsocks' },
              ],
            },
            {
              group: t('تونل', 'Tunnel'),
              items: [
                { value: 'wireguard', label: 'WireGuard' },
                { value: 'openvpn', label: t('OpenVPN (نصب روی نود)', 'OpenVPN (installed on the node)') },
              ],
            },
            {
              group: t('sing-box (نصب روی نود)', 'sing-box (installed on the node)'),
              items: SINGBOX_TYPES.map((x) => ({ value: `singbox:${x.value}`, label: x.label })),
            },
          ]}
        />
        <NumF {...b} path="port" label={t('پورت', 'Port')} min={1} max={65535} />
        <TextF
          {...b}
          path="listen"
          label={t('آدرس گوش دادن', 'Listen address')}
          placeholder="0.0.0.0"
          help={t('خالی یعنی همه‌ی آدرس‌ها', 'Empty means every address')}
        />
        <NumF
          {...b}
          path="_asp.trafficMultiplier"
          label={t('ضریب مصرف اینباند', 'Inbound traffic multiplier')}
          placeholder="1"
          min={0}
          max={100}
          help={t(
            'مصرف کاربر روی این اینباند ضربدر این عدد حساب می‌شود (روی ضریب نود). ۰ یعنی رایگان.',
            "Usage on this inbound is multiplied by this (on top of the node's multiplier). 0 makes it free.",
          )}
        />
      </SimpleGrid>
    </Stack>
  );
}

function ProtocolTab(b: TabProps) {
  const i = useI18n();
  const { t } = i;
  const raw = b.value;
  const p = raw.protocol;
  const [busy, setBusy] = useState('');
  const genEnc = async (kind: 'x25519' | 'mlkem768') => {
    setBusy(kind);
    try {
      const k = await post<Record<string, { decryption: string; encryption: string }>>('/tools/vless-encryption');
      b.onChange(setPath(setPath(raw, 'settings.decryption', k[kind].decryption), '_asp.encryption', k[kind].encryption));
    } catch (e) {
      notifyError(e, i);
    } finally {
      setBusy('');
    }
  };
  const fallbacks: Json[] = getPath(raw, 'settings.fallbacks') ?? [];
  const setFallbacks = (f: Json[]) => b.onChange(setPath(raw, 'settings.fallbacks', f));

  if (p === 'wireguard') return <WireGuardSettings {...b} />;
  if (p === 'openvpn') return <OpenVPNSettings {...b} />;
  if (p === 'singbox') return <SingBoxSettings {...b} />;
  if (p === 'shadowsocks') {
    const method = getPath(raw, 'settings.method') ?? SS2022[0];
    return (
      <Stack>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <Select
            label={t('رمزنگاری', 'Cipher')}
            data={SS_METHODS}
            value={method}
            allowDeselect={false}
            onChange={(v) => v && b.onChange(setPath(setPath(raw, 'settings.method', v), 'settings.password', SS2022.includes(v) ? ssKey(v) : undefined))}
          />
          <SelectF {...b} path="settings.network" label={t('شبکه', 'Network')} data={['tcp,udp', 'tcp', 'udp']} />
        </SimpleGrid>
        {SS2022.includes(method) && (
          <TextF
            {...b}
            path="settings.password"
            label={t('کلید سرور', 'Server key')}
            mono
            rightSectionWidth={40}
            rightSection={
              <Button
                size="compact-xs"
                variant="subtle"
                px={4}
                onClick={() => b.onChange(setPath(raw, 'settings.password', ssKey(method)))}
                aria-label="generate"
              >
                <IconRefresh size={15} />
              </Button>
            }
          />
        )}
        <Text size="xs" c="dimmed">
          {t(
            'در Shadowsocks 2022 هر کاربر کلید خودش را دارد و لینکش «کلید سرور:کلید کاربر» است.',
            'With Shadowsocks 2022 every user has a key; links carry “server key:user key”.',
          )}
        </Text>
      </Stack>
    );
  }

  return (
    <Stack>
      {p === 'vless' && (
        <Section
          title={t('VLESS Encryption', 'VLESS Encryption')}
          extra={
            <Group gap={6}>
              <Button size="compact-xs" variant="light" leftSection={<IconWand size={13} />} loading={busy === 'x25519'} onClick={() => genEnc('x25519')}>
                X25519
              </Button>
              <Button size="compact-xs" variant="light" leftSection={<IconWand size={13} />} loading={busy === 'mlkem768'} onClick={() => genEnc('mlkem768')}>
                ML-KEM-768
              </Button>
              <Button
                size="compact-xs"
                variant="subtle"
                color="red"
                onClick={() => b.onChange(removePath(setPath(raw, 'settings.decryption', 'none'), '_asp.encryption'))}
              >
                {t('خاموش', 'Off')}
              </Button>
            </Group>
          }
        >
          <TextF {...b} path="settings.decryption" label="decryption" mono help={t('سمت سرور؛ none یعنی خاموش', 'Server side; none means off')} />
          <TextF
            {...b}
            path="_asp.encryption"
            label="encryption"
            mono
            help={t('سمت کاربر؛ در لینک کاربرها قرار می‌گیرد', 'Client side; goes into user links')}
          />
          <Text size="xs" c="dimmed">
            {t(
              'رمزنگاری پساکوانتومی خود VLESS؛ بدون TLS هم امن است. کلیدها با ابزار خود Xray ساخته می‌شوند. کلاینت باید Xray جدید داشته باشد.',
              'VLESS’s own post-quantum encryption; safe even without TLS. Keys come from Xray’s own generator. Clients need a recent Xray.',
            )}
          </Text>
        </Section>
      )}
      {p === 'vless' && (
        <SelectF
          {...b}
          path="settings.flow"
          label="Flow"
          clearable
          placeholder={t('خودکار (Vision برای RAW + TLS/REALITY)', 'Automatic (Vision for RAW + TLS/REALITY)')}
          data={[
            { value: 'none', label: t('خاموش', 'Off') },
            { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' },
          ]}
        />
      )}
      {(p === 'vless' || p === 'trojan') && (
        <Section
          title={t('Fallback ها', 'Fallbacks')}
          extra={
            <Button size="compact-xs" variant="light" leftSection={<IconPlus size={13} />} onClick={() => setFallbacks([...fallbacks, { dest: 80 }])}>
              {t('افزودن', 'Add')}
            </Button>
          }
        >
          <Text size="xs" c="dimmed">
            {t(
              'اتصال‌هایی که کاربر نیستند به این مقصدها فرستاده می‌شوند (مثلاً یک وب‌سایت). فقط با RAW و TLS یا REALITY.',
              'Connections that are not users go to these destinations (such as a website). RAW with TLS or REALITY only.',
            )}
          </Text>
          {fallbacks.map((f, k) => {
            const fb = {
              value: f,
              onChange: (v: Json) => setFallbacks(fallbacks.map((x, n) => (n === k ? v : x))),
            };
            return (
              <Group key={k} align="flex-end" gap="xs" wrap="wrap">
                <TextF {...fb} path="name" label="SNI (name)" />
                <TextF {...fb} path="alpn" label="ALPN" />
                <TextF {...fb} path="path" label={t('مسیر', 'Path')} />
                <TextF {...fb} path="dest" label={t('مقصد', 'Dest')} placeholder="80" />
                <NumF {...fb} path="xver" label="xver" min={0} max={2} />
                <Button variant="subtle" color="red" px={6} onClick={() => setFallbacks(fallbacks.filter((_, n) => n !== k))} aria-label="remove">
                  <IconTrash size={16} />
                </Button>
              </Group>
            );
          })}
        </Section>
      )}
      {p === 'vmess' && (
        <Text size="sm" c="dimmed">
          {t('VMess تنظیم دیگری ندارد؛ رمزنگاری AEAD خودکار است.', 'VMess needs nothing else; AEAD is automatic.')}
        </Text>
      )}
    </Stack>
  );
}

function StreamTab({ net, ...b }: TabProps & { net: string }) {
  const { t } = useI18n();
  const raw = b.value;
  const changeNet = (n: string) => {
    let next = raw;
    for (const k of Object.values(TRANSPORT_KEYS)) next = removePath(next, `streamSettings.${k}`);
    next = setPath(next, 'streamSettings.network', n);
    if (n === 'ws' || n === 'httpupgrade') next = setPath(next, `streamSettings.${TRANSPORT_KEYS[n]}.path`, randPath());
    if (n === 'xhttp') next = setPath(setPath(next, 'streamSettings.xhttpSettings.path', randPath()), 'streamSettings.xhttpSettings.mode', 'auto');
    if (n === 'grpc') next = setPath(next, 'streamSettings.grpcSettings.serviceName', hex(4));
    if (security(next) === 'reality' && !['raw', 'grpc', 'xhttp'].includes(n)) next = setPath(next, 'streamSettings.security', 'none');
    b.onChange(next);
  };
  const k = TRANSPORT_KEYS[net] ?? 'rawSettings';
  return (
    <Stack>
      <ScrollArea type="never">
        <SegmentedControl
          value={net}
          onChange={changeNet}
          data={TRANSPORTS.map((x) => ({
            value: x,
            label: {
              raw: 'RAW (TCP)',
              xhttp: 'XHTTP',
              ws: 'WebSocket',
              grpc: 'gRPC',
              httpupgrade: 'HTTPUpgrade',
              kcp: 'mKCP',
            }[x]!,
          }))}
        />
      </ScrollArea>
      {net === 'raw' && (
        <Section title={t('هدر HTTP (مبهم‌سازی)', 'HTTP header (obfuscation)')}>
          <Select
            label={t('نوع هدر', 'Header type')}
            data={[
              { value: 'none', label: t('ندارد', 'None') },
              { value: 'http', label: 'HTTP' },
            ]}
            value={getPath(raw, 'streamSettings.rawSettings.header.type') ?? 'none'}
            allowDeselect={false}
            onChange={(v) =>
              b.onChange(
                v === 'http'
                  ? setPath(raw, 'streamSettings.rawSettings.header', {
                      type: 'http',
                      request: {
                        path: ['/'],
                        headers: { Host: ['www.example.com'] },
                      },
                    })
                  : removePath(raw, 'streamSettings.rawSettings'),
              )
            }
          />
          {getPath(raw, 'streamSettings.rawSettings.header.type') === 'http' && (
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <TagsF {...b} path="streamSettings.rawSettings.header.request.path" label={t('مسیرها', 'Paths')} />
              <TagsF {...b} path="streamSettings.rawSettings.header.request.headers.Host" label="Host" />
            </SimpleGrid>
          )}
        </Section>
      )}
      {['ws', 'httpupgrade', 'xhttp'].includes(net) && (
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextF {...b} path={`streamSettings.${k}.path`} label={t('مسیر', 'Path')} />
          <TextF {...b} path={`streamSettings.${k}.host`} label="Host" help={t('اختیاری؛ برای CDN', 'Optional; for a CDN')} />
          {net === 'xhttp' && (
            <SelectF {...b} path="streamSettings.xhttpSettings.mode" label={t('حالت', 'Mode')} data={['auto', 'packet-up', 'stream-up', 'stream-one']} />
          )}
          {net === 'ws' && <NumF {...b} path="streamSettings.wsSettings.heartbeatPeriod" label="heartbeatPeriod" suffix=" s" min={0} />}
        </SimpleGrid>
      )}
      {net === 'xhttp' && (
        <Section title={t('XHTTP پیشرفته', 'XHTTP advanced')}>
          <SimpleGrid cols={{ base: 1, sm: 2 }}>
            <TextF {...b} path="streamSettings.xhttpSettings.extra.xPaddingBytes" label="xPaddingBytes" placeholder="100-1000" />
            <NumF {...b} path="streamSettings.xhttpSettings.extra.scMaxBufferedPosts" label="scMaxBufferedPosts" min={1} />
            <TextF {...b} path="streamSettings.xhttpSettings.extra.scMaxEachPostBytes" label="scMaxEachPostBytes" placeholder="1000000" />
            <TextF {...b} path="streamSettings.xhttpSettings.extra.scStreamUpServerSecs" label="scStreamUpServerSecs" placeholder="20-80" />
          </SimpleGrid>
          <SwitchF {...b} path="streamSettings.xhttpSettings.extra.noSSEHeader" label="noSSEHeader" />
        </Section>
      )}
      {net === 'grpc' && (
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextF {...b} path="streamSettings.grpcSettings.serviceName" label={t('نام سرویس', 'Service name')} />
          <TextF {...b} path="streamSettings.grpcSettings.authority" label="authority" />
          <SwitchF {...b} path="streamSettings.grpcSettings.multiMode" label="multiMode" />
        </SimpleGrid>
      )}
      {net === 'kcp' && (
        <SimpleGrid cols={{ base: 1, sm: 3 }}>
          <NumF {...b} path="streamSettings.kcpSettings.mtu" label="MTU" placeholder="1350" />
          <NumF {...b} path="streamSettings.kcpSettings.tti" label="TTI" placeholder="50" />
          <NumF {...b} path="streamSettings.kcpSettings.uplinkCapacity" label="uplink (MB/s)" placeholder="5" />
          <NumF {...b} path="streamSettings.kcpSettings.downlinkCapacity" label="downlink (MB/s)" placeholder="20" />
          <SwitchF {...b} path="streamSettings.kcpSettings.congestion" label="congestion" />
        </SimpleGrid>
      )}

      <Section title={t('سوکت (sockopt)', 'Socket (sockopt)')}>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <SwitchF
            {...b}
            path="streamSettings.sockopt.acceptProxyProtocol"
            label="Proxy Protocol"
            help={t('وقتی پشت HAProxy یا Nginx با PROXY protocol است', 'When behind HAProxy or Nginx using the PROXY protocol')}
          />
          <SwitchF {...b} path="streamSettings.sockopt.tcpFastOpen" label="TCP Fast Open" />
          <SwitchF {...b} path="streamSettings.sockopt.tcpMptcp" label="Multipath TCP" />
          <SwitchF {...b} path="streamSettings.sockopt.V6Only" label="IPv6 only" />
          <SelectF
            {...b}
            path="streamSettings.sockopt.tcpcongestion"
            label={t('کنترل ازدحام', 'Congestion control')}
            data={['bbr', 'cubic', 'reno']}
            clearable
          />
          <NumF {...b} path="streamSettings.sockopt.tcpKeepAliveIdle" label="keepAliveIdle" suffix=" s" min={0} />
          <NumF {...b} path="streamSettings.sockopt.mark" label="SO_MARK" min={0} />
          <TextF {...b} path="streamSettings.sockopt.interface" label={t('کارت شبکه', 'Interface')} placeholder="eth0" />
        </SimpleGrid>
      </Section>
      <FinalMaskSection {...b} />
    </Stack>
  );
}

interface MaskType {
  type: string;
  layer: 'tcp' | 'udp' | 'both';
  fa: string;
  en: string;
  fields?: { key: string; label: string; placeholder?: string; gen?: boolean }[];
  json?: boolean;
}

/** The masks Xray's finalmask offers, with the settings each takes. */
const MASKS: MaskType[] = [
  {
    type: 'salamander',
    layer: 'udp',
    fa: 'Salamander (مبهم‌سازی Hysteria/QUIC)',
    en: 'Salamander (Hysteria/QUIC obfuscation)',
    fields: [{ key: 'password', label: 'password', gen: true }],
  },
  {
    type: 'mkcp-aes128gcm',
    layer: 'udp',
    fa: 'mKCP رمزنگاری AES-128-GCM',
    en: 'mKCP AES-128-GCM',
    fields: [{ key: 'password', label: 'password', gen: true }],
  },
  { type: 'mkcp-original', layer: 'udp', fa: 'mKCP اصلی', en: 'mKCP original' },
  { type: 'header-wireguard', layer: 'udp', fa: 'شبیه WireGuard', en: 'Looks like WireGuard' },
  { type: 'header-dtls', layer: 'udp', fa: 'شبیه DTLS', en: 'Looks like DTLS' },
  { type: 'header-srtp', layer: 'udp', fa: 'شبیه SRTP (تماس تصویری)', en: 'Looks like SRTP (video call)' },
  { type: 'header-utp', layer: 'udp', fa: 'شبیه uTP (تورنت)', en: 'Looks like uTP (BitTorrent)' },
  { type: 'header-wechat', layer: 'udp', fa: 'شبیه تماس WeChat', en: 'Looks like a WeChat call' },
  { type: 'header-dns', layer: 'udp', fa: 'شبیه DNS', en: 'Looks like DNS', fields: [{ key: 'domain', label: 'domain', placeholder: 'example.com' }] },
  {
    type: 'xdns',
    layer: 'udp',
    fa: 'تونل در DNS (xdns)',
    en: 'Tunnel in DNS (xdns)',
    fields: [{ key: 'domain', label: 'domain', placeholder: 't.example.com' }],
  },
  {
    type: 'xicmp',
    layer: 'udp',
    fa: 'تونل در ICMP (xicmp)',
    en: 'Tunnel in ICMP (xicmp)',
    fields: [{ key: 'listenIp', label: 'listenIp', placeholder: '0.0.0.0' }],
  },
  { type: 'noise', layer: 'udp', fa: 'نویز (بسته‌های اضافه)', en: 'Noise (extra packets)', json: true },
  { type: 'header-custom', layer: 'both', fa: 'هدر دلخواه', en: 'Custom header', json: true },
  {
    type: 'sudoku',
    layer: 'both',
    fa: 'Sudoku',
    en: 'Sudoku',
    fields: [
      { key: 'password', label: 'password', gen: true },
      { key: 'ascii', label: 'ascii', placeholder: 'prefer_entropy' },
    ],
  },
  { type: 'fragment', layer: 'tcp', fa: 'تکه‌تکه کردن (fragment)', en: 'Fragment', json: true },
];

/**
 * FinalMaskSection edits streamSettings.finalmask: masks over the raw TCP or
 * UDP the transport sends. Clients must use the same masks; links carry them
 * (fm=), so apps that understand it match by themselves.
 */
function FinalMaskSection(b: TabProps) {
  const { t, lang } = useI18n();
  const raw = b.value;
  const fm: Json = getPath(raw, 'streamSettings.finalmask') ?? {};
  const set = (layer: 'tcp' | 'udp', list: Json[]) => {
    const next = { ...fm, [layer]: list.length ? list : undefined };
    if (!next.tcp) delete next.tcp;
    if (!next.udp) delete next.udp;
    b.onChange(Object.keys(next).length ? setPath(raw, 'streamSettings.finalmask', next) : removePath(raw, 'streamSettings.finalmask'));
  };
  const rows: { layer: 'tcp' | 'udp'; k: number; m: Json }[] = [
    ...((fm.tcp ?? []) as Json[]).map((m, k) => ({ layer: 'tcp' as const, k, m })),
    ...((fm.udp ?? []) as Json[]).map((m, k) => ({ layer: 'udp' as const, k, m })),
  ];
  const add = (mt: MaskType, layer: 'tcp' | 'udp') => {
    const settings: Json = {};
    for (const f of mt.fields ?? []) if (f.gen) settings[f.key] = hex(16);
    if (mt.type === 'fragment') Object.assign(settings, { packets: 'tlshello', length: '100-200', delay: '10-20' });
    if (mt.type === 'noise') Object.assign(settings, { noise: [{ rand: '10-20', delay: '10-16' }] });
    const list = [...((fm[layer] ?? []) as Json[]), Object.keys(settings).length ? { type: mt.type, settings } : { type: mt.type }];
    set(layer, list);
  };
  return (
    <Section
      title="Finalmask"
      extra={
        <Menu position="bottom-end" width={300}>
          <Menu.Target>
            <Button size="compact-xs" variant="light" leftSection={<IconPlus size={13} />}>
              {t('افزودن ماسک', 'Add a mask')}
            </Button>
          </Menu.Target>
          <Menu.Dropdown>
            <Menu.Label>UDP</Menu.Label>
            {MASKS.filter((m) => m.layer !== 'tcp').map((m) => (
              <Menu.Item key={'u' + m.type} onClick={() => add(m, 'udp')}>
                {lang === 'fa' ? m.fa : m.en}
              </Menu.Item>
            ))}
            <Menu.Label>TCP</Menu.Label>
            {MASKS.filter((m) => m.layer !== 'udp').map((m) => (
              <Menu.Item key={'t' + m.type} onClick={() => add(m, 'tcp')}>
                {lang === 'fa' ? m.fa : m.en}
              </Menu.Item>
            ))}
          </Menu.Dropdown>
        </Menu>
      }
    >
      <Text size="xs" c="dimmed" mt={-6}>
        {t('ترافیک را شبیه پروتکل دیگری می‌کند؛ کلاینت هم باید همین را داشته باشد.', 'Makes traffic look like another protocol; clients need the same mask.')}
      </Text>
      {rows.length === 0 && (
        <Text size="sm" c="dimmed">
          {t('بدون ماسک', 'No masks')}
        </Text>
      )}
      {rows.map(({ layer, k, m }) => {
        const mt = MASKS.find((x) => x.type === m.type);
        const list = (fm[layer] ?? []) as Json[];
        const upd = (v: Json) =>
          set(
            layer,
            list.map((x, n) => (n === k ? v : x)),
          );
        return (
          <Box key={layer + k} p="sm" style={{ border: '1px solid var(--asp-border)', borderRadius: 12 }}>
            <Group justify="space-between" mb={mt?.fields || mt?.json ? 'xs' : 0}>
              <Group gap="xs">
                <Badge variant="light" color={layer === 'udp' ? 'grape' : 'blue'}>
                  {layer.toUpperCase()}
                </Badge>
                <Text size="sm" fw={700}>
                  {mt ? (lang === 'fa' ? mt.fa : mt.en) : m.type}
                </Text>
              </Group>
              <Button
                size="compact-xs"
                variant="subtle"
                color="red"
                onClick={() =>
                  set(
                    layer,
                    list.filter((_, n) => n !== k),
                  )
                }
                aria-label="remove"
              >
                <IconTrash size={14} />
              </Button>
            </Group>
            {mt?.fields && (
              <SimpleGrid cols={{ base: 1, sm: 2 }}>
                {mt.fields.map((f) => (
                  <TextF key={f.key} value={m} onChange={upd} path={`settings.${f.key}`} label={f.label} placeholder={f.placeholder} mono />
                ))}
              </SimpleGrid>
            )}
            {mt?.json && <JsonField value={m.settings ?? {}} onChange={(v) => upd({ ...m, settings: v })} />}
          </Box>
        );
      })}
    </Section>
  );
}

function JsonField({ value, onChange }: { value: Json; onChange: (v: Json) => void }) {
  const { t } = useI18n();
  const [text, setText] = useState(() => JSON.stringify(value, null, 2));
  const [err, setErr] = useState('');
  return (
    <Textarea
      className="code-area"
      label="settings (JSON)"
      autosize
      minRows={3}
      maxRows={12}
      value={text}
      error={err || undefined}
      onChange={(e) => {
        setText(e.currentTarget.value);
        try {
          onChange(JSON.parse(e.currentTarget.value));
          setErr('');
        } catch {
          setErr(t('JSON نامعتبر', 'Invalid JSON'));
        }
      }}
    />
  );
}

function SecurityTab({ sec, net, ...b }: TabProps & { sec: string; net: string }) {
  const i = useI18n();
  const { t } = i;
  const raw = b.value;
  const [busy, setBusy] = useState('');
  const [pub, setPub] = useState('');
  const [sniOpen, setSniOpen] = useState(false);
  const priv = getPath(raw, 'streamSettings.realitySettings.privateKey');
  useEffect(() => {
    if (sec !== 'reality' || !priv) return setPub('');
    post<{ publicKey: string }>('/tools/reality-public-key', {
      privateKey: priv,
    })
      .then((r) => setPub(r.publicKey))
      .catch(() => setPub(''));
  }, [priv, sec]);

  const run = async (name: string, fn: () => Promise<void>) => {
    setBusy(name);
    try {
      await fn();
    } catch (e) {
      notifyError(e, i);
    } finally {
      setBusy('');
    }
  };
  const setSec = async (s: string) => {
    let next = removePath(removePath(raw, 'streamSettings.tlsSettings'), 'streamSettings.realitySettings');
    next = setPath(next, 'streamSettings.security', s);
    if (s === 'tls')
      next = setPath(next, 'streamSettings.tlsSettings', {
        alpn: ['h2', 'http/1.1'],
        certificates: [{}],
      });
    if (s === 'reality') {
      if (!['raw', 'grpc', 'xhttp'].includes(net)) next = setPath(next, 'streamSettings.network', 'raw');
      const k = await realityKeys();
      next = setPath(next, 'streamSettings.realitySettings', {
        target: 'www.speedtest.net:443',
        serverNames: ['www.speedtest.net'],
        privateKey: k.privateKey,
        shortIds: ['', hex(8)],
      });
    }
    b.onChange(next);
  };
  const certs: Json[] = getPath(raw, 'streamSettings.tlsSettings.certificates') ?? [];
  const setCerts = (c: Json[]) => b.onChange(setPath(raw, 'streamSettings.tlsSettings.certificates', c));

  return (
    <Stack>
      <SegmentedControl
        value={sec}
        onChange={(v) => run('sec', () => setSec(v))}
        data={[
          { value: 'none', label: t('هیچ', 'None') },
          { value: 'tls', label: 'TLS' },
          {
            value: 'reality',
            label: 'REALITY',
            disabled: !['raw', 'grpc', 'xhttp'].includes(net) && sec !== 'reality',
          },
        ]}
      />

      {sec === 'tls' && (
        <>
          <Section title={t('TLS', 'TLS')}>
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <TextF {...b} path="streamSettings.tlsSettings.serverName" label="SNI" placeholder="vpn.example.com" />
              <TagsF {...b} path="streamSettings.tlsSettings.alpn" label="ALPN" data={['h3', 'h2', 'http/1.1']} />
              <SelectF
                {...b}
                path="streamSettings.tlsSettings.minVersion"
                label={t('حداقل نسخه', 'Min version')}
                data={['1.0', '1.1', '1.2', '1.3']}
                clearable
              />
              <SelectF
                {...b}
                path="streamSettings.tlsSettings.maxVersion"
                label={t('حداکثر نسخه', 'Max version')}
                data={['1.0', '1.1', '1.2', '1.3']}
                clearable
              />
              <TextF
                {...b}
                path="streamSettings.tlsSettings.cipherSuites"
                label="Cipher suites"
                placeholder={t('خودکار', 'Auto')}
                help={t('با : جدا کنید', 'Separate with :')}
              />
              <TagsF
                {...b}
                path="streamSettings.tlsSettings.curvePreferences"
                label="Curve preferences"
                data={['X25519MLKEM768', 'X25519', 'CurveP256', 'CurveP384']}
              />
            </SimpleGrid>
            <SimpleGrid cols={{ base: 1, sm: 3 }}>
              <SwitchF {...b} path="streamSettings.tlsSettings.rejectUnknownSni" label="Reject unknown SNI" />
              <SwitchF {...b} path="streamSettings.tlsSettings.disableSystemRoot" label="Disable system root" />
              <SwitchF {...b} path="streamSettings.tlsSettings.enableSessionResumption" label="Session resumption" />
            </SimpleGrid>
          </Section>

          <Section
            title={t('گواهی‌ها', 'Certificates')}
            extra={
              <Button size="compact-xs" variant="light" leftSection={<IconPlus size={13} />} onClick={() => setCerts([...certs, {}])}>
                {t('افزودن', 'Add')}
              </Button>
            }
          >
            {certs.map((c, k) => (
              <CertEditor
                key={k}
                index={k}
                value={c}
                onChange={(v) => setCerts(certs.map((x, n) => (n === k ? v : x)))}
                onRemove={() => setCerts(certs.filter((_, n) => n !== k))}
                onPick={(cert, entry) =>
                  b.onChange(
                    fillFromCert(
                      setPath(
                        raw,
                        'streamSettings.tlsSettings.certificates',
                        certs.map((x, n) => (n === k ? entry : x)),
                      ),
                      cert,
                      k === 0,
                    ),
                  )
                }
              />
            ))}
          </Section>

          <Section
            title="ECH (Encrypted Client Hello)"
            extra={
              <Button
                size="compact-xs"
                variant="light"
                leftSection={<IconWand size={13} />}
                loading={busy === 'ech'}
                onClick={() =>
                  run('ech', async () => {
                    const r = await post<{
                      configList: string;
                      serverKeys: string;
                    }>('/tools/ech', {
                      serverName: getPath(raw, 'streamSettings.tlsSettings.serverName') || 'cloudflare-ech.com',
                    });
                    b.onChange(setPath(setPath(raw, 'streamSettings.tlsSettings.echServerKeys', r.serverKeys), '_asp.echConfigList', r.configList));
                  })
                }
              >
                {t('ساخت کلید ECH', 'New ECH keys')}
              </Button>
            }
          >
            <TextF {...b} path="streamSettings.tlsSettings.echServerKeys" label="echServerKeys" mono help={t('سمت سرور', 'Server side')} />
            <TextF
              {...b}
              path="_asp.echConfigList"
              label="echConfigList"
              mono
              help={t(
                'در لینک کاربرها می‌رود. پشت کلودفلر به‌جای این، شکل پویا را بنویس: دامنه+آدرس DoH',
                'Goes into user links. Behind Cloudflare use the dynamic form instead: domain+DoH URL',
              )}
              placeholder="cloudflare-ech.com+https://1.1.1.1/dns-query"
            />
            <Text size="xs" c="dimmed">
              {t(
                'کلید ساخته‌شده اینجا فقط برای اتصال مستقیم به سرور کار می‌کند؛ پشت CDN کلودفلر از شکل پویا استفاده کن.',
                'Keys made here only work for direct connections; behind Cloudflare use the dynamic form.',
              )}
            </Text>
          </Section>

          <ClientHints {...b} tls />
        </>
      )}

      {sec === 'reality' && (
        <>
          <Section title="REALITY">
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <TextF
                {...b}
                path="streamSettings.realitySettings.target"
                label={t('مقصد (target)', 'Target')}
                placeholder="www.speedtest.net:443"
                help={t('سایتی که REALITY ظاهرش را قرض می‌گیرد؛ باید TLS 1.3 و H2 داشته باشد', 'The site REALITY borrows; it must support TLS 1.3 and H2')}
              />
              <TagsF {...b} path="streamSettings.realitySettings.serverNames" label="SNI (serverNames)" />
            </SimpleGrid>
            <Group>
              <Button size="xs" variant="light" leftSection={<IconRadar size={14} />} onClick={() => setSniOpen(true)}>
                {t('جستجو و تست SNI', 'Find and test an SNI')}
              </Button>
            </Group>
            {sniOpen && (
              <SniFinder
                onClose={() => setSniOpen(false)}
                onPick={(d) => {
                  let next = setPath(raw, 'streamSettings.realitySettings.target', `${d}:443`);
                  next = removePath(next, 'streamSettings.realitySettings.dest');
                  next = setPath(next, 'streamSettings.realitySettings.serverNames', [d]);
                  b.onChange(next);
                  setSniOpen(false);
                }}
              />
            )}
            <TextF
              {...b}
              path="streamSettings.realitySettings.privateKey"
              label={t('کلید خصوصی', 'Private key')}
              mono
              rightSectionWidth={96}
              rightSection={
                <Button
                  size="compact-xs"
                  variant="light"
                  leftSection={<IconKey size={13} />}
                  loading={busy === 'x25519'}
                  onClick={() =>
                    run('x25519', async () => {
                      const k = await realityKeys();
                      b.onChange(setPath(raw, 'streamSettings.realitySettings.privateKey', k.privateKey));
                    })
                  }
                >
                  {t('ساخت', 'New')}
                </Button>
              }
            />
            {pub && (
              <Text size="xs" c="dimmed">
                {t('کلید عمومی (در لینک کاربرها): ', 'Public key (in user links): ')}
                <Code className="ltr">{pub}</Code>
              </Text>
            )}
            <Group align="flex-end" gap="xs" wrap="nowrap">
              <Box style={{ flex: 1 }}>
                <TagsF
                  {...b}
                  path="streamSettings.realitySettings.shortIds"
                  label="Short IDs"
                  mono
                  help={t('یک مقدار خالی یعنی اتصال بدون Short ID هم مجاز است', 'An empty value allows connecting without one')}
                />
              </Box>
              <Button
                variant="light"
                leftSection={<IconWand size={14} />}
                onClick={() =>
                  b.onChange(
                    setPath(raw, 'streamSettings.realitySettings.shortIds', [...(getPath(raw, 'streamSettings.realitySettings.shortIds') ?? []), hex(8)]),
                  )
                }
              >
                {t('ساخت', 'New')}
              </Button>
            </Group>
            <SimpleGrid cols={{ base: 1, sm: 3 }}>
              <NumF {...b} path="streamSettings.realitySettings.xver" label="xver" min={0} max={2} />
              <NumF {...b} path="streamSettings.realitySettings.maxTimeDiff" label="maxTimeDiff (ms)" min={0} />
              <TextF {...b} path="streamSettings.realitySettings.minClientVer" label="minClientVer" placeholder="25.1.1" />
            </SimpleGrid>
          </Section>
          <Section
            title={t('ML-DSA-65 (پساکوانتومی، آزمایشی)', 'ML-DSA-65 (post-quantum, experimental)')}
            extra={
              <Button
                size="compact-xs"
                variant="light"
                leftSection={<IconWand size={13} />}
                loading={busy === 'mldsa'}
                onClick={() =>
                  run('mldsa', async () => {
                    const r = await post<{ seed: string; verify: string }>('/tools/mldsa65');
                    b.onChange(setPath(setPath(raw, 'streamSettings.realitySettings.mldsa65Seed', r.seed), '_asp.mldsa65Verify', r.verify));
                  })
                }
              >
                {t('ساخت', 'New')}
              </Button>
            }
          >
            <TextF {...b} path="streamSettings.realitySettings.mldsa65Seed" label="mldsa65Seed" mono />
            <Text size="xs" c="dimmed">
              {t(
                'کلید تأیید خودکار در لینک کاربرها می‌رود. سایت مقصد باید زنجیره‌ی گواهی بلندی داشته باشد؛ قبل از استفاده‌ی عمومی امتحانش کن.',
                'The verify key goes into user links automatically. The target site needs a long certificate chain; try it before wide use.',
              )}
            </Text>
          </Section>
          <ClientHints {...b} />
        </>
      )}
      {sec === 'none' && (
        <Text size="sm" c="dimmed">
          {t('بدون TLS؛ برای پشت CDN با TLS خود CDN، یا با VLESS Encryption.', 'No TLS; for use behind a CDN that adds TLS, or with VLESS Encryption.')}
        </Text>
      )}
    </Stack>
  );
}

/**
 * fillFromCert sets what a chosen certificate decides: the SNI from its
 * domain and, for a self-signed one, the hash clients pin instead of trusting
 * an authority (with allowInsecure for apps that cannot pin).
 */
export function fillFromCert(raw: Json, cert: Certificate, first: boolean): Json {
  let next = raw;
  const name = cert.domains.find((d) => !d.startsWith('*.') && !/^[\d.]+$|:/.test(d));
  if (first && name) {
    next = setPath(next, 'streamSettings.tlsSettings.serverName', name);
    next = setPath(next, '_asp.sni', name);
  }
  if (cert.selfSigned && cert.sha256) {
    next = setPath(next, '_asp.pinnedPeerCertSha256', cert.sha256);
    next = setPath(next, '_asp.allowInsecure', true);
    if (name) next = setPath(next, '_asp.verifyPeerCertByName', name);
  } else {
    next = removePath(removePath(removePath(next, '_asp.pinnedPeerCertSha256'), '_asp.allowInsecure'), '_asp.verifyPeerCertByName');
  }
  return next;
}

function CertEditor({
  index,
  value,
  onChange,
  onRemove,
  onPick,
}: {
  index: number;
  value: Json;
  onChange: (v: Json) => void;
  onRemove: () => void;
  onPick: (c: Certificate, entry: Json) => void;
}) {
  const { t } = useI18n();
  const b = { value, onChange };
  const certs = useQuery({
    queryKey: ['certificates'],
    queryFn: () => get<Certificate[]>('/certificates'),
  });
  const mode = value._aspCertId !== undefined ? 'panel' : value.certificateFile !== undefined || value.keyFile !== undefined ? 'path' : 'content';
  const bare = (v: Json) => removePath(removePath(removePath(removePath(removePath(v, 'certificate'), 'key'), 'certificateFile'), 'keyFile'), '_aspCertId');
  const valid = (certs.data ?? []).filter((c) => c.status === 'valid');
  const chosen = valid.find((c) => c.id === value._aspCertId);
  return (
    <Box p="sm" style={{ border: '1px solid var(--asp-border)', borderRadius: 12 }}>
      <Group justify="space-between" mb="xs">
        <Text size="sm" fw={700}>
          {t(`گواهی ${index + 1}`, `Certificate ${index + 1}`)}
        </Text>
        <Group gap="xs">
          <SegmentedControl
            size="xs"
            value={mode}
            onChange={(m) => {
              if (m === 'panel' && valid[0]) onPick(valid[0], { ...bare(value), _aspCertId: valid[0].id });
              else
                onChange(m === 'path' ? { ...bare(value), certificateFile: '', keyFile: '' } : m === 'panel' ? { ...bare(value), _aspCertId: 0 } : bare(value));
            }}
            data={[
              { value: 'panel', label: t('از پنل', 'From the panel') },
              { value: 'content', label: t('متن فایل', 'File content') },
              { value: 'path', label: t('مسیر روی نود', 'Path on node') },
            ]}
          />
          <Button size="compact-xs" variant="subtle" color="red" onClick={onRemove} aria-label="remove">
            <IconTrash size={14} />
          </Button>
        </Group>
      </Group>
      <Stack gap="sm">
        {mode === 'panel' ? (
          <Select
            label={t('گواهی', 'Certificate')}
            description={t(
              'از صفحه‌ی «گواهی‌ها»؛ به نود فرستاده و بعد از هر تمدید به‌روز می‌شود',
              'From the “Certificates” page; sent to nodes and updated after each renewal',
            )}
            data={valid.map((c) => ({
              value: String(c.id),
              label: `${c.name} · ${c.domains.join(', ')}`,
            }))}
            value={value._aspCertId ? String(value._aspCertId) : null}
            onChange={(v) => {
              const c = valid.find((x) => String(x.id) === v);
              if (c) onPick(c, { ...value, _aspCertId: c.id });
              else onChange(setPath(value, '_aspCertId', 0));
            }}
            error={
              !value._aspCertId
                ? t('یک گواهی انتخاب کن (یا اول در صفحه‌ی گواهی‌ها بگیر)', 'Pick a certificate (or get one on the Certificates page first)')
                : undefined
            }
            allowDeselect={false}
          />
        ) : null}
        {mode === 'panel' ? (
          chosen ? (
            <Alert variant="light" color={chosen.selfSigned ? 'yellow' : 'teal'} p="xs">
              <Text size="xs">
                {chosen.selfSigned
                  ? t(
                      `خودامضاست: SNI، هش SHA-256 برای pin و allowInsecure در لینک کاربرها خودکار پر شد (پایین، «تنظیمات لینک کاربر»). هش: ${chosen.sha256?.slice(0, 16)}…`,
                      `Self-signed: SNI, the SHA-256 pin and allowInsecure were filled in for user links (below, “User link settings”). Hash: ${chosen.sha256?.slice(0, 16)}…`,
                    )
                  : t(
                      `معتبر (${chosen.issuer || 'CA'}): SNI روی ${chosen.domains[0]} گذاشته شد؛ pin لازم نیست.`,
                      `Trusted (${chosen.issuer || 'CA'}): SNI set to ${chosen.domains[0]}; no pin needed.`,
                    )}
              </Text>
            </Alert>
          ) : null
        ) : mode === 'path' ? (
          <SimpleGrid cols={{ base: 1, sm: 2 }}>
            <TextF {...b} path="certificateFile" label={t('مسیر گواهی', 'Certificate path')} placeholder="/etc/letsencrypt/live/DOMAIN/fullchain.pem" mono />
            <TextF {...b} path="keyFile" label={t('مسیر کلید', 'Key path')} placeholder="/etc/letsencrypt/live/DOMAIN/privkey.pem" mono />
          </SimpleGrid>
        ) : (
          <SimpleGrid cols={{ base: 1, sm: 2 }}>
            <AreaF
              {...b}
              path="certificate"
              lines
              label={t('گواهی (fullchain.pem)', 'Certificate (fullchain.pem)')}
              placeholder="-----BEGIN CERTIFICATE-----"
            />
            <AreaF {...b} path="key" lines label={t('کلید خصوصی (privkey.pem)', 'Private key (privkey.pem)')} placeholder="-----BEGIN PRIVATE KEY-----" />
          </SimpleGrid>
        )}
        <SimpleGrid cols={{ base: 1, sm: 3 }}>
          <NumF {...b} path="ocspStapling" label="OCSP stapling" suffix=" s" min={0} />
          <SelectF {...b} path="usage" label="usage" data={['encipherment', 'verify', 'issue']} clearable />
          <SwitchF {...b} path="oneTimeLoading" label="One-time loading" />
        </SimpleGrid>
      </Stack>
    </Box>
  );
}

/** ClientHints are settings that go into user links, not to Xray. */
function ClientHints({ tls, ...b }: TabProps & { tls?: boolean }) {
  const { t } = useI18n();
  return (
    <Section title={t('تنظیمات لینک کاربر', 'User link settings')}>
      <Text size="xs" c="dimmed" mt={-6}>
        {t(
          'این‌ها در لینک و اشتراک کاربرها قرار می‌گیرند؛ روی سرور اثری ندارند.',
          'These go into users’ links and subscriptions; they do not change the server.',
        )}
      </Text>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>
        <SelectF {...b} path="_asp.fingerprint" label="uTLS fingerprint" data={FINGERPRINTS} placeholder="chrome" clearable />
        {tls ? (
          <TextF {...b} path="_asp.sni" label={t('SNI در لینک', 'SNI in links')} help={t('اگر با SNI سرور فرق دارد', 'When it differs from the server SNI')} />
        ) : (
          <TextF {...b} path="_asp.spiderX" label="spiderX" placeholder="/" />
        )}
        {tls && (
          <TextF
            {...b}
            path="_asp.pinnedPeerCertSha256"
            label="Pinned peer cert SHA-256"
            mono
            help={t('هش گواهی سرور برای پین کردن', 'Server certificate hash to pin')}
          />
        )}
        {tls && <TextF {...b} path="_asp.verifyPeerCertByName" label="Verify peer cert by name" placeholder="example.com" />}
      </SimpleGrid>
      {tls && <SwitchF {...b} path="_asp.allowInsecure" label={t('گواهی نامعتبر مجاز (فقط sing-box)', 'Allow insecure (sing-box only)')} />}
    </Section>
  );
}

function WireGuardSettings(b: TabProps) {
  const i = useI18n();
  const { t } = i;
  const raw = b.value;
  const [pub, setPub] = useState('');
  const priv = getPath(raw, 'settings.secretKey');
  useEffect(() => {
    if (!priv) return setPub('');
    post<{ publicKey: string }>('/tools/wireguard-public-key', { privateKey: priv })
      .then((r) => setPub(r.publicKey))
      .catch(() => setPub(''));
  }, [priv]);
  const onSingBox = getPath(raw, '_asp.engine') === 'singbox';
  return (
    <Stack>
      <Section title={t('هسته', 'Core')}>
        <SegmentedControl
          value={onSingBox ? 'singbox' : 'builtin'}
          onChange={(v) => b.onChange(setPath(raw, '_asp.engine', v === 'singbox' ? 'singbox' : undefined))}
          data={[
            { value: 'builtin', label: t('داخل نود (با AmneziaWG)', 'Built into the node (with AmneziaWG)') },
            { value: 'singbox', label: 'sing-box' },
          ]}
        />
        <Text size="xs" c="dimmed">
          {onSingBox
            ? t(
                'روی نودهایی که sing-box دارند با WireGuard خود sing-box اجرا می‌شود (نصب از نودها ← هسته‌ها)؛ نودهای بدون sing-box همان WireGuard داخلی را اجرا می‌کنند.',
                'Runs on sing-box’s own WireGuard on nodes that have sing-box (install it under Nodes → Cores); nodes without sing-box run the built-in one.',
              )
            : t('WireGuard داخل خود نود؛ نصب نمی‌خواهد.', 'The node’s own WireGuard; nothing to install.')}
        </Text>
      </Section>
      <Section title={t('کلید سرور', 'Server key')}>
        <TextF
          {...b}
          path="settings.secretKey"
          label={t('کلید خصوصی سرور', 'Server private key')}
          mono
          rightSection={
            <Tooltip label={t('کلید جدید', 'New key')}>
              <Button
                size="compact-xs"
                variant="subtle"
                onClick={async () => {
                  const k = await post<{ privateKey: string }>('/tools/wireguard-keys');
                  b.onChange(setPath(raw, 'settings.secretKey', k.privateKey));
                }}
              >
                <IconRefresh size={14} />
              </Button>
            </Tooltip>
          }
        />
        {pub && (
          <Text size="xs" c="dimmed" className="mono">
            {t('کلید عمومی: ', 'Public key: ')}
            {pub}
          </Text>
        )}
      </Section>
      <Section title={t('شبکه‌ی تونل', 'Tunnel network')}>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextF
            {...b}
            path="_asp.subnet"
            label={t('محدوده‌ی IP کاربرها', 'Users’ address range')}
            placeholder="10.112.0.0/12"
            mono
            help={t('هر کاربر یک IP ثابت از این محدوده می‌گیرد', 'Each user gets a fixed address in it')}
          />
          <NumF {...b} path="settings.mtu" label="MTU" min={1280} max={1500} />
        </SimpleGrid>
        <TagsF {...b} path="_asp.dns" label={t('DNS کاربر', 'Users’ DNS')} placeholder="1.1.1.1" data={['1.1.1.1', '8.8.8.8', '9.9.9.9']} />
      </Section>
      {!onSingBox && <WGObfsSection {...b} />}
    </Stack>
  );
}

// Signature packets an AmneziaWG client sends before each handshake, made
// to look like another protocol's first packet (AmneziaWG 1.5 syntax).
const WG_SIGNATURES: { value: string; fa: string; en: string; i1: string }[] = [
  { value: 'none', fa: 'بدون بسته‌ی امضا', en: 'No signature packet', i1: '' },
  // QUIC v1 Initial: long header, version 1, 8-byte DCID, no SCID or
  // token, a 1232-byte payload; the usual size of a browser's first packet.
  // One tag may ask for at most 1000 bytes: the apps refuse the file otherwise.
  { value: 'quic', fa: 'شبیه QUIC (HTTP/3)', en: 'Looks like QUIC (HTTP/3)', i1: '<b 0xc30000000108><r 8><b 0x000044d0><r 1000><r 232>' },
  // A DNS query for a random .com name, type A.
  { value: 'dns', fa: 'شبیه درخواست DNS', en: 'Looks like a DNS query', i1: '<r 2><b 0x010000010000000000000a><r 10><b 0x03636f6d0000010001>' },
  { value: 'random', fa: 'بایت تصادفی', en: 'Random bytes', i1: '<r 96>' },
];

function randomObfs() {
  const n = (lo: number, hi: number) => lo + (crypto.getRandomValues(new Uint32Array(1))[0] % (hi - lo + 1));
  let s1 = n(15, 150);
  let s2 = n(15, 150);
  while (s1 + 56 === s2) s2 = n(15, 150);
  const hs = new Set<number>();
  while (hs.size < 4) hs.add(n(5, 2147483647));
  const [h1, h2, h3, h4] = [...hs];
  return { enabled: true, jc: n(3, 8), jmin: 40, jmax: 70, s1, s2, h1, h2, h3, h4 };
}

/** WGObfsSection turns on the AmneziaWG disguise of a WireGuard inbound. */
function WGObfsSection(b: TabProps) {
  const { t, lang } = useI18n();
  const raw = b.value;
  const o: Json | undefined = getPath(raw, '_asp.obfs');
  const on = !!o?.enabled;
  // Older panels saved the QUIC signature with one 1232-byte tag.
  const i1: string = (o?.i?.[0] ?? '').replace('<r 1232>', '<r 1000><r 232>');
  const sig = WG_SIGNATURES.find((x) => x.i1 === i1)?.value ?? (i1 ? 'custom' : 'none');
  const set = (next: Json | undefined) => b.onChange(setPath(raw, '_asp.obfs', next));
  return (
    <Section title={t('استتار (AmneziaWG)', 'Disguise (AmneziaWG)')}>
      <Switch
        checked={on}
        onChange={(e) => {
          if (!e.currentTarget.checked) return set({ ...o, enabled: false });
          const next = setPath(raw, '_asp.obfs', { ...randomObfs(), ...(o?.h1 ? { ...o, enabled: true } : {}), i: o?.i ?? [WG_SIGNATURES[1].i1] });
          // Amnezia's own default; plain WireGuard's 1420 is too big on many mobile networks.
          b.onChange(getPath(raw, 'settings.mtu') === 1420 ? setPath(next, 'settings.mtu', 1280) : next);
        }}
        label={t('فعال', 'On')}
        description={t('فقط برنامه‌های AmneziaWG و Amnezia VPN وصل می‌شوند (فایل .conf از صفحه‌ی اشتراک).', 'Only AmneziaWG and Amnezia VPN apps connect (the .conf file on the subscription page).')}
      />
      {on && (
        <>
          <Select
            label={t('بسته‌ی امضا (شبیه‌سازی)', 'Signature packet (imitation)')}
            allowDeselect={false}
            data={[
              ...WG_SIGNATURES.map((x) => ({ value: x.value, label: lang === 'fa' ? x.fa : x.en })),
              { value: 'custom', label: t('دلخواه (I1)', 'Custom (I1)') },
            ]}
            value={sig}
            onChange={(v) => {
              const p = WG_SIGNATURES.find((x) => x.value === v);
              if (p) set({ ...o, i: [p.i1] });
              else if (v === 'custom') set({ ...o, i: [i1 || '<r 64>'] });
            }}
          />
          {sig === 'custom' && (
            <TextInput
              label="I1"
              classNames={{ input: 'mono ltr' }}
              placeholder="<b 0x…><r 16>"
              value={i1}
              onChange={(e) => set({ ...o, i: [e.currentTarget.value] })}
            />
          )}
          <SimpleGrid cols={{ base: 3, sm: 5 }}>
            <NumF {...b} path="_asp.obfs.jc" label="Jc" min={0} max={128} />
            <NumF {...b} path="_asp.obfs.jmin" label="Jmin" min={0} max={1280} />
            <NumF {...b} path="_asp.obfs.jmax" label="Jmax" min={0} max={1280} />
            <NumF {...b} path="_asp.obfs.s1" label="S1" min={0} max={984} />
            <NumF {...b} path="_asp.obfs.s2" label="S2" min={0} max={1096} />
          </SimpleGrid>
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            <NumF {...b} path="_asp.obfs.h1" label="H1" min={5} />
            <NumF {...b} path="_asp.obfs.h2" label="H2" min={5} />
            <NumF {...b} path="_asp.obfs.h3" label="H3" min={5} />
            <NumF {...b} path="_asp.obfs.h4" label="H4" min={5} />
          </SimpleGrid>
          <Group>
            <Button size="xs" variant="light" leftSection={<IconRefresh size={14} />} onClick={() => set({ ...randomObfs(), i: o?.i ?? [] })}>
              {t('اعداد تصادفی جدید', 'New random numbers')}
            </Button>
            <Text size="xs" c="dimmed">
              {t('با تغییر اعداد، کاربرها باید فایل جدید را بگیرند.', 'After changing the numbers users need the new file.')}
            </Text>
          </Group>
        </>
      )}
    </Section>
  );
}

function OpenVPNSettings(b: TabProps) {
  const { t } = useI18n();
  const raw = b.value;
  return (
    <Stack>
      <Alert variant="light" color="orange" p="xs">
        <Text size="xs">
          {t(
            'اول OpenVPN را از «نودها ← هسته‌ها» روی نود نصب کن.',
            'Install OpenVPN on the node first, under Nodes → Cores.',
          )}
        </Text>
      </Alert>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>
        <SelectF {...b} path="settings.proto" label={t('پروتکل', 'Protocol')} data={['udp', 'tcp']} />
        <TextF {...b} path="settings.subnet" label={t('محدوده‌ی IP کاربرها', 'Users’ address range')} placeholder="10.8.0.0/16" mono />
      </SimpleGrid>
      <TagsF {...b} path="settings.dns" label={t('DNS کاربر', 'Users’ DNS')} placeholder="1.1.1.1" data={['1.1.1.1', '8.8.8.8', '9.9.9.9']} />
      <Section title={t('گواهی سرور', 'Server certificate')}>
        <PanelCertSelect
          value={getPath(raw, '_asp.certId')}
          allowNone={t('گواهی خود پنل برای OpenVPN (پیش‌فرض)', 'The panel’s own OpenVPN certificate (default)')}
          onChange={(id) => b.onChange(setPath(raw, '_asp.certId', id || undefined))}
          help={t(
            'با یک گواهی معتبر (مثلاً Let’s Encrypt) برنامه‌ها نام دامنه‌ی سرور را بررسی می‌کنند؛ آدرس هاست را همان دامنه بگذار.',
            'With a trusted certificate (such as Let’s Encrypt) apps check the server’s domain; set the host address to that domain.',
          )}
        />
      </Section>
      <Section title={t('مسیر ترافیک', 'Traffic route')}>
        <SwitchF
          {...b}
          path="_asp.direct"
          label={t('مستقیم از IP نود (بدون مسیریابی)', 'Straight out of the node’s IP (no routing)')}
          help={t(
            'خاموش (پیش‌فرض): ترافیک کاربرهای OpenVPN از مسیریابی و اوت‌باندهای پنل (WARP، Psiphon، لود بالانسر) می‌گذرد.',
            'Off (default): OpenVPN users’ traffic goes through the panel’s routing and outbounds (WARP, Psiphon, balancers).',
          )}
        />
      </Section>
    </Stack>
  );
}

/** PanelCertSelect picks one of the panel's valid certificates by id. */
function PanelCertSelect({
  value,
  onChange,
  onPick,
  allowNone,
  help,
}: {
  value?: number;
  onChange: (id: number) => void;
  onPick?: (c: Certificate) => void;
  allowNone?: string;
  help?: string;
}) {
  const { t } = useI18n();
  const certs = useQuery({ queryKey: ['certificates'], queryFn: () => get<Certificate[]>('/certificates') });
  const valid = (certs.data ?? []).filter((c) => c.status === 'valid');
  const data = [
    ...(allowNone ? [{ value: '0', label: allowNone }] : []),
    ...valid.map((c) => ({ value: String(c.id), label: `${c.name} · ${c.domains.join(', ')}` })),
  ];
  return (
    <Select
      label={t('گواهی', 'Certificate')}
      description={help ?? t('از صفحه‌ی «گواهی‌ها»؛ بعد از هر تمدید به نودها می‌رود', 'From the “Certificates” page; sent to nodes after each renewal')}
      data={data}
      value={value ? String(value) : allowNone ? '0' : null}
      allowDeselect={false}
      error={!allowNone && !value ? t('یک گواهی انتخاب کن (یا اول در صفحه‌ی گواهی‌ها بگیر)', 'Pick a certificate (or get one on the Certificates page first)') : undefined}
      onChange={(v) => {
        const id = Number(v) || 0;
        onChange(id);
        const c = valid.find((x) => x.id === id);
        if (c && onPick) onPick(c);
      }}
    />
  );
}

/** SingBoxSettings edits an inbound that runs on the node's sing-box. */
function SingBoxSettings(b: TabProps) {
  const { t } = useI18n();
  const raw = b.value;
  const typ: string = getPath(raw, 'settings.type') ?? 'hysteria2';
  const tlsOn = !!getPath(raw, 'settings.tls.enabled');
  const pickCert = (c: Certificate) => {
    let next = setPath(raw, 'settings.tls.enabled', true);
    next = setPath(next, 'settings.tls._aspCertId', c.id);
    const name = c.domains.find((d) => !d.startsWith('*.') && !/^[\d.]+$|:/.test(d));
    if (name) next = setPath(next, 'settings.tls.server_name', name);
    next = c.selfSigned ? setPath(next, '_asp.allowInsecure', true) : removePath(next, '_asp.allowInsecure');
    b.onChange(next);
  };
  return (
    <Stack>
      <Alert variant="light" color="orange" p="xs">
        <Text size="xs">
          {t(
            'این اینباند با sing-box اجرا می‌شود: اول sing-box را از «نودها ← هسته‌ها» روی نود نصب کن. ترافیک کاربرها مثل بقیه‌ی اینباندها شمرده و از مسیریابی پنل (WARP، Psiphon، لود بالانسر) رد می‌شود.',
            'This inbound runs on sing-box: install sing-box on the node under Nodes → Cores first. Users’ traffic is counted and goes through the panel’s routing (WARP, Psiphon, balancers) like any other inbound.',
          )}
        </Text>
      </Alert>
      <Section title="TLS">
        {typ === 'naive' && (
          <Switch
            checked={tlsOn}
            onChange={(e) => b.onChange(setPath(raw, 'settings.tls.enabled', e.currentTarget.checked || undefined))}
            label={t('TLS روی خود اینباند', 'TLS on the inbound itself')}
            description={t('خاموش فقط پشت یک پروکسی TLS دیگر', 'Off only behind another TLS proxy')}
          />
        )}
        {(tlsOn || typ !== 'naive') && (
          <>
            <PanelCertSelect value={getPath(raw, 'settings.tls._aspCertId')} onChange={() => undefined} onPick={pickCert} />
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <TextF {...b} path="settings.tls.server_name" label="SNI" placeholder="example.com" mono />
              <TagsF {...b} path="settings.tls.alpn" label="ALPN" data={['h3', 'h2', 'http/1.1']} />
            </SimpleGrid>
          </>
        )}
      </Section>
      {typ === 'hysteria2' && <Hysteria2Section {...b} />}
      {typ === 'tuic' && (
        <Section title="TUIC">
          <SimpleGrid cols={{ base: 1, sm: 2 }}>
            <SelectF {...b} path="settings.congestion_control" label={t('کنترل ازدحام', 'Congestion control')} data={['bbr', 'cubic', 'new_reno']} />
            <SelectF
              {...b}
              path="_asp.udpRelayMode"
              label={t('حالت UDP در لینک', 'UDP relay mode in links')}
              data={[
                { value: 'native', label: 'native' },
                { value: 'quic', label: t('quic (بدون گم شدن بسته)', 'quic (lossless)') },
              ]}
              clearable
              placeholder="native"
            />
            <TextF {...b} path="settings.heartbeat" label="Heartbeat" placeholder="10s" mono />
            <TextF {...b} path="settings.auth_timeout" label="Auth timeout" placeholder="3s" mono />
            <SwitchF {...b} path="settings.zero_rtt_handshake" label={t('0-RTT (سریع‌تر، کمی آسیب‌پذیر به replay)', '0-RTT (faster, slightly replayable)')} />
          </SimpleGrid>
        </Section>
      )}
      {typ === 'anytls' && <AnyTLSSection {...b} />}
      {typ === 'naive' && (
        <Section title="NaiveProxy">
          <SimpleGrid cols={{ base: 1, sm: 2 }}>
            <SelectF {...b} path="settings.network" label={t('شبکه', 'Network')} data={[{ value: 'tcp', label: 'HTTP/2 (TCP)' }, { value: 'udp', label: 'HTTP/3 (QUIC)' }]} clearable />
            {getPath(raw, 'settings.network') === 'udp' && (
              <SelectF {...b} path="settings.quic_congestion_control" label={t('کنترل ازدحام QUIC', 'QUIC congestion control')} data={['bbr', 'bbr2', 'cubic', 'reno']} clearable placeholder="bbr" />
            )}
          </SimpleGrid>
          <Text size="xs" c="dimmed">
            {t('نام کاربری در لینک، شناسه‌ی عددی کاربر است.', 'The username in links is the user’s numeric id.')}
          </Text>
        </Section>
      )}
      <Section title={t('شبکه و TLS پیشرفته', 'Advanced network and TLS')}>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          {(typ === 'anytls' || (typ === 'naive' && getPath(raw, 'settings.network') !== 'udp')) && (
            <>
              <SwitchF {...b} path="settings.tcp_fast_open" label="TCP Fast Open" help={t('اتصال سریع‌تر؛ کرنل باید پشتیبانی کند', 'Faster connects; the kernel must support it')} />
              <SwitchF {...b} path="settings.tcp_multi_path" label="Multipath TCP" />
            </>
          )}
          {(typ === 'hysteria2' || typ === 'tuic' || (typ === 'naive' && getPath(raw, 'settings.network') === 'udp')) && (
            <>
              <SwitchF {...b} path="settings.udp_fragment" label={t('تکه کردن UDP', 'UDP fragmentation')} />
              <TextF {...b} path="settings.udp_timeout" label={t('مهلت NAT UDP', 'UDP NAT timeout')} placeholder="5m" mono />
            </>
          )}
          {(tlsOn || typ !== 'naive') && (
            <>
              <SelectF {...b} path="settings.tls.min_version" label={t('کمترین نسخه TLS', 'Minimum TLS version')} data={['1.2', '1.3']} clearable />
              <SelectF {...b} path="settings.tls.max_version" label={t('بیشترین نسخه TLS', 'Maximum TLS version')} data={['1.2', '1.3']} clearable />
            </>
          )}
        </SimpleGrid>
        {(tlsOn || typ !== 'naive') && (
          <>
            <Switch
              checked={!!getPath(raw, 'settings.tls.ech.enabled')}
              onChange={(e) => b.onChange(setPath(raw, 'settings.tls.ech', e.currentTarget.checked ? { enabled: true, key: [] } : undefined))}
              label={t('ECH (پنهان کردن SNI واقعی)', 'ECH (hides the real SNI)')}
              description={t(
                'کلید را با «sing-box generate ech-keypair دامنه» بساز؛ کلید سرور اینجا و ECH config در تنظیمات لینک.',
                'Make the keys with “sing-box generate ech-keypair DOMAIN”; the server key here and the ECH config in the link settings.',
              )}
            />
            {!!getPath(raw, 'settings.tls.ech.enabled') && (
              <>
                <Textarea
                  label={t('کلید ECH سرور (PEM)', 'Server ECH key (PEM)')}
                  autosize
                  minRows={3}
                  classNames={{ input: 'ltr mono' }}
                  value={(getPath(raw, 'settings.tls.ech.key') ?? []).join('\n')}
                  onChange={(e) => b.onChange(setPath(raw, 'settings.tls.ech.key', e.currentTarget.value.split('\n').filter((l) => l.trim())))}
                />
                <TextF {...b} path="_asp.echConfigList" label={t('ECH config برای لینک (base64)', 'ECH config for links (base64)')} mono />
              </>
            )}
          </>
        )}
      </Section>
      <Section title={t('تنظیمات لینک کاربر', 'User link settings')}>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextF {...b} path="_asp.sni" label={t('SNI در لینک', 'SNI in links')} help={t('اگر با SNI سرور فرق دارد', 'When it differs from the server SNI')} />
          {typ === 'anytls' && <SelectF {...b} path="_asp.fingerprint" label="uTLS fingerprint" data={FINGERPRINTS} placeholder="chrome" clearable />}
        </SimpleGrid>
        <SwitchF {...b} path="_asp.allowInsecure" label={t('گواهی نامعتبر مجاز (برای گواهی خودامضا)', 'Allow insecure (for a self-signed certificate)')} />
      </Section>
      <Text size="xs" c="dimmed">
        {t('همه‌ی تنظیمات sing-box (مثل padding، masquerade پیشرفته، multiplex) در تب JSON زیر settings قابل ویرایش است.', 'Every sing-box option (padding, advanced masquerade, multiplex…) can be edited under settings in the JSON tab.')}
      </Text>
    </Stack>
  );
}
