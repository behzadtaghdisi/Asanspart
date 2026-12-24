import { Box, Card, Group, RingProgress, SimpleGrid, Stack, Text, Tooltip } from '@mantine/core';
import { IconArrowDown, IconArrowUp, IconClock, IconCpu, IconServer } from '@tabler/icons-react';
import { useI18n } from '../lib/i18n';
import type { SysInfo } from '../lib/types';

function tone(pct: number) {
  if (pct >= 90) return 'red';
  if (pct >= 75) return 'orange';
  return 'brand';
}

export function useUptime() {
  const i = useI18n();
  return (secs: number) => {
    const d = Math.floor(secs / 86400);
    const h = Math.floor((secs % 86400) / 3600);
    const m = Math.floor((secs % 3600) / 60);
    if (d > 0) return i.t(`${i.num(d)} روز و ${i.num(h)} ساعت`, `${d}d ${h}h`);
    if (h > 0) return i.t(`${i.num(h)} ساعت و ${i.num(m)} دقیقه`, `${h}h ${m}m`);
    return i.t(`${i.num(m)} دقیقه`, `${m}m`);
  };
}

function Gauge({ label, pct, detail }: { label: string; pct: number; detail: string }) {
  const i = useI18n();
  const c = tone(pct);
  return (
    <Stack align="center" gap={6}>
      <RingProgress
        size={104}
        thickness={9}
        roundCaps
        rootColor="var(--asp-track)"
        sections={[{ value: Math.min(100, Math.max(pct, 0.5)), color: c === 'brand' ? 'brand.4' : `${c}.5` }]}
        label={
          <Text ta="center" fw={800} fz="lg">
            {i.num(Math.round(pct))}
            {i.lang === 'fa' ? '٪' : '%'}
          </Text>
        }
      />
      <Text fw={700} size="sm">
        {label}
      </Text>
      <Text size="xs" c="dimmed" ta="center">
        {detail}
      </Text>
    </Stack>
  );
}

/** CpuNote says what uses the CPU when it is busy. */
function CpuNote({ info }: { info: SysInfo }) {
  const i = useI18n();
  const { t } = i;
  const pct = (n: number) => `${i.num(Math.round(n))}${i.lang === 'fa' ? '٪' : '%'}`;
  const steal = info.cpuStealPercent ?? 0;
  const top = info.cpuPercent >= 60 ? (info.topProcesses ?? []) : [];
  if (steal < 10 && !top.length) return null;
  return (
    <Stack gap={2} mt="xs">
      {top.length > 0 && (
        <Text size="xs" c="dimmed">
          {t('مصرف پردازنده: ', 'CPU used by: ')}
          {top.map((p, n) => (
            <span key={p.name}>
              {n > 0 && ' · '}
              <bdi>{p.name}</bdi> {pct(p.cpuPercent)}
            </span>
          ))}
        </Text>
      )}
      {steal >= 10 && (
        <Text size="xs" c="orange">
          {t(`${pct(steal)} از پردازنده را میزبان به سرورهای دیگر داده است`, `The host gives ${pct(steal)} of the CPU to other servers`)}
        </Text>
      )}
    </Stack>
  );
}

/** ServerStats shows one server's CPU, memory and disk with its details. */
export function ServerStats({ info, title }: { info: SysInfo; title: string }) {
  const i = useI18n();
  const { t } = i;
  const uptime = useUptime();
  const mem = info.memTotalBytes ? (info.memUsedBytes / info.memTotalBytes) * 100 : 0;
  const disk = info.diskTotalBytes ? (info.diskUsedBytes / info.diskTotalBytes) * 100 : 0;
  const rate = (n: number) => `${i.bytes(n, 1, true)}/${t('ث', 's')}`;
  return (
    <Card>
      <Group justify="space-between" mb="md" wrap="wrap" gap="xs">
        <Group gap="xs">
          <IconServer size={18} />
          <Text fw={700}>{title}</Text>
          <Text size="xs" c="dimmed" className="ltr">
            {info.hostname}
          </Text>
        </Group>
        <Text size="xs" c="dimmed" className="ltr">
          {[info.os, info.arch].filter(Boolean).join(' · ')}
        </Text>
      </Group>
      <SimpleGrid cols={3} spacing="xs">
        <Gauge label={t('پردازنده', 'CPU')} pct={info.cpuPercent} detail={t(`${i.num(info.cores)} هسته`, `${info.cores} cores`)} />
        <Gauge label={t('رم', 'Memory')} pct={mem} detail={`${i.bytes(info.memUsedBytes, 1, true)} / ${i.bytes(info.memTotalBytes, 1, true)}`} />
        <Gauge label={t('دیسک', 'Disk')} pct={disk} detail={`${i.bytes(info.diskUsedBytes, 1, true)} / ${i.bytes(info.diskTotalBytes, 1, true)}`} />
      </SimpleGrid>
      <CpuNote info={info} />
      <Group gap="xs" mt="md" justify="center" wrap="wrap">
        <Tooltip label={t('میانگین بار ۱، ۵ و ۱۵ دقیقه', 'Load average over 1, 5 and 15 minutes')}>
          <span className="chip">
            <IconCpu size={14} />
            <span className="ltr">{[info.load1, info.load5, info.load15].map((x) => i.num(x, 2)).join(' · ')}</span>
          </span>
        </Tooltip>
        <span className="chip">
          <IconClock size={14} />
          {uptime(info.uptimeSeconds)}
        </span>
        <span className="chip">
          <IconArrowDown size={14} />
          {rate(info.netRxRate)}
          <IconArrowUp size={14} />
          {rate(info.netTxRate)}
        </span>
      </Group>
    </Card>
  );
}

/** MiniStats is the compact version for node cards. */
export function MiniStats({ info }: { info: SysInfo }) {
  const i = useI18n();
  const { t } = i;
  const rows: [string, number, string][] = [
    [t('پردازنده', 'CPU'), info.cpuPercent, `${i.num(info.cores)} ${t('هسته', 'cores')}`],
    [t('رم', 'RAM'), info.memTotalBytes ? (info.memUsedBytes / info.memTotalBytes) * 100 : 0, i.bytes(info.memTotalBytes, 1, true)],
    [t('دیسک', 'Disk'), info.diskTotalBytes ? (info.diskUsedBytes / info.diskTotalBytes) * 100 : 0, i.bytes(info.diskTotalBytes, 0, true)],
  ];
  return (
    <Stack gap={6} mt="md">
      {rows.map(([label, pct, detail]) => (
        <Group key={label} gap="xs" wrap="nowrap">
          <Text size="xs" c="dimmed" w={44}>
            {label}
          </Text>
          <Box className="usage-track" style={{ flex: 1 }}>
            <div className="usage-fill" style={{ width: `${Math.min(100, pct)}%`, background: tone(pct) === 'brand' ? 'var(--mantine-color-brand-4)' : `var(--mantine-color-${tone(pct)}-5)` }} />
          </Box>
          <Text size="xs" fw={700} w={36} ta="end">
            {i.num(Math.round(pct))}
            {i.lang === 'fa' ? '٪' : '%'}
          </Text>
          <Text size="xs" c="dimmed" w={64} ta="end">
            {detail}
          </Text>
        </Group>
      ))}
      <CpuNote info={info} />
    </Stack>
  );
}
